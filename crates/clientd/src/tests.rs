use crate::{
    bos_pool::{sha256_hex, BosPool, PutObject},
    cache::CacheManager,
    config::Config,
    dtf1::{
        self, BARRIER_DISCARD, BARRIER_FLUSH, BARRIER_INVALIDATE, BARRIER_TRUNCATE, CAP_BATCH,
        CAP_DATA_BARRIER, CAP_STATELESS_DATA, CAP_WRITE_FRAME_4M, CAP_WRITE_MTIME, DTFS_MAGIC,
        DTFS_VERSION, HEADER_LEN, OP_AUTH, OP_CAPS, OP_DATA_BARRIER, OP_ENDMOUNT, OP_HEARTBEAT,
        OP_READ, OP_READ_BATCH, OP_WRITE, OP_WRITE_BATCH, REPLY_LEN, SUPPORTED_DATA_CAPS,
        WRITE_FLAG_KEEP_MTIME, WRITE_FLAG_SET_MTIME,
    },
    meta_client::MetaClient,
    metrics::Metrics,
    serve_http,
    write_buf::{DataEngine, ReadRequest, UploadedDirectChunks},
};
use bytes::Bytes;
use dtfs_core::{
    direct::{
        DirectBucketTarget, DirectCheckDigestsReply, DirectCheckDigestsRequest,
        DirectCommitBatchReply, DirectCommitBatchRequest, DirectMtimeMode, DirectObjectLoc,
        DirectPageOverlay, DirectReadExtent, DirectReadPlan, DirectReadPlanBatchReply,
        DirectReadPlanBatchRequest, DirectStorageLayout, DirectUploadLeaseReply,
        DirectUploadLeaseRequest, DirectWriteCommit, DirectWriteCommitResult,
        DIRECT_CHECK_DIGESTS_PATH, DIRECT_COMMIT_BATCH_PATH, DIRECT_LAYOUT_PATH,
        DIRECT_MAX_PACK_BYTES, DIRECT_READ_PLAN_BATCH_PATH, DIRECT_UPLOAD_LEASE_PATH,
    },
    model::CHUNK,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "dtfs-clientd-{prefix}-{}-{}",
            std::process::id(),
            TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Recorded detail of a single `POST /api/v1/direct/commit-batch` request.
#[derive(Debug, Clone)]
struct MockCommitDetail {
    mount_id: u64,
    claim_epoch: u64,
    packs_len: usize,
    writes_len: usize,
    write_inos: Vec<u64>,
    lease_id_present: bool,
    leases_active_before: usize,
}

/// In-memory mock `dtfs-server` implementing `/api/v1/direct/*` for deterministic tests.
#[derive(Default)]
struct MockMetaState {
    token: String,
    local_backend: Option<String>,
    targets: Vec<DirectBucketTarget>,
    durable: HashSet<String>,
    pack_index: HashMap<String, (String, u32, u32)>, // member_id -> (pack, off, len)
    inodes: HashMap<u64, MockInode>,
    leases: HashMap<String, Vec<String>>,
    next_lease: u64,
    check_digests_calls: u64,
    commit_calls: u64,
    read_plan_calls: u64,
    /// Recorded `(mount_id, claim_epoch, writes_len)` for every `POST /api/v1/direct/commit-batch`.
    commit_history: Vec<(u64, u64, usize)>,
    /// Detailed per-commit records for multi-batch, alignment, lease, and multi-mount assertions.
    commit_details: Vec<MockCommitDetail>,
    /// Recorded `mount_id` for every `POST /api/v1/direct/upload-lease` acquire.
    lease_mount_ids: Vec<u64>,
    /// Optional forced ENOENT countdown per inode to test background flush ENOENT retry.
    force_enoent_remaining: HashMap<u64, u32>,
    /// Inodes already unlinked & reaped server-side (`DirectWriteCommitResult.unlinked = true`).
    unlinked_inos: HashSet<u64>,
    /// Optional artificial delay on `commit-batch` for specific inodes to test concurrent waves.
    commit_delay_by_ino_ms: HashMap<u64, u64>,
    /// Optional forced HTTP 500 on specific 1-based `commit_calls` numbers (returns nested JSON EIO).
    fail_commit_on_calls: HashSet<u64>,
    /// Optional forced HTTP 500 on `read-plan-batch`.
    fail_read_plan_http_500: bool,
    /// Optional hook: after returning ENOENT for `ino` (when countdown hits 0), evict its digest
    /// from `durable` + `pack_index` to exercise barrier ENOENT retry ESTALE self-healing.
    sweep_durable_after_enoent: HashSet<u64>,
}

#[derive(Default, Clone)]
struct MockInode {
    size: u64,
    generation: u64,
    chunks: BTreeMap<u64, (String, usize)>, // chunk_idx -> (digest, len)
    /// Optional per-chunk `chunk_valid_lens` matching `dtfs_core::fs::Inode::chunk_valid_lens`.
    chunk_valid_lens: BTreeMap<u64, usize>,
    overlays: BTreeMap<u64, String>,
    overlay_pages: BTreeMap<u64, Vec<DirectPageOverlay>>,
    last_mtime_mode: DirectMtimeMode,
    last_mtime_ns: u64,
}

async fn start_mock_meta_server(
    state: Arc<Mutex<MockMetaState>>,
) -> (String, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => {
                    if *rx.borrow() { break; }
                }
                Ok((stream, _)) = listener.accept() => {
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        handle_mock_http(stream, st).await;
                    });
                }
            }
        }
    });
    (format!("http://{addr}"), tx)
}

async fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header_str.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[header_end..buf.len().min(header_end + content_len)].to_vec();
    Some((method, path, headers, body))
}

async fn handle_mock_http(mut stream: TcpStream, state: Arc<Mutex<MockMetaState>>) {
    loop {
        let Some((method, path, headers, body)) = read_http_request(&mut stream).await else {
            break;
        };
        if method == "POST" && path == DIRECT_COMMIT_BATCH_PATH {
            if let Ok(req_peek) = serde_json::from_slice::<DirectCommitBatchRequest>(&body) {
                let delay_ms = {
                    let st = state.lock().unwrap();
                    req_peek
                        .writes
                        .iter()
                        .filter_map(|w| st.commit_delay_by_ino_ms.get(&w.ino).copied())
                        .max()
                        .unwrap_or(0)
                };
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
        }
        let (status, resp_body) = {
            let mut st = state.lock().unwrap();
            let expected_auth = format!("Bearer {}", st.token);
            if headers.get("authorization").map(String::as_str) != Some(expected_auth.as_str()) {
                (
                    "401 Unauthorized",
                    serde_json::json!({"code": libc::EACCES, "message": "bad token"}).to_string(),
                )
            } else if method == "GET" && path == DIRECT_LAYOUT_PATH {
                let layout = DirectStorageLayout {
                    layout_epoch: 1,
                    chunk_bytes: CHUNK,
                    max_pack_bytes: DIRECT_MAX_PACK_BYTES,
                    gc_grace_seconds: 900,
                    metadata_only: true,
                    targets: st.targets.clone(),
                    local_backend: st.local_backend.clone(),
                };
                ("200 OK", serde_json::to_string(&layout).unwrap())
            } else if method == "POST" && path == DIRECT_CHECK_DIGESTS_PATH {
                st.check_digests_calls += 1;
                let req: DirectCheckDigestsRequest = serde_json::from_slice(&body).unwrap();
                let durable: Vec<String> = req
                    .digests
                    .into_iter()
                    .filter(|d| st.durable.contains(d))
                    .collect();
                (
                    "200 OK",
                    serde_json::to_string(&DirectCheckDigestsReply { durable }).unwrap(),
                )
            } else if method == "POST" && path == DIRECT_UPLOAD_LEASE_PATH {
                let req: DirectUploadLeaseRequest = serde_json::from_slice(&body).unwrap();
                if req.release {
                    if let Some(lid) = &req.lease_id {
                        st.leases.remove(lid);
                    }
                    (
                        "200 OK",
                        serde_json::to_string(&DirectUploadLeaseReply {
                            lease_id: req.lease_id.unwrap_or_default(),
                            expires_at_ns: 0,
                            pinned_keys: 0,
                        })
                        .unwrap(),
                    )
                } else {
                    st.next_lease += 1;
                    st.lease_mount_ids.push(req.mount_id);
                    let lid = format!("lease-{}", st.next_lease);
                    let pinned = req.keys.len();
                    st.leases.insert(lid.clone(), req.keys);
                    (
                        "200 OK",
                        serde_json::to_string(&DirectUploadLeaseReply {
                            lease_id: lid,
                            expires_at_ns: dtfs_core::now_ns() + req.ttl_secs * 1_000_000_000,
                            pinned_keys: pinned,
                        })
                        .unwrap(),
                    )
                }
            } else if method == "POST" && path == DIRECT_COMMIT_BATCH_PATH {
                st.commit_calls += 1;
                let req: DirectCommitBatchRequest = serde_json::from_slice(&body).unwrap();
                let leases_active_before = st.leases.len();
                st.commit_history
                    .push((req.mount_id, req.claim_epoch, req.writes.len()));
                st.commit_details.push(MockCommitDetail {
                    mount_id: req.mount_id,
                    claim_epoch: req.claim_epoch,
                    packs_len: req.packs.len(),
                    writes_len: req.writes.len(),
                    write_inos: req.writes.iter().map(|w| w.ino).collect(),
                    lease_id_present: req.lease_id.is_some(),
                    leases_active_before,
                });
                let call_no = st.commit_calls;
                if st.fail_commit_on_calls.remove(&call_no) {
                    (
                        "500 Internal Server Error",
                        serde_json::json!({
                            "ok": false,
                            "error": {"code": libc::EIO, "message": "injected commit-batch failure"}
                        })
                        .to_string(),
                    )
                } else {
                if let Some(lid) = &req.lease_id {
                    st.leases.remove(lid);
                }
                let mut packs_registered = 0;
                let mut durable_marked = 0;
                for p in &req.packs {
                    packs_registered += 1;
                    for m in &p.members {
                        st.pack_index
                            .insert(m.id.clone(), (p.pack.clone(), m.offset, m.len));
                        if st.durable.insert(m.id.clone()) {
                            durable_marked += 1;
                        }
                    }
                }
                for d in &req.standalone_digests {
                    if st.durable.insert(d.clone()) {
                        durable_marked += 1;
                    }
                }
                let mut committed = 0;
                let mut failed = 0;
                let mut results = Vec::with_capacity(req.writes.len());
                for w in &req.writes {
                    if st.unlinked_inos.contains(&w.ino) {
                        results.push(DirectWriteCommitResult {
                            ino: w.ino,
                            chunk_index: w.chunk_index,
                            errno: libc::ENOENT,
                            generation: 0,
                            file_size: 0,
                            unlinked: true,
                        });
                        continue;
                    }
                    if let Some(rem) = st.force_enoent_remaining.get_mut(&w.ino) {
                        if *rem > 0 {
                            *rem -= 1;
                            if *rem == 0 && st.sweep_durable_after_enoent.remove(&w.ino) {
                                st.durable.remove(&w.digest);
                                st.pack_index.remove(&w.digest);
                            }
                            failed += 1;
                            results.push(DirectWriteCommitResult {
                                ino: w.ino,
                                chunk_index: w.chunk_index,
                                errno: libc::ENOENT,
                                generation: 0,
                                file_size: 0,
                                unlinked: false,
                            });
                            continue;
                        }
                    }
                    if !st.durable.contains(&w.digest) {
                        failed += 1;
                        results.push(DirectWriteCommitResult {
                            ino: w.ino,
                            chunk_index: w.chunk_index,
                            errno: libc::ESTALE,
                            generation: 0,
                            file_size: 0,
                            unlinked: false,
                        });
                        continue;
                    }
                    let inode = st.inodes.entry(w.ino).or_default();
                    inode
                        .chunks
                        .insert(w.chunk_index, (w.digest.clone(), w.chunk_len as usize));
                    inode.overlays.remove(&w.chunk_index);
                    inode.overlay_pages.remove(&w.chunk_index);
                    if w.exact_size {
                        inode.size = w.file_size;
                    } else {
                        inode.size = inode.size.max(w.file_size);
                    }
                    inode.generation += 1;
                    inode.last_mtime_mode = w.mtime_mode;
                    inode.last_mtime_ns = w.mtime_ns;
                    let gen = inode.generation;
                    let fsz = inode.size;
                    st.durable.insert(w.digest.clone());
                    committed += 1;
                    results.push(DirectWriteCommitResult {
                        ino: w.ino,
                        chunk_index: w.chunk_index,
                        errno: 0,
                        generation: gen,
                        file_size: fsz,
                        unlinked: false,
                    });
                }
                (
                    "200 OK",
                    serde_json::to_string(&DirectCommitBatchReply {
                        packs_registered,
                        durable_marked,
                        committed,
                        failed,
                        results,
                    })
                    .unwrap(),
                )
                }
            } else if method == "POST" && path == DIRECT_READ_PLAN_BATCH_PATH {
                st.read_plan_calls += 1;
                if st.fail_read_plan_http_500 {
                    (
                        "500 Internal Server Error",
                        serde_json::json!({
                            "ok": false,
                            "error": {"code": libc::EIO, "message": "injected read-plan failure"}
                        })
                        .to_string(),
                    )
                } else {
                let req: DirectReadPlanBatchRequest = serde_json::from_slice(&body).unwrap();
                let mut plans = Vec::with_capacity(req.reads.len());
                for item in req.reads {
                    let Some(inode) = st.inodes.get(&item.ino) else {
                        plans.push(DirectReadPlan {
                            ino: item.ino,
                            errno: libc::ENOENT,
                            file_size: 0,
                            generation: 0,
                            read_size: 0,
                            extents: Vec::new(),
                        });
                        continue;
                    };
                    if item.size == 0 || item.offset >= inode.size {
                        plans.push(DirectReadPlan {
                            ino: item.ino,
                            errno: 0,
                            file_size: inode.size,
                            generation: inode.generation,
                            read_size: 0,
                            extents: Vec::new(),
                        });
                        continue;
                    }
                    let end = item
                        .offset
                        .saturating_add(item.size as u64)
                        .min(inode.size);
                    let read_size = (end - item.offset) as usize;
                    let mut extents = Vec::new();
                    let mut cursor = item.offset;
                    while cursor < end {
                        let cidx = cursor / (CHUNK as u64);
                        let inside = (cursor % (CHUNK as u64)) as usize;
                        let chunk_end = ((cidx + 1) * (CHUNK as u64)).min(end);
                        let len = (chunk_end - cursor) as usize;
                        let valid_len = inode
                            .chunk_valid_lens
                            .get(&cidx)
                            .copied()
                            .unwrap_or(CHUNK);
                        let ext_sz = (inode
                            .size
                            .saturating_sub(cidx * (CHUNK as u64))
                            .min(CHUNK as u64) as usize)
                            .min(valid_len);
                        let base = inode.chunks.get(&cidx).map(|(digest, _)| {
                            if let Some((pack, off, plen)) = st.pack_index.get(digest) {
                                DirectObjectLoc::Packed {
                                    digest: digest.clone(),
                                    pack: pack.clone(),
                                    pack_offset: *off,
                                    pack_len: *plen,
                                }
                            } else {
                                DirectObjectLoc::Chunk {
                                    digest: digest.clone(),
                                }
                            }
                        });
                        let overlay = inode.overlays.get(&cidx).map(|d| DirectObjectLoc::Chunk {
                            digest: d.clone(),
                        });
                        let overlay_pages = inode
                            .overlay_pages
                            .get(&cidx)
                            .cloned()
                            .unwrap_or_default();
                        extents.push(DirectReadExtent {
                            chunk_index: cidx,
                            inside_offset: inside,
                            len,
                            extent_size: ext_sz,
                            base,
                            overlay,
                            overlay_pages,
                        });
                        cursor = chunk_end;
                    }
                    plans.push(DirectReadPlan {
                        ino: item.ino,
                        errno: 0,
                        file_size: inode.size,
                        generation: inode.generation,
                        read_size,
                        extents,
                    });
                }
                (
                    "200 OK",
                    serde_json::to_string(&DirectReadPlanBatchReply { plans }).unwrap(),
                )
                }
            } else {
                (
                    "404 Not Found",
                    serde_json::json!({"code": libc::ENOENT, "message": "not found"}).to_string(),
                )
            }
        };

        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{resp_body}",
            resp_body.len()
        );
        if stream.write_all(resp.as_bytes()).await.is_err() {
            break;
        }
    }
}

fn make_test_config(tmp: &TempDir, server_http: String, bos_dir: PathBuf) -> Config {
    let mut cfg = Config::default();
    cfg.server_http = server_http;
    cfg.cache_dir = tmp.0.join("cache").to_string_lossy().into_owned();
    cfg.token = Some("test-secret-token".to_owned());
    cfg.local_backend = Some(bos_dir.to_string_lossy().into_owned());
    cfg.ram_write_bytes = 64 * 1024 * 1024;
    cfg.ram_read_bytes = 64 * 1024 * 1024;
    cfg.disk_cache_bytes = 256 * 1024 * 1024;
    cfg.pack_target_bytes = 8 * 1024 * 1024;
    cfg.flush_dirty_bytes = 8 * 1024 * 1024;
    cfg.flush_interval_ms = 200;
    cfg.read_plan_ttl_ms = 5000;
    cfg.normalize().unwrap();
    cfg
}

async fn make_engine(cfg: Config) -> Arc<DataEngine> {
    let cfg = Arc::new(cfg);
    let metrics = Arc::new(Metrics::default());
    let cache = CacheManager::open(
        std::path::Path::new(&cfg.cache_dir),
        cfg.ram_read_bytes,
        cfg.disk_cache_bytes,
        Arc::clone(&metrics),
    )
    .unwrap();
    let meta = Arc::new(
        MetaClient::new(
            cfg.server_http.clone(),
            cfg.resolve_token().unwrap(),
            cfg.read_plan_ttl_ms,
            Arc::clone(&metrics),
        )
        .unwrap(),
    );
    let layout = meta.get_layout().await.unwrap();
    let bos = Arc::new(
        BosPool::from_config_and_layout(&cfg, &layout, Arc::clone(&metrics)).unwrap(),
    );
    DataEngine::new(cfg, meta, bos, cache, metrics, layout.max_pack_bytes).unwrap()
}

// Helper for DTF1 wire client in end-to-end tests.
struct Dtf1TestClient {
    stream: TcpStream,
    next_id: u64,
}

impl Dtf1TestClient {
    async fn connect(addr: std::net::SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).await.unwrap();
        stream.set_nodelay(true).unwrap();
        Self { stream, next_id: 1 }
    }

    async fn call(
        &mut self,
        op: u16,
        ino: u64,
        fh: u64,
        offset: u64,
        size: u64,
        flags: u32,
        payload: &[u8],
    ) -> (u32, Vec<u8>) {
        let req_id = self.next_id;
        self.next_id += 1;
        let mut hdr = [0u8; HEADER_LEN];
        hdr[0..4].copy_from_slice(&DTFS_MAGIC.to_be_bytes());
        hdr[4..6].copy_from_slice(&DTFS_VERSION.to_be_bytes());
        hdr[6..8].copy_from_slice(&op.to_be_bytes());
        hdr[8..16].copy_from_slice(&req_id.to_be_bytes());
        hdr[16..24].copy_from_slice(&ino.to_be_bytes());
        hdr[24..32].copy_from_slice(&fh.to_be_bytes());
        hdr[32..40].copy_from_slice(&offset.to_be_bytes());
        hdr[40..48].copy_from_slice(&size.to_be_bytes());
        hdr[48..52].copy_from_slice(&flags.to_be_bytes());
        hdr[52..56].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        self.stream.write_all(&hdr).await.unwrap();
        if !payload.is_empty() {
            self.stream.write_all(payload).await.unwrap();
        }

        let mut rhdr = [0u8; REPLY_LEN];
        self.stream.read_exact(&mut rhdr).await.unwrap();
        assert_eq!(u32::from_be_bytes(rhdr[0..4].try_into().unwrap()), DTFS_MAGIC);
        assert_eq!(u16::from_be_bytes(rhdr[4..6].try_into().unwrap()), DTFS_VERSION);
        assert_eq!(u16::from_be_bytes(rhdr[6..8].try_into().unwrap()), op);
        assert_eq!(u64::from_be_bytes(rhdr[8..16].try_into().unwrap()), req_id);
        let errno = u32::from_be_bytes(rhdr[16..20].try_into().unwrap());
        let plen = u32::from_be_bytes(rhdr[20..24].try_into().unwrap()) as usize;
        let mut body = vec![0u8; plen];
        if plen > 0 {
            self.stream.read_exact(&mut body).await.unwrap();
        }
        (errno, body)
    }
}

#[tokio::test]
async fn write_coalescing_read_your_writes_rmw_truncate_and_discard() {
    let tmp = TempDir::new("coalesce");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    // 1. Sequential 4 KiB writes + partial overwrite in RAM before flush -> instant read-your-writes.
    let mut expected = vec![0u8; CHUNK];
    for page in 0..256 {
        let mut blk = vec![(page as u8).wrapping_mul(3).wrapping_add(1); 4096];
        blk[0..4].copy_from_slice(&(page as u32).to_be_bytes());
        let off = (page * 4096) as u64;
        expected[page * 4096..(page + 1) * 4096].copy_from_slice(&blk);
        assert_eq!(
            engine
                .write(100, off, &blk, DirectMtimeMode::Now, 0, 7)
                .unwrap(),
            4096
        );
    }
    // Read back from RAM overlay before flush (0 BOS reads!).
    let pre_flush = engine
        .read_batch(&[ReadRequest {
            ino: 100,
            offset: 0,
            size: CHUNK,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(pre_flush, expected);
    assert_eq!(
        engine.metrics().bos_get_requests_total.load(Ordering::Relaxed),
        0
    );

    // Flush to BOS + commit metadata.
    engine.flush(100, true).await.unwrap();
    assert_eq!(engine.dirty_bytes(), 0);
    assert_eq!(
        engine.metrics().bos_put_requests_total.load(Ordering::Relaxed),
        1
    );

    // 2. Drop read caches, then do a 4 KiB partial RMW in the middle of the 1 MiB chunk!
    engine.drop_read_caches().await.unwrap();
    let patch = vec![0xEEu8; 4096];
    let patch_off = 128 * 1024;
    expected[patch_off..patch_off + 4096].copy_from_slice(&patch);
    engine
        .write(
            100,
            patch_off as u64,
            &patch,
            DirectMtimeMode::Set,
            1_700_000_000_000_000_000,
            7,
        )
        .unwrap();
    // Instant read-your-writes combining committed base from BOS + dirty patch in RAM!
    let mid_read = engine
        .read_batch(&[ReadRequest {
            ino: 100,
            offset: 0,
            size: CHUNK,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(mid_read, expected);

    // Flush RMW -> drop read caches -> verify committed RMW result from BOS!
    engine.flush(100, true).await.unwrap();
    engine.drop_read_caches().await.unwrap();
    let post_rmw = engine
        .read_batch(&[ReadRequest {
            ino: 100,
            offset: 0,
            size: CHUNK,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(post_rmw, expected);
    assert_eq!(
        meta_state.lock().unwrap().inodes[&100].last_mtime_mode,
        DirectMtimeMode::Set
    );
    assert_eq!(
        meta_state.lock().unwrap().inodes[&100].last_mtime_ns,
        1_700_000_000_000_000_000
    );

    // 3. Truncate dirty buffer: write 2.5 MiB then truncate to 1.25 MiB before flush.
    let big = vec![0x5Au8; CHUNK * 2 + 512 * 1024];
    engine
        .write(101, 0, &big, DirectMtimeMode::Now, 0, 7)
        .unwrap();
    let trunc_size = (CHUNK + 256 * 1024) as u64;
    engine.truncate(101, trunc_size).await.unwrap();
    engine.flush(101, true).await.unwrap();
    assert_eq!(meta_state.lock().unwrap().inodes[&101].size, trunc_size);
    engine.drop_read_caches().await.unwrap();
    let tail = engine
        .read_batch(&[ReadRequest {
            ino: 101,
            offset: CHUNK as u64,
            size: CHUNK,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(tail.len(), 256 * 1024);
    assert!(tail.iter().all(|&b| b == 0x5A));

    // 4. Discard temp file before flush -> zero BOS PUTs & zero commits!
    let puts_before = engine
        .metrics()
        .bos_put_requests_total
        .load(Ordering::Relaxed);
    engine
        .write(102, 0, &vec![0x99u8; 512 * 1024], DirectMtimeMode::Now, 0, 7)
        .unwrap();
    assert!(engine.dirty_bytes() >= 512 * 1024);
    engine.discard(102);
    assert_eq!(engine.dirty_bytes(), 0);
    engine.flush(0, true).await.unwrap();
    assert_eq!(
        engine.metrics().bos_put_requests_total.load(Ordering::Relaxed),
        puts_before
    );
    assert!(!meta_state.lock().unwrap().inodes.contains_key(&102));

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn client_side_dedup_intrabatch_and_check_digests() {
    let tmp = TempDir::new("dedup");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url.clone(), bos_dir.clone())).await;

    // Write 64 files with identical 64 KiB payload in ONE batch -> 63 intra-batch dedup hits, 1 BOS PUT!
    let payload: Vec<u8> = (0..65536).map(|i| ((i * 31) ^ (i >> 3)) as u8).collect();
    for ino in 1000..1064u64 {
        engine
            .write(ino, 0, &payload, DirectMtimeMode::Now, 0, 1)
            .unwrap();
    }
    engine.flush(0, true).await.unwrap();
    assert_eq!(
        engine.metrics().bos_put_requests_total.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        engine.metrics().bos_put_bytes_total.load(Ordering::Relaxed),
        65536
    );
    assert_eq!(
        engine.metrics().pack_blobs_written_total.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        engine.metrics().pack_members_written_total.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        engine.metrics().dedup_hit_chunks_total.load(Ordering::Relaxed),
        63
    );
    assert_eq!(
        engine.metrics().dedup_hit_bytes_total.load(Ordering::Relaxed),
        63 * 65536
    );

    // Second engine (fresh empty known_durable LRU) writes 16 more files with same payload ->
    // CheckDigests catches it on server -> ZERO BOS PUTs!
    let tmp2 = TempDir::new("dedup2");
    let engine2 = make_engine(make_test_config(&tmp2, server_url, bos_dir)).await;
    for ino in 2000..2016u64 {
        engine2
            .write(ino, 0, &payload, DirectMtimeMode::Now, 0, 2)
            .unwrap();
    }
    engine2.flush(0, true).await.unwrap();
    assert_eq!(
        engine2
            .metrics()
            .bos_put_requests_total
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        engine2
            .metrics()
            .dedup_hit_chunks_total
            .load(Ordering::Relaxed),
        16
    );
    assert_eq!(
        engine2
            .metrics()
            .dedup_hit_bytes_total
            .load(Ordering::Relaxed),
        16 * 65536
    );
    // Read back one of the deduplicated files after dropping read cache.
    engine2.drop_read_caches().await.unwrap();
    let got = engine2
        .read_batch(&[ReadRequest {
            ino: 2015,
            offset: 0,
            size: 65536,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn pack_assembly_coalesced_range_get_and_checksum_verification() {
    let tmp = TempDir::new("pack-coalesce");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir.clone())).await;

    // 128 unique 16 KiB files (2 MiB total) -> packed into ONE 2 MiB group-pack blob!
    let mut expected_files: HashMap<u64, Vec<u8>> = HashMap::new();
    for i in 0..128u64 {
        let ino = 3000 + i;
        let mut data = vec![(i & 0xFF) as u8; 16384];
        data[0..8].copy_from_slice(&ino.to_be_bytes());
        engine
            .write(ino, 0, &data, DirectMtimeMode::Now, 0, 9)
            .unwrap();
        expected_files.insert(ino, data);
    }
    engine.flush(0, true).await.unwrap();
    assert_eq!(
        engine.metrics().pack_blobs_written_total.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        engine
            .metrics()
            .pack_members_written_total
            .load(Ordering::Relaxed),
        128
    );
    assert_eq!(
        engine.metrics().bos_put_requests_total.load(Ordering::Relaxed),
        1
    );

    // Drop RAM + NVMe read caches so READ_BATCH hits BOS directly.
    engine.drop_read_caches().await.unwrap();
    let reqs: Vec<ReadRequest> = (3000..3016u64)
        .map(|ino| ReadRequest {
            ino,
            offset: 0,
            size: 16384,
        })
        .collect();
    let results = engine.read_batch(&reqs).await;
    assert_eq!(results.len(), 16);
    for (req, res) in reqs.iter().zip(results.into_iter()) {
        assert_eq!(res.unwrap(), expected_files[&req.ino]);
    }
    // All 16 contiguous pack members MUST have coalesced into 1 single Range GET!
    assert_eq!(
        engine.metrics().bos_get_requests_total.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        engine
            .metrics()
            .coalesced_range_gets_total
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        engine.metrics().bos_fetches_total.load(Ordering::Relaxed),
        16
    );

    // Corrupt a byte inside the pack blob on BOS and verify SHA-256 verification fails closed!
    let pack_dir = bos_dir.join("group-packs");
    let pack_file = std::fs::read_dir(&pack_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut raw = std::fs::read(&pack_file).unwrap();
    raw[10] ^= 0xFF;
    std::fs::write(&pack_file, &raw).unwrap();

    engine.drop_read_caches().await.unwrap();
    let bad = engine
        .read_batch(&[ReadRequest {
            ino: 3000,
            offset: 0,
            size: 16384,
        }])
        .await
        .pop()
        .unwrap();
    assert_eq!(bad.unwrap_err().code, libc::EIO);

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn nvme_stage_spill_under_ram_pressure_and_bg_enoent_retry() {
    let tmp = TempDir::new("spill");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    // Force 2 ENOENTs on inode 4000 to verify background flush ENOENT retry succeeds!
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .insert(4000, 2);

    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let mut cfg = make_test_config(&tmp, server_url, bos_dir);
    cfg.ram_write_bytes = 256 * 1024; // Tiny RAM write cap forces Tier-2 NVMe stage spill!
    let engine = make_engine(cfg).await;

    let mut expected = Vec::new();
    for c in 0..4u64 {
        let mut blk = vec![(c + 10) as u8; 256 * 1024];
        blk[0..8].copy_from_slice(&c.to_be_bytes());
        engine
            .write(4000, c * (CHUNK as u64), &blk, DirectMtimeMode::Now, 0, 5)
            .unwrap();
        expected.push(blk);
    }
    engine.wait_pending_spills().await;
    assert!(
        engine
            .metrics()
            .stage_spill_bytes_total
            .load(Ordering::Relaxed)
            > 0,
        "expected Tier-2 NVMe stage spill"
    );

    // Read-your-writes still works seamlessly for spilled chunks!
    let spilled_read = engine
        .read_batch(&[ReadRequest {
            ino: 4000,
            offset: 0,
            size: 256 * 1024,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(spilled_read, expected[0]);

    // Background flush (is_barrier = false) does NOT block in a sleep loop on ENOENT:
    // the 2 ENOENT chunks enqueue directly into `pending_enoent` with backoff armed,
    // and the next background flush after backoff commits them cleanly!
    engine.flush(0, false).await.unwrap();
    assert_eq!(engine.metrics().staged_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(
        engine
            .metrics()
            .pending_enoent_chunks
            .load(Ordering::Relaxed),
        2
    );
    tokio::time::sleep(Duration::from_millis(120)).await;
    engine.flush(0, false).await.unwrap();
    assert_eq!(engine.dirty_bytes(), 0);
    assert_eq!(engine.metrics().staged_bytes.load(Ordering::Relaxed), 0);
    assert!(meta_state.lock().unwrap().inodes.contains_key(&4000));

    engine.drop_read_caches().await.unwrap();
    for c in 0..4u64 {
        let got = engine
            .read_batch(&[ReadRequest {
                ino: 4000,
                offset: c * (CHUNK as u64),
                size: 256 * 1024,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(got, expected[c as usize]);
    }

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn nvme_cas_cache_persistence_eviction_and_drop_cache() {
    let tmp = TempDir::new("cas");
    let metrics = Arc::new(Metrics::default());
    let cache = CacheManager::open(&tmp.0, 200 * 1024, 250 * 1024, Arc::clone(&metrics)).unwrap();

    let d1 = Arc::new(vec![1u8; 100 * 1024]);
    let d2 = Arc::new(vec![2u8; 100 * 1024]);
    let d3 = Arc::new(vec![3u8; 100 * 1024]);
    let h1 = sha256_hex(&d1);
    let h2 = sha256_hex(&d2);
    let h3 = sha256_hex(&d3);

    cache.put_ram_and_disk(h1.clone(), Arc::clone(&d1)).await;
    tokio::time::sleep(Duration::from_millis(15)).await;
    cache.put_ram_and_disk(h2.clone(), Arc::clone(&d2)).await;
    tokio::time::sleep(Duration::from_millis(15)).await;
    cache.put_ram_and_disk(h3.clone(), Arc::clone(&d3)).await;

    // Disk budget is 250 KiB, so d1 must have been evicted while d2 & d3 remain!
    assert_eq!(metrics.disk_cache_bytes.load(Ordering::Relaxed), 200 * 1024);
    cache.clear_ram_only();
    assert!(cache.get(&h1).await.is_none());
    assert_eq!(cache.get(&h2).await.unwrap().as_slice(), d2.as_slice());
    assert_eq!(metrics.disk_cache_hits_total.load(Ordering::Relaxed), 1);

    // Reopen CacheManager on same cache_dir -> warm NVMe cache survives restart!
    let metrics2 = Arc::new(Metrics::default());
    let cache2 =
        CacheManager::open(&tmp.0, 200 * 1024, 250 * 1024, Arc::clone(&metrics2)).unwrap();
    assert_eq!(
        metrics2.disk_cache_bytes.load(Ordering::Relaxed),
        200 * 1024
    );
    assert_eq!(cache2.get(&h3).await.unwrap().as_slice(), d3.as_slice());
    assert_eq!(metrics2.disk_cache_hits_total.load(Ordering::Relaxed), 1);
    // Second read hits Tier-1 RAM LRU!
    assert_eq!(cache2.get(&h3).await.unwrap().as_slice(), d3.as_slice());
    assert_eq!(metrics2.ram_cache_hits_total.load(Ordering::Relaxed), 1);

    // Create a file in stage/ and verify drop_read_caches wipes cas/ ONLY and leaves stage/ intact!
    let stage_file = tmp.0.join("stage").join("keep.bin");
    std::fs::create_dir_all(stage_file.parent().unwrap()).unwrap();
    std::fs::write(&stage_file, b"dirty").unwrap();

    cache2.drop_read_caches().await.unwrap();
    assert_eq!(metrics2.ram_cache_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(metrics2.disk_cache_bytes.load(Ordering::Relaxed), 0);
    assert!(cache2.get(&h3).await.is_none());
    assert!(stage_file.is_file(), "stage/ must NEVER be touched by drop-cache");
}

#[tokio::test]
async fn s3_sigv4_pool_retries_coalescing_and_single_flight() {
    #[derive(Default)]
    struct MockS3 {
        objects: HashMap<String, Vec<u8>>,
        put_attempts: u64,
        get_attempts: u64,
        fail_first_put: bool,
    }
    let s3_state = Arc::new(Mutex::new(MockS3 {
        fail_first_put: true,
        ..Default::default()
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);
    let st_srv = Arc::clone(&s3_state);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => { if *rx.borrow() { break; } }
                Ok((mut stream, _)) = listener.accept() => {
                    let st = Arc::clone(&st_srv);
                    tokio::spawn(async move {
                        loop {
                            let Some((method, path, headers, body)) = read_http_request(&mut stream).await else {
                                break;
                            };
                            // Verify SigV4 headers present!
                            let auth = headers.get("authorization").cloned().unwrap_or_default();
                            assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=ak-test/"), "bad auth: {auth}");
                            assert!(headers.contains_key("x-amz-date"));
                            let content_sha = headers.get("x-amz-content-sha256").cloned().unwrap_or_default();
                            assert_eq!(content_sha, sha256_hex(&body));

                            let (status, extra_hdrs, resp_body) = if method == "PUT" {
                                let mut g = st.lock().unwrap();
                                g.put_attempts += 1;
                                if g.fail_first_put {
                                    g.fail_first_put = false;
                                    ("503 Service Unavailable", String::new(), Vec::new())
                                } else {
                                    g.objects.insert(path.clone(), body);
                                    ("200 OK", String::new(), Vec::new())
                                }
                            } else if method == "GET" {
                                // Small delay to exercise single-flight coalescing across concurrent readers.
                                tokio::time::sleep(Duration::from_millis(25)).await;
                                let mut g = st.lock().unwrap();
                                g.get_attempts += 1;
                                if let Some(obj) = g.objects.get(&path) {
                                    if let Some(range) = headers.get("range") {
                                        let r = range.strip_prefix("bytes=").unwrap();
                                        let (s, e) = r.split_once('-').unwrap();
                                        let start: usize = s.parse().unwrap();
                                        let end_incl: usize = e.parse().unwrap();
                                        let slice = obj[start..=end_incl].to_vec();
                                        let cr = format!(
                                            "Content-Range: bytes {start}-{end_incl}/{}\r\n",
                                            obj.len()
                                        );
                                        ("206 Partial Content", cr, slice)
                                    } else {
                                        ("200 OK", String::new(), obj.clone())
                                    }
                                } else {
                                    ("404 Not Found", String::new(), Vec::new())
                                }
                            } else {
                                ("405 Method Not Allowed", String::new(), Vec::new())
                            };
                            let head = format!(
                                "HTTP/1.1 {status}\r\n{extra_hdrs}Content-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                resp_body.len()
                            );
                            if stream.write_all(head.as_bytes()).await.is_err() {
                                break;
                            }
                            if !resp_body.is_empty() && stream.write_all(&resp_body).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });

    let targets: Vec<DirectBucketTarget> = (0..5)
        .map(|i| DirectBucketTarget {
            role: if i == 0 {
                "metadata-data".to_owned()
            } else {
                "data".to_owned()
            },
            bucket: format!("dtfs-shard-{i}"),
            prefix: "dtfs/test".to_owned(),
            endpoint: format!("http://{addr}"),
            region: "bj".to_owned(),
        })
        .collect();
    let metrics = Arc::new(Metrics::default());
    let pool = Arc::new(
        BosPool::new_s3(
            targets,
            "ak-test".to_owned(),
            "sk-test".to_owned(),
            16,
            16,
            DIRECT_MAX_PACK_BYTES,
            Arc::clone(&metrics),
        )
        .unwrap(),
    );

    // Build a pack containing 2 members and upload it (verifies retry after injected 503!).
    let m1 = vec![0x11u8; 8192];
    let m2 = vec![0x22u8; 8192];
    let d1 = sha256_hex(&m1);
    let d2 = sha256_hex(&m2);
    let mut pack_bytes = Vec::new();
    pack_bytes.extend_from_slice(&m1);
    pack_bytes.extend_from_slice(&m2);
    let pack_sha = sha256_hex(&pack_bytes);
    let pack_key = format!("group-packs/{pack_sha}");

    // Verify FNV-1a32 routing matches dtfs_core::bos::route::route_key!
    let expected_shard = dtfs_core::bos::route::route_key(&pack_key, 5).unwrap() - 1;
    assert_eq!(pool.route_target_index(&pack_key).unwrap(), expected_shard);

    pool.put_packs_batch(vec![PutObject {
        key: pack_key,
        sha256: pack_sha.clone(),
        data: Bytes::from(pack_bytes),
    }])
    .await
    .unwrap();
    assert_eq!(s3_state.lock().unwrap().put_attempts, 2); // 1 failed 503 + 1 retry
    assert_eq!(metrics.bos_retries_total.load(Ordering::Relaxed), 1);

    // Launch 4 concurrent callers requesting BOTH members -> single-flight + range coalescing
    // collapses all 8 logical chunk fetches into ONE single HTTP 206 Range GET!
    let mut handles = Vec::new();
    for _ in 0..4 {
        let p = Arc::clone(&pool);
        let loc1 = DirectObjectLoc::Packed {
            digest: d1.clone(),
            pack: pack_sha.clone(),
            pack_offset: 0,
            pack_len: 8192,
        };
        let loc2 = DirectObjectLoc::Packed {
            digest: d2.clone(),
            pack: pack_sha.clone(),
            pack_offset: 8192,
            pack_len: 8192,
        };
        handles.push(tokio::spawn(async move {
            p.fetch_objects(vec![loc1, loc2]).await.unwrap()
        }));
    }
    for h in handles {
        let map = h.await.unwrap();
        assert_eq!(map[&d1].as_slice(), m1.as_slice());
        assert_eq!(map[&d2].as_slice(), m2.as_slice());
    }
    assert_eq!(s3_state.lock().unwrap().get_attempts, 1);
    assert_eq!(metrics.bos_get_requests_total.load(Ordering::Relaxed), 1);

    let _ = tx.send(true);
}

#[tokio::test]
async fn dtf1_loopback_protocol_and_http_observability_e2e() {
    let tmp = TempDir::new("dtf1-e2e");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir.clone())).await;

    let dtf1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dtf1_addr = dtf1_listener.local_addr().unwrap();
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let dtf1_task = tokio::spawn(dtf1::serve_listener(
        dtf1_listener,
        Arc::clone(&engine),
        Arc::new("test-secret-token".to_owned()),
        shutdown_rx.clone(),
    ));
    let http_task = tokio::spawn(serve_http(
        http_listener,
        Arc::clone(&engine),
        shutdown_rx.clone(),
    ));

    // 1. Bad AUTH returns EACCES.
    let mut bad_client = Dtf1TestClient::connect(dtf1_addr).await;
    let (errno, _) = bad_client.call(OP_AUTH, 77, 0, 0, 0, 0, b"wrong-token").await;
    assert_eq!(errno, libc::EACCES as u32);

    // 2. Valid AUTH returns 64-byte root stat; CAPS negotiates expected 5 bits.
    let mut client = Dtf1TestClient::connect(dtf1_addr).await;
    let (errno, stat) = client
        .call(OP_AUTH, 42, 0, 0, 0, 0, b"test-secret-token")
        .await;
    assert_eq!(errno, 0);
    assert_eq!(stat.len(), 64);

    let mut caps_req = [0u8; 16];
    let ask_caps = u32::MAX;
    caps_req[0..4].copy_from_slice(&ask_caps.to_be_bytes());
    let (errno, caps_rep) = client.call(OP_CAPS, 0, 0, 0, 0, 0, &caps_req).await;
    assert_eq!(errno, 0);
    assert_eq!(caps_rep.len(), 56);
    let granted = u32::from_be_bytes(caps_rep[0..4].try_into().unwrap());
    assert_eq!(
        granted,
        CAP_BATCH
            | CAP_WRITE_FRAME_4M
            | CAP_WRITE_MTIME
            | CAP_STATELESS_DATA
            | CAP_DATA_BARRIER
            | crate::dtf1::CAP_DATA_BARRIER_SIZE
            | crate::dtf1::CAP_WRITE_FRESH
    );
    assert_eq!(granted, SUPPORTED_DATA_CAPS);

    // 2b. Fresh-inode OP_WRITE over DTF1 wire skips RMW GetReadPlanBatch cleanly.
    let rp_before_wire = meta_state.lock().unwrap().read_plan_calls;
    let fresh_payload = vec![0x7Au8; 4096];
    let (errno, fw_rep) = client
        .call(
            OP_WRITE,
            509,
            0,
            0,
            0,
            WRITE_FLAG_KEEP_MTIME | crate::dtf1::WRITE_FLAG_FRESH_INODE,
            &fresh_payload,
        )
        .await;
    assert_eq!(errno, 0);
    assert_eq!(u64::from_be_bytes(fw_rep.try_into().unwrap()), 4096);
    let (errno, _) = client
        .call(OP_DATA_BARRIER, 509, 0, 0, 0, BARRIER_FLUSH, &[])
        .await;
    assert_eq!(errno, 0);
    assert_eq!(
        meta_state.lock().unwrap().read_plan_calls,
        rp_before_wire,
        "DTF1 WRITE_FLAG_FRESH_INODE must bypass RMW GetReadPlanBatch"
    );

    // 3. HEARTBEAT + unknown opcode -> ENOSYS (connection stays usable!).
    let (errno, rep) = client.call(OP_HEARTBEAT, 0, 0, 0, 0, 0, &[]).await;
    assert_eq!(errno, 0);
    assert!(rep.is_empty());
    let (errno, _) = client.call(99, 0, 0, 0, 0, 0, &[]).await;
    assert_eq!(errno, libc::ENOSYS as u32);

    // 4. 4 MiB WRITE(10) with KEEP_MTIME -> replies be64(4 MiB)!
    let big_data: Vec<u8> = (0..(4 * CHUNK)).map(|i| ((i * 7 + (i >> 12)) & 0xFF) as u8).collect();
    let (errno, wrep) = client
        .call(OP_WRITE, 500, 0, 0, 0, WRITE_FLAG_KEEP_MTIME, &big_data)
        .await;
    assert_eq!(errno, 0);
    assert_eq!(wrep.len(), 8);
    assert_eq!(
        u64::from_be_bytes(wrep.try_into().unwrap()),
        (4 * CHUNK) as u64
    );

    // 5. WRITE_BATCH(32) with SET_MTIME for 2 files -> replies 2 * 8B (NO leading count!).
    let f1 = vec![0xAAu8; 8192];
    let f2 = vec![0xBBu8; 12288];
    let mut wb_body = 2u32.to_be_bytes().to_vec();
    for (ino, data) in [(501u64, &f1), (502u64, &f2)] {
        wb_body.extend_from_slice(&ino.to_be_bytes());
        wb_body.extend_from_slice(&0u64.to_be_bytes());
        wb_body.extend_from_slice(&0u64.to_be_bytes());
        wb_body.extend_from_slice(&(data.len() as u32).to_be_bytes());
        wb_body.extend_from_slice(data);
    }
    let (errno, wbrep) = client
        .call(
            OP_WRITE_BATCH,
            0,
            0,
            0,
            1_700_000_000_000_000_123,
            WRITE_FLAG_SET_MTIME,
            &wb_body,
        )
        .await;
    assert_eq!(errno, 0);
    assert_eq!(wbrep.len(), 16);
    assert_eq!(u32::from_be_bytes(wbrep[0..4].try_into().unwrap()), 0);
    assert_eq!(u32::from_be_bytes(wbrep[4..8].try_into().unwrap()), 8192);
    assert_eq!(u32::from_be_bytes(wbrep[8..12].try_into().unwrap()), 0);
    assert_eq!(u32::from_be_bytes(wbrep[12..16].try_into().unwrap()), 12288);

    // 6. DATA_BARRIER(FLUSH) for all inodes (ino=0).
    let (errno, _) = client
        .call(OP_DATA_BARRIER, 0, 0, 0, 0, BARRIER_FLUSH, &[])
        .await;
    assert_eq!(errno, 0);
    assert_eq!(engine.dirty_bytes(), 0);

    // 7. HTTP /healthz, POST /debug/drop-cache, GET /metrics.
    let http = reqwest::Client::new();
    let health = http
        .get(format!("http://{http_addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status().as_u16(), 200);
    assert!(health.text().await.unwrap().contains("\"ok\":true"));

    let drop_resp = http
        .post(format!("http://{http_addr}/debug/drop-cache"))
        .send()
        .await
        .unwrap();
    assert_eq!(drop_resp.status().as_u16(), 200);
    assert!(drop_resp.text().await.unwrap().contains("\"dropped\":true"));

    // 8. Cold READ(9) and READ_BATCH(31) over DTF1 loopback (verify exact wire layout!).
    let (errno, r_chunk2) = client
        .call(OP_READ, 500, 0, (2 * CHUNK) as u64, CHUNK as u64, 0, &[])
        .await;
    assert_eq!(errno, 0);
    assert_eq!(r_chunk2, big_data[2 * CHUNK..3 * CHUNK]);

    let mut rb_body = 3u32.to_be_bytes().to_vec();
    for (ino, off, sz) in [(501u64, 0u64, 8192u32), (502, 0, 12288), (99999, 0, 4096)] {
        rb_body.extend_from_slice(&ino.to_be_bytes());
        rb_body.extend_from_slice(&0u64.to_be_bytes());
        rb_body.extend_from_slice(&off.to_be_bytes());
        rb_body.extend_from_slice(&sz.to_be_bytes());
    }
    let (errno, rbrep) = client.call(OP_READ_BATCH, 0, 0, 0, 0, 0, &rb_body).await;
    assert_eq!(errno, 0);
    // Item 0: 501 (8192B)
    let mut pos = 0usize;
    assert_eq!(u32::from_be_bytes(rbrep[pos..pos + 4].try_into().unwrap()), 0);
    let len0 = u32::from_be_bytes(rbrep[pos + 4..pos + 8].try_into().unwrap()) as usize;
    assert_eq!(len0, 8192);
    pos += 8;
    assert_eq!(&rbrep[pos..pos + len0], f1.as_slice());
    pos += len0;
    // Item 1: 502 (12288B)
    assert_eq!(u32::from_be_bytes(rbrep[pos..pos + 4].try_into().unwrap()), 0);
    let len1 = u32::from_be_bytes(rbrep[pos + 4..pos + 8].try_into().unwrap()) as usize;
    assert_eq!(len1, 12288);
    pos += 8;
    assert_eq!(&rbrep[pos..pos + len1], f2.as_slice());
    pos += len1;
    // Item 2: missing inode 99999 -> ENOENT, len=0
    assert_eq!(
        u32::from_be_bytes(rbrep[pos..pos + 4].try_into().unwrap()),
        libc::ENOENT as u32
    );
    assert_eq!(u32::from_be_bytes(rbrep[pos + 4..pos + 8].try_into().unwrap()), 0);
    assert_eq!(pos + 8, rbrep.len());

    // 9. DATA_BARRIER TRUNCATE / DISCARD / INVALIDATE + ENDMOUNT.
    let (errno, _) = client
        .call(OP_WRITE, 503, 0, 0, 0, 0, &vec![0x33u8; 16384])
        .await;
    assert_eq!(errno, 0);
    let (errno, _) = client
        .call(OP_DATA_BARRIER, 503, 0, 4096, 0, BARRIER_TRUNCATE, &[])
        .await;
    assert_eq!(errno, 0);
    let (errno, _) = client
        .call(OP_DATA_BARRIER, 503, 0, 0, 0, BARRIER_DISCARD, &[])
        .await;
    assert_eq!(errno, 0);
    let (errno, _) = client
        .call(OP_DATA_BARRIER, 0, 0, 0, 0, BARRIER_INVALIDATE, &[])
        .await;
    assert_eq!(errno, 0);
    let (errno, _) = client.call(OP_ENDMOUNT, 0, 0, 0, 0, 0, &[]).await;
    assert_eq!(errno, 0);

    // 10. Legacy v0.1.5 packed overlay (`DTSOVL\0\x01`) + `overlay_pages` read compatibility!
    let base_chunk = vec![0x10u8; 16384];
    let base_sha = sha256_hex(&base_chunk);
    std::fs::create_dir_all(bos_dir.join("chunks")).unwrap();
    std::fs::write(bos_dir.join("chunks").join(&base_sha), &base_chunk).unwrap();

    // Build legacy packed overlay patching page 1 (offset 4096..8192) to 0x20.
    let mut ov_blob = b"DTSOVL\0\x01".to_vec();
    ov_blob.push(1u8);
    ov_blob.extend_from_slice(&vec![0x20u8; 4096]);
    let ov_sha = sha256_hex(&ov_blob);
    std::fs::write(bos_dir.join("chunks").join(&ov_sha), &ov_blob).unwrap();

    // Build legacy page overlay patching page 3 (offset 12288..16384) to 0x30.
    let pg3 = vec![0x30u8; 4096];
    let pg3_sha = sha256_hex(&pg3);
    std::fs::write(bos_dir.join("chunks").join(&pg3_sha), &pg3).unwrap();

    {
        let mut st = meta_state.lock().unwrap();
        let mut ino = MockInode {
            size: 16384,
            generation: 1,
            ..Default::default()
        };
        ino.chunks.insert(0, (base_sha, 16384));
        ino.overlays.insert(0, ov_sha);
        ino.overlay_pages.insert(
            0,
            vec![DirectPageOverlay {
                page_in_chunk: 3,
                loc: DirectObjectLoc::Chunk { digest: pg3_sha },
            }],
        );
        st.inodes.insert(600, ino);
    }
    let (errno, legacy_out) = client.call(OP_READ, 600, 0, 0, 16384, 0, &[]).await;
    assert_eq!(errno, 0);
    assert_eq!(legacy_out.len(), 16384);
    assert!(legacy_out[0..4096].iter().all(|&b| b == 0x10));
    assert!(legacy_out[4096..8192].iter().all(|&b| b == 0x20));
    assert!(legacy_out[8192..12288].iter().all(|&b| b == 0x10));
    assert!(legacy_out[12288..16384].iter().all(|&b| b == 0x30));

    // 11. Verify ALL Prometheus metrics expected by bench_v02_compare.py are exported!
    let metrics_text = http
        .get(format!("http://{http_addr}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for expected_metric in [
        "dtfs_clientd_write_bytes_total",
        "dtfs_clientd_read_bytes_total",
        "dtfs_clientd_bos_put_bytes_total",
        "dtfs_clientd_bos_put_requests_total",
        "dtfs_clientd_bos_get_bytes_total",
        "dtfs_clientd_bos_get_requests_total",
        "dtfs_clientd_dedup_hit_bytes_total",
        "dtfs_clientd_dedup_hit_chunks_total",
        "dtfs_clientd_pack_blobs_written_total",
        "dtfs_clientd_pack_members_written_total",
        "dtfs_clientd_commit_batches_total",
        "dtfs_clientd_commit_writes_total",
        "dtfs_clientd_disk_cache_hits_total",
        "dtfs_clientd_ram_cache_hits_total",
        "dtfs_clientd_bos_fetches_total",
        "dtfs_clientd_dirty_bytes",
        "dtfs_clientd_ram_cache_bytes",
        "dtfs_clientd_disk_cache_bytes",
        "dtfs_clientd_known_durable_digests",
    ] {
        assert!(
            metrics_text.contains(expected_metric),
            "missing Prometheus metric: {expected_metric}"
        );
    }

    let _ = shutdown_tx.send(true);
    let _ = dtf1_task.await;
    let _ = http_task.await;
    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn config_json_loading_normalization_and_token_file() {
    let tmp = TempDir::new("cfg");
    let tok_path = tmp.0.join("token");
    std::fs::write(&tok_path, "  bearer-from-file-123  \n").unwrap();

    let cfg_path = tmp.0.join("clientd.json");
    let json = serde_json::json!({
        "listen_dtf1": "127.0.0.1:7945",
        "listen_http": "127.0.0.1:7946",
        "server_http": "http://192.0.2.10:7940/",
        "token_file": tok_path.to_string_lossy(),
        "pack_target_bytes": 64 * 1024 * 1024, // exceeds 16 MiB -> clamped!
        "flush_interval_ms": 1,                // below 10ms -> clamped!
    });
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&json).unwrap()).unwrap();

    let cfg = Config::load_from_path(&cfg_path).unwrap();
    assert_eq!(cfg.server_http, "http://192.0.2.10:7940");
    assert_eq!(cfg.pack_target_bytes, DIRECT_MAX_PACK_BYTES);
    assert_eq!(cfg.flush_interval_ms, 10);
    assert_eq!(cfg.bos_max_concurrency, 32);
    assert_eq!(cfg.bos_pool_idle_per_host, 64);
    assert_eq!(cfg.resolve_token().unwrap(), "bearer-from-file-123");
}

#[tokio::test]
async fn read_your_writes_during_background_flusher_and_multi_pack_split() {
    let tmp = TempDir::new("bg-flush");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let mut cfg = make_test_config(&tmp, server_url, bos_dir);
    cfg.pack_target_bytes = 2 * CHUNK; // Split 5 MiB into 3 packs (2M + 2M + 1M)
    cfg.flush_dirty_bytes = (2 * CHUNK) as u64;
    cfg.flush_interval_ms = 50;
    let engine = make_engine(cfg).await;

    let (sd_tx, sd_rx) = watch::channel(false);
    let flusher = crate::spawn_background_flusher(
        Arc::clone(&engine),
        Arc::clone(engine.metrics()),
        50,
        sd_rx,
    );

    // Write 5 unique 1 MiB chunks while background flusher actively runs.
    let mut expected = Vec::new();
    for c in 0..5u64 {
        let mut blk = vec![(c as u8 + 1) * 17; CHUNK];
        blk[0..8].copy_from_slice(&c.to_be_bytes());
        engine
            .write(700, c * (CHUNK as u64), &blk, DirectMtimeMode::Now, 0, 11)
            .unwrap();
        expected.push(blk);
        // Immediate read-your-writes must see exact data even if chunk 0..c is mid-flush!
        let got = engine
            .read_batch(&[ReadRequest {
                ino: 700,
                offset: c * (CHUNK as u64),
                size: CHUNK,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(got, expected[c as usize]);
    }

    // Explicit flush barrier ensures everything is durable and committed.
    engine.flush(700, true).await.unwrap();
    assert_eq!(engine.dirty_bytes(), 0);
    assert!(
        engine
            .metrics()
            .pack_blobs_written_total
            .load(Ordering::Relaxed)
            >= 3,
        "expected >= 3 packs for 5 MiB with 2 MiB pack_target_bytes"
    );

    engine.drop_read_caches().await.unwrap();
    for c in 0..5u64 {
        let got = engine
            .read_batch(&[ReadRequest {
                ino: 700,
                offset: c * (CHUNK as u64),
                size: CHUNK,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(got, expected[c as usize]);
    }

    let _ = sd_tx.send(true);
    let _ = flusher.await;
    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn embedded_config_defaults_normalization_and_glibc_tuning() {
    crate::install_glibc_arena_tuning();
    crate::maybe_malloc_trim();

    let mut cfg = Config::for_embedded(
        "http://192.0.2.10:7940/",
        "embedded-token-xyz",
        "/tmp/dtfs-embedded-cache",
    );
    assert!(cfg.listen_dtf1.is_empty());
    assert!(cfg.listen_http.is_empty());
    assert_eq!(cfg.server_http, "http://192.0.2.10:7940");
    assert_eq!(cfg.ram_write_bytes, 512 * 1024 * 1024);
    assert_eq!(cfg.ram_read_bytes, 512 * 1024 * 1024);
    assert_eq!(cfg.disk_cache_bytes, 32u64 * 1024 * 1024 * 1024);
    assert_eq!(cfg.pack_target_bytes, 8 * 1024 * 1024);
    assert_eq!(cfg.flush_interval_ms, 200);
    assert_eq!(cfg.flush_dirty_bytes, 8 * 1024 * 1024);
    assert_eq!(cfg.bos_max_concurrency, 16);
    assert_eq!(cfg.bos_pool_idle_per_host, 64);
    assert_eq!(cfg.read_plan_ttl_ms, 5000);
    assert_eq!(cfg.bos_timeout_secs, 60);
    assert_eq!(cfg.resolve_token().unwrap(), "embedded-token-xyz");

    // Embedded config allows empty `listen_dtf1`, whereas daemon `normalize()` rejects it.
    assert!(cfg.normalize().is_err());
    cfg.bos_timeout_secs = 0;
    cfg.normalize_embedded().unwrap();
    assert_eq!(cfg.bos_timeout_secs, 60);
}

#[tokio::test]
async fn claim_epoch_provider_wiring_and_pending_enoent_retry() {
    let tmp = TempDir::new("claim-epoch");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    // 1. Default (no provider): sends batch mount_id and claim_epoch == 0.
    engine
        .write(8000, 0, &vec![0x11u8; 4096], DirectMtimeMode::Now, 0, 12)
        .unwrap();
    engine.flush(8000, true).await.unwrap();
    {
        let st = meta_state.lock().unwrap();
        assert_eq!(st.commit_history.last().copied(), Some((12, 0, 1)));
    }

    // 2. Attach ClaimEpochProvider returning (mount_id=777, claim_epoch=42).
    let mount_atom = Arc::new(AtomicU64::new(777));
    let epoch_atom = Arc::new(AtomicU64::new(42));
    {
        let m = Arc::clone(&mount_atom);
        let e = Arc::clone(&epoch_atom);
        engine.set_claim_epoch_provider(Arc::new(move || {
            (m.load(Ordering::Acquire), e.load(Ordering::Acquire))
        }));
    }
    engine
        .write(8001, 0, &vec![0x22u8; 4096], DirectMtimeMode::Now, 0, 12)
        .unwrap();
    engine.flush(8001, true).await.unwrap();
    {
        let st = meta_state.lock().unwrap();
        assert_eq!(st.commit_history.last().copied(), Some((777, 42, 1)));
        assert_eq!(st.lease_mount_ids.last().copied(), Some(777));
    }

    // 3. Force ENOENT past immediate retries so write enters `pending_enoent`, then bump epoch
    //    to 99 and verify `pending_enoent` retry sends authoritative `(777, 99)`.
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .insert(8002, 10);
    engine
        .write(8002, 0, &vec![0x33u8; 8192], DirectMtimeMode::Now, 0, 0)
        .unwrap();
    engine.flush(0, false).await.unwrap();
    assert!(engine.has_dirty_inode(8002));
    assert!(!meta_state.lock().unwrap().inodes.contains_key(&8002));

    epoch_atom.store(99, Ordering::Release);
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .remove(&8002);
    // Wait for the initial 100ms `pending_enoent` backoff before background retry.
    tokio::time::sleep(Duration::from_millis(120)).await;
    engine.flush(0, false).await.unwrap();
    assert!(!engine.has_dirty_inode(8002));
    {
        let st = meta_state.lock().unwrap();
        assert!(st.inodes.contains_key(&8002));
        assert_eq!(st.commit_history.last().copied(), Some((777, 99, 1)));
    }

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn truncate_and_discard_purge_pending_enoent_without_resurrection() {
    let tmp = TempDir::new("trunc-pending");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    // 1. Put 3 chunks (2.25 MiB) of inode 8100 into `pending_enoent`.
    let c0: Vec<u8> = (0..CHUNK).map(|i| ((i * 5) & 0xFF) as u8).collect();
    let c1: Vec<u8> = (0..CHUNK).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
    let c2 = vec![0xCCu8; 256 * 1024];
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .insert(8100, 100);
    engine
        .write(8100, 0, &c0, DirectMtimeMode::Now, 0, 5)
        .unwrap();
    engine
        .write(8100, CHUNK as u64, &c1, DirectMtimeMode::Now, 0, 5)
        .unwrap();
    engine
        .write(8100, (2 * CHUNK) as u64, &c2, DirectMtimeMode::Now, 0, 5)
        .unwrap();
    engine.flush(0, false).await.unwrap();
    assert!(engine.has_dirty_inode(8100));
    assert!(engine.dirty_bytes() > 0);
    assert!(!meta_state.lock().unwrap().inodes.contains_key(&8100));

    // Truncate to 1 MiB + 16 KiB:
    // - chunk 2 (>= new_size) MUST be purged from pending_enoent;
    // - chunk 1 (straddling) MUST be truncated to 16 KiB and re-uploaded on next flush;
    // - chunk 0 (< new_size) MUST clamp file_size to new_size!
    let new_size = (CHUNK + 16 * 1024) as u64;
    engine.truncate(8100, new_size).await.unwrap();
    assert!(engine.has_dirty_inode(8100));

    // Allow commits now and flush!
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .remove(&8100);
    engine.flush(8100, true).await.unwrap();
    assert!(!engine.has_dirty_inode(8100));
    assert_eq!(engine.dirty_bytes(), 0);

    {
        let st = meta_state.lock().unwrap();
        let ino = &st.inodes[&8100];
        assert_eq!(ino.size, new_size);
        assert!(ino.chunks.contains_key(&0));
        assert_eq!(ino.chunks.get(&1).map(|(_, len)| *len), Some(16 * 1024));
        assert!(
            !ino.chunks.contains_key(&2),
            "truncated pending_enoent chunk 2 must never be resurrected"
        );
    }

    // Verify cold read matches exact truncated bytes and EOF past new_size.
    engine.drop_read_caches().await.unwrap();
    let got0 = engine
        .read_batch(&[ReadRequest {
            ino: 8100,
            offset: 0,
            size: CHUNK,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got0, c0);
    let got1 = engine
        .read_batch(&[ReadRequest {
            ino: 8100,
            offset: CHUNK as u64,
            size: CHUNK,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got1, &c1[..16 * 1024]);

    // 2. Truncate to 0 purges ALL `pending_enoent` entries for inode 8101.
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .insert(8101, 100);
    engine
        .write(8101, 0, &vec![0xABu8; 32768], DirectMtimeMode::Now, 0, 5)
        .unwrap();
    engine.flush(0, false).await.unwrap();
    assert!(engine.has_dirty_inode(8101));
    engine.truncate(8101, 0).await.unwrap();
    assert!(!engine.has_dirty_inode(8101));
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .remove(&8101);
    engine.flush(0, true).await.unwrap();
    assert!(!meta_state.lock().unwrap().inodes.contains_key(&8101));

    // 3. `discard()` purges ALL `pending_enoent` entries for inode 8102.
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .insert(8102, 100);
    engine
        .write(8102, 0, &vec![0xCDu8; 32768], DirectMtimeMode::Now, 0, 5)
        .unwrap();
    engine.flush(0, false).await.unwrap();
    assert!(engine.has_dirty_inode(8102));
    engine.discard(8102);
    assert!(!engine.has_dirty_inode(8102));
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .remove(&8102);
    engine.flush(0, true).await.unwrap();
    assert!(!meta_state.lock().unwrap().inodes.contains_key(&8102));

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn fast_o1_discard_and_has_dirty_inode_tracking() {
    let tmp = TempDir::new("o1-discard");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    // Clean engine: O(1) lock-free skip on 10,000 clean unlinks.
    assert!(!engine.has_dirty_inode(9000));
    for ino in 10_000..20_000u64 {
        engine.discard(ino);
    }
    assert_eq!(
        engine
            .metrics()
            .discarded_dirty_bytes_total
            .load(Ordering::Relaxed),
        0
    );

    // Dirty inode 9001 vs clean inode 9002.
    engine
        .write(9001, 0, &vec![0x42u8; 16384], DirectMtimeMode::Now, 0, 1)
        .unwrap();
    assert!(engine.has_dirty_inode(9001));
    assert!(!engine.has_dirty_inode(9002));
    engine.discard(9002); // O(1) clean skip while 9001 stays dirty.
    assert!(engine.has_dirty_inode(9001));
    assert_eq!(engine.dirty_bytes(), 16384);

    // Flush 9001 -> populates ReadPlanCache, clears dirty tracking.
    engine.flush(9001, true).await.unwrap();
    assert!(!engine.has_dirty_inode(9001));
    assert!(engine.meta().is_read_plan_cached(9001));

    // Clean discard of 9001 MUST still invalidate its cached ReadPlan!
    engine.discard(9001);
    assert!(!engine.meta().is_read_plan_cached(9001));

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn off_mutex_async_spill_reload_partial_overwrite_and_truncate() {
    let tmp = TempDir::new("off-mutex-spill");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let mut cfg = make_test_config(&tmp, server_url, bos_dir);
    cfg.ram_write_bytes = 128 * 1024; // Tiny RAM write budget forces Tier-2 NVMe spills.
    let engine = make_engine(cfg).await;

    let mut c0 = vec![0x10u8; 256 * 1024];
    let mut c1 = vec![0x20u8; 256 * 1024];
    let c2 = vec![0x30u8; 256 * 1024];

    engine
        .write_async(8200, 0, &c0, DirectMtimeMode::Now, 0, 3)
        .await
        .unwrap();
    engine
        .write_async(8200, CHUNK as u64, &c1, DirectMtimeMode::Now, 0, 3)
        .await
        .unwrap();
    engine
        .write_async(8200, (2 * CHUNK) as u64, &c2, DirectMtimeMode::Now, 0, 3)
        .await
        .unwrap();
    engine.wait_pending_spills().await;
    assert!(
        engine
            .metrics()
            .stage_spill_bytes_total
            .load(Ordering::Relaxed)
            > 0
    );
    assert!(engine.metrics().staged_bytes.load(Ordering::Relaxed) > 0);

    // Partial overwrite into SPILLED chunk 0 via `write_async` (spawn_blocking reload!).
    let patch0 = vec![0xAAu8; 4096];
    c0[4096..8192].copy_from_slice(&patch0);
    engine
        .write_async(8200, 4096, &patch0, DirectMtimeMode::Now, 0, 3)
        .await
        .unwrap();

    // Partial overwrite into SPILLED chunk 1 via sync `write` (off-mutex reload!).
    let patch1 = vec![0xBBu8; 4096];
    c1[8192..12288].copy_from_slice(&patch1);
    engine
        .write(
            8200,
            (CHUNK + 8192) as u64,
            &patch1,
            DirectMtimeMode::Now,
            0,
            3,
        )
        .unwrap();

    // Wait for any triggered spills so chunk 2 is spilled before truncate reloads it!
    engine.wait_pending_spills().await;
    let trunc_len = (2 * CHUNK + 64 * 1024) as u64;
    engine.truncate(8200, trunc_len).await.unwrap();

    // Read-your-writes before flush across mixed RAM + Spilled chunks.
    let pre = engine
        .read_batch(&[
            ReadRequest {
                ino: 8200,
                offset: 0,
                size: 256 * 1024,
            },
            ReadRequest {
                ino: 8200,
                offset: CHUNK as u64,
                size: 256 * 1024,
            },
            ReadRequest {
                ino: 8200,
                offset: (2 * CHUNK) as u64,
                size: 256 * 1024,
            },
        ])
        .await;
    assert_eq!(pre[0].as_ref().unwrap(), &c0);
    assert_eq!(pre[1].as_ref().unwrap(), &c1);
    assert_eq!(pre[2].as_ref().unwrap(), &c2[..64 * 1024]);

    // Flush, drop read caches, verify exact durable contents and clean stage directory.
    engine.flush(8200, true).await.unwrap();
    engine.wait_pending_spills().await;
    assert_eq!(engine.dirty_bytes(), 0);
    assert_eq!(engine.metrics().staged_bytes.load(Ordering::Relaxed), 0);

    engine.drop_read_caches().await.unwrap();
    let post = engine
        .read_batch(&[
            ReadRequest {
                ino: 8200,
                offset: 0,
                size: 256 * 1024,
            },
            ReadRequest {
                ino: 8200,
                offset: CHUNK as u64,
                size: 256 * 1024,
            },
            ReadRequest {
                ino: 8200,
                offset: (2 * CHUNK) as u64,
                size: 256 * 1024,
            },
        ])
        .await;
    assert_eq!(post[0].as_ref().unwrap(), &c0);
    assert_eq!(post[1].as_ref().unwrap(), &c1);
    assert_eq!(post[2].as_ref().unwrap(), &c2[..64 * 1024]);

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn sequential_multi_pack_lookahead_prefetch() {
    let tmp = TempDir::new("seq-prefetch");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let mut cfg = make_test_config(&tmp, server_url, bos_dir);
    // 2 MiB packs -> 6 MiB file spans 3 separate group-packs!
    cfg.pack_target_bytes = 2 * CHUNK;
    let engine = make_engine(cfg).await;

    let mut expected: Vec<Vec<u8>> = Vec::new();
    for c in 0..6u64 {
        let mut blk = vec![((c + 1) * 29) as u8; CHUNK];
        blk[0..8].copy_from_slice(&c.to_be_bytes());
        engine
            .write(8500, c * (CHUNK as u64), &blk, DirectMtimeMode::Now, 0, 1)
            .unwrap();
        expected.push(blk);
    }
    engine.flush(8500, true).await.unwrap();
    assert_eq!(
        engine.metrics().pack_blobs_written_total.load(Ordering::Relaxed),
        3
    );

    engine.drop_read_caches().await.unwrap();
    assert_eq!(
        engine
            .metrics()
            .read_prefetch_chunks_total
            .load(Ordering::Relaxed),
        0
    );

    // Chunk 0: first read (seq_streak == 0), does not prefetch yet.
    let r0 = engine
        .read_batch(&[ReadRequest {
            ino: 8500,
            offset: 0,
            size: CHUNK,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(r0, expected[0]);
    assert_eq!(
        engine
            .metrics()
            .read_prefetch_chunks_total
            .load(Ordering::Relaxed),
        0
    );

    // Chunk 1: sequential hit (seq_streak == 1) -> spawns multi-pack lookahead prefetch for chunks 2..=5!
    let r1 = engine
        .read_batch(&[ReadRequest {
            ino: 8500,
            offset: CHUNK as u64,
            size: CHUNK,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(r1, expected[1]);

    // Wait briefly for the non-blocking background prefetch task to populate chunks 2..=5.
    for _ in 0..200 {
        if engine
            .metrics()
            .read_prefetch_chunks_total
            .load(Ordering::Relaxed)
            >= 4
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        engine
            .metrics()
            .read_prefetch_chunks_total
            .load(Ordering::Relaxed),
        4
    );

    // Subsequent reads of chunks 2..=5 hit Tier-1 RAM cache with ZERO additional BOS GETs!
    let bos_gets_after_prefetch = engine
        .metrics()
        .bos_get_requests_total
        .load(Ordering::Relaxed);
    let ram_hits_before = engine
        .metrics()
        .ram_cache_hits_total
        .load(Ordering::Relaxed);
    for c in 2..6u64 {
        let got = engine
            .read_batch(&[ReadRequest {
                ino: 8500,
                offset: c * (CHUNK as u64),
                size: CHUNK,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(got, expected[c as usize]);
    }
    assert_eq!(
        engine
            .metrics()
            .bos_get_requests_total
            .load(Ordering::Relaxed),
        bos_gets_after_prefetch
    );
    assert_eq!(
        engine
            .metrics()
            .ram_cache_hits_total
            .load(Ordering::Relaxed),
        ram_hits_before + 4
    );
    assert!(engine
        .metrics()
        .render_prometheus()
        .contains("dtfs_clientd_read_prefetch_chunks_total 4"));

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn sparse_range_get_vs_whole_pack_cache() {
    let tmp = TempDir::new("sparse-range");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    // Pack 64 unique 32 KiB files (2 MiB total) into ONE group-pack blob.
    let mut files: HashMap<u64, Vec<u8>> = HashMap::new();
    for i in 0..64u64 {
        let ino = 8600 + i;
        let mut data = vec![(i as u8).wrapping_mul(11).wrapping_add(5); 32 * 1024];
        data[0..8].copy_from_slice(&ino.to_be_bytes());
        engine
            .write(ino, 0, &data, DirectMtimeMode::Now, 0, 1)
            .unwrap();
        files.insert(ino, data);
    }
    engine.flush(0, true).await.unwrap();
    assert_eq!(
        engine.metrics().pack_blobs_written_total.load(Ordering::Relaxed),
        1
    );

    // Drop caches, then issue a single small non-sequential random read (32 KiB <= 64 KiB):
    // MUST use sparse Range GET fetching ONLY 32 KiB (NOT the whole 2 MiB pack!).
    engine.drop_read_caches().await.unwrap();
    let r_sparse = engine
        .read_batch(&[ReadRequest {
            ino: 8630,
            offset: 0,
            size: 32 * 1024,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(r_sparse, files[&8630]);
    assert_eq!(
        engine
            .metrics()
            .bos_get_requests_total
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        engine.metrics().bos_get_bytes_total.load(Ordering::Relaxed),
        32 * 1024
    );

    // Now issue a multi-member batch read (prefer_range_get = false):
    // fetches & caches the whole 2 MiB pack ONCE in PackBlobCache.
    let batch_res = engine
        .read_batch(&[
            ReadRequest {
                ino: 8601,
                offset: 0,
                size: 32 * 1024,
            },
            ReadRequest {
                ino: 8602,
                offset: 0,
                size: 32 * 1024,
            },
        ])
        .await;
    assert_eq!(batch_res[0].as_ref().unwrap(), &files[&8601]);
    assert_eq!(batch_res[1].as_ref().unwrap(), &files[&8602]);
    assert_eq!(
        engine
            .metrics()
            .bos_get_requests_total
            .load(Ordering::Relaxed),
        2
    );
    assert_eq!(
        engine.metrics().bos_get_bytes_total.load(Ordering::Relaxed),
        32 * 1024 + 2 * 1024 * 1024
    );

    // Subsequent small random read into the ALREADY-cached pack hits PackBlobCache with 0 BOS GETs!
    let r_pack_hit = engine
        .read_batch(&[ReadRequest {
            ino: 8650,
            offset: 0,
            size: 32 * 1024,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(r_pack_hit, files[&8650]);
    assert_eq!(
        engine
            .metrics()
            .bos_get_requests_total
            .load(Ordering::Relaxed),
        2
    );

    // Also verify `BosPool::fetch_objects_with_hint(..., true)` sends HTTP `Range` over S3!
    let range_headers = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let s3_objects = Arc::new(Mutex::new(HashMap::<String, Vec<u8>>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = listener.local_addr().unwrap();
    let (s3_tx, mut s3_rx) = watch::channel(false);
    {
        let rh = Arc::clone(&range_headers);
        let objs = Arc::clone(&s3_objects);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = s3_rx.changed() => { if *s3_rx.borrow() { break; } }
                    Ok((mut stream, _)) = listener.accept() => {
                        let rh = Arc::clone(&rh);
                        let objs = Arc::clone(&objs);
                        tokio::spawn(async move {
                            loop {
                                let Some((method, path, headers, body)) = read_http_request(&mut stream).await else {
                                    break;
                                };
                                let (status, extra, resp_body) = if method == "PUT" {
                                    objs.lock().unwrap().insert(path, body);
                                    ("200 OK", String::new(), Vec::new())
                                } else {
                                    rh.lock().unwrap().push(headers.get("range").cloned());
                                    let guard = objs.lock().unwrap();
                                    let obj = &guard[&path];
                                    if let Some(range) = headers.get("range") {
                                        let r = range.strip_prefix("bytes=").unwrap();
                                        let (s, e) = r.split_once('-').unwrap();
                                        let start: usize = s.parse().unwrap();
                                        let end_incl: usize = e.parse().unwrap();
                                        let cr = format!("Content-Range: bytes {start}-{end_incl}/{}\r\n", obj.len());
                                        ("206 Partial Content", cr, obj[start..=end_incl].to_vec())
                                    } else {
                                        ("200 OK", String::new(), obj.clone())
                                    }
                                };
                                let head = format!(
                                    "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                    resp_body.len()
                                );
                                if stream.write_all(head.as_bytes()).await.is_err() { break; }
                                if !resp_body.is_empty() && stream.write_all(&resp_body).await.is_err() { break; }
                            }
                        });
                    }
                }
            }
        });
    }
    let targets = vec![DirectBucketTarget {
        role: "metadata-data".to_owned(),
        bucket: "dtfs-shard-0".to_owned(),
        prefix: "dtfs/test".to_owned(),
        endpoint: format!("http://{s3_addr}"),
        region: "bj".to_owned(),
    }];
    let s3_metrics = Arc::new(Metrics::default());
    let pool = Arc::new(
        BosPool::new_s3_with_timeout(
            targets,
            "ak".to_owned(),
            "sk".to_owned(),
            4,
            4,
            DIRECT_MAX_PACK_BYTES,
            30,
            Arc::clone(&s3_metrics),
        )
        .unwrap(),
    );
    let m1 = vec![0x44u8; 4096];
    let m2 = vec![0x55u8; 128 * 1024];
    let d1 = sha256_hex(&m1);
    let mut pack_raw = Vec::new();
    pack_raw.extend_from_slice(&m1);
    pack_raw.extend_from_slice(&m2);
    let pack_sha = sha256_hex(&pack_raw);
    pool.put_packs_batch(vec![PutObject {
        key: format!("group-packs/{pack_sha}"),
        sha256: pack_sha.clone(),
        data: Bytes::from(pack_raw),
    }])
    .await
    .unwrap();

    let loc1 = DirectObjectLoc::Packed {
        digest: d1.clone(),
        pack: pack_sha.clone(),
        pack_offset: 0,
        pack_len: 4096,
    };
    let fetched = pool.fetch_objects_with_hint(&[loc1], true).await.unwrap();
    assert_eq!(fetched[&d1].as_slice(), m1.as_slice());
    assert_eq!(
        range_headers.lock().unwrap().as_slice(),
        &[Some("bytes=0-4095".to_owned())]
    );
    assert_eq!(s3_metrics.bos_get_bytes_total.load(Ordering::Relaxed), 4096);

    let _ = s3_tx.send(true);
    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn passthrough_cas_fd_clean_hit_and_strict_rejections() {
    use std::io::Read as _;

    let tmp = TempDir::new("passthrough-cas");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir.clone())).await;

    // 1. Clean single-chunk file cached on Tier-3 NVMe CAS -> returns verified PassthroughCasFile!
    let payload: Vec<u8> = (0..65536).map(|i| ((i * 19 + 7) & 0xFF) as u8).collect();
    let expected_digest = sha256_hex(&payload);
    engine
        .write(8700, 0, &payload, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(8700, true).await.unwrap();
    engine.cache().wait_pending_disk_writes().await;

    let mut pcf = engine
        .try_open_passthrough_cas_fd(8700, payload.len() as u64)
        .await
        .expect("expected clean CAS passthrough hit");
    assert_eq!(pcf.digest, expected_digest);
    assert_eq!(pcf.size, payload.len() as u64);
    assert!(pcf.generation >= 1);
    let mut read_back = Vec::new();
    pcf.file.read_to_end(&mut read_back).unwrap();
    assert_eq!(read_back, payload);

    // 2. Size mismatch, zero size, and > CHUNK size MUST return None!
    assert!(engine.try_open_passthrough_cas_fd(8700, 0).await.is_none());
    assert!(engine
        .try_open_passthrough_cas_fd(8700, 4096)
        .await
        .is_none());
    assert!(engine
        .try_open_passthrough_cas_fd(8700, (CHUNK as u64) + 1)
        .await
        .is_none());

    // 3. Any dirty buffer on inode MUST return None!
    engine
        .write(8700, 0, &[0xFFu8; 16], DirectMtimeMode::Now, 0, 1)
        .unwrap();
    assert!(engine
        .try_open_passthrough_cas_fd(8700, payload.len() as u64)
        .await
        .is_none());
    engine.discard(8700);

    // 4. `pending_enoent` inode MUST return None even if CAS is warm!
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .insert(8701, 100);
    engine
        .write(8701, 0, &payload, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(0, false).await.unwrap();
    engine.cache().wait_pending_disk_writes().await;
    assert!(engine
        .try_open_passthrough_cas_fd(8701, payload.len() as u64)
        .await
        .is_none());
    engine.discard(8701);

    // 5. Legacy `overlay` or `overlay_pages` MUST return None!
    {
        let mut st = meta_state.lock().unwrap();
        let mut ino_ov = MockInode {
            size: payload.len() as u64,
            generation: 1,
            ..Default::default()
        };
        ino_ov.chunks.insert(0, (expected_digest.clone(), payload.len()));
        ino_ov.overlays.insert(0, expected_digest.clone());
        st.inodes.insert(8702, ino_ov);

        let mut ino_pg = MockInode {
            size: payload.len() as u64,
            generation: 1,
            ..Default::default()
        };
        ino_pg.chunks.insert(0, (expected_digest.clone(), payload.len()));
        ino_pg.overlay_pages.insert(
            0,
            vec![DirectPageOverlay {
                page_in_chunk: 0,
                loc: DirectObjectLoc::Chunk {
                    digest: expected_digest.clone(),
                },
            }],
        );
        st.inodes.insert(8703, ino_pg);
    }
    assert!(engine
        .try_open_passthrough_cas_fd(8702, payload.len() as u64)
        .await
        .is_none());
    assert!(engine
        .try_open_passthrough_cas_fd(8703, payload.len() as u64)
        .await
        .is_none());

    // 6. After dropping read caches (CAS file absent), MUST return None!
    engine.drop_read_caches().await.unwrap();
    assert!(engine
        .try_open_passthrough_cas_fd(8700, payload.len() as u64)
        .await
        .is_none());

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn compute_file_sha256_empty_fast_path_dirty_and_multi_chunk() {
    let tmp = TempDir::new("client-sha256");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    // 1. Empty file -> EMPTY_SHA256 with 0 RPCs and 0 BOS GETs!
    let rpcs_before = engine.metrics().read_plan_rpc_total.load(Ordering::Relaxed);
    let gets_before = engine
        .metrics()
        .bos_get_requests_total
        .load(Ordering::Relaxed);
    assert_eq!(
        engine.compute_file_sha256(999_999, 0).await.unwrap(),
        Some(crate::bos_pool::EMPTY_SHA256.to_owned())
    );
    assert_eq!(
        engine.metrics().read_plan_rpc_total.load(Ordering::Relaxed),
        rpcs_before
    );
    assert_eq!(
        engine
            .metrics()
            .bos_get_requests_total
            .load(Ordering::Relaxed),
        gets_before
    );

    // 2. > 2 GiB -> Ok(None) (ENODATA contract) with 0 RPCs and 0 BOS GETs!
    assert_eq!(
        engine
            .compute_file_sha256(8800, 2 * 1024 * 1024 * 1024 + 1)
            .await
            .unwrap(),
        None
    );

    // 3. Clean single-chunk file -> Zero-BOS-GET fast path even with cold caches!
    let mut single_data: Vec<u8> = (0..128 * 1024).map(|i| ((i * 23) & 0xFF) as u8).collect();
    engine
        .write(8801, 0, &single_data, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(8801, true).await.unwrap();
    engine.drop_read_caches().await.unwrap();

    let gets_before = engine
        .metrics()
        .bos_get_requests_total
        .load(Ordering::Relaxed);
    let fast_hash = engine
        .compute_file_sha256(8801, single_data.len() as u64)
        .await
        .unwrap();
    assert_eq!(fast_hash, Some(sha256_hex(&single_data)));
    assert_eq!(
        engine
            .metrics()
            .bos_get_requests_total
            .load(Ordering::Relaxed),
        gets_before,
        "single-chunk clean sha256 must do ZERO BOS GETs"
    );

    // 4. Dirty unflushed single-chunk write -> hashes dirty overlay directly with 0 BOS GETs!
    let dirty_new: Vec<u8> = (0..96 * 1024).map(|i| ((i * 37 + 9) & 0xFF) as u8).collect();
    engine
        .write(8802, 0, &dirty_new, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    let dirty_hash = engine
        .compute_file_sha256(8802, dirty_new.len() as u64)
        .await
        .unwrap();
    assert_eq!(dirty_hash, Some(sha256_hex(&dirty_new)));
    assert_eq!(
        engine
            .metrics()
            .bos_get_requests_total
            .load(Ordering::Relaxed),
        gets_before
    );

    // 5. Partial dirty overwrite on top of committed single-chunk file -> hashes merged bytes!
    let patch = vec![0xEFu8; 4096];
    single_data[16384..20480].copy_from_slice(&patch);
    engine
        .write(8801, 16384, &patch, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    let rmw_hash = engine
        .compute_file_sha256(8801, single_data.len() as u64)
        .await
        .unwrap();
    assert_eq!(rmw_hash, Some(sha256_hex(&single_data)));

    // 6. Multi-chunk file (2.5 MiB = 3 chunks) -> streams directly from BOS (0 server data)!
    let multi: Vec<u8> = (0..(2 * CHUNK + 512 * 1024))
        .map(|i| ((i * 13 + (i >> 8)) & 0xFF) as u8)
        .collect();
    engine
        .write(8803, 0, &multi, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(8803, true).await.unwrap();
    engine.drop_read_caches().await.unwrap();

    let multi_hash = engine
        .compute_file_sha256(8803, multi.len() as u64)
        .await
        .unwrap();
    assert_eq!(multi_hash, Some(sha256_hex(&multi)));

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn pending_enoent_preserves_read_your_writes_and_survives_other_inode_barrier() {
    // Regression test for P0 all-zero / ENOEXEC bug (from 4d1df6199):
    // 1. Inode A writes a dedup-hit chunk (so digest_to_loc has None) while J_CREATE is delayed (ENOENT).
    // 2. Background flush moves inode A into `pending_enoent`.
    // 3. Another inode B runs `flush(B, is_barrier=true)` — MUST NOT drop inode A's `pending_enoent`!
    // 4. Server receives J_CREATE + SETATTR(size=N) (empty chunks!) BEFORE background tick retries.
    // 5. Immediate `read_batch(A)` MUST return exact ELF bytes (NEVER zeros!) AND commit on server!
    let tmp = TempDir::new("pending-enoent-ryw");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let cfg = make_test_config(&tmp, server_url, bos_dir);
    let engine = make_engine(cfg).await;

    // Seed identical ELF payload on inode 800 so inode 801 gets a client-side dedup hit (`loc = None`).
    let mut elf = vec![0xABu8; 25_144];
    elf[0..4].copy_from_slice(b"\x7fELF");
    engine
        .write(800, 0, &elf, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(800, true).await.unwrap();

    // Force inode 801 to return ENOENT for 5 commit attempts (exceeding initial BG_ENOENT_RETRIES=3).
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .insert(801, 5);
    engine
        .write(801, 0, &elf, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    // Background flush moves 801 into `pending_enoent`.
    engine.flush(0, false).await.unwrap();
    assert_eq!(
        engine
            .metrics()
            .pending_enoent_chunks
            .load(Ordering::Relaxed),
        1,
        "inode 801 must be retained in pending_enoent"
    );
    assert!(engine.has_dirty_inode(801));

    // Concurrent barrier flush on unrelated inode 802 MUST NOT touch or drop inode 801!
    engine
        .write(802, 0, b"other-slot-file", DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(802, true).await.unwrap();
    assert_eq!(
        engine
            .metrics()
            .pending_enoent_chunks
            .load(Ordering::Relaxed),
        1,
        "barrier flush on inode 802 must NEVER drop inode 801 pending_enoent"
    );

    // Even while 801 is STILL ENOENT on server, `read_batch(801)` MUST return exact ELF bytes (never zeros!).
    let got_while_enoent = engine
        .read_batch(&[ReadRequest {
            ino: 801,
            offset: 0,
            size: elf.len(),
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got_while_enoent, elf);

    // Now simulate J_CREATE + J_SETATTR(size=25144) landing on dtfs-server (chunks still empty!),
    // with ENOENT cleared. Even during backoff read_batch returns exact ELF bytes from local
    // pending_enoent; once backoff elapses, read_batch commits pending_enoent to server!
    {
        let mut st = meta_state.lock().unwrap();
        st.force_enoent_remaining.remove(&801);
        st.inodes.entry(801).or_default().size = elf.len() as u64;
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    let got_after_create = engine
        .read_batch(&[ReadRequest {
            ino: 801,
            offset: 0,
            size: elf.len(),
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got_after_create, elf);
    assert_eq!(
        engine
            .metrics()
            .pending_enoent_chunks
            .load(Ordering::Relaxed),
        0,
        "read_batch must commit pending_enoent once J_CREATE lands and backoff elapses"
    );
    assert!(!engine.has_dirty_inode(801));

    // Cold read after dropping all read caches must still match byte-for-byte from BOS!
    engine.drop_read_caches().await.unwrap();
    let cold = engine
        .read_batch(&[ReadRequest {
            ino: 801,
            offset: 0,
            size: elf.len(),
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(cold, elf);
    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn stale_known_durable_digest_after_data_gc_self_heals_via_estale_reupload() {
    // Regression test for P0 known_durable_digests + data-gc dangling reference bug (from 4d1df6199):
    // 1. Write file 900 with payload P -> P is marked durable in clientd's known_durable_digests.
    // 2. Simulate server data-gc deleting P from `durable`, `pack_index`, and BOS storage.
    // 3. Write file 901 with identical payload P (with ClaimEpochProvider attached!) ->
    //    server rejects with ESTALE -> clientd MUST evict P, re-upload pack to BOS, and commit
    //    with authoritative `(mount_id, claim_epoch)`!
    // 4. Cold read of file 901 after dropping all local caches MUST succeed with exact bytes P!
    let tmp = TempDir::new("estale-self-heal");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let cfg = make_test_config(&tmp, server_url, bos_dir.clone());
    let engine = make_engine(cfg).await;
    engine.set_claim_epoch_provider(Arc::new(|| (555, 77)));

    let payload = vec![0x5Au8; 65_536];
    let digest = sha256_hex(&payload);
    engine
        .write(900, 0, &payload, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(900, true).await.unwrap();
    assert!(engine.cache().is_known_durable(&digest));
    assert_eq!(
        engine.cache().get_ram_sync(&digest).as_deref(),
        Some(&payload)
    );

    // Simulate server data-gc sweeping the pack from durable set, pack_index, AND physical BOS!
    {
        let mut st = meta_state.lock().unwrap();
        st.durable.remove(&digest);
        if let Some((pack, _, _)) = st.pack_index.remove(&digest) {
            let _ = std::fs::remove_file(bos_dir.join("group-packs").join(&pack));
        }
    }

    // Now write identical payload to inode 901 while clientd still thinks `digest` is known_durable.
    engine
        .write(901, 0, &payload, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(901, true).await.unwrap();

    assert!(
        engine
            .metrics()
            .stale_digest_reuploads_total
            .load(Ordering::Relaxed)
            >= 1,
        "clientd must detect server ESTALE and self-heal via BOS re-upload"
    );
    {
        let st = meta_state.lock().unwrap();
        assert_eq!(st.commit_history.last().copied(), Some((555, 77, 1)));
        assert_eq!(st.lease_mount_ids.last().copied(), Some(555));
    }

    // Verify all 4 new P0 metrics are exported in Prometheus output.
    let prom = engine.metrics().render_prometheus();
    for m in [
        "dtfs_clientd_stale_digest_reuploads_total",
        "dtfs_clientd_enoent_commit_retries_total",
        "dtfs_clientd_enoent_commit_drops_total",
        "dtfs_clientd_pending_enoent_chunks",
    ] {
        assert!(prom.contains(m), "missing metric: {m}");
    }

    // Cold read after dropping all RAM & NVMe CAS caches proves the re-uploaded BOS object exists!
    engine.drop_read_caches().await.unwrap();
    let cold = engine
        .read_batch(&[ReadRequest {
            ino: 901,
            offset: 0,
            size: payload.len(),
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(cold, payload);
    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn pending_enoent_truncate_and_partial_overwrite_keep_exact_bytes() {
    let tmp = TempDir::new("pending-enoent-trunc");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let cfg = make_test_config(&tmp, server_url, bos_dir);
    let engine = make_engine(cfg).await;

    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .insert(950, 10);
    engine
        .write(950, 0, b"AABBCCDDEE", DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(0, false).await.unwrap();
    assert_eq!(
        engine
            .metrics()
            .pending_enoent_chunks
            .load(Ordering::Relaxed),
        1
    );

    // Partial overwrite of bytes [2..6] while chunk 0 is still in pending_enoent.
    engine
        .write(950, 2, b"1234", DirectMtimeMode::Now, 0, 1)
        .unwrap();
    assert_eq!(
        engine
            .metrics()
            .pending_enoent_chunks
            .load(Ordering::Relaxed),
        0,
        "write to chunk 0 must supersede pending_enoent and merge its bytes into dirty"
    );
    // Truncate to 8 bytes.
    engine.truncate(950, 8).await.unwrap();

    // Clear ENOENT and flush barrier -> server must receive exact "AA1234DD"!
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .remove(&950);
    engine.flush(950, true).await.unwrap();
    assert!(!engine.has_dirty_inode(950));
    engine.drop_read_caches().await.unwrap();
    let got = engine
        .read_batch(&[ReadRequest {
            ino: 950,
            offset: 0,
            size: 16,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got, b"AA1234DD");
    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn read_batch_verified_refreshes_stale_generation_while_hitting_local_cas_and_ram() {
    let tmp = TempDir::new("read-batch-verified");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let mut cfg = make_test_config(&tmp, server_url, bos_dir.clone());
    cfg.read_plan_ttl_ms = 60_000;
    let engine = make_engine(cfg).await;

    // 1. Write a 2-chunk file (chunk 0 = 1 MiB, chunk 1 = 64 KiB) -> commits at generation 2
    //    and populates ReadPlanCache + RAM + NVMe CAS.
    let chunk_a: Vec<u8> = (0..CHUNK).map(|i| ((i * 7 + 1) & 0xFF) as u8).collect();
    let chunk_b: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 11 + 2) & 0xFF) as u8)
        .collect();
    let mut initial = Vec::with_capacity(chunk_a.len() + chunk_b.len());
    initial.extend_from_slice(&chunk_a);
    initial.extend_from_slice(&chunk_b);

    engine
        .write(9701, 0, &initial, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(9701, true).await.unwrap();
    engine.cache().wait_pending_disk_writes().await;

    let cached_gen = meta_state.lock().unwrap().inodes[&9701].generation;
    assert_eq!(cached_gen, 2);

    // 2. read_batch_verified with min_generation <= cached_gen hits ReadPlanCache & RAM (0 RPCs, 0 BOS GETs).
    let rpc_before = meta_state.lock().unwrap().read_plan_calls;
    let gets_before = engine
        .metrics()
        .bos_get_requests_total
        .load(Ordering::Relaxed);
    let ram_before = engine
        .metrics()
        .ram_cache_hits_total
        .load(Ordering::Relaxed);
    let hit = engine
        .read_batch_verified(
            &[ReadRequest {
                ino: 9701,
                offset: 0,
                size: initial.len(),
            }],
            Some(cached_gen),
        )
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(hit, initial);
    assert_eq!(meta_state.lock().unwrap().read_plan_calls, rpc_before);
    assert_eq!(
        engine
            .metrics()
            .bos_get_requests_total
            .load(Ordering::Relaxed),
        gets_before
    );
    assert!(
        engine
            .metrics()
            .ram_cache_hits_total
            .load(Ordering::Relaxed)
            >= ram_before + 2
    );

    // 3. Simulate a remote writer updating ONLY chunk 1 on dtfs-server (advancing generation to 3)
    //    while chunk 0 stays unchanged (`chunk_a`).
    let chunk_c: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 19 + 0x55) & 0xFF) as u8)
        .collect();
    let digest_c = sha256_hex(&chunk_c);
    engine
        .bos()
        .put_packs_batch(vec![PutObject {
            key: format!("chunks/{digest_c}"),
            sha256: digest_c.clone(),
            data: Bytes::from(chunk_c.clone()),
        }])
        .await
        .unwrap();
    {
        let mut st = meta_state.lock().unwrap();
        st.durable.insert(digest_c.clone());
        let inode = st.inodes.get_mut(&9701).unwrap();
        inode.chunks.insert(1, (digest_c.clone(), chunk_c.len()));
        inode.generation = 3;
    }

    // Unverified `read_batch` still hits TTL ReadPlanCache (gen 2) and returns stale chunk_b.
    let stale = engine
        .read_batch(&[ReadRequest {
            ino: 9701,
            offset: 0,
            size: initial.len(),
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(stale, initial);
    assert_eq!(meta_state.lock().unwrap().read_plan_calls, rpc_before);

    // 4. `read_batch_verified(..., Some(3))` detects cached_gen (2) < 3 -> refreshes ReadPlan
    //    from server, keeps Tier-1 RAM hit for unchanged chunk 0, and fetches ONLY new chunk 1 from BOS!
    let gets_before_refresh = engine
        .metrics()
        .bos_get_requests_total
        .load(Ordering::Relaxed);
    let ram_before_refresh = engine
        .metrics()
        .ram_cache_hits_total
        .load(Ordering::Relaxed);
    let refreshed = engine
        .read_batch_verified(
            &[ReadRequest {
                ino: 9701,
                offset: 0,
                size: initial.len(),
            }],
            Some(3),
        )
        .await
        .pop()
        .unwrap()
        .unwrap();
    let mut expected_new = Vec::with_capacity(chunk_a.len() + chunk_c.len());
    expected_new.extend_from_slice(&chunk_a);
    expected_new.extend_from_slice(&chunk_c);
    assert_eq!(refreshed, expected_new);
    assert_eq!(
        meta_state.lock().unwrap().read_plan_calls,
        rpc_before + 1,
        "cached_gen < min_generation must force a ReadPlan refresh"
    );
    assert_eq!(
        engine
            .metrics()
            .ram_cache_hits_total
            .load(Ordering::Relaxed),
        ram_before_refresh + 1,
        "unchanged chunk 0 must still hit Tier-1 RAM cache"
    );
    assert_eq!(
        engine
            .metrics()
            .bos_get_requests_total
            .load(Ordering::Relaxed),
        gets_before_refresh + 1,
        "only newly modified chunk 1 should be fetched from BOS"
    );

    // 5. `Some(u64::MAX)` ALWAYS forces a ReadPlan refresh while hitting local Tier-3 NVMe CAS
    //    even after Tier-1 RAM is cleared (0 BOS GETs)!
    engine.cache().wait_pending_disk_writes().await;
    engine.cache().clear_ram_only();
    let rpc_before_force = meta_state.lock().unwrap().read_plan_calls;
    let gets_before_force = engine
        .metrics()
        .bos_get_requests_total
        .load(Ordering::Relaxed);
    let disk_before_force = engine
        .metrics()
        .disk_cache_hits_total
        .load(Ordering::Relaxed);
    let forced = engine
        .read_batch_verified(
            &[ReadRequest {
                ino: 9701,
                offset: 0,
                size: expected_new.len(),
            }],
            Some(u64::MAX),
        )
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(forced, expected_new);
    assert_eq!(
        meta_state.lock().unwrap().read_plan_calls,
        rpc_before_force + 1,
        "Some(u64::MAX) must always force a ReadPlan refresh"
    );
    assert_eq!(
        engine
            .metrics()
            .bos_get_requests_total
            .load(Ordering::Relaxed),
        gets_before_force,
        "forced ReadPlan refresh must preserve Tier-3 NVMe CAS hits with 0 BOS GETs"
    );
    assert!(
        engine
            .metrics()
            .disk_cache_hits_total
            .load(Ordering::Relaxed)
            >= disk_before_force + 2,
        "both chunks must hit Tier-3 NVMe CAS after RAM clear"
    );

    // 6. Subsequent call with `Some(3)` hits the freshly cached ReadPlan + warmed RAM (0 RPCs, 0 BOS GETs).
    let rpc_after_force = meta_state.lock().unwrap().read_plan_calls;
    let cached_again = engine
        .read_batch_verified(
            &[ReadRequest {
                ino: 9701,
                offset: 0,
                size: expected_new.len(),
            }],
            Some(3),
        )
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(cached_again, expected_new);
    assert_eq!(meta_state.lock().unwrap().read_plan_calls, rpc_after_force);
    assert_eq!(
        engine
            .metrics()
            .bos_get_requests_total
            .load(Ordering::Relaxed),
        gets_before_force
    );

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn upload_chunks_direct_dedups_packs_leases_uploads_and_warms_cache() {
    let tmp = TempDir::new("upload-chunks-direct");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let mut cfg = make_test_config(&tmp, server_url, bos_dir.clone());
    cfg.pack_target_bytes = 256 * 1024; // 256 KiB pack limit for multi-pack testing
    let engine = make_engine(cfg).await;

    // 1. Empty batch succeeds with no RPCs or BOS PUTs; empty or >CHUNK chunk is rejected with EINVAL.
    let empty_res: UploadedDirectChunks = engine.upload_chunks_direct(42, Vec::new()).await.unwrap();
    assert!(empty_res.packs.is_empty());
    assert!(empty_res.standalone_digests.is_empty());
    assert!(empty_res.chunk_digests.is_empty());
    assert!(empty_res.lease_id.is_none());

    let empty_chunk_err = engine
        .upload_chunks_direct(42, vec![Vec::new()])
        .await
        .unwrap_err();
    assert_eq!(empty_chunk_err.code, libc::EINVAL);

    let oversized_err = engine
        .upload_chunks_direct(42, vec![vec![0x77u8; CHUNK + 1]])
        .await
        .unwrap_err();
    assert_eq!(oversized_err.code, libc::EINVAL);

    // 2. Seed one chunk on server `durable` + BOS (not in client known_durable) to verify CheckDigests dedup.
    let server_chunk = vec![0x99u8; 160 * 1024];
    let d_server = sha256_hex(&server_chunk);
    engine
        .bos()
        .put_packs_batch(vec![PutObject {
            key: format!("chunks/{d_server}"),
            sha256: d_server.clone(),
            data: Bytes::from(server_chunk.clone()),
        }])
        .await
        .unwrap();
    meta_state.lock().unwrap().durable.insert(d_server.clone());

    let c1 = vec![0x11u8; 160 * 1024];
    let c2 = vec![0x22u8; 160 * 1024];
    let c3 = vec![0x33u8; 64 * 1024];
    let d1 = sha256_hex(&c1);
    let d2 = sha256_hex(&c2);
    let d3 = sha256_hex(&c3);

    let puts_before = engine
        .metrics()
        .bos_put_requests_total
        .load(Ordering::Relaxed);
    let uploaded = engine
        .upload_chunks_direct(
            42,
            vec![c1.clone(), c1.clone(), c2.clone(), c3.clone(), server_chunk.clone()],
        )
        .await
        .unwrap();

    // 3. Verify digests order, intra-batch + CheckDigests dedup, 2-pack split, lease pinning, and cache warming.
    assert_eq!(
        uploaded.chunk_digests,
        vec![d1.clone(), d1.clone(), d2.clone(), d3.clone(), d_server.clone()]
    );
    assert!(uploaded.standalone_digests.is_empty());
    assert_eq!(
        uploaded.packs.len(),
        2,
        "160 KiB + (160 KiB + 64 KiB) under 256 KiB pack_limit must produce 2 packs"
    );
    assert_eq!(uploaded.packs[0].members.len(), 1);
    assert_eq!(uploaded.packs[0].members[0].id, d1);
    assert_eq!(uploaded.packs[1].members.len(), 2);
    assert_eq!(uploaded.packs[1].members[0].id, d2);
    assert_eq!(uploaded.packs[1].members[1].id, d3);

    for p in &uploaded.packs {
        let pack_bytes = std::fs::read(bos_dir.join("group-packs").join(&p.pack)).unwrap();
        assert_eq!(sha256_hex(&pack_bytes), p.pack);
    }

    let lease_id = uploaded
        .lease_id
        .clone()
        .expect("non-empty upload must acquire UploadLease");
    {
        let st = meta_state.lock().unwrap();
        assert_eq!(st.lease_mount_ids.last().copied(), Some(42));
        let pinned = st.leases.get(&lease_id).expect("lease must be pinned on server");
        assert_eq!(pinned.len(), 2);
        assert!(pinned.contains(&format!("group-packs/{}", uploaded.packs[0].pack)));
        assert!(pinned.contains(&format!("group-packs/{}", uploaded.packs[1].pack)));
    }

    assert_eq!(
        engine
            .metrics()
            .bos_put_requests_total
            .load(Ordering::Relaxed),
        puts_before + 2
    );
    assert_eq!(
        engine
            .metrics()
            .pack_blobs_written_total
            .load(Ordering::Relaxed),
        2
    );
    assert_eq!(
        engine
            .metrics()
            .pack_members_written_total
            .load(Ordering::Relaxed),
        3
    );
    assert!(
        engine
            .metrics()
            .dedup_hit_chunks_total
            .load(Ordering::Relaxed)
            >= 2,
        "expected intra-batch + server CheckDigests dedup hits"
    );

    // RAM + NVMe CAS must be warmed immediately, while newly uploaded uncommitted digests
    // MUST NOT be prematurely marked known_durable before metadata commit succeeds!
    // (`d_server` was already confirmed durable by CheckDigests, so it IS known_durable.)
    engine.cache().wait_pending_disk_writes().await;
    assert!(engine.cache().is_known_durable(&d_server));
    for (d, expected) in [(&d1, &c1), (&d2, &c2), (&d3, &c3)] {
        assert!(
            !engine.cache().is_known_durable(d),
            "uncommitted uploaded digest must not be marked known_durable before commit"
        );
        assert_eq!(engine.cache().get_ram_sync(d).as_deref(), Some(expected));
        assert!(engine.cache().is_cached_on_disk(d));
    }
    assert_eq!(
        engine.cache().get_ram_sync(&d_server).as_deref(),
        Some(&server_chunk)
    );
    assert!(engine.cache().is_cached_on_disk(&d_server));

    // 4. Caller commits packs + writes with lease_id -> lease is released, caller confirms
    //    durability, and data reads cleanly!
    let commit_req = DirectCommitBatchRequest {
        mount_id: 42,
        claim_epoch: 0,
        lease_id: uploaded.lease_id.clone(),
        packs: uploaded.packs.clone(),
        standalone_digests: uploaded.standalone_digests.clone(),
        writes: vec![
            DirectWriteCommit {
                ino: 9801,
                chunk_index: 0,
                chunk_len: c1.len() as u32,
                file_size: c1.len() as u64,
                exact_size: false,
                digest: uploaded.chunk_digests[0].clone(),
                mtime_mode: DirectMtimeMode::Now,
                mtime_ns: 0,
            },
            DirectWriteCommit {
                ino: 9802,
                chunk_index: 0,
                chunk_len: c2.len() as u32,
                file_size: c2.len() as u64,
                exact_size: false,
                digest: uploaded.chunk_digests[2].clone(),
                mtime_mode: DirectMtimeMode::Now,
                mtime_ns: 0,
            },
        ],
    };
    let reply = engine.meta().commit_batch(&commit_req).await.unwrap();
    assert_eq!(reply.committed, 2);
    assert!(meta_state.lock().unwrap().leases.is_empty());
    engine.confirm_direct_upload_durable(&uploaded);
    for d in [&d1, &d2, &d3] {
        assert!(engine.cache().is_known_durable(d));
    }

    // Warm read hits RAM with 0 BOS GETs; cold read after drop_read_caches reads from BOS packs!
    let gets_before_read = engine
        .metrics()
        .bos_get_requests_total
        .load(Ordering::Relaxed);
    let warm_read = engine
        .read_batch_verified(
            &[ReadRequest {
                ino: 9801,
                offset: 0,
                size: c1.len(),
            }],
            Some(1),
        )
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(warm_read, c1);
    assert_eq!(
        engine
            .metrics()
            .bos_get_requests_total
            .load(Ordering::Relaxed),
        gets_before_read
    );

    engine.drop_read_caches().await.unwrap();
    let cold_read = engine
        .read_batch_verified(
            &[ReadRequest {
                ino: 9802,
                offset: 0,
                size: c2.len(),
            }],
            Some(1),
        )
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(cold_read, c2);

    // 5. Re-uploading already known-durable chunks requires 0 CheckDigests, 0 BOS PUTs, and no lease.
    let check_before_reup = meta_state.lock().unwrap().check_digests_calls;
    let puts_before_reup = engine
        .metrics()
        .bos_put_requests_total
        .load(Ordering::Relaxed);
    let dedup_res = engine
        .upload_chunks_direct(42, vec![c1.clone(), c3.clone()])
        .await
        .unwrap();
    assert!(dedup_res.packs.is_empty());
    assert!(dedup_res.standalone_digests.is_empty());
    assert!(dedup_res.lease_id.is_none());
    assert_eq!(dedup_res.chunk_digests, vec![d1, d3]);
    assert_eq!(
        meta_state.lock().unwrap().check_digests_calls,
        check_before_reup
    );
    assert_eq!(
        engine
            .metrics()
            .bos_put_requests_total
            .load(Ordering::Relaxed),
        puts_before_reup
    );

    // 6. Verify caller error-path lease release works cleanly when upload_chunks_direct is abandoned
    //    AND abandoned digests are NOT falsely marked known_durable (so a retry re-uploads cleanly).
    let c4 = vec![0x44u8; 32 * 1024];
    let d4 = sha256_hex(&c4);
    let abandoned = engine.upload_chunks_direct(42, vec![c4.clone()]).await.unwrap();
    let abandoned_lid = abandoned.lease_id.expect("new chunk acquires lease");
    assert!(!engine.cache().is_known_durable(&d4));
    assert!(meta_state.lock().unwrap().leases.contains_key(&abandoned_lid));
    engine
        .meta()
        .release_upload_lease(42, abandoned_lid.clone())
        .await
        .unwrap();
    assert!(!meta_state.lock().unwrap().leases.contains_key(&abandoned_lid));
    // Re-uploading abandoned c4 MUST NOT skip BOS upload via stale known_durable.
    let retry_c4 = engine.upload_chunks_direct(42, vec![c4]).await.unwrap();
    assert_eq!(retry_c4.packs.len(), 1);
    if let Some(lid) = retry_c4.lease_id {
        engine.meta().release_upload_lease(42, lid).await.unwrap();
    }

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn local_backend_zero_credential_bos_pool_and_data_engine_e2e() {
    let tmp = TempDir::new("local-backend-zero-cred");
    let bos_dir = tmp.0.join("layout-local-bos"); // intentionally not pre-created
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        targets: Vec::new(), // ZERO remote S3 targets
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;

    // Configure nonexistent AK/SK env var names and cfg.local_backend = None so BosPool MUST
    // resolve layout.local_backend with ZERO S3 credentials in environment!
    let mut cfg = Config::for_embedded(
        server_url,
        "test-secret-token",
        tmp.0.join("cache").to_string_lossy().into_owned(),
    );
    cfg.local_backend = None;
    cfg.bos_access_key_env = "DTFS_TEST_NONEXISTENT_BOS_AK_ZERO_CRED".to_owned();
    cfg.bos_secret_key_env = "DTFS_TEST_NONEXISTENT_BOS_SK_ZERO_CRED".to_owned();
    assert!(std::env::var(&cfg.bos_access_key_env).is_err());
    assert!(std::env::var(&cfg.bos_secret_key_env).is_err());
    cfg.normalize_embedded().unwrap();
    let cfg = Arc::new(cfg);

    let metrics = Arc::new(Metrics::default());
    let cache = CacheManager::open(
        std::path::Path::new(&cfg.cache_dir),
        cfg.ram_read_bytes,
        cfg.disk_cache_bytes,
        Arc::clone(&metrics),
    )
    .unwrap();
    let meta = Arc::new(
        MetaClient::new(
            cfg.server_http.clone(),
            cfg.resolve_token().unwrap(),
            cfg.read_plan_ttl_ms,
            Arc::clone(&metrics),
        )
        .unwrap(),
    );
    let layout = meta.get_layout().await.unwrap();
    assert!(layout.targets.is_empty());
    assert!(layout.local_backend.is_some());

    // Blank cfg.local_backend must also fall back to layout.local_backend cleanly.
    let mut blank_cfg = (*cfg).clone();
    blank_cfg.local_backend = Some("   ".to_owned());
    let _fallback_bos =
        BosPool::from_config_and_layout(&blank_cfg, &layout, Arc::clone(&metrics)).unwrap();

    let bos = Arc::new(BosPool::from_config_and_layout(&cfg, &layout, Arc::clone(&metrics)).unwrap());
    assert!(bos_dir.is_dir());

    let engine = DataEngine::new(
        cfg,
        meta,
        bos,
        cache,
        metrics,
        layout.max_pack_bytes,
    )
    .unwrap();

    // Exercise all four public read-only accessors on DataEngine.
    assert_eq!(engine.bos().route_target_index("chunks/abc").unwrap(), 0);
    assert_eq!(
        engine
            .metrics()
            .bos_put_requests_total
            .load(Ordering::Relaxed),
        0
    );
    assert!(engine.cache().cas_dir().is_dir());
    assert!(!engine.meta().is_read_plan_cached(9901));

    // End-to-end 1: buffered write + flush + cold verified read.
    let payload_a: Vec<u8> = (0..131_072).map(|i| ((i * 5 + 3) & 0xFF) as u8).collect();
    engine
        .write(9901, 0, &payload_a, DirectMtimeMode::Now, 0, 7)
        .unwrap();
    engine.flush(9901, true).await.unwrap();
    engine.drop_read_caches().await.unwrap();

    let got_a = engine
        .read_batch_verified(
            &[ReadRequest {
                ino: 9901,
                offset: 0,
                size: payload_a.len(),
            }],
            Some(u64::MAX),
        )
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got_a, payload_a);

    // End-to-end 2: upload_chunks_direct + commit_batch + cold verified read.
    let payload_b: Vec<u8> = (0..98_304).map(|i| ((i * 13 + 7) & 0xFF) as u8).collect();
    let up = engine
        .upload_chunks_direct(7, vec![payload_b.clone()])
        .await
        .unwrap();
    assert_eq!(up.packs.len(), 1);
    let commit = DirectCommitBatchRequest {
        mount_id: 7,
        claim_epoch: 0,
        lease_id: up.lease_id,
        packs: up.packs,
        standalone_digests: up.standalone_digests,
        writes: vec![DirectWriteCommit {
            ino: 9902,
            chunk_index: 0,
            chunk_len: payload_b.len() as u32,
            file_size: payload_b.len() as u64,
            exact_size: true,
            digest: up.chunk_digests[0].clone(),
            mtime_mode: DirectMtimeMode::Now,
            mtime_ns: 0,
        }],
    };
    let reply = engine.meta().commit_batch(&commit).await.unwrap();
    assert_eq!(reply.committed, 1);

    engine.drop_read_caches().await.unwrap();
    let got_b = engine
        .read_batch_verified(
            &[ReadRequest {
                ino: 9902,
                offset: 0,
                size: payload_b.len(),
            }],
            Some(1),
        )
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got_b, payload_b);

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn read_plan_cache_bypass_and_concurrent_invalidate_never_poison() {
    use dtfs_core::direct::DirectReadPlanItem;

    let tmp = TempDir::new("read-plan-no-poison");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    // Pre-create inode 9750 on server with size = 0 (simulating pre-commit file).
    meta_state.lock().unwrap().inodes.insert(9750, MockInode::default());
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let mut cfg = make_test_config(&tmp, server_url, bos_dir);
    cfg.read_plan_ttl_ms = 60_000;
    let engine = make_engine(cfg).await;

    // 1a. Explicit `bypass_cache = true` MUST NEVER populate ReadPlanCache.
    let plans = engine
        .meta()
        .get_read_plan_batch_min_gen(
            vec![DirectReadPlanItem {
                ino: 9750,
                offset: 0,
                size: 4096,
            }],
            true,
            None,
        )
        .await
        .unwrap();
    assert_eq!(plans[0].file_size, 0);
    assert!(
        !engine.meta().is_read_plan_cached(9750),
        "bypass_cache = true must never call cache.merge_plan"
    );

    // 1b. Reading an uncovered range of an inode that has ANY local dirty overlay must
    //     pass `bypass_cache = true` so pre-commit `{file_size: 0}` never poisons ReadPlanCache.
    engine
        .write(9750, CHUNK as u64, b"dirty-chunk-1", DirectMtimeMode::Now, 0, 1)
        .unwrap();
    let got = engine
        .read_batch_verified(
            &[ReadRequest {
                ino: 9750,
                offset: 0,
                size: 4096,
            }],
            None,
        )
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got.len(), 4096);
    assert!(
        !engine.meta().is_read_plan_cached(9750),
        "read_batch_verified with local dirty overlay must not poison ReadPlanCache"
    );

    let _ = shutdown_meta.send(true);

    // 2. Gated mock server to test concurrent `invalidate(ino)`, `invalidate(0)`, and
    //    `record_committed_chunks(ino, ...)` DURING an in-flight read-plan RPC.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gate_metrics = Arc::new(Metrics::default());
    let gated_meta = Arc::new(
        MetaClient::new(
            format!("http://{addr}"),
            "gate-token".to_owned(),
            60_000,
            gate_metrics,
        )
        .unwrap(),
    );

    async fn serve_one_gated_read_plan(
        listener: &TcpListener,
        expected_ino: u64,
        arrived: tokio::sync::oneshot::Sender<()>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (_method, _path, _headers, _body) = read_http_request(&mut stream).await.unwrap();
        let _ = arrived.send(());
        let _ = release.await;
        let reply = DirectReadPlanBatchReply {
            plans: vec![DirectReadPlan {
                ino: expected_ino,
                errno: 0,
                file_size: 0,
                generation: 0,
                read_size: 0,
                extents: Vec::new(),
            }],
        };
        let json = serde_json::to_string(&reply).unwrap();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            json.len(),
            json
        );
        let _ = stream.write_all(resp.as_bytes()).await;
    }

    // 2a. Concurrent `invalidate_read_plan(9751)` while RPC is in-flight prevents caching.
    {
        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let meta_clone = Arc::clone(&gated_meta);
        let rpc_task = tokio::spawn(async move {
            meta_clone
                .get_read_plan_batch_min_gen(
                    vec![DirectReadPlanItem {
                        ino: 9751,
                        offset: 0,
                        size: 4096,
                    }],
                    false,
                    None,
                )
                .await
                .unwrap()
        });
        let srv = serve_one_gated_read_plan(&listener, 9751, arrived_tx, release_rx);
        let driver = async {
            arrived_rx.await.unwrap();
            gated_meta.invalidate_read_plan(9751);
            let _ = release_tx.send(());
        };
        tokio::join!(srv, driver);
        let plans = rpc_task.await.unwrap();
        assert_eq!(plans[0].file_size, 0);
        assert!(
            !gated_meta.is_read_plan_cached(9751),
            "concurrent per-inode invalidate during in-flight RPC must block stale merge"
        );
    }

    // 2b. Concurrent global `invalidate_read_plan(0)` (`clear_epoch`) blocks stale merge.
    {
        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let meta_clone = Arc::clone(&gated_meta);
        let rpc_task = tokio::spawn(async move {
            meta_clone
                .get_read_plan_batch_min_gen(
                    vec![DirectReadPlanItem {
                        ino: 9752,
                        offset: 0,
                        size: 4096,
                    }],
                    false,
                    None,
                )
                .await
                .unwrap()
        });
        let srv = serve_one_gated_read_plan(&listener, 9752, arrived_tx, release_rx);
        let driver = async {
            arrived_rx.await.unwrap();
            gated_meta.invalidate_read_plan(0);
            let _ = release_tx.send(());
        };
        tokio::join!(srv, driver);
        let _ = rpc_task.await.unwrap();
        assert!(
            !gated_meta.is_read_plan_cached(9752),
            "concurrent global invalidate(0) during in-flight RPC must block stale merge"
        );
    }

    // 2c. Control: with NO concurrent invalidation, normal RPC populates ReadPlanCache.
    {
        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let meta_clone = Arc::clone(&gated_meta);
        let rpc_task = tokio::spawn(async move {
            meta_clone
                .get_read_plan_batch_min_gen(
                    vec![DirectReadPlanItem {
                        ino: 9753,
                        offset: 0,
                        size: 4096,
                    }],
                    false,
                    None,
                )
                .await
                .unwrap()
        });
        let srv = serve_one_gated_read_plan(&listener, 9753, arrived_tx, release_rx);
        let driver = async {
            arrived_rx.await.unwrap();
            let _ = release_tx.send(());
        };
        tokio::join!(srv, driver);
        let _ = rpc_task.await.unwrap();
        assert!(gated_meta.is_read_plan_cached(9753));
    }

    // 2d. Concurrent `record_committed_chunks` during in-flight stale `{file_size: 0}` RPC
    //     must preserve the committed `{file_size: 4096, generation: 1}` entry intact!
    {
        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let meta_clone = Arc::clone(&gated_meta);
        let rpc_task = tokio::spawn(async move {
            meta_clone
                .get_read_plan_batch_min_gen(
                    vec![DirectReadPlanItem {
                        ino: 9754,
                        offset: 0,
                        size: 4096,
                    }],
                    false,
                    None,
                )
                .await
                .unwrap()
        });
        let committed_digest = sha256_hex(b"committed-data");
        let srv = serve_one_gated_read_plan(&listener, 9754, arrived_tx, release_rx);
        let driver = async {
            arrived_rx.await.unwrap();
            gated_meta.record_committed_chunks(
                9754,
                4096,
                1,
                1,
                vec![(
                    0,
                    4096,
                    DirectObjectLoc::Chunk {
                        digest: committed_digest.clone(),
                    },
                )],
            );
            let _ = release_tx.send(());
        };
        tokio::join!(srv, driver);
        let _ = rpc_task.await.unwrap();
        // Follow-up read hits ReadPlanCache directly (no server accept needed) with committed size 4096!
        let cached = gated_meta
            .get_read_plan_batch(
                vec![DirectReadPlanItem {
                    ino: 9754,
                    offset: 0,
                    size: 4096,
                }],
                false,
            )
            .await
            .unwrap();
        assert_eq!(cached[0].file_size, 4096);
        assert_eq!(cached[0].generation, 1);
    }
}

#[tokio::test]
async fn spilled_file_arc_stays_readable_across_truncate_discard_flush_and_unlinks_on_last_drop() {
    let tmp = TempDir::new("spill-arc-raii");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let mut cfg = make_test_config(&tmp, server_url, bos_dir);
    cfg.ram_write_bytes = 64 * 1024; // Tiny RAM write budget forces Tier-2 NVMe spills.
    let engine = make_engine(cfg).await;

    // Write 3 chunks (128 KiB each) to 3 separate inodes so every inode has at least one spilled chunk.
    for ino in [9761u64, 9762, 9763] {
        for c in 0..3u64 {
            let data = vec![((ino + c) & 0xFF) as u8; 128 * 1024];
            engine
                .write(ino, c * (CHUNK as u64), &data, DirectMtimeMode::Now, 0, 1)
                .unwrap();
        }
    }
    engine.wait_pending_spills().await;
    assert!(engine.metrics().staged_bytes.load(Ordering::Relaxed) > 0);

    let find_spilled = |ino: u64| {
        (0..3u64)
            .find_map(|c| engine.test_clone_spilled_file(ino, c))
            .expect("expected at least one spilled chunk")
    };

    // 1. Cloned `Arc<SpillFile>` survives `truncate(9761, 0)` and unlinks on last `Arc` drop!
    let file_trunc = find_spilled(9761);
    let trunc_path = file_trunc.path.clone();
    let orig_trunc_bytes = std::fs::read(&trunc_path).unwrap();
    assert!(!orig_trunc_bytes.is_empty());
    engine.truncate(9761, 0).await.unwrap();
    assert_eq!(Arc::strong_count(&file_trunc), 1);
    assert!(
        trunc_path.is_file(),
        "spill file must stay alive while reader holds cloned Arc<SpillFile>"
    );
    assert_eq!(std::fs::read(&trunc_path).unwrap(), orig_trunc_bytes);
    drop(file_trunc);
    assert!(
        !trunc_path.exists(),
        "spill file must unlink automatically when last Arc<SpillFile> drops"
    );

    // 2. Cloned `Arc<SpillFile>` survives `discard(9762)` and unlinks on last `Arc` drop!
    let file_disc = find_spilled(9762);
    let disc_path = file_disc.path.clone();
    let orig_disc_bytes = std::fs::read(&disc_path).unwrap();
    engine.discard(9762);
    for _ in 0..200 {
        if Arc::strong_count(&file_disc) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(Arc::strong_count(&file_disc), 1);
    assert!(
        disc_path.is_file(),
        "spill file must stay alive after discard while reader holds cloned Arc<SpillFile>"
    );
    assert_eq!(std::fs::read(&disc_path).unwrap(), orig_disc_bytes);
    drop(file_disc);
    assert!(
        !disc_path.exists(),
        "spill file must unlink automatically when last Arc<SpillFile> drops after discard"
    );

    // 3. Cloned `Arc<SpillFile>` survives `flush(9763, true)` and unlinks on last `Arc` drop!
    let file_flush = find_spilled(9763);
    let flush_path = file_flush.path.clone();
    let orig_flush_bytes = std::fs::read(&flush_path).unwrap();
    engine.flush(9763, true).await.unwrap();
    assert_eq!(Arc::strong_count(&file_flush), 1);
    assert!(
        flush_path.is_file(),
        "spill file must stay alive after flush while reader holds cloned Arc<SpillFile>"
    );
    assert_eq!(std::fs::read(&flush_path).unwrap(), orig_flush_bytes);
    drop(file_flush);
    assert!(
        !flush_path.exists(),
        "spill file must unlink automatically when last Arc<SpillFile> drops after flush"
    );

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn pending_size_barrier_tracks_dirty_enoent_truncate_discard_and_recent_commit() {
    use crate::write_buf::PENDING_FLAG_RECENT_COMMIT;

    let tmp = TempDir::new("pending-size-barrier");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let cfg = make_test_config(&tmp, server_url, bos_dir);
    let engine = make_engine(cfg).await;

    // 1. Unknown inode has pending_size=0, flags=0.
    assert_eq!(engine.pending_size(980), (0, 0));

    // 2. Dirty in RAM reports exact max_size immediately.
    engine
        .write(980, 0, &vec![b'P'; 1776], DirectMtimeMode::Now, 0, 1)
        .unwrap();
    assert_eq!(engine.pending_size(980), (1776, 0));

    // 3. Flush while server returns ENOENT moves chunk to pending_enoent -> pending_size stays 1776!
    meta_state.lock().unwrap().force_enoent_remaining.insert(980, 10);
    engine.flush(0, false).await.unwrap();
    assert_eq!(
        engine.pending_size(980),
        (1776, 0),
        "pending_size must report file_size from pending_enoent"
    );

    // 4. Truncate to 512 trims pending_enoent -> pending_size drops to 512 (never resurrects 1776).
    engine.truncate(980, 512).await.unwrap();
    assert_eq!(engine.pending_size(980), (512, 0));

    // 5. Clear ENOENT and commit -> pending_size becomes 0 AND PENDING_FLAG_RECENT_COMMIT is set!
    meta_state.lock().unwrap().force_enoent_remaining.remove(&980);
    engine.flush(980, true).await.unwrap();
    assert_eq!(engine.pending_size(980), (0, PENDING_FLAG_RECENT_COMMIT));

    // 6. Discard clears pending_size and recent_commit flag cleanly.
    engine
        .write(981, 0, &vec![b'Q'; 2324], DirectMtimeMode::Now, 0, 1)
        .unwrap();
    assert_eq!(engine.pending_size(981), (2324, 0));
    engine.discard(981);
    assert_eq!(engine.pending_size(981), (0, 0));

    // 7. Wire DTF1 round-trip test for CAPS bit 20 + OP_DATA_BARRIER(BARRIER_PENDING_SIZE=5).
    engine
        .write(982, 0, &vec![b'R'; 1776], DirectMtimeMode::Now, 0, 1)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let srv_eng = Arc::clone(&engine);
    let srv_tok = Arc::new("test-secret-token".to_owned());
    let srv = tokio::spawn(async move {
        let _ = crate::dtf1::serve_listener(listener, srv_eng, srv_tok, shutdown_rx).await;
    });

    let mut client = Dtf1TestClient::connect(addr).await;
    let (eno, _) = client
        .call(crate::dtf1::OP_AUTH, 1, 0, 0, 0, 0, b"test-secret-token")
        .await;
    assert_eq!(eno, 0);

    let mut caps_body = [0u8; 16];
    caps_body[0..4].copy_from_slice(&crate::dtf1::SUPPORTED_DATA_CAPS.to_be_bytes());
    let (eno, caps_reply) = client
        .call(crate::dtf1::OP_CAPS, 0, 0, 0, 0, 0, &caps_body)
        .await;
    assert_eq!(eno, 0);
    let granted = u32::from_be_bytes(caps_reply[0..4].try_into().unwrap());
    assert_ne!(granted & crate::dtf1::CAP_DATA_BARRIER_SIZE, 0);

    let (eno, sz_reply) = client
        .call(
            crate::dtf1::OP_DATA_BARRIER,
            982,
            0,
            0,
            0,
            crate::dtf1::BARRIER_PENDING_SIZE,
            &[],
        )
        .await;
    assert_eq!(eno, 0);
    assert_eq!(sz_reply.len(), 16);
    assert_eq!(u64::from_be_bytes(sz_reply[0..8].try_into().unwrap()), 1776);
    assert_eq!(u64::from_be_bytes(sz_reply[8..16].try_into().unwrap()), 0);

    let (eno, _) = client
        .call(
            crate::dtf1::OP_DATA_BARRIER,
            982,
            0,
            0,
            0,
            crate::dtf1::BARRIER_FLUSH,
            &[],
        )
        .await;
    assert_eq!(eno, 0);
    let (eno, sz_reply2) = client
        .call(
            crate::dtf1::OP_DATA_BARRIER,
            982,
            0,
            0,
            0,
            crate::dtf1::BARRIER_PENDING_SIZE,
            &[],
        )
        .await;
    assert_eq!(eno, 0);
    assert_eq!(sz_reply2.len(), 16);
    assert_eq!(u64::from_be_bytes(sz_reply2[0..8].try_into().unwrap()), 0);
    assert_eq!(
        u64::from_be_bytes(sz_reply2[8..16].try_into().unwrap()),
        PENDING_FLAG_RECENT_COMMIT
    );

    let _ = shutdown_tx.send(true);
    let _ = srv.await;
    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn inflight_enoent_merges_beneath_newer_partial_dirty_chunk_without_zero_hole() {
    let tmp = TempDir::new("inflight-enoent-partial-merge");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let cfg = make_test_config(&tmp, server_url, bos_dir);
    let engine = make_engine(cfg).await;

    meta_state.lock().unwrap().force_enoent_remaining.insert(990, 20);
    let part1 = vec![0xA5u8; 65_536];
    let part2 = vec![0x5Au8; 65_536];

    engine
        .write(990, 0, &part1, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    let eng_flush = Arc::clone(&engine);
    let flush_task = tokio::spawn(async move { eng_flush.flush(0, false).await.unwrap() });

    tokio::time::sleep(Duration::from_millis(40)).await;
    engine
        .write(990, 65_536, &part2, DirectMtimeMode::Now, 0, 1)
        .unwrap();

    flush_task.await.unwrap();

    meta_state.lock().unwrap().force_enoent_remaining.remove(&990);
    engine.flush(990, true).await.unwrap();
    engine.drop_read_caches().await.unwrap();

    let got = engine
        .read_batch(&[ReadRequest {
            ino: 990,
            offset: 0,
            size: 131_072,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got.len(), 131_072);
    assert_eq!(&got[..65_536], &part1[..], "first 64 KiB must NOT be zeroed!");
    assert_eq!(&got[65_536..], &part2[..], "second 64 KiB must match part2!");
    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn mixed_new_and_dedup_commit_never_poisons_read_plan_cache_with_truncated_file_size() {
    let tmp = TempDir::new("mixed-dedup-readplan-size");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let mut cfg = make_test_config(&tmp, server_url, bos_dir);
    cfg.read_plan_ttl_ms = 60_000;
    let engine = make_engine(cfg).await;

    let chunk_dedup = vec![0x78u8; CHUNK];
    engine
        .write(991, 0, &chunk_dedup, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(991, true).await.unwrap();

    let chunk_unique = vec![0x42u8; CHUNK];
    engine
        .write(992, 0, &chunk_unique, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine
        .write(992, CHUNK as u64, &chunk_dedup, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(992, true).await.unwrap();

    let got_c1 = engine
        .read_batch(&[ReadRequest {
            ino: 992,
            offset: CHUNK as u64,
            size: CHUNK,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got_c1.len(), CHUNK, "chunk 1 must not be truncated by ReadPlanCache");
    assert_eq!(got_c1, chunk_dedup);

    let got_c0 = engine
        .read_batch(&[ReadRequest {
            ino: 992,
            offset: 0,
            size: CHUNK,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got_c0, chunk_unique);

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn truncate_tail_chunk_replaces_exact_length_without_rmw_or_stale_size() {
    let tmp = TempDir::new("truncate-tail-chunk");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let cfg = make_test_config(&tmp, server_url, bos_dir);
    let engine = make_engine(cfg).await;

    let orig: Vec<u8> = (0..(131_072usize)).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
    engine
        .write(995, 0, &orig, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(995, true).await.unwrap();

    // Trim to 17_331 bytes via truncate_tail_chunk (exact_size=true, base_truncated_at=Some(0)).
    engine
        .truncate_tail_chunk(995, 17_331, &orig[..17_331], 1)
        .await
        .unwrap();
    engine.drop_read_caches().await.unwrap();

    let got = engine
        .read_batch(&[ReadRequest {
            ino: 995,
            offset: 0,
            size: 65_536,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got.len(), 17_331);
    assert_eq!(&got[..], &orig[..17_331]);
    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn pending_enoent_background_retry_applies_exponential_backoff() {
    let tmp = TempDir::new("pending-enoent-backoff");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    // Force ENOENT across initial flush retries and background retries.
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .insert(996, 100);
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let cfg = make_test_config(&tmp, server_url, bos_dir);
    let engine = make_engine(cfg).await;

    engine
        .write(996, 0, &vec![b'E'; 8192], DirectMtimeMode::Now, 0, 1)
        .unwrap();
    // Initial flush exhausts immediate BG_ENOENT_RETRIES and queues into pending_enoent.
    engine.flush(0, false).await.unwrap();
    assert_eq!(
        engine
            .metrics()
            .pending_enoent_chunks
            .load(Ordering::Relaxed),
        1
    );
    let retries_before = engine
        .metrics()
        .enoent_commit_retries_total
        .load(Ordering::Relaxed);

    // Rapid background flush wake-ups (20 in a tight loop) immediately after enqueue MUST NOT
    // storm dtfs-server (initial 100ms backoff is already armed on enqueue -> 0 retries!).
    for _ in 0..20 {
        engine.flush(0, false).await.unwrap();
    }
    let retries_after_immediate = engine
        .metrics()
        .enoent_commit_retries_total
        .load(Ordering::Relaxed);
    assert_eq!(
        retries_after_immediate - retries_before,
        0,
        "initial enqueue must arm backoff so tight-loop background flushes do not storm server"
    );

    // After the 100ms backoff elapses, another 20 tight-loop background flushes issue EXACTLY 1
    // retry (and arm the next 200ms backoff before releasing the lock).
    tokio::time::sleep(Duration::from_millis(120)).await;
    for _ in 0..20 {
        engine.flush(0, false).await.unwrap();
    }
    let retries_after = engine
        .metrics()
        .enoent_commit_retries_total
        .load(Ordering::Relaxed);
    assert_eq!(
        retries_after - retries_before,
        1,
        "background flush loop must respect per-entry ENOENT exponential backoff"
    );

    // Explicit barrier flush on inode 996 bypasses backoff immediately once J_CREATE lands.
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .remove(&996);
    engine.flush(996, true).await.unwrap();
    assert_eq!(
        engine
            .metrics()
            .pending_enoent_chunks
            .load(Ordering::Relaxed),
        0
    );
    assert!(meta_state.lock().unwrap().inodes.contains_key(&996));
    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn dtf1_graceful_shutdown_closes_idle_connections_and_drains_cleanly() {
    let tmp = TempDir::new("dtf1-graceful-shutdown");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_eng = Arc::clone(&engine);
    let srv_tok = Arc::new("test-secret-token".to_owned());
    let srv = tokio::spawn(async move {
        dtf1::serve_listener(listener, srv_eng, srv_tok, shutdown_rx)
            .await
            .unwrap();
    });

    // Keep an idle authenticated persistent DTF1 connection open (like dtfs.ko).
    let mut client = Dtf1TestClient::connect(addr).await;
    let (eno, _) = client
        .call(OP_AUTH, 1, 0, 0, 0, 0, b"test-secret-token")
        .await;
    assert_eq!(eno, 0);
    let (eno, _) = client.call(OP_WRITE, 997, 0, 0, 0, 0, b"shutdown-ok").await;
    assert_eq!(eno, 0);
    assert_eq!(
        engine.metrics().active_connections.load(Ordering::Relaxed),
        1
    );

    // Signal shutdown WITHOUT closing client first: serve_listener must wake idle
    // connection handlers, drop active_connections to 0, and return well under 1s.
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), srv)
        .await
        .expect("serve_listener must exit promptly on shutdown despite idle persistent clients")
        .unwrap();
    assert_eq!(
        engine.metrics().active_connections.load(Ordering::Relaxed),
        0
    );

    // Final flush drains the buffered write cleanly.
    engine.flush(0, true).await.unwrap();
    assert!(meta_state.lock().unwrap().inodes.contains_key(&997));
    drop(client);
    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn meta_client_sends_mount_and_coherence_epoch_headers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: Arc<Mutex<Vec<(String, Option<String>, Option<String>)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let cap_srv = Arc::clone(&captured);
    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let first = req.lines().next().unwrap_or("");
            let path = first.split_whitespace().nth(1).unwrap_or("").to_owned();
            let mut hdr_mount = None;
            let mut hdr_epoch = None;
            for line in req.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("x-dtfs-mount") {
                        hdr_mount = Some(v.trim().to_owned());
                    } else if k.eq_ignore_ascii_case("x-dtfs-coherence-epoch") {
                        hdr_epoch = Some(v.trim().to_owned());
                    }
                }
            }
            cap_srv
                .lock()
                .unwrap()
                .push((path.clone(), hdr_mount, hdr_epoch));
            let body = if path == dtfs_core::direct::DIRECT_READ_PLAN_BATCH_PATH {
                serde_json::to_string(&dtfs_core::direct::DirectReadPlanBatchReply {
                    plans: vec![dtfs_core::direct::DirectReadPlan {
                        ino: 10,
                        errno: 0,
                        file_size: 0,
                        generation: 1,
                        read_size: 0,
                        extents: Vec::new(),
                    }],
                })
                .unwrap()
            } else {
                serde_json::to_string(&dtfs_core::direct::DirectCommitBatchReply {
                    packs_registered: 0,
                    durable_marked: 0,
                    committed: 0,
                    failed: 0,
                    results: Vec::new(),
                })
                .unwrap()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let metrics = Arc::new(Metrics::default());
    let mc = MetaClient::new(format!("http://{addr}"), "tok".to_owned(), 0, metrics).unwrap();
    mc.set_mount_id(4242);
    mc.set_coherence_epoch(99);
    assert_eq!(mc.mount_id(), 4242);
    assert_eq!(mc.coherence_epoch(), 99);

    let _ = mc
        .get_read_plan_batch(
            vec![dtfs_core::direct::DirectReadPlanItem {
                ino: 10,
                offset: 0,
                size: 4096,
            }],
            true,
        )
        .await
        .unwrap();

    let _ = mc
        .commit_batch(&dtfs_core::direct::DirectCommitBatchRequest {
            mount_id: 4242,
            claim_epoch: 0,
            lease_id: None,
            packs: Vec::new(),
            standalone_digests: Vec::new(),
            writes: Vec::new(),
        })
        .await
        .unwrap();

    srv.await.unwrap();
    let recs = captured.lock().unwrap();
    assert_eq!(recs.len(), 2);
    // read-plan-batch carries X-DTFS-Mount, NOT X-DTFS-Coherence-Epoch
    assert_eq!(
        recs[0],
        (
            dtfs_core::direct::DIRECT_READ_PLAN_BATCH_PATH.to_owned(),
            Some("4242".to_owned()),
            None,
        )
    );
    // commit-batch carries BOTH X-DTFS-Mount and X-DTFS-Coherence-Epoch
    assert_eq!(
        recs[1],
        (
            dtfs_core::direct::DIRECT_COMMIT_BATCH_PATH.to_owned(),
            Some("4242".to_owned()),
            Some("99".to_owned()),
        )
    );
}

#[test]
fn c_p0_1_materialize_extents_respects_extent_size_and_overlapping_bounds() {
    use crate::write_buf::materialize_extents;

    let base_blob = Arc::new(vec![0xAAu8; 16 * 1024]);
    let base_digest = sha256_hex(&base_blob);
    let pg0 = Arc::new(vec![0xCCu8; 4096]);
    let pg0_digest = sha256_hex(&pg0);
    let pg1 = Arc::new(vec![0xDDu8; 4096]);
    let pg1_digest = sha256_hex(&pg1);

    let mut objs = HashMap::new();
    objs.insert(base_digest.clone(), Arc::clone(&base_blob));
    objs.insert(pg0_digest.clone(), Arc::clone(&pg0));
    objs.insert(pg1_digest.clone(), Arc::clone(&pg1));

    // 1. Base blob is 16 KiB of 0xAA, but `extent_size = 6000` (truncated then extended).
    // Bytes `[6000..16384)` MUST remain zero (no data resurrection!).
    let ext = DirectReadExtent {
        chunk_index: 0,
        inside_offset: 0,
        len: 16 * 1024,
        extent_size: 6000,
        base: Some(DirectObjectLoc::Chunk {
            digest: base_digest.clone(),
        }),
        overlay: None,
        overlay_pages: Vec::new(),
    };
    let mut out = vec![0xFFu8; 16 * 1024];
    materialize_extents(&[ext], 0, &objs, &mut out).unwrap();
    assert!(out[..6000].iter().all(|&b| b == 0xAA));
    assert!(out[6000..].iter().all(|&b| b == 0x00));

    // 2. Read starting past `extent_size` MUST return all zeros even though base blob covers it.
    let ext_past = DirectReadExtent {
        chunk_index: 0,
        inside_offset: 8192,
        len: 4096,
        extent_size: 6000,
        base: Some(DirectObjectLoc::Chunk {
            digest: base_digest.clone(),
        }),
        overlay: None,
        overlay_pages: Vec::new(),
    };
    let mut out_past = vec![0xEEu8; 4096];
    materialize_extents(&[ext_past], 8192, &objs, &mut out_past).unwrap();
    assert!(out_past.iter().all(|&b| b == 0x00));

    // 3. `overlay_pages` MUST also be clamped to `extent_size = 5000`.
    let ext_pg = DirectReadExtent {
        chunk_index: 0,
        inside_offset: 0,
        len: 8192,
        extent_size: 5000,
        base: Some(DirectObjectLoc::Chunk {
            digest: base_digest.clone(),
        }),
        overlay: None,
        overlay_pages: vec![
            DirectPageOverlay {
                page_in_chunk: 0,
                loc: DirectObjectLoc::Chunk {
                    digest: pg0_digest,
                },
            },
            DirectPageOverlay {
                page_in_chunk: 1,
                loc: DirectObjectLoc::Chunk {
                    digest: pg1_digest,
                },
            },
        ],
    };
    let mut out_pg = vec![0x99u8; 8192];
    materialize_extents(&[ext_pg], 0, &objs, &mut out_pg).unwrap();
    assert!(out_pg[..4096].iter().all(|&b| b == 0xCC));
    assert!(out_pg[4096..5000].iter().all(|&b| b == 0xDD));
    assert!(out_pg[5000..8192].iter().all(|&b| b == 0x00));

    // 4. Overlapping extents: a later shorter extent must zero stale bytes beyond its `extent_size`.
    let e1 = DirectReadExtent {
        chunk_index: 0,
        inside_offset: 0,
        len: 8192,
        extent_size: 8192,
        base: Some(DirectObjectLoc::Chunk {
            digest: base_digest.clone(),
        }),
        overlay: None,
        overlay_pages: Vec::new(),
    };
    let e2 = DirectReadExtent {
        chunk_index: 0,
        inside_offset: 2048,
        len: 6144,
        extent_size: 4096,
        base: Some(DirectObjectLoc::Chunk {
            digest: base_digest.clone(),
        }),
        overlay: None,
        overlay_pages: Vec::new(),
    };
    let mut out_ov = vec![0u8; 8192];
    materialize_extents(&[e1, e2], 0, &objs, &mut out_ov).unwrap();
    assert!(out_ov[..4096].iter().all(|&b| b == 0xAA));
    assert!(out_ov[4096..8192].iter().all(|&b| b == 0x00));

    // 5. Overflowing `chunk_index` returns `EFBIG` cleanly without panicking.
    let ext_overflow = DirectReadExtent {
        chunk_index: u64::MAX,
        inside_offset: 0,
        len: 4096,
        extent_size: 4096,
        base: None,
        overlay: None,
        overlay_pages: Vec::new(),
    };
    let mut out_err = vec![0u8; 4096];
    let err = materialize_extents(&[ext_overflow], 0, &objs, &mut out_err).unwrap_err();
    assert_eq!(err.code, libc::EFBIG);
}

#[tokio::test]
async fn c_p0_1_compute_file_sha256_respects_extent_size_and_standalone_chunk_len() {
    let tmp = TempDir::new("c-p0-1-sha256");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    // Case A: Truncate-down (valid_len=4096) + extend-up (size=16384) where physical BOS chunk is 16 KiB of 0x77.
    let initial = vec![0x77u8; 16 * 1024];
    engine
        .write(10101, 0, &initial, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(10101, true).await.unwrap();
    {
        let mut st = meta_state.lock().unwrap();
        let inode = st.inodes.get_mut(&10101).unwrap();
        inode.chunk_valid_lens.insert(0, 4096);
        inode.size = 16 * 1024;
        inode.generation += 1;
    }
    engine.drop_read_caches().await.unwrap();
    engine.invalidate(10101);

    let mut expected_a = vec![0x77u8; 4096];
    expected_a.resize(16 * 1024, 0u8);
    let read_a = engine
        .read_batch(&[ReadRequest {
            ino: 10101,
            offset: 0,
            size: 16 * 1024,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(read_a, expected_a, "read_batch must not resurrect truncated bytes");
    let hash_a = engine
        .compute_file_sha256(10101, 16 * 1024)
        .await
        .unwrap();
    assert_eq!(
        hash_a,
        Some(sha256_hex(&expected_a)),
        "compute_file_sha256 must respect ext.extent_size and not hash stale trailing bytes"
    );

    // Case B: Standalone `DirectObjectLoc::Chunk` whose physical BOS blob is 8192 bytes while file_size is 4096.
    // Cold cache MUST NOT blindly trust `digest` (which is SHA-256 of 8192 bytes).
    let oversized_blob = vec![0x33u8; 8192];
    let oversized_digest = sha256_hex(&oversized_blob);
    engine
        .bos()
        .put_packs_batch(vec![PutObject {
            key: format!("chunks/{oversized_digest}"),
            sha256: oversized_digest.clone(),
            data: Bytes::from(oversized_blob),
        }])
        .await
        .unwrap();
    {
        let mut st = meta_state.lock().unwrap();
        st.durable.insert(oversized_digest.clone());
        let mut ino = MockInode {
            size: 4096,
            generation: 1,
            ..Default::default()
        };
        ino.chunks.insert(0, (oversized_digest.clone(), 8192));
        st.inodes.insert(10102, ino);
    }
    engine.drop_read_caches().await.unwrap();
    let hash_b = engine.compute_file_sha256(10102, 4096).await.unwrap();
    assert_eq!(
        hash_b,
        Some(sha256_hex(&vec![0x33u8; 4096])),
        "cold standalone DirectObjectLoc::Chunk must verify length before returning chunk digest"
    );
    assert_ne!(hash_b, Some(oversized_digest));

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn c_p0_2_meta_client_error_extraction_idle_timeout_and_retry_503_429_stale_conn() {
    use crate::meta_client::{parse_error_response, META_POOL_IDLE_TIMEOUT};

    // 1. pool_idle_timeout must be strictly below dtfs-server's 15s idle close (<= 10s).
    assert!(
        META_POOL_IDLE_TIMEOUT <= Duration::from_secs(10),
        "META_POOL_IDLE_TIMEOUT={META_POOL_IDLE_TIMEOUT:?} must be <= 10s"
    );

    // 2. Structured error extraction: nested `val["error"]["code"]` & `val["error"]["errno"]` first.
    let e_estale = parse_error_response(
        500,
        br#"{"ok":false,"error":{"code":116,"message":"stale digest"}}"#,
    );
    assert_eq!(e_estale.code, libc::ESTALE);

    let e_enoent = parse_error_response(
        404,
        br#"{"ok":false,"error":{"errno":2,"message":"missing inode"}}"#,
    );
    assert_eq!(e_enoent.code, libc::ENOENT);

    let e_efbig = parse_error_response(
        413,
        br#"{"error":{"code":27,"message":"too big"}}"#,
    );
    assert_eq!(e_efbig.code, libc::EFBIG);

    let e_ebusy = parse_error_response(
        409,
        br#"{"error":{"code":16,"message":"busy"}}"#,
    );
    assert_eq!(e_ebusy.code, libc::EBUSY);

    let e_flat = parse_error_response(
        501,
        br#"{"error":"metadata-only","errno":95}"#,
    );
    assert_eq!(e_flat.code, libc::EOPNOTSUPP);

    assert_eq!(parse_error_response(413, b"").code, libc::EFBIG);
    assert_eq!(parse_error_response(404, b"plain text").code, libc::ENOENT);
    assert_eq!(parse_error_response(503, b"overload").code, libc::EBUSY);

    // 3. Live mock TCP server:
    //    - get_layout: 503 -> 429 -> 200 OK (retries bounded on 503/429).
    //    - commit_batch #1: 200 OK then server immediately drops keep-alive TCP socket!
    //    - commit_batch #2: hits stale keep-alive EOF -> retries cleanly on fresh TCP socket -> 200 OK!
    //    - commit_batch #3: HTTP 500 with nested `{"error":{"code":116}}` -> returns Error(ESTALE)!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let layout_calls = Arc::new(AtomicU64::new(0));
    let commit_calls = Arc::new(AtomicU64::new(0));
    let (tx, mut rx) = watch::channel(false);
    {
        let layout_calls = Arc::clone(&layout_calls);
        let commit_calls = Arc::clone(&commit_calls);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => { if *rx.borrow() { break; } }
                    Ok((mut sock, _)) = listener.accept() => {
                        let lc = Arc::clone(&layout_calls);
                        let cc = Arc::clone(&commit_calls);
                        tokio::spawn(async move {
                            loop {
                                let Some((_method, path, _hdrs, _body)) = read_http_request(&mut sock).await else {
                                    break;
                                };
                                if path == DIRECT_LAYOUT_PATH {
                                    let n = lc.fetch_add(1, Ordering::SeqCst) + 1;
                                    let (status, body) = match n {
                                        1 => ("503 Service Unavailable", r#"{"error":"busy"}"#.to_owned()),
                                        2 => ("429 Too Many Requests", r#"{"error":"rate limit"}"#.to_owned()),
                                        _ => (
                                            "200 OK",
                                            serde_json::to_string(&DirectStorageLayout {
                                                layout_epoch: 1,
                                                chunk_bytes: CHUNK,
                                                max_pack_bytes: DIRECT_MAX_PACK_BYTES,
                                                gc_grace_seconds: 900,
                                                metadata_only: true,
                                                targets: Vec::new(),
                                                local_backend: None,
                                            })
                                            .unwrap(),
                                        ),
                                    };
                                    let resp = format!(
                                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                                        body.len()
                                    );
                                    if sock.write_all(resp.as_bytes()).await.is_err() {
                                        break;
                                    }
                                } else if path == DIRECT_COMMIT_BATCH_PATH {
                                    let n = cc.fetch_add(1, Ordering::SeqCst) + 1;
                                    if n == 1 {
                                        let body = serde_json::to_string(&DirectCommitBatchReply {
                                            packs_registered: 0,
                                            durable_marked: 0,
                                            committed: 0,
                                            failed: 0,
                                            results: Vec::new(),
                                        })
                                        .unwrap();
                                        // Advertise keep-alive, flush response, then abruptly drop the socket
                                        // to simulate dtfs-server closing an idle keep-alive connection.
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                                            body.len()
                                        );
                                        let _ = sock.write_all(resp.as_bytes()).await;
                                        let _ = sock.flush().await;
                                        break;
                                    } else if n == 2 {
                                        let body = serde_json::to_string(&DirectCommitBatchReply {
                                            packs_registered: 0,
                                            durable_marked: 0,
                                            committed: 0,
                                            failed: 0,
                                            results: Vec::new(),
                                        })
                                        .unwrap();
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                                            body.len()
                                        );
                                        let _ = sock.write_all(resp.as_bytes()).await;
                                    } else {
                                        let body = serde_json::json!({
                                            "ok": false,
                                            "error": {"code": libc::ESTALE, "message": "pack missing"}
                                        })
                                        .to_string();
                                        let resp = format!(
                                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                                            body.len()
                                        );
                                        let _ = sock.write_all(resp.as_bytes()).await;
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });
    }

    let mc = MetaClient::new(
        format!("http://{addr}"),
        "tok".to_owned(),
        1,
        Arc::new(Metrics::default()),
    )
    .unwrap();
    let layout = mc.get_layout().await.unwrap();
    assert_eq!(layout.layout_epoch, 1);
    assert_eq!(layout_calls.load(Ordering::SeqCst), 3);

    let empty_commit = DirectCommitBatchRequest {
        mount_id: 1,
        claim_epoch: 0,
        lease_id: None,
        packs: Vec::new(),
        standalone_digests: Vec::new(),
        writes: Vec::new(),
    };
    mc.commit_batch(&empty_commit).await.unwrap();
    // Yield briefly so server's FIN lands before next pooled reuse.
    tokio::time::sleep(Duration::from_millis(20)).await;
    mc.commit_batch(&empty_commit).await.unwrap();
    assert_eq!(commit_calls.load(Ordering::SeqCst), 2);

    let err = mc.commit_batch(&empty_commit).await.unwrap_err();
    assert_eq!(
        err.code,
        libc::ESTALE,
        "nested error.code=ESTALE on HTTP 500 must be classified as ESTALE"
    );
    let _ = tx.send(true);
}

#[tokio::test]
async fn c_p0_3_barrier_flush_propagates_uncommitted_enoent_and_hard_errors() {
    let tmp = TempDir::new("c-p0-3-barrier-enoent");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    // Case A: Inode 10301 already parked in `pending_enoent`; barrier flush MUST fail closed with ENOENT.
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .insert(10301, 100);
    let payload_a = vec![0x41u8; 8192];
    engine
        .write(10301, 0, &payload_a, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(0, false).await.unwrap();
    assert_eq!(
        engine.metrics().pending_enoent_chunks.load(Ordering::Relaxed),
        1
    );

    let err_a = engine.flush(10301, true).await.unwrap_err();
    assert_eq!(
        err_a.code,
        libc::ENOENT,
        "barrier flush must NEVER swallow uncommitted pending_enoent"
    );
    // Read-your-writes still intact while pending.
    let ryw_a = engine
        .read_batch(&[ReadRequest {
            ino: 10301,
            offset: 0,
            size: payload_a.len(),
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(ryw_a, payload_a);

    // Clear ENOENT -> barrier flush now commits cleanly.
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .remove(&10301);
    engine.flush(10301, true).await.unwrap();
    assert_eq!(
        engine.metrics().pending_enoent_chunks.load(Ordering::Relaxed),
        0
    );

    // Case B: Inode 10302 still in `st.dirty`; direct barrier flush exhausting ENOENT retries MUST return ENOENT.
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .insert(10302, 100);
    let payload_b = vec![0x42u8; 8192];
    engine
        .write(10302, 0, &payload_b, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    let err_b = engine.flush(10302, true).await.unwrap_err();
    assert_eq!(
        err_b.code,
        libc::ENOENT,
        "barrier flush exhausting ENOENT retries on dirty batch must return Err(ENOENT)"
    );
    let ryw_b = engine
        .read_batch(&[ReadRequest {
            ino: 10302,
            offset: 0,
            size: payload_b.len(),
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(ryw_b, payload_b);

    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .remove(&10302);
    engine.flush(10302, true).await.unwrap();
    engine.drop_read_caches().await.unwrap();
    let cold_b = engine
        .read_batch(&[ReadRequest {
            ino: 10302,
            offset: 0,
            size: payload_b.len(),
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(cold_b, payload_b);

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn c_p0_3_restore_failed_batch_preserves_truncated_to_exact_size_and_spills() {
    let tmp = TempDir::new("c-p0-3-restore");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let mut cfg = make_test_config(&tmp, server_url, bos_dir);
    // Small RAM budget so restore path also exercises spilled chunks cleanly.
    cfg.ram_write_bytes = 64 * 1024;
    let engine = make_engine(cfg).await;

    // 1. Write 256 KiB and commit so server inode size is 256 KiB.
    let initial: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
    engine
        .write_async(10310, 0, &initial, DirectMtimeMode::Now, 0, 1)
        .await
        .unwrap();
    engine.flush(10310, true).await.unwrap();
    assert_eq!(meta_state.lock().unwrap().inodes[&10310].size, 256 * 1024);

    // 2. Inject failure on the next `commit-batch` call, then call `truncate_tail_chunk`
    //    (which sets `truncated_to = Some(4096)` & `exact_size = true` and synchronously flushes).
    //    Commit fails with EIO -> `restore_failed_batch` MUST preserve `truncated_to` & `exact_size`!
    let next_call = meta_state.lock().unwrap().commit_calls + 1;
    meta_state
        .lock()
        .unwrap()
        .fail_commit_on_calls
        .insert(next_call);
    let tail_data: Vec<u8> = (0..4096).map(|i| ((i * 11 + 5) & 0xFF) as u8).collect();
    let err = engine
        .truncate_tail_chunk(10310, 4096, &tail_data, 1)
        .await
        .unwrap_err();
    assert_eq!(err.code, libc::EIO);

    // 4. Overlay a newer partial write `[0..16]` on top of restored state, then retry flush.
    let patch = [0x9Au8; 16];
    engine
        .write_async(10310, 0, &patch, DirectMtimeMode::Now, 0, 1)
        .await
        .unwrap();
    engine.flush(10310, true).await.unwrap();

    // Server MUST have shrunk to exact 4096 bytes (`exact_size` & `truncated_to` preserved!).
    assert_eq!(
        meta_state.lock().unwrap().inodes[&10310].size,
        4096,
        "restore_failed_batch must preserve exact_size and truncated_to"
    );
    let mut expected = tail_data;
    expected[..16].copy_from_slice(&patch);
    engine.drop_read_caches().await.unwrap();
    let cold = engine
        .read_batch(&[ReadRequest {
            ino: 10310,
            offset: 0,
            size: 8192,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(cold, expected);

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn c_p0_3_truncate_merges_boundary_pending_beneath_partial_dirty_chunk() {
    let tmp = TempDir::new("c-p0-3-boundary-pending");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    // 1. Park chunk 0 (8 KiB of 0xAA) in `pending_enoent`.
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .insert(10320, 100);
    engine
        .write(10320, 0, &vec![0xAAu8; 8192], DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(0, false).await.unwrap();
    assert_eq!(
        engine.metrics().pending_enoent_chunks.load(Ordering::Relaxed),
        1
    );

    // 2. Simulate a coexisting newer partial dirty span `[1024..2048] = 0xBB` on chunk 0
    //    (e.g. after a failed batch restore), then truncate to 4096 bytes.
    engine.test_insert_partial_dirty_over_pending(10320, 0, 1024, &vec![0xBBu8; 1024]);
    engine.truncate(10320, 4096).await.unwrap();

    // 3. Clear ENOENT and barrier flush -> must merge `boundary_pending` `[0..1024]` + `[2048..4096]`
    //    beneath newer dirty `[1024..2048]` without dropping `boundary_pending`!
    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .remove(&10320);
    engine.flush(10320, true).await.unwrap();
    engine.drop_read_caches().await.unwrap();

    let mut expected = vec![0xAAu8; 4096];
    expected[1024..2048].fill(0xBB);
    let cold = engine
        .read_batch(&[ReadRequest {
            ino: 10320,
            offset: 0,
            size: 8192,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(
        cold, expected,
        "truncate() must merge boundary_pending beneath partial dirty spans instead of dropping it"
    );

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn c_p0_4_over_512_packs_alignment_lease_pinning_and_error_cleanup() {
    use dtfs_core::direct::{DIRECT_MAX_COMMIT_PACKS, DIRECT_MAX_COMMIT_WRITES};

    let tmp = TempDir::new("c-p0-4-over-512");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let mut cfg = make_test_config(&tmp, server_url, bos_dir);
    // 4 KiB pack target => each unique 4 KiB write produces 1 distinct pack, exercising >512 packs!
    cfg.pack_target_bytes = 4096;
    cfg.flush_dirty_bytes = 64 * 1024 * 1024;
    let engine = make_engine(cfg).await;

    // 1. Write 520 unique 4 KiB inodes -> 520 packs > DIRECT_MAX_COMMIT_PACKS (512).
    let n_files: u64 = (DIRECT_MAX_COMMIT_PACKS as u64) + 8;
    for i in 0..n_files {
        let mut buf = vec![(i & 0xFF) as u8; 4096];
        buf[0..8].copy_from_slice(&i.to_le_bytes());
        engine
            .write(20_000 + i, 0, &buf, DirectMtimeMode::Now, 0, 1)
            .unwrap();
    }
    engine.flush(0, true).await.unwrap();

    {
        let st = meta_state.lock().unwrap();
        assert_eq!(
            st.leases.len(),
            0,
            "all upload leases must be released after multi-batch commit succeeds"
        );
        assert!(
            st.commit_details.len() >= 2,
            "520 packs + 520 writes must split across multiple commit-batch calls: {:?}",
            st.commit_details
        );
        // Leading pack-only batch MUST register 512 packs BEFORE writes and MUST NOT release lease prematurely!
        assert_eq!(st.commit_details[0].packs_len, DIRECT_MAX_COMMIT_PACKS);
        assert_eq!(st.commit_details[0].writes_len, 0);
        assert_eq!(st.commit_details[0].claim_epoch, 0);
        assert!(
            st.commit_details[0].leases_active_before >= 1,
            "upload lease must be active during leading pack registration batch"
        );
        assert!(
            !st.commit_details[0].lease_id_present,
            "leading pack-only batch must NOT release upload lease prematurely"
        );
        // Every batch with writes must have active lease pinning before commit and zero ESTALE!
        let total_packs: usize = st.commit_details.iter().map(|d| d.packs_len).sum();
        let total_writes: usize = st.commit_details.iter().map(|d| d.writes_len).sum();
        assert_eq!(total_packs, n_files as usize);
        assert_eq!(total_writes, n_files as usize);
        assert!(
            st.commit_details
                .iter()
                .all(|d| d.packs_len <= DIRECT_MAX_COMMIT_PACKS && d.writes_len <= DIRECT_MAX_COMMIT_WRITES),
            "every commit-batch request must stay within protocol pack/write caps"
        );
        assert_eq!(
            engine.metrics().stale_digest_reuploads_total.load(Ordering::Relaxed),
            0,
            "packs registered before referencing writes must produce 0 ESTALE errors"
        );
    }

    // 2. Error path: fail on the second commit-batch of a >512-pack flush -> ZERO leaked upload leases!
    let base_calls = meta_state.lock().unwrap().commit_calls;
    meta_state
        .lock()
        .unwrap()
        .fail_commit_on_calls
        .insert(base_calls + 2);
    for i in 0..n_files {
        let mut buf = vec![((i + 17) & 0xFF) as u8; 4096];
        buf[0..8].copy_from_slice(&(i + 100_000).to_le_bytes());
        engine
            .write(30_000 + i, 0, &buf, DirectMtimeMode::Now, 0, 1)
            .unwrap();
    }
    let err = engine.flush(0, true).await.unwrap_err();
    assert_eq!(err.code, libc::EIO);
    assert_eq!(
        meta_state.lock().unwrap().leases.len(),
        0,
        "upload leases must NEVER leak when a multi-batch commit fails midway"
    );

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn c_p0_4_multi_mount_grouping_never_mixes_mount_ids() {
    let tmp = TempDir::new("c-p0-4-multi-mount");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    // Write 3 inodes from mount 101 and 3 inodes from mount 202 into the SAME flush wave.
    for ino in [40101u64, 40102, 40103] {
        engine
            .write(ino, 0, format!("mount101-{ino}").as_bytes(), DirectMtimeMode::Now, 0, 101)
            .unwrap();
    }
    for ino in [40201u64, 40202, 40203] {
        engine
            .write(ino, 0, format!("mount202-{ino}").as_bytes(), DirectMtimeMode::Now, 0, 202)
            .unwrap();
    }
    engine.flush(0, true).await.unwrap();

    let st = meta_state.lock().unwrap();
    let write_batches: Vec<&MockCommitDetail> = st
        .commit_details
        .iter()
        .filter(|d| d.writes_len > 0)
        .collect();
    assert_eq!(
        write_batches.len(),
        2,
        "two mounts must produce two separate commit-batch RPCs: {write_batches:?}"
    );
    for b in &write_batches {
        if b.mount_id == 101 {
            assert!(
                b.write_inos.iter().all(|&i| (40101..=40103).contains(&i)),
                "mount 101 commit batch mixed inodes: {:?}",
                b.write_inos
            );
        } else if b.mount_id == 202 {
            assert!(
                b.write_inos.iter().all(|&i| (40201..=40203).contains(&i)),
                "mount 202 commit batch mixed inodes: {:?}",
                b.write_inos
            );
        } else {
            panic!("unexpected mount_id {}", b.mount_id);
        }
    }
    assert_eq!(st.leases.len(), 0);

    drop(st);
    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn c_p0_4_single_large_file_flushes_in_bounded_waves_with_spill_backpressure() {
    let tmp = TempDir::new("c-p0-4-large-waves");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let mut cfg = make_test_config(&tmp, server_url, bos_dir);
    // Low RAM write limit (2 MiB) forces Tier-2 NVMe spill + spill backpressure on a 40 MiB single file.
    cfg.ram_write_bytes = 2 * 1024 * 1024;
    cfg.flush_dirty_bytes = 64 * 1024 * 1024;
    cfg.pack_target_bytes = 8 * 1024 * 1024;
    let engine = make_engine(cfg).await;

    // Stream 72 chunks (72 MiB > 64 MiB MAX_FLUSH_BATCH_BYTES) into a SINGLE inode via `write_async`.
    let total_chunks = 72u64;
    for c in 0..total_chunks {
        let mut chunk = vec![((c * 13 + 7) & 0xFF) as u8; CHUNK];
        chunk[0..8].copy_from_slice(&c.to_le_bytes());
        chunk[CHUNK - 8..].copy_from_slice(&c.to_le_bytes());
        engine
            .write_async(50_001, c * (CHUNK as u64), &chunk, DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
    }
    engine.flush(50_001, true).await.unwrap();

    assert_eq!(engine.dirty_bytes(), 0);
    assert!(!engine.has_dirty_inode(50_001));
    assert_eq!(
        meta_state.lock().unwrap().inodes[&50_001].size,
        total_chunks * (CHUNK as u64)
    );
    // Single 72 MiB file MUST have been split into >= 2 bounded waves (each <= 64 chunks / 64 MiB).
    let max_chunks_per_wave = (crate::write_buf::MAX_FLUSH_BATCH_BYTES / (CHUNK as u64)) as usize;
    let st = meta_state.lock().unwrap();
    assert!(
        st.commit_details.len() >= 2,
        "72 MiB single inode must split across >= 2 bounded waves: {:?}",
        st.commit_details
    );
    assert!(
        st.commit_details
            .iter()
            .all(|d| d.writes_len <= max_chunks_per_wave),
        "each wave must stay <= {max_chunks_per_wave} MiB ({max_chunks_per_wave} chunks): {:?}",
        st.commit_details
    );
    assert_eq!(st.leases.len(), 0);
    drop(st);

    // Cold readback of first, middle, and last chunks verifies byte-for-byte integrity across waves.
    engine.drop_read_caches().await.unwrap();
    for c in [0u64, 31, 63, 64, 71] {
        let got = engine
            .read_batch(&[ReadRequest {
                ino: 50_001,
                offset: c * (CHUNK as u64),
                size: 16,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(&got[0..8], &c.to_le_bytes());
        assert_eq!(got[8], ((c * 13 + 7) & 0xFF) as u8);
    }

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn c_p1_1_enoent_backoff_cap_read_respects_backoff_and_inflight_dedup() {
    use crate::write_buf::pending_enoent_backoff;

    // 1. Backoff curve must reach 2000ms cap cleanly (100, 200, 400, 800, 1600, 2000, 2000...).
    assert_eq!(pending_enoent_backoff(1), Duration::from_millis(100));
    assert_eq!(pending_enoent_backoff(2), Duration::from_millis(200));
    assert_eq!(pending_enoent_backoff(3), Duration::from_millis(400));
    assert_eq!(pending_enoent_backoff(4), Duration::from_millis(800));
    assert_eq!(pending_enoent_backoff(5), Duration::from_millis(1600));
    assert_eq!(pending_enoent_backoff(6), Duration::from_millis(2000));
    assert_eq!(pending_enoent_backoff(10), Duration::from_millis(2000));

    let tmp = TempDir::new("c-p1-1-dedup");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    meta_state
        .lock()
        .unwrap()
        .force_enoent_remaining
        .insert(60_001, 100);
    let payload = vec![0x61u8; 4096];
    engine
        .write(60_001, 0, &payload, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    // Single background commit attempt -> parks in `pending_enoent` with initial 100ms backoff (NO inline sleep!).
    engine.flush(0, false).await.unwrap();
    assert_eq!(
        meta_state.lock().unwrap().commit_calls,
        1,
        "background flush must not do blocking BG_ENOENT_RETRIES inline sleep loop"
    );

    // 2. 50 tight-loop `read_batch` calls while backoff is active -> ZERO server retry RPCs!
    let retries_before = engine
        .metrics()
        .enoent_commit_retries_total
        .load(Ordering::Relaxed);
    for _ in 0..50 {
        let got = engine
            .read_batch(&[ReadRequest {
                ino: 60_001,
                offset: 0,
                size: payload.len(),
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);
    }
    assert_eq!(
        engine
            .metrics()
            .enoent_commit_retries_total
            .load(Ordering::Relaxed),
        retries_before,
        "non-barrier read_batch must respect exponential backoff and not storm dtfs-server"
    );
    assert_eq!(meta_state.lock().unwrap().commit_calls, 1);

    // 3. After backoff elapses (120ms > 100ms), launch 8 concurrent `read_batch` callers ->
    //    arming `next_retry` BEFORE unlock ensures AT MOST 1 retry RPC across all 8 callers!
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut handles = Vec::new();
    for _ in 0..8 {
        let eng = Arc::clone(&engine);
        handles.push(tokio::spawn(async move {
            eng.read_batch(&[ReadRequest {
                ino: 60_001,
                offset: 0,
                size: 4096,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap()
        }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap(), payload);
    }
    assert_eq!(
        meta_state.lock().unwrap().commit_calls,
        2,
        "pre-unlock backoff arming must deduplicate 8 concurrent callers into 1 retry"
    );

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn c_p1_1_barrier_enoent_retry_self_heals_estale() {
    let tmp = TempDir::new("c-p1-1-estale");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    // 1. Force 1 ENOENT on background flush AND sweep durable/pack_index when ENOENT clears,
    //    so the barrier ENOENT retry receives ESTALE and must self-heal via BOS re-upload!
    {
        let mut st = meta_state.lock().unwrap();
        st.force_enoent_remaining.insert(60_101, 1);
        st.sweep_durable_after_enoent.insert(60_101);
    }
    let payload = vec![0x7Eu8; 12_288];
    engine
        .write(60_101, 0, &payload, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(0, false).await.unwrap();
    assert_eq!(
        engine.metrics().pending_enoent_chunks.load(Ordering::Relaxed),
        1
    );

    // 2. Barrier flush retries pending_enoent -> server returns ESTALE -> self-heals via BOS re-upload!
    engine.flush(60_101, true).await.unwrap();
    assert_eq!(
        engine.metrics().pending_enoent_chunks.load(Ordering::Relaxed),
        0
    );
    assert!(
        engine
            .metrics()
            .stale_digest_reuploads_total
            .load(Ordering::Relaxed)
            >= 1,
        "barrier pending_enoent retry must self-heal ESTALE via BOS re-upload"
    );

    // Cold read confirms re-uploaded bytes exist in BOS and match byte-for-byte.
    engine.drop_read_caches().await.unwrap();
    let cold = engine
        .read_batch(&[ReadRequest {
            ino: 60_101,
            offset: 0,
            size: payload.len(),
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(cold, payload);

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn c_p1_2_bos_pack_cache_never_poisons_and_s3_get_drains_error_bodies() {
    let tmp = TempDir::new("c-p1-2-bos");
    let bos_dir = tmp.0.join("bos");
    std::fs::create_dir_all(bos_dir.join("group-packs")).unwrap();
    let metrics = Arc::new(Metrics::default());
    let local_pool = Arc::new(BosPool::new_local(bos_dir.clone(), 4, Arc::clone(&metrics)).unwrap());

    // 1. Corrupt pack in local BOS: `fetch_objects_with_hint` MUST return EIO and NEVER poison `pack_cache`.
    let m1 = vec![0x21u8; 4096];
    let m2 = vec![0x22u8; 4096];
    let d1 = sha256_hex(&m1);
    let d2 = sha256_hex(&m2);
    let mut valid_pack = Vec::new();
    valid_pack.extend_from_slice(&m1);
    valid_pack.extend_from_slice(&m2);
    let pack_sha = sha256_hex(&valid_pack);
    let pack_path = bos_dir.join("group-packs").join(&pack_sha);

    // Write truncated/corrupt bytes under `pack_sha`.
    std::fs::write(&pack_path, vec![0x00u8; 4096]).unwrap();
    let locs = vec![
        DirectObjectLoc::Packed {
            digest: d1.clone(),
            pack: pack_sha.clone(),
            pack_offset: 0,
            pack_len: 4096,
        },
        DirectObjectLoc::Packed {
            digest: d2.clone(),
            pack: pack_sha.clone(),
            pack_offset: 4096,
            pack_len: 4096,
        },
    ];
    let err = local_pool
        .fetch_objects_with_hint(&locs, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, libc::EIO);
    assert!(
        !local_pool.is_pack_cached(&pack_sha),
        "corrupt/partial pack fetch must NEVER be inserted into pack_cache"
    );

    // Repair pack on disk -> immediate retry MUST succeed without needing `clear_pack_cache()`!
    std::fs::write(&pack_path, &valid_pack).unwrap();
    let fetched = local_pool.fetch_objects_with_hint(&locs, false).await.unwrap();
    assert_eq!(fetched[&d1].as_slice(), m1.as_slice());
    assert_eq!(fetched[&d2].as_slice(), m2.as_slice());
    assert!(local_pool.is_pack_cached(&pack_sha));
    local_pool.clear_pack_cache();
    assert!(!local_pool.is_pack_cached(&pack_sha));

    // 2. Live mock S3 server returning 503 (with XML error body) -> 429 (with XML body) -> 200 OK:
    //    `s3_get_object` MUST drain error response bodies so reqwest reuses ONE single TCP keep-alive socket!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = listener.local_addr().unwrap();
    let accepted_conns = Arc::new(AtomicU64::new(0));
    let get_calls = Arc::new(AtomicU64::new(0));
    let (s3_tx, mut s3_rx) = watch::channel(false);
    let good_obj = vec![0x5Au8; 4096];
    let good_digest = sha256_hex(&good_obj);
    {
        let accepted = Arc::clone(&accepted_conns);
        let calls = Arc::clone(&get_calls);
        let obj_bytes = good_obj.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = s3_rx.changed() => { if *s3_rx.borrow() { break; } }
                    Ok((mut stream, _)) = listener.accept() => {
                        accepted.fetch_add(1, Ordering::SeqCst);
                        let calls = Arc::clone(&calls);
                        let obj_bytes = obj_bytes.clone();
                        tokio::spawn(async move {
                            loop {
                                let Some((_method, _path, _headers, _body)) = read_http_request(&mut stream).await else {
                                    break;
                                };
                                let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                                let (status, resp_body) = match n {
                                    1 => (
                                        "503 Service Unavailable",
                                        b"<Error><Code>SlowDown</Code><Message>busy</Message></Error>".to_vec(),
                                    ),
                                    2 => (
                                        "429 Too Many Requests",
                                        b"<Error><Code>TooManyRequests</Code></Error>".to_vec(),
                                    ),
                                    _ => ("200 OK", obj_bytes.clone()),
                                };
                                let head = format!(
                                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                    resp_body.len()
                                );
                                if stream.write_all(head.as_bytes()).await.is_err() {
                                    break;
                                }
                                if stream.write_all(&resp_body).await.is_err() {
                                    break;
                                }
                            }
                        });
                    }
                }
            }
        });
    }

    let s3_pool = Arc::new(
        BosPool::new_s3_with_timeout(
            vec![DirectBucketTarget {
                role: "metadata-data".to_owned(),
                bucket: "b0".to_owned(),
                prefix: "dtfs/test".to_owned(),
                endpoint: format!("http://{s3_addr}"),
                region: "bj".to_owned(),
            }],
            "ak".to_owned(),
            "sk".to_owned(),
            2,
            2,
            DIRECT_MAX_PACK_BYTES,
            30,
            Arc::new(Metrics::default()),
        )
        .unwrap(),
    );
    let got = s3_pool
        .fetch_objects(vec![DirectObjectLoc::Chunk {
            digest: good_digest.clone(),
        }])
        .await
        .unwrap();
    assert_eq!(got[&good_digest].as_slice(), good_obj.as_slice());
    assert_eq!(get_calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        accepted_conns.load(Ordering::SeqCst),
        1,
        "draining small error response bodies must preserve HTTP keep-alive connection reuse"
    );

    let _ = s3_tx.send(true);
}

#[tokio::test]
async fn c_p1_2_discard_and_truncate_epochs_reclaimed_and_read_batch_isolates_local_covered() {
    let tmp = TempDir::new("c-p1-2-epochs-read-iso");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    // 1. Discard & truncate on clean and dirty inodes MUST NOT leak `discard_epochs` / `truncate_epochs`.
    for ino in 70_000..70_050 {
        engine
            .write(ino, 0, b"ephemeral-file", DirectMtimeMode::Now, 0, 1)
            .unwrap();
        engine.truncate(ino, 4).await.unwrap();
        engine.discard(ino);
    }
    for ino in 70_100..70_120 {
        engine.discard(ino);
        engine.truncate(ino, 0).await.unwrap();
    }
    assert_eq!(
        engine.test_epoch_map_lens(),
        (0, 0),
        "discard_epochs and truncate_epochs must be reclaimed once dirty_ino_refs reaches 0"
    );

    // 2. `read_batch_inner` isolation: item 0 is locally covered in write_buf, item 1 needs server
    //    `read-plan-batch` which returns HTTP 500. Item 0 MUST succeed with exact local bytes!
    let local_bytes = b"locally-covered-bytes-never-poisoned".to_vec();
    engine
        .write(70_500, 0, &local_bytes, DirectMtimeMode::Now, 0, 1)
        .unwrap();
    meta_state.lock().unwrap().fail_read_plan_http_500 = true;

    let res = engine
        .read_batch(&[
            ReadRequest {
                ino: 70_500,
                offset: 0,
                size: local_bytes.len(),
            },
            ReadRequest {
                ino: 70_501,
                offset: 0,
                size: 4096,
            },
        ])
        .await;
    assert_eq!(res.len(), 2);
    assert_eq!(
        res[0].as_ref().expect("locally covered item 0 must succeed despite server error on item 1"),
        &local_bytes
    );
    assert_eq!(
        res[1].as_ref().unwrap_err().code,
        libc::EIO,
        "server-dependent item 1 must report the read-plan EIO error"
    );

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn bos_pool_retries_408_and_400_request_timeout_and_logs_errors() {
    use crate::bos_pool::is_retryable_bos_http_error;
    assert!(is_retryable_bos_http_error(408, ""));
    assert!(is_retryable_bos_http_error(429, ""));
    assert!(is_retryable_bos_http_error(500, ""));
    assert!(is_retryable_bos_http_error(503, ""));
    assert!(is_retryable_bos_http_error(
        400,
        "<Error><Code>RequestTimeout</Code></Error>"
    ));
    assert!(is_retryable_bos_http_error(
        400,
        "<Error><Code>SlowDown</Code></Error>"
    ));
    assert!(is_retryable_bos_http_error(
        409,
        "<Error><Code>OperationAborted</Code></Error>"
    ));
    assert!(!is_retryable_bos_http_error(
        400,
        "<Error><Code>InvalidArgument</Code></Error>"
    ));
    assert!(!is_retryable_bos_http_error(403, "AccessDenied"));
    assert!(!is_retryable_bos_http_error(404, "NoSuchKey"));

    // Live mock HTTP BOS server: return 408 on PUT #1, 400 RequestTimeout on PUT #2,
    // and 200 OK on PUT #3 -> BosPool must retry twice and succeed with 0 bos_errors!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicU64::new(0));
    let attempts_srv = Arc::clone(&attempts);
    let srv = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for step in 0..3u64 {
            let Some((_m, _p, _h, _b)) = read_http_request(&mut stream).await else {
                break;
            };
            attempts_srv.fetch_add(1, Ordering::SeqCst);
            let (status, body) = match step {
                0 => (
                    "408 Request Timeout",
                    "<Error><Code>RequestTimeout</Code></Error>",
                ),
                1 => (
                    "400 Bad Request",
                    "<Error><Code>RequestTimeout</Code><Message>idle close</Message></Error>",
                ),
                _ => ("200 OK", ""),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let metrics = Arc::new(Metrics::default());
    let pool = Arc::new(
        BosPool::new_s3(
            vec![DirectBucketTarget {
                role: "metadata-data".to_owned(),
                bucket: "test-bucket".to_owned(),
                prefix: "dtfs/test".to_owned(),
                endpoint: format!("http://{addr}"),
                region: "bj".to_owned(),
            }],
            "AKTEST".to_owned(),
            "SKTEST".to_owned(),
            4,
            4,
            DIRECT_MAX_PACK_BYTES,
            Arc::clone(&metrics),
        )
        .unwrap(),
    );
    let payload = b"retry-408-and-400-request-timeout-payload".to_vec();
    let sha = sha256_hex(&payload);
    pool.put_packs_batch(vec![PutObject {
        key: format!("group-packs/{sha}"),
        sha256: sha,
        data: Bytes::from(payload),
    }])
    .await
    .expect("PUT must succeed after retrying HTTP 408 and HTTP 400 RequestTimeout");
    srv.await.unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    assert_eq!(metrics.bos_retries_total.load(Ordering::Relaxed), 2);
    assert_eq!(metrics.bos_errors_total.load(Ordering::Relaxed), 0);
    assert_eq!(metrics.bos_put_requests_total.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn single_inode_barrier_does_not_starve_background_flush_and_spills_shard() {
    let tmp = TempDir::new("bg-no-starve");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    // Slow down barrier inode 80_001 so it stays in `st.inflight` while background flush runs.
    meta_state
        .lock()
        .unwrap()
        .commit_delay_by_ino_ms
        .insert(80_001, 250);
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let mut cfg = make_test_config(&tmp, server_url, bos_dir);
    cfg.ram_write_bytes = 32 * 1024; // Force Tier-2 NVMe spills across 00..ff shards.
    let engine = make_engine(cfg).await;

    // Write barrier inode 80_001 + 32 other dirty inodes (forcing sharded spills).
    engine
        .write(80_001, 0, &vec![0x11u8; 4096], DirectMtimeMode::Now, 0, 1)
        .unwrap();
    for i in 0..32u64 {
        engine
            .write(
                80_100 + i,
                0,
                &vec![(i as u8).wrapping_add(1); 4096],
                DirectMtimeMode::Now,
                0,
                1,
            )
            .unwrap();
    }
    engine.wait_pending_spills().await;
    // Verify spilled files landed under 2-hex shard subdirectories (`stage/00..ff`).
    let mut found_sharded_spill = false;
    for i in 0..32u64 {
        if let Some(f) = engine.test_clone_spilled_file(80_100 + i, 0) {
            let parent_name = f
                .path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("");
            assert_eq!(
                parent_name.len(),
                2,
                "spill file must live inside 2-hex shard subdir, got {:?}",
                f.path
            );
            found_sharded_spill = true;
            break;
        }
    }
    assert!(found_sharded_spill, "expected at least one sharded NVMe spill");

    // Start slow single-inode BARRIER_FLUSH(80_001) in background task.
    let eng_barrier = Arc::clone(&engine);
    let barrier_task = tokio::spawn(async move { eng_barrier.flush(80_001, true).await });
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Background wave MUST NOT be starved by 80_001's barrier — it must flush 80_100..80_131
    // immediately while 80_001 is still in flight!
    let t0 = std::time::Instant::now();
    let did_flush = engine.flush_bg_wave().await.unwrap();
    assert!(
        did_flush,
        "background wave must execute while unrelated barrier is in flight"
    );
    assert!(
        t0.elapsed() < Duration::from_millis(200),
        "background wave must not wait for unrelated slow single-inode barrier"
    );
    {
        let st = meta_state.lock().unwrap();
        for i in 0..32u64 {
            assert!(
                st.inodes.contains_key(&(80_100 + i)),
                "inode {} must be committed by concurrent background wave",
                80_100 + i
            );
        }
    }

    barrier_task.await.unwrap().unwrap();
    assert!(meta_state.lock().unwrap().inodes.contains_key(&80_001));

    // O(1) clean barrier skip on already-clean inode 80_001 triggers 0 extra commit RPCs.
    let commits_before = meta_state.lock().unwrap().commit_calls;
    engine.flush(80_001, true).await.unwrap();
    assert_eq!(meta_state.lock().unwrap().commit_calls, commits_before);

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn server_unlinked_flag_drops_late_writes_without_enoent_retry_storm() {
    let tmp = TempDir::new("unlinked-no-retry");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    {
        let mut st = meta_state.lock().unwrap();
        st.unlinked_inos.insert(91_001);
        // 91_002 starts with transient J_CREATE ENOENT (1x), then becomes unlinked on retry.
        st.force_enoent_remaining.insert(91_002, 1);
    }
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let engine = make_engine(make_test_config(&tmp, server_url, bos_dir)).await;

    // 1. Primary commit sees `unlinked=true`: barrier succeeds immediately with 0 ENOENT retries
    //    and 0 `pending_enoent_chunks`!
    engine
        .write(91_001, 0, &vec![0x5Au8; 8192], DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(91_001, true).await.unwrap();
    assert!(!engine.has_dirty_inode(91_001));
    assert_eq!(
        engine
            .metrics()
            .enoent_commit_retries_total
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        engine
            .metrics()
            .enoent_commit_drops_total
            .load(Ordering::Relaxed),
        0
    );
    assert!(
        engine
            .metrics()
            .discarded_dirty_bytes_total
            .load(Ordering::Relaxed)
            >= 8192
    );

    // 2. Background flush enqueues 91_002 into `pending_enoent` on transient ENOENT, then
    //    server reaps it (`unlinked=true`) before retry -> barrier retry drops it cleanly!
    engine
        .write(91_002, 0, &vec![0x6Bu8; 4096], DirectMtimeMode::Now, 0, 1)
        .unwrap();
    engine.flush(0, false).await.unwrap();
    assert!(engine.has_dirty_inode(91_002));
    meta_state.lock().unwrap().unlinked_inos.insert(91_002);
    engine.flush(91_002, true).await.unwrap();
    assert!(!engine.has_dirty_inode(91_002));
    assert_eq!(
        engine
            .metrics()
            .pending_enoent_chunks
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        engine
            .metrics()
            .enoent_commit_drops_total
            .load(Ordering::Relaxed),
        0
    );

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn bos_pool_retries_412_uploading_conflict_on_put() {
    use crate::bos_pool::{is_retryable_bos_http_error, is_retryable_bos_put_error};

    assert!(is_retryable_bos_put_error(
        412,
        "<Error><Code>PreconditionFailed</Code><Message>Uploading conflict, it must be someone uploading the same file.</Message></Error>"
    ));
    assert!(is_retryable_bos_put_error(412, ""));
    assert!(!is_retryable_bos_http_error(412, ""));
    assert!(!is_retryable_bos_put_error(403, "AccessDenied"));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicU64::new(0));
    let attempts_srv = Arc::clone(&attempts);
    let srv = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for step in 0..3u64 {
            let Some((_m, _p, _h, _b)) = read_http_request(&mut stream).await else {
                break;
            };
            attempts_srv.fetch_add(1, Ordering::SeqCst);
            let (status, body) = match step {
                0 | 1 => (
                    "412 Precondition Failed",
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>PreconditionFailed</Code><Message>Uploading conflict, it must be someone uploading the same file.</Message></Error>",
                ),
                _ => ("200 OK", ""),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let metrics = Arc::new(Metrics::default());
    let pool = Arc::new(
        BosPool::new_s3(
            vec![DirectBucketTarget {
                role: "metadata-data".to_owned(),
                bucket: "dtfs-shard-0".to_owned(),
                prefix: "dtfs/test".to_owned(),
                endpoint: format!("http://{addr}"),
                region: "bj".to_owned(),
            }],
            "AKTEST".to_owned(),
            "SKTEST".to_owned(),
            4,
            4,
            DIRECT_MAX_PACK_BYTES,
            Arc::clone(&metrics),
        )
        .unwrap(),
    );
    let payload = b"retry-412-baidu-bos-uploading-conflict".to_vec();
    let sha = sha256_hex(&payload);
    pool.put_packs_batch(vec![PutObject {
        key: format!("group-packs/{sha}"),
        sha256: sha,
        data: Bytes::from(payload),
    }])
    .await
    .expect("PUT must succeed after retrying Baidu BOS HTTP 412 Uploading conflict");
    srv.await.unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    assert_eq!(metrics.bos_retries_total.load(Ordering::Relaxed), 2);
    assert_eq!(metrics.bos_errors_total.load(Ordering::Relaxed), 0);
    assert_eq!(metrics.bos_put_requests_total.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn bos_pool_coalesces_concurrent_identical_puts_single_flight() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let put_hits = Arc::new(AtomicU64::new(0));
    let put_hits_srv = Arc::clone(&put_hits);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                Ok((mut stream, _)) = listener.accept() => {
                    let hits = Arc::clone(&put_hits_srv);
                    tokio::spawn(async move {
                        loop {
                            let Some((_m, _p, _h, _b)) = read_http_request(&mut stream).await else {
                                break;
                            };
                            hits.fetch_add(1, Ordering::SeqCst);
                            // Hold the first PUT open long enough for all 7 peer callers
                            // to attach to the single-flight watch channel.
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                            if stream.write_all(resp.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });

    // Deliberately set `max_concurrency = 1` to prove waiters hold 0 semaphore
    // permits and never deadlock with the single-flight leader!
    let metrics = Arc::new(Metrics::default());
    let pool = Arc::new(
        BosPool::new_s3(
            vec![DirectBucketTarget {
                role: "metadata-data".to_owned(),
                bucket: "dtfs-shard-0".to_owned(),
                prefix: "dtfs/test".to_owned(),
                endpoint: format!("http://{addr}"),
                region: "bj".to_owned(),
            }],
            "AKTEST".to_owned(),
            "SKTEST".to_owned(),
            1,
            2,
            DIRECT_MAX_PACK_BYTES,
            Arc::clone(&metrics),
        )
        .unwrap(),
    );
    let payload = b"single-flight-dedup-identical-group-pack".to_vec();
    let sha = sha256_hex(&payload);
    let key = format!("group-packs/{sha}");

    let mut set = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let p = Arc::clone(&pool);
        let obj = PutObject {
            key: key.clone(),
            sha256: sha.clone(),
            data: Bytes::from(payload.clone()),
        };
        set.spawn(async move { p.put_packs_batch(vec![obj]).await });
    }
    while let Some(res) = set.join_next().await {
        res.unwrap().expect("every coalesced PUT caller must succeed");
    }
    let _ = shutdown_tx.send(true);
    srv.await.unwrap();

    assert_eq!(
        put_hits.load(Ordering::SeqCst),
        1,
        "8 concurrent identical PUTs must coalesce into exactly 1 BOS HTTP PUT"
    );
    assert_eq!(metrics.bos_put_requests_total.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.bos_errors_total.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn bos_pool_rate_limits_and_lazy_pack_cache_budget() {
    let dir = TempDir::new("ratelimit");
    let backend_dir = dir.0.join("bos");
    let cache_dir = dir.0.join("cache");
    std::fs::create_dir_all(&backend_dir).unwrap();
    let metrics = Arc::new(Metrics::default());

    // 1. Lazy memory cache: huge 4 GiB ram_read_bytes must allocate 0 bytes upfront,
    //    while small 8 MiB ram_read_bytes must cap PackBlobCache to 4 MiB (not 128 MiB).
    let mut big_cfg = Config::for_embedded(
        "http://127.0.0.1:7940",
        "tok",
        cache_dir.to_string_lossy(),
    );
    big_cfg.local_backend = Some(backend_dir.to_string_lossy().into_owned());
    big_cfg.ram_read_bytes = 4 * 1024 * 1024 * 1024;
    big_cfg.ram_write_bytes = 512 * 1024 * 1024;
    let layout = DirectStorageLayout {
        layout_epoch: 1,
        chunk_bytes: CHUNK,
        max_pack_bytes: DIRECT_MAX_PACK_BYTES,
        gc_grace_seconds: 900,
        metadata_only: true,
        local_backend: None,
        targets: vec![],
    };
    let big_pool = BosPool::from_config_and_layout(&big_cfg, &layout, Arc::clone(&metrics)).unwrap();
    assert_eq!(big_pool.pack_cache_used_bytes(), 0);
    assert_eq!(big_pool.pack_cache_max_bytes(), 128 * 1024 * 1024);
    let cache = CacheManager::open(&cache_dir, big_cfg.ram_read_bytes, 64 * 1024 * 1024, Arc::clone(&metrics)).unwrap();
    assert_eq!(metrics.ram_cache_bytes.load(Ordering::Relaxed), 0);
    drop(cache);

    let mut small_cfg = big_cfg.clone();
    small_cfg.ram_read_bytes = 8 * 1024 * 1024;
    let small_pool = BosPool::from_config_and_layout(&small_cfg, &layout, Arc::clone(&metrics)).unwrap();
    assert_eq!(small_pool.pack_cache_max_bytes(), 4 * 1024 * 1024);

    // 2. Paused direction (0 bps) returns EAGAIN immediately.
    let mut paused_cfg = big_cfg.clone();
    paused_cfg.write_bps = Some(0);
    let paused_pool = Arc::new(
        BosPool::from_config_and_layout(&paused_cfg, &layout, Arc::clone(&metrics)).unwrap(),
    );
    let payload = vec![0x5Au8; 64 * 1024];
    let sha = sha256_hex(&payload);
    let err = paused_pool
        .put_packs_batch(vec![PutObject {
            key: format!("chunks/{sha}"),
            sha256: sha.clone(),
            data: Bytes::from(payload.clone()),
        }])
        .await
        .unwrap_err();
    assert_eq!(err.code, libc::EAGAIN);

    // 3. Finite read_bps and write_bps pace transfers smoothly (2 Mbps = 250 KiB/s -> 128 KiB takes ~0.5s).
    let mut paced_cfg = big_cfg.clone();
    paced_cfg.write_bps = Some(2_000_000); // 2 Mbps => 250_000 B/s
    paced_cfg.read_bps = Some(2_000_000);
    let paced_metrics = Arc::new(Metrics::default());
    let paced_pool = Arc::new(
        BosPool::from_config_and_layout(&paced_cfg, &layout, Arc::clone(&paced_metrics)).unwrap(),
    );
    let data = vec![0xA5u8; 128 * 1024];
    let digest = sha256_hex(&data);
    let t0 = std::time::Instant::now();
    paced_pool
        .put_packs_batch(vec![PutObject {
            key: format!("chunks/{digest}"),
            sha256: digest.clone(),
            data: Bytes::from(data),
        }])
        .await
        .unwrap();
    let put_elapsed = t0.elapsed();
    assert!(
        put_elapsed >= Duration::from_millis(450),
        "write_bps=2Mbps must pace 128KiB PUT >= 450ms, got {:?}",
        put_elapsed
    );
    assert!(paced_metrics.bos_write_throttle_ms_total.load(Ordering::Relaxed) >= 400);

    let t1 = std::time::Instant::now();
    let fetched = paced_pool
        .fetch_objects(vec![DirectObjectLoc::Chunk {
            digest: digest.clone(),
        }])
        .await
        .unwrap();
    let get_elapsed = t1.elapsed();
    assert!(fetched.contains_key(&digest));
    assert!(
        get_elapsed >= Duration::from_millis(450),
        "read_bps=2Mbps must pace 128KiB GET >= 450ms, got {:?}",
        get_elapsed
    );
    assert!(paced_metrics.bos_read_throttle_ms_total.load(Ordering::Relaxed) >= 400);
}

#[test]
fn o1_pack_buf_pool_reuses_via_bytes_from_owner_and_enforces_cap_and_trim() {
    use crate::buf_pool::PackBufPool;

    // Pool cap = 2 MiB, min_pool_cap = 256 KiB, max_buf_cap = 8 MiB.
    let pool = PackBufPool::with_limits(2 * 1024 * 1024, 256 * 1024, 8 * 1024 * 1024);

    // 1. Checkout 1 MiB buffer, fill, convert zero-copy into `Bytes`, verify ptr reuse on drop.
    let mut b1 = pool.checkout(1024 * 1024);
    b1.extend_from_slice(&vec![0x5Au8; 1024 * 1024]);
    let bytes1: Bytes = b1.into_bytes();
    let ptr1 = bytes1.as_ptr() as usize;
    assert_eq!(pool.cached_count(), 0, "buffer still owned by live Bytes");

    // Clone keeps the owner alive; dropping one clone must NOT recycle yet.
    let bytes1_clone = bytes1.clone();
    drop(bytes1);
    assert_eq!(pool.cached_count(), 0);
    drop(bytes1_clone);
    assert_eq!(pool.cached_count(), 1, "last Bytes drop must recycle buffer");
    assert!(pool.cached_bytes() >= 1024 * 1024);

    // 2. Second checkout must reuse the exact same backing allocation (0 mmap/faults).
    let mut b2 = pool.checkout(1024 * 1024);
    b2.extend_from_slice(&vec![0xA5u8; 1024 * 1024]);
    let bytes2 = b2.into_bytes();
    assert_eq!(
        bytes2.as_ptr() as usize,
        ptr1,
        "PackBufPool must reuse pre-faulted buffer pointer"
    );
    assert_eq!(pool.cached_count(), 0);
    drop(bytes2);
    assert_eq!(pool.cached_count(), 1);

    // 3. Enforce max_cached_bytes (2 MiB): dropping 3 × 1 MiB buffers caches at most 2.
    let a = pool.checkout(1024 * 1024);
    let b = pool.checkout(1024 * 1024);
    let c = pool.checkout(1024 * 1024);
    drop(a);
    drop(b);
    drop(c);
    assert!(
        pool.cached_bytes() <= 2 * 1024 * 1024,
        "cached_bytes {} must stay <= 2 MiB",
        pool.cached_bytes()
    );
    assert_eq!(pool.cached_count(), 2);

    // 4. Trim releases all idle buffers back to allocator.
    let freed = pool.trim();
    assert!(freed >= 2 * 1024 * 1024);
    assert_eq!(pool.cached_count(), 0);
    assert_eq!(pool.cached_bytes(), 0);
}

#[tokio::test]
async fn o6_fresh_inode_skips_rmw_while_subsequent_overwrite_preserves_rmw_posix() {
    let tmp = TempDir::new("o6-fresh-zero-rmw");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let cfg = make_test_config(&tmp, server_url, bos_dir);
    let engine = make_engine(cfg).await;

    // 1. Write 200 brand-new 4 KiB files via `write_async_with_fresh(..., true)` (simulating
    //    `DTFS_WRITE_FLAG_FRESH_INODE` from dtfs.ko) and 100 via `mark_fresh_inode` (FUSE v2).
    let rpc_before = meta_state.lock().unwrap().read_plan_calls;
    for i in 0u64..200 {
        let ino = 70_000 + i;
        let payload = vec![(i & 0xFF) as u8; 4096];
        engine
            .write_async_with_fresh(ino, 0, &payload, DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();
    }
    for i in 0u64..100 {
        let ino = 71_000 + i;
        engine.mark_fresh_inode(ino);
        let payload = vec![((i + 17) & 0xFF) as u8; 4096];
        engine
            .write_async(ino, 0, &payload, DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
    }
    engine.flush(0, true).await.unwrap();

    // ZERO GetReadPlanBatch RPCs for all 300 brand-new partial-chunk 4 KiB files!
    let rpc_after_fresh = meta_state.lock().unwrap().read_plan_calls;
    assert_eq!(
        rpc_after_fresh, rpc_before,
        "fresh 4 KiB files must skip RMW GetReadPlanBatch completely"
    );

    // 2. Now overwrite ONLY bytes [100..200) of already-committed ino 70_000 (even if a buggy
    //    caller erroneously sets fresh_inode=true, recent_commits / ReadPlanCache guard MUST
    //    reject freshness and preserve bytes [0..100) and [200..4096) via RMW!).
    let patch = vec![0xEEu8; 100];
    engine
        .write_async_with_fresh(70_000, 100, &patch, DirectMtimeMode::Now, 0, 1, true)
        .await
        .unwrap();
    engine.flush(70_000, true).await.unwrap();

    // Cold readback must verify full POSIX RMW preservation of unmodified bytes!
    engine.drop_read_caches().await.unwrap();
    let got = engine
        .read_batch(&[ReadRequest {
            ino: 70_000,
            offset: 0,
            size: 4096,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got.len(), 4096);
    assert!(got[..100].iter().all(|&b| b == 0u8), "prefix must survive RMW");
    assert!(got[100..200].iter().all(|&b| b == 0xEEu8), "overwrite applied");
    assert!(got[200..].iter().all(|&b| b == 0u8), "suffix must survive RMW");

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn o5_streaming_and_bulk_waves_skip_nvme_cas_while_small_files_warm_cas() {
    let tmp = TempDir::new("o5-cas-write-admission");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let mut cfg = make_test_config(&tmp, server_url, bos_dir);
    cfg.ram_write_bytes = 64 * 1024 * 1024;
    cfg.flush_dirty_bytes = 64 * 1024 * 1024;
    cfg.pack_target_bytes = 8 * 1024 * 1024;
    let engine = make_engine(cfg).await;

    // 1. Small 64 KiB file (< 16 MiB, < 512 chunks, no spill) MUST still warm Tier-3 NVMe CAS.
    let small = vec![0x42u8; 64 * 1024];
    engine
        .write_async_with_fresh(80_001, 0, &small, DirectMtimeMode::Now, 0, 1, true)
        .await
        .unwrap();
    engine.flush(80_001, true).await.unwrap();
    engine.cache().wait_pending_disk_writes().await;
    let disk_after_small = engine.metrics().disk_cache_bytes.load(Ordering::Relaxed);
    assert_eq!(
        disk_after_small,
        small.len() as u64,
        "small <= 16 MiB file must still populate Tier-3 NVMe CAS"
    );

    // 2. Streaming 18 MiB wave (>= 16 MiB) MUST skip write-time NVMe CAS (0 new disk bytes)
    //    while still committing intact to BOS and reading back byte-for-byte.
    for c in 0u64..18 {
        let mut blk = vec![((c * 29 + 3) & 0xFF) as u8; CHUNK];
        blk[0..8].copy_from_slice(&c.to_le_bytes());
        engine
            .write_async(80_002, c * (CHUNK as u64), &blk, DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
    }
    engine.flush(80_002, true).await.unwrap();
    engine.cache().wait_pending_disk_writes().await;
    assert_eq!(
        engine.metrics().disk_cache_bytes.load(Ordering::Relaxed),
        disk_after_small,
        "18 MiB streaming wave must NOT write to Tier-3 NVMe CAS"
    );

    // 3. Verify cold BOS readback after dropping caches populates CAS on read & matches bytes!
    engine.drop_read_caches().await.unwrap();
    let sample = engine
        .read_batch(&[ReadRequest {
            ino: 80_002,
            offset: 17 * (CHUNK as u64),
            size: 16,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(&sample[0..8], &17u64.to_le_bytes());
    assert_eq!(sample[8], ((17 * 29 + 3) & 0xFF) as u8);

    let _ = shutdown_meta.send(true);
}

#[tokio::test]
async fn o2_frozen_zero_copy_batch_restore_and_mutation_preserve_newer_bytes() {
    let tmp = TempDir::new("o2-frozen-restore");
    let bos_dir = tmp.0.join("bos");
    let meta_state = Arc::new(Mutex::new(MockMetaState {
        token: "test-secret-token".to_owned(),
        local_backend: Some(bos_dir.to_string_lossy().into_owned()),
        fail_commit_on_calls: HashSet::from([1]),
        ..Default::default()
    }));
    let (server_url, shutdown_meta) = start_mock_meta_server(Arc::clone(&meta_state)).await;
    let cfg = make_test_config(&tmp, server_url, bos_dir);
    let engine = make_engine(cfg).await;

    // First flush freezes Ram -> Frozen(Arc<FrozenSpans>), fails commit once, and restores
    // Frozen chunks back into `st.dirty`.
    let initial = vec![0x11u8; CHUNK];
    engine
        .write_async(81_001, 0, &initial, DirectMtimeMode::Now, 0, 1)
        .await
        .unwrap();
    assert!(
        engine.flush(81_001, true).await.is_err(),
        "injected commit failure must trigger restore_failed_batch"
    );
    assert!(engine.has_dirty_inode(81_001));

    // Subsequent partial mutation over restored Frozen chunk must detach via ensure_ram_mut
    // and merge cleanly with newer bytes winning.
    let patch = vec![0x99u8; 4096];
    engine
        .write_async(81_001, 8192, &patch, DirectMtimeMode::Now, 0, 1)
        .await
        .unwrap();
    engine.flush(81_001, true).await.unwrap();
    assert_eq!(engine.dirty_bytes(), 0);

    engine.drop_read_caches().await.unwrap();
    let got = engine
        .read_batch(&[ReadRequest {
            ino: 81_001,
            offset: 0,
            size: CHUNK,
        }])
        .await
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(got.len(), CHUNK);
    assert!(got[..8192].iter().all(|&b| b == 0x11));
    assert!(got[8192..8192 + 4096].iter().all(|&b| b == 0x99));
    assert!(got[8192 + 4096..].iter().all(|&b| b == 0x11));

    let _ = shutdown_meta.send(true);
}
