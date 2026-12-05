//! End-to-end 3-plane Cross-Client Coherence integration tests:
//! Real `dtfs-server` (`metadata_only = true`, `direct_bos = true`, `coherence_listen`,
//! `fuse_listen`, `native_listen`) + real `dtfs-s3` gateway +
//!   1. **S3 Plane**: real HTTP/1.1 + AWS SigV4 against `dtfs-s3`
//!   2. **FUSE Plane**: real HTTP/2 gRPC (`dtfs.fuse.v1.Fuse`) + Direct-BOS + Coherence
//!   3. **Kernel Plane**: real DTF1 binary TCP protocol + Direct-BOS + Coherence

use dtfs_core::{
    direct::{
        CoherenceAckReply, CoherenceAckRequest, CoherenceClientKind, CoherenceEvent,
        CoherenceEventKind, CoherenceLeaseReply, CoherenceLeaseRequest, CoherenceMode,
        CoherenceStatusReply, DirectCommitBatchReply, DirectCommitBatchRequest, DirectMtimeMode,
        DirectObjectLoc, DirectPackCommit, DirectPackMember, DirectReadPlan,
        DirectReadPlanBatchReply, DirectReadPlanBatchRequest, DirectReadPlanItem,
        DirectUploadLeaseReply, DirectUploadLeaseRequest, DirectWriteCommit, COHERENCE_ACK_PATH,
        COHERENCE_LEASE_PATH, COHERENCE_STATUS_PATH, COHERENCE_STREAM_PATH,
        DIRECT_COMMIT_BATCH_PATH, DIRECT_READ_PLAN_BATCH_PATH, DIRECT_UPLOAD_LEASE_PATH,
    },
    model::{CHUNK, DIGEST_XATTR},
};
use dtfs_s3::{
    auth::sign_sigv4_headers,
    config::{S3CredentialConfig, S3GatewayConfig},
    meta_client::CallerAuth,
    S3Gateway,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use hyper::{body::HttpBody as _, Body};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch, Mutex as TokioMutex},
};

const TEST_REGION: &str = "us-east-1";
const ADMIN_TOK: &str = "coh-admin-bearer-tok";
const DTF1_MAGIC: u32 = 0x4454_4631;
const DTF1_HEADER_LEN: usize = 56;
const DTF1_REPLY_LEN: usize = 24;
const CAP_DIGEST_VER: u32 = 1 << 15;
const DTFS_GETATTR_FLAG_GEN: u32 = 2;
const DTFS_XATTR_SET_FLAG_EXPECT_GEN: u32 = 1u32 << 31;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Common Harness: TempDir, RAII ServerGuard, GatewayHandle, Raw HTTP/1.1 + SigV4
// ============================================================================

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "dtfs-coh-e2e-{tag}-{}-{id}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct ServerGuard {
    child: Child,
    stderr_path: PathBuf,
}

impl ServerGuard {
    fn read_stderr(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct GatewayHandle {
    addr: SocketAddr,
    gateway: Arc<S3Gateway>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for GatewayHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

fn dtfs_server_bin() -> PathBuf {
    let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/dtfs-server");
    assert!(
        bin.is_file(),
        "expected prebuilt dtfs-server binary at {}",
        bin.display()
    );
    bin
}

fn alloc_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().unwrap().port()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn deterministic_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ seed.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let mut i = 0;
    while i < len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let b = state.to_le_bytes();
        let take = (len - i).min(8);
        out[i..i + take].copy_from_slice(&b[..take]);
        i += take;
    }
    out
}

/// Self-verifying payload format for contention tests:
/// `[magic: 8B][plane: 1B][round: 4B][total_len: 4B][pattern...][sha256_of_prefix: 32B]`.
fn make_tagged_payload(plane: u8, round: u32, total_len: usize) -> Vec<u8> {
    assert!(total_len >= 64);
    let prefix_len = total_len - 32;
    let mut buf = deterministic_bytes(((plane as u64) << 32) | (round as u64), prefix_len);
    buf[0..8].copy_from_slice(b"DTFSCOH!");
    buf[8] = plane;
    buf[9..13].copy_from_slice(&round.to_be_bytes());
    buf[13..17].copy_from_slice(&(total_len as u32).to_be_bytes());
    let digest = Sha256::digest(&buf);
    buf.extend_from_slice(&digest);
    buf
}

fn verify_tagged_payload(data: &[u8]) -> Result<(u8, u32), String> {
    if data.len() < 64 {
        return Err(format!("payload too short: {} bytes", data.len()));
    }
    if &data[0..8] != b"DTFSCOH!" {
        return Err(format!("bad magic header: {:?}", &data[0..8]));
    }
    let plane = data[8];
    let round = u32::from_be_bytes(data[9..13].try_into().unwrap());
    let expected_len = u32::from_be_bytes(data[13..17].try_into().unwrap()) as usize;
    if data.len() != expected_len {
        return Err(format!(
            "length mismatch: got {} expected {expected_len} (plane={plane}, round={round})",
            data.len()
        ));
    }
    let prefix_len = data.len() - 32;
    let expected_digest = Sha256::digest(&data[..prefix_len]);
    if data[prefix_len..] != expected_digest[..] {
        return Err(format!(
            "SHA-256 footer mismatch (torn/spliced payload! plane={plane}, round={round}, len={})",
            data.len()
        ));
    }
    let regenerated = make_tagged_payload(plane, round, expected_len);
    if data != regenerated.as_slice() {
        return Err(format!(
            "payload bytes diverged from canonical (plane={plane}, round={round})"
        ));
    }
    Ok((plane, round))
}

#[derive(Debug)]
struct HttpResp {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

async fn send_raw_http(
    addr: SocketAddr,
    method: Method,
    raw_uri: &str,
    headers: HeaderMap,
    body: Vec<u8>,
) -> HttpResp {
    let stream = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("TCP connect {addr}: {e}"));
    let _ = stream.set_nodelay(true);
    let (mut sender, conn) = hyper::client::conn::handshake(stream)
        .await
        .expect("hyper http1 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let uri: http::Uri = raw_uri.parse().expect("parse uri");
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::from(body))
        .unwrap();
    *req.headers_mut() = headers;
    let resp = sender.send_request(req).await.expect("send http1 req");
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let mut resp_body = Vec::new();
    let mut stream_body = resp.into_body();
    while let Some(chunk) = stream_body.data().await {
        resp_body.extend_from_slice(&chunk.expect("read body chunk"));
    }
    conn_task.abort();
    HttpResp {
        status,
        headers: resp_headers,
        body: resp_body,
    }
}

#[derive(Clone)]
struct S3Client {
    addr: SocketAddr,
    host: String,
    access_key: String,
    secret_key: String,
}

impl S3Client {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            host: format!("127.0.0.1:{}", addr.port()),
            access_key: "AKADMIN".into(),
            secret_key: "SKADMIN".into(),
        }
    }

    async fn signed_req(
        &self,
        method: Method,
        raw_uri: &str,
        extra_headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> HttpResp {
        let payload_hash = sha256_hex(&body);
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::HOST,
            HeaderValue::from_str(&self.host).unwrap(),
        );
        if !body.is_empty() || method == Method::PUT || method == Method::POST {
            headers.insert(
                http::header::CONTENT_LENGTH,
                HeaderValue::from_str(&body.len().to_string()).unwrap(),
            );
        }
        for (k, v) in extra_headers {
            headers.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        sign_sigv4_headers(
            method.as_str(),
            raw_uri,
            &mut headers,
            &payload_hash,
            &self.access_key,
            &self.secret_key,
            TEST_REGION,
            OffsetDateTime::now_utc(),
        )
        .unwrap();
        send_raw_http(self.addr, method, raw_uri, headers, body).await
    }
}

fn xml_tag_values(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(s) = rest.find(&open) {
        let after = &rest[s + open.len()..];
        let Some(e) = after.find(&close) else {
            break;
        };
        out.push(after[..e].to_owned());
        rest = &after[e + close.len()..];
    }
    out
}

// ============================================================================
// Direct-BOS Local Backend + Coherence HTTP Client (shared by FUSE & Kernel planes)
// ============================================================================

#[derive(Clone)]
struct DirectPlaneClient {
    http: reqwest::Client,
    coherence_base: String,
    bearer: String,
    local_backend: PathBuf,
}

impl DirectPlaneClient {
    fn new(coherence_addr: SocketAddr, bearer: &str, local_backend: PathBuf) -> Self {
        let http = reqwest::Client::builder()
            .tcp_nodelay(true)
            .pool_max_idle_per_host(32)
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap();
        Self {
            http,
            coherence_base: format!("http://{coherence_addr}"),
            bearer: format!("Bearer {bearer}"),
            local_backend,
        }
    }

    fn write_local_pack(&self, pack_sha: &str, pack_bytes: &[u8]) {
        let path = self.local_backend.join("group-packs").join(pack_sha);
        if path.is_file() {
            return;
        }
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let tmp = path.with_extension(format!(
            "tmp-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(&tmp, pack_bytes).unwrap();
        let _ = std::fs::rename(&tmp, &path);
        let _ = std::fs::remove_file(&tmp);
    }

    /// Writes `data` directly to local BOS pack + commits via `POST /api/v1/direct/commit-batch`.
    /// Returns `(Ok(DirectCommitBatchReply))` or `(Err((http_status, errno, message)))`.
    async fn direct_write_file(
        &self,
        ino: u64,
        data: &[u8],
        mount_id: u64,
        claim_epoch: u64,
    ) -> Result<DirectCommitBatchReply, (u16, i32, String)> {
        let mut pack_buf = Vec::with_capacity(data.len().max(1));
        let mut members = Vec::new();
        let mut writes = Vec::new();
        let total_size = data.len() as u64;

        let mut offset = 0usize;
        let mut chunk_idx = 0u64;
        while offset < data.len() {
            let take = (data.len() - offset).min(CHUNK);
            let slice = &data[offset..offset + take];
            let digest = sha256_hex(slice);
            let pack_off = pack_buf.len() as u32;
            pack_buf.extend_from_slice(slice);
            members.push(DirectPackMember {
                id: digest.clone(),
                offset: pack_off,
                len: take as u32,
            });
            let is_last = offset + take == data.len();
            writes.push(DirectWriteCommit {
                ino,
                chunk_index: chunk_idx,
                chunk_len: take as u32,
                file_size: if is_last {
                    total_size
                } else {
                    (offset + take) as u64
                },
                exact_size: is_last,
                digest,
                mtime_mode: DirectMtimeMode::Now,
                mtime_ns: 0,
            });
            offset += take;
            chunk_idx += 1;
        }

        let mut packs = Vec::new();
        let mut lease_id = None;
        if !members.is_empty() {
            let pack_sha = sha256_hex(&pack_buf);
            let lease_req = DirectUploadLeaseRequest {
                lease_id: None,
                mount_id,
                keys: vec![format!("group-packs/{pack_sha}")],
                ttl_secs: 60,
                release: false,
            };
            let lease_resp = self
                .http
                .post(format!("{}{DIRECT_UPLOAD_LEASE_PATH}", self.coherence_base))
                .header("authorization", &self.bearer)
                .json(&lease_req)
                .send()
                .await
                .map_err(|e| (0, libc::EIO, e.to_string()))?;
            let lease_reply: DirectUploadLeaseReply = lease_resp
                .json()
                .await
                .map_err(|e| (0, libc::EIO, e.to_string()))?;
            lease_id = Some(lease_reply.lease_id);
            self.write_local_pack(&pack_sha, &pack_buf);
            packs.push(DirectPackCommit {
                pack: pack_sha,
                members,
            });
        }

        let commit_req = DirectCommitBatchRequest {
            mount_id,
            claim_epoch,
            lease_id,
            packs,
            standalone_digests: Vec::new(),
            writes,
        };
        let resp = self
            .http
            .post(format!("{}{DIRECT_COMMIT_BATCH_PATH}", self.coherence_base))
            .header("authorization", &self.bearer)
            .json(&commit_req)
            .send()
            .await
            .map_err(|e| (0, libc::EIO, e.to_string()))?;
        let status = resp.status().as_u16();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| (status, libc::EIO, e.to_string()))?;
        if (200..300).contains(&status) {
            let reply: DirectCommitBatchReply = serde_json::from_slice(&bytes)
                .map_err(|e| (status, libc::EIO, e.to_string()))?;
            Ok(reply)
        } else {
            let val: serde_json::Value =
                serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}));
            let errno = val["error"]["code"].as_i64().unwrap_or(libc::EIO as i64) as i32;
            let msg = val["error"]["message"]
                .as_str()
                .unwrap_or("commit-batch failed")
                .to_owned();
            Err((status, errno, msg))
        }
    }

    async fn direct_read_plan(&self, ino: u64, offset: u64, size: usize) -> DirectReadPlan {
        let req = DirectReadPlanBatchRequest {
            reads: vec![DirectReadPlanItem { ino, offset, size }],
        };
        let resp = self
            .http
            .post(format!("{}{DIRECT_READ_PLAN_BATCH_PATH}", self.coherence_base))
            .header("authorization", &self.bearer)
            .json(&req)
            .send()
            .await
            .expect("read-plan-batch send");
        assert!(
            resp.status().is_success(),
            "read-plan-batch failed: HTTP {} {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );
        let reply: DirectReadPlanBatchReply = resp.json().await.expect("decode read-plan-batch");
        reply.plans.into_iter().next().expect("one read plan")
    }

    /// Reads an entire file directly from `local_backend` via `read-plan-batch` (0 payload bytes through dtfs-server!).
    async fn direct_read_file(&self, ino: u64, size: u64) -> Result<Vec<u8>, i32> {
        if size == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(size as usize);
        let mut cursor = 0u64;
        while cursor < size {
            let window = ((size - cursor) as usize).min(4 * CHUNK);
            let plan = self.direct_read_plan(ino, cursor, window).await;
            if plan.errno != 0 {
                return Err(plan.errno);
            }
            if plan.read_size == 0 {
                break;
            }
            for ext in &plan.extents {
                let mut chunk_buf = vec![0u8; ext.len];
                if let Some(ref loc) = ext.overlay.as_ref().or(ext.base.as_ref()) {
                    let raw = self.read_local_loc(loc);
                    let avail = raw.len().saturating_sub(ext.inside_offset).min(ext.len);
                    chunk_buf[..avail]
                        .copy_from_slice(&raw[ext.inside_offset..ext.inside_offset + avail]);
                }
                out.extend_from_slice(&chunk_buf);
            }
            cursor += plan.read_size as u64;
        }
        Ok(out)
    }

    fn read_local_loc(&self, loc: &DirectObjectLoc) -> Vec<u8> {
        match loc {
            DirectObjectLoc::Chunk { digest } => {
                std::fs::read(self.local_backend.join("chunks").join(digest))
                    .expect("read local chunk")
            }
            DirectObjectLoc::Packed {
                pack,
                pack_offset,
                pack_len,
                ..
            } => {
                let blob = std::fs::read(self.local_backend.join("group-packs").join(pack))
                    .expect("read local pack");
                let start = *pack_offset as usize;
                blob[start..start + (*pack_len as usize)].to_vec()
            }
        }
    }

    async fn coherence_lease(&self, req: &CoherenceLeaseRequest) -> CoherenceLeaseReply {
        let resp = self
            .http
            .post(format!("{}{COHERENCE_LEASE_PATH}", self.coherence_base))
            .header("authorization", &self.bearer)
            .json(req)
            .send()
            .await
            .expect("coherence lease send");
        assert!(
            resp.status().is_success(),
            "coherence lease failed: HTTP {} {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );
        resp.json().await.expect("decode CoherenceLeaseReply")
    }

    async fn coherence_ack(&self, req: &CoherenceAckRequest) -> CoherenceAckReply {
        let resp = self
            .http
            .post(format!("{}{COHERENCE_ACK_PATH}", self.coherence_base))
            .header("authorization", &self.bearer)
            .json(req)
            .send()
            .await
            .expect("coherence ack send");
        assert!(
            resp.status().is_success(),
            "coherence ack failed: HTTP {} {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );
        resp.json().await.expect("decode CoherenceAckReply")
    }

    async fn coherence_status(&self) -> CoherenceStatusReply {
        let resp = self
            .http
            .get(format!("{}{COHERENCE_STATUS_PATH}", self.coherence_base))
            .header("authorization", &self.bearer)
            .send()
            .await
            .expect("coherence status send");
        assert!(resp.status().is_success());
        resp.json().await.expect("decode CoherenceStatusReply")
    }

    /// Opens a live NDJSON push stream (`GET /api/v1/coherence/stream?mount_id=M&since_seq=N`)
    /// and forwards parsed `CoherenceEvent`s into an async channel.
    async fn open_coherence_stream(
        &self,
        mount_id: u64,
        since_seq: u64,
    ) -> (mpsc::UnboundedReceiver<CoherenceEvent>, tokio::task::JoinHandle<()>) {
        let stream_client = reqwest::Client::builder().tcp_nodelay(true).build().unwrap();
        let url = format!(
            "{}{COHERENCE_STREAM_PATH}?mount_id={mount_id}&since_seq={since_seq}",
            self.coherence_base
        );
        let mut resp = stream_client
            .get(&url)
            .header("authorization", &self.bearer)
            .send()
            .await
            .expect("open coherence stream");
        assert!(
            resp.status().is_success(),
            "coherence stream HTTP {}",
            resp.status()
        );
        let (tx, rx) = mpsc::unbounded_channel();
        let handle = tokio::spawn(async move {
            let mut buf = Vec::<u8>::new();
            while let Ok(Some(chunk)) = resp.chunk().await {
                buf.extend_from_slice(&chunk);
                while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = buf.drain(..=nl).collect();
                    let trimmed = std::str::from_utf8(&line).unwrap_or("").trim();
                    if !trimmed.is_empty() {
                        if let Ok(ev) = serde_json::from_str::<CoherenceEvent>(trimmed) {
                            let _ = tx.send(ev);
                        }
                    }
                }
            }
        });
        (rx, handle)
    }
}

// ============================================================================
// Real HTTP/2 gRPC FUSE Client (`dtfs.fuse.v1.Fuse` over h2c with minimal proto3)
// ============================================================================

fn pb_write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        if v < 0x80 {
            out.push(v as u8);
            break;
        }
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
}

fn pb_write_u64(out: &mut Vec<u8>, field: u32, v: u64) {
    if v != 0 {
        pb_write_varint(out, ((field as u64) << 3) | 0);
        pb_write_varint(out, v);
    }
}

fn pb_write_u32(out: &mut Vec<u8>, field: u32, v: u32) {
    pb_write_u64(out, field, v as u64);
}

fn pb_write_bool(out: &mut Vec<u8>, field: u32, v: bool) {
    if v {
        pb_write_u64(out, field, 1);
    }
}

fn pb_write_bytes(out: &mut Vec<u8>, field: u32, b: &[u8]) {
    if !b.is_empty() {
        pb_write_varint(out, ((field as u64) << 3) | 2);
        pb_write_varint(out, b.len() as u64);
        out.extend_from_slice(b);
    }
}

fn pb_read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() {
        let b = data[*pos];
        *pos += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if b < 0x80 {
            return Some(val);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

fn pb_skip_field(data: &[u8], pos: &mut usize, wire_type: u64) -> Option<()> {
    match wire_type {
        0 => {
            pb_read_varint(data, pos)?;
            Some(())
        }
        1 => {
            *pos = (*pos).checked_add(8)?;
            (*pos <= data.len()).then_some(())
        }
        2 => {
            let len = pb_read_varint(data, pos)? as usize;
            *pos = (*pos).checked_add(len)?;
            (*pos <= data.len()).then_some(())
        }
        5 => {
            *pos = (*pos).checked_add(4)?;
            (*pos <= data.len()).then_some(())
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Default)]
struct FuseStat {
    ino: u64,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    kind: u32,
    generation: u64,
}

fn pb_decode_stat(data: &[u8]) -> FuseStat {
    let mut s = FuseStat::default();
    let mut pos = 0;
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos).unwrap();
        let field = tag >> 3;
        let wt = tag & 7;
        match (field, wt) {
            (1, 0) => s.ino = pb_read_varint(data, &mut pos).unwrap(),
            (2, 0) => s.size = pb_read_varint(data, &mut pos).unwrap(),
            (3, 0) => s.mode = pb_read_varint(data, &mut pos).unwrap() as u32,
            (4, 0) => s.uid = pb_read_varint(data, &mut pos).unwrap() as u32,
            (5, 0) => s.gid = pb_read_varint(data, &mut pos).unwrap() as u32,
            (6, 0) => s.nlink = pb_read_varint(data, &mut pos).unwrap() as u32,
            (7, 0) => s.kind = pb_read_varint(data, &mut pos).unwrap() as u32,
            (12, 0) => s.generation = pb_read_varint(data, &mut pos).unwrap(),
            _ => pb_skip_field(data, &mut pos, wt).unwrap(),
        }
    }
    s
}

fn pb_decode_dir_entry(data: &[u8]) -> (String, FuseStat) {
    let mut name = String::new();
    let mut stat = FuseStat::default();
    let mut pos = 0;
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos).unwrap();
        let field = tag >> 3;
        let wt = tag & 7;
        match (field, wt) {
            (1, 2) => {
                let len = pb_read_varint(data, &mut pos).unwrap() as usize;
                name = String::from_utf8_lossy(&data[pos..pos + len]).into_owned();
                pos += len;
            }
            (2, 2) => {
                let len = pb_read_varint(data, &mut pos).unwrap() as usize;
                stat = pb_decode_stat(&data[pos..pos + len]);
                pos += len;
            }
            _ => pb_skip_field(data, &mut pos, wt).unwrap(),
        }
    }
    (name, stat)
}

#[derive(Clone)]
struct FuseGrpcClient {
    addr: SocketAddr,
    bearer: String,
    sender: Arc<TokioMutex<hyper::client::conn::SendRequest<Body>>>,
}

impl FuseGrpcClient {
    async fn connect(addr: SocketAddr, bearer: &str) -> Self {
        let stream = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("gRPC connect {addr}: {e}"));
        let _ = stream.set_nodelay(true);
        let (sender, conn) = hyper::client::conn::Builder::new()
            .http2_only(true)
            .handshake::<_, Body>(stream)
            .await
            .expect("h2c gRPC handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Self {
            addr,
            bearer: format!("Bearer {bearer}"),
            sender: Arc::new(TokioMutex::new(sender)),
        }
    }

    async fn call_unary(&self, method: &str, payload: Vec<u8>) -> Vec<u8> {
        let mut framed = Vec::with_capacity(5 + payload.len());
        framed.push(0u8); // uncompressed
        framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        framed.extend_from_slice(&payload);

        let uri = format!("http://{}/dtfs.fuse.v1.Fuse/{method}", self.addr);
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("authorization", &self.bearer)
            .body(Body::from(framed))
            .unwrap();

        let resp = {
            let mut guard = self.sender.lock().await;
            std::future::poll_fn(|cx| guard.poll_ready(cx))
                .await
                .expect("h2 sender ready");
            guard.send_request(req).await.expect("h2 gRPC send")
        };
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "gRPC {method} HTTP status {}",
            resp.status()
        );
        let mut body_bytes = Vec::new();
        let mut body = resp.into_body();
        while let Some(chunk) = body.data().await {
            body_bytes.extend_from_slice(&chunk.expect("read gRPC frame"));
        }
        assert!(
            body_bytes.len() >= 5,
            "gRPC {method} reply too short ({} bytes)",
            body_bytes.len()
        );
        let msg_len = u32::from_be_bytes(body_bytes[1..5].try_into().unwrap()) as usize;
        body_bytes[5..5 + msg_len].to_vec()
    }

    fn decode_stat_reply(buf: &[u8]) -> Result<FuseStat, (i32, String)> {
        let mut errno = 0i32;
        let mut msg = String::new();
        let mut stat = FuseStat::default();
        let mut pos = 0;
        while pos < buf.len() {
            let tag = pb_read_varint(buf, &mut pos).unwrap();
            let field = tag >> 3;
            let wt = tag & 7;
            match (field, wt) {
                (1, 0) => errno = pb_read_varint(buf, &mut pos).unwrap() as i32,
                (2, 2) => {
                    let len = pb_read_varint(buf, &mut pos).unwrap() as usize;
                    msg = String::from_utf8_lossy(&buf[pos..pos + len]).into_owned();
                    pos += len;
                }
                (3, 2) => {
                    let len = pb_read_varint(buf, &mut pos).unwrap() as usize;
                    stat = pb_decode_stat(&buf[pos..pos + len]);
                    pos += len;
                }
                _ => pb_skip_field(buf, &mut pos, wt).unwrap(),
            }
        }
        if errno != 0 {
            Err((errno, msg))
        } else {
            Ok(stat)
        }
    }

    async fn stat(&self, ino: u64) -> Result<FuseStat, (i32, String)> {
        let mut req = Vec::new();
        pb_write_u64(&mut req, 1, ino);
        let reply = self.call_unary("Stat", req).await;
        Self::decode_stat_reply(&reply)
    }

    async fn lookup(&self, parent: u64, name: &str) -> Result<FuseStat, (i32, String)> {
        let mut req = Vec::new();
        pb_write_u64(&mut req, 1, parent);
        pb_write_bytes(&mut req, 2, name.as_bytes());
        let reply = self.call_unary("Lookup", req).await;
        Self::decode_stat_reply(&reply)
    }

    async fn list_all(&self, ino: u64) -> Result<Vec<(String, FuseStat)>, (i32, String)> {
        let mut out = Vec::new();
        let mut offset = 0u64;
        loop {
            let mut req = Vec::new();
            pb_write_u64(&mut req, 1, ino);
            pb_write_u64(&mut req, 2, offset);
            pb_write_u32(&mut req, 3, 64 * 1024);
            let buf = self.call_unary("List", req).await;
            let mut errno = 0i32;
            let mut msg = String::new();
            let mut page = Vec::new();
            let mut pos = 0;
            while pos < buf.len() {
                let tag = pb_read_varint(&buf, &mut pos).unwrap();
                let field = tag >> 3;
                let wt = tag & 7;
                match (field, wt) {
                    (1, 0) => errno = pb_read_varint(&buf, &mut pos).unwrap() as i32,
                    (2, 2) => {
                        let len = pb_read_varint(&buf, &mut pos).unwrap() as usize;
                        msg = String::from_utf8_lossy(&buf[pos..pos + len]).into_owned();
                        pos += len;
                    }
                    (3, 2) => {
                        let len = pb_read_varint(&buf, &mut pos).unwrap() as usize;
                        page.push(pb_decode_dir_entry(&buf[pos..pos + len]));
                        pos += len;
                    }
                    _ => pb_skip_field(&buf, &mut pos, wt).unwrap(),
                }
            }
            if errno != 0 {
                return Err((errno, msg));
            }
            if page.is_empty() {
                break;
            }
            offset += page.len() as u64;
            out.extend(page);
        }
        Ok(out)
    }

    async fn create_open(
        &self,
        parent: u64,
        name: &str,
        mode: u32,
        flags: u32,
        mount: u64,
    ) -> Result<(FuseStat, u64), (i32, String)> {
        let mut req = Vec::new();
        pb_write_u64(&mut req, 1, parent);
        pb_write_bytes(&mut req, 2, name.as_bytes());
        pb_write_u32(&mut req, 3, mode);
        pb_write_u32(&mut req, 4, flags);
        pb_write_u64(&mut req, 7, mount);
        let buf = self.call_unary("CreateOpen", req).await;
        let mut errno = 0i32;
        let mut msg = String::new();
        let mut stat = FuseStat::default();
        let mut fh = 0u64;
        let mut pos = 0;
        while pos < buf.len() {
            let tag = pb_read_varint(&buf, &mut pos).unwrap();
            let field = tag >> 3;
            let wt = tag & 7;
            match (field, wt) {
                (1, 0) => errno = pb_read_varint(&buf, &mut pos).unwrap() as i32,
                (2, 2) => {
                    let len = pb_read_varint(&buf, &mut pos).unwrap() as usize;
                    msg = String::from_utf8_lossy(&buf[pos..pos + len]).into_owned();
                    pos += len;
                }
                (3, 2) => {
                    let len = pb_read_varint(&buf, &mut pos).unwrap() as usize;
                    stat = pb_decode_stat(&buf[pos..pos + len]);
                    pos += len;
                }
                (4, 0) => fh = pb_read_varint(&buf, &mut pos).unwrap(),
                _ => pb_skip_field(&buf, &mut pos, wt).unwrap(),
            }
        }
        if errno != 0 {
            Err((errno, msg))
        } else {
            Ok((stat, fh))
        }
    }

    async fn close(&self, fh: u64) -> Result<(), (i32, String)> {
        let mut req = Vec::new();
        pb_write_u64(&mut req, 1, fh);
        let buf = self.call_unary("Close", req).await;
        Self::decode_errno_only(&buf)
    }

    async fn truncate(&self, ino: u64, size: u64) -> Result<FuseStat, (i32, String)> {
        let mut req = Vec::new();
        pb_write_u64(&mut req, 1, ino);
        pb_write_u64(&mut req, 2, size);
        let buf = self.call_unary("Truncate", req).await;
        Self::decode_stat_reply(&buf)
    }

    async fn unlink(&self, parent: u64, name: &str, directory: bool) -> Result<(), (i32, String)> {
        let mut req = Vec::new();
        pb_write_u64(&mut req, 1, parent);
        pb_write_bytes(&mut req, 2, name.as_bytes());
        pb_write_bool(&mut req, 3, directory);
        let buf = self.call_unary("Unlink", req).await;
        Self::decode_errno_only(&buf)
    }

    async fn rename(
        &self,
        old_parent: u64,
        old_name: &str,
        new_parent: u64,
        new_name: &str,
    ) -> Result<(), (i32, String)> {
        let mut req = Vec::new();
        pb_write_u64(&mut req, 1, old_parent);
        pb_write_bytes(&mut req, 2, old_name.as_bytes());
        pb_write_u64(&mut req, 3, new_parent);
        pb_write_bytes(&mut req, 4, new_name.as_bytes());
        let buf = self.call_unary("Rename", req).await;
        Self::decode_errno_only(&buf)
    }

    fn decode_errno_only(buf: &[u8]) -> Result<(), (i32, String)> {
        let mut errno = 0i32;
        let mut msg = String::new();
        let mut pos = 0;
        while pos < buf.len() {
            let tag = pb_read_varint(buf, &mut pos).unwrap();
            let field = tag >> 3;
            let wt = tag & 7;
            match (field, wt) {
                (1, 0) => errno = pb_read_varint(buf, &mut pos).unwrap() as i32,
                (2, 2) => {
                    let len = pb_read_varint(buf, &mut pos).unwrap() as usize;
                    msg = String::from_utf8_lossy(&buf[pos..pos + len]).into_owned();
                    pos += len;
                }
                _ => pb_skip_field(buf, &mut pos, wt).unwrap(),
            }
        }
        if errno != 0 {
            Err((errno, msg))
        } else {
            Ok(())
        }
    }
}

// ============================================================================
// Real DTF1 Binary TCP Kernel Client (`native_listen`)
// ============================================================================

#[derive(Debug, Clone)]
struct Dtf1Stat {
    ino: u64,
    size: u64,
    _kind: u32,
}

fn parse_dtf1_stat(b: &[u8]) -> Dtf1Stat {
    assert!(b.len() >= 64, "short DTF1 stat: {}", b.len());
    Dtf1Stat {
        ino: u64::from_be_bytes(b[0..8].try_into().unwrap()),
        size: u64::from_be_bytes(b[8..16].try_into().unwrap()),
        _kind: u32::from_be_bytes(b[56..60].try_into().unwrap()),
    }
}

struct KernelDtf1Client {
    stream: TcpStream,
    next_req_id: u64,
}

impl KernelDtf1Client {
    async fn connect_and_auth(addr: SocketAddr, mount_id: u64, token: &str) -> (Self, Dtf1Stat) {
        let stream = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("DTF1 TCP connect {addr}: {e}"));
        let _ = stream.set_nodelay(true);
        let mut client = Self {
            stream,
            next_req_id: 1,
        };
        let root_body = client
            .rpc(1, mount_id, 0, 0, 0, 0, token.as_bytes())
            .await
            .expect("DTF1 AUTH(1) failed");
        let root_stat = parse_dtf1_stat(&root_body);
        (client, root_stat)
    }

    #[allow(clippy::too_many_arguments)]
    async fn rpc(
        &mut self,
        op: u16,
        ino: u64,
        fh: u64,
        offset: u64,
        size: u64,
        flags: u32,
        body: &[u8],
    ) -> Result<Vec<u8>, u32> {
        let req_id = self.next_req_id;
        self.next_req_id += 1;

        let mut hdr = [0u8; DTF1_HEADER_LEN];
        hdr[0..4].copy_from_slice(&DTF1_MAGIC.to_be_bytes());
        hdr[4..6].copy_from_slice(&1u16.to_be_bytes());
        hdr[6..8].copy_from_slice(&op.to_be_bytes());
        hdr[8..16].copy_from_slice(&req_id.to_be_bytes());
        hdr[16..24].copy_from_slice(&ino.to_be_bytes());
        hdr[24..32].copy_from_slice(&fh.to_be_bytes());
        hdr[32..40].copy_from_slice(&offset.to_be_bytes());
        hdr[40..48].copy_from_slice(&size.to_be_bytes());
        hdr[48..52].copy_from_slice(&flags.to_be_bytes());
        hdr[52..56].copy_from_slice(&(body.len() as u32).to_be_bytes());

        self.stream.write_all(&hdr).await.expect("DTF1 write header");
        if !body.is_empty() {
            self.stream.write_all(body).await.expect("DTF1 write body");
        }

        let mut rhdr = [0u8; DTF1_REPLY_LEN];
        self.stream
            .read_exact(&mut rhdr)
            .await
            .expect("DTF1 read reply header");
        assert_eq!(u32::from_be_bytes(rhdr[0..4].try_into().unwrap()), DTF1_MAGIC);
        assert_eq!(u16::from_be_bytes(rhdr[6..8].try_into().unwrap()), op);
        assert_eq!(u64::from_be_bytes(rhdr[8..16].try_into().unwrap()), req_id);
        let errno = u32::from_be_bytes(rhdr[16..20].try_into().unwrap());
        let len = u32::from_be_bytes(rhdr[20..24].try_into().unwrap()) as usize;
        let mut rbody = vec![0u8; len];
        if len > 0 {
            self.stream
                .read_exact(&mut rbody)
                .await
                .expect("DTF1 read reply body");
        }
        if errno != 0 {
            Err(errno)
        } else {
            Ok(rbody)
        }
    }

    async fn caps(&mut self, client_caps: u32) -> u32 {
        let mut req = [0u8; 16];
        req[0..4].copy_from_slice(&client_caps.to_be_bytes());
        let reply = self.rpc(34, 0, 0, 0, 0, 0, &req).await.expect("CAPS(34)");
        assert_eq!(reply.len(), 56);
        u32::from_be_bytes(reply[0..4].try_into().unwrap())
    }

    async fn lookup(&mut self, parent: u64, name: &str) -> Result<Dtf1Stat, u32> {
        let b = self.rpc(3, parent, 0, 0, 0, 0, name.as_bytes()).await?;
        Ok(parse_dtf1_stat(&b))
    }

    /// `GETATTR(2)` with `DTFS_GETATTR_FLAG_GEN(2)`: verifies exact 72-byte reply (`64B stat + 8B BE generation`).
    async fn getattr_with_gen(&mut self, ino: u64) -> Result<(Dtf1Stat, u64), u32> {
        let b = self
            .rpc(2, ino, 0, 0, 0, DTFS_GETATTR_FLAG_GEN, &[])
            .await?;
        assert_eq!(
            b.len(),
            72,
            "GETATTR(DTFS_GETATTR_FLAG_GEN) MUST return exactly 72 bytes"
        );
        let stat = parse_dtf1_stat(&b[0..64]);
        let gen = u64::from_be_bytes(b[64..72].try_into().unwrap());
        Ok((stat, gen))
    }

    async fn create_file(&mut self, parent: u64, name: &str) -> Result<Dtf1Stat, u32> {
        let b = self
            .rpc(5, parent, 0, 0, 0, 0o644, name.as_bytes())
            .await?;
        Ok(parse_dtf1_stat(&b))
    }

    async fn unlink(&mut self, parent: u64, name: &str) -> Result<(), u32> {
        let _ = self.rpc(12, parent, 0, 0, 0, 0, name.as_bytes()).await?;
        Ok(())
    }

    async fn rename(
        &mut self,
        old_parent: u64,
        old_name: &str,
        new_parent: u64,
        new_name: &str,
    ) -> Result<(), u32> {
        let mut payload = Vec::with_capacity(4 + old_name.len() + new_name.len());
        payload.extend_from_slice(&(old_name.len() as u32).to_be_bytes());
        payload.extend_from_slice(old_name.as_bytes());
        payload.extend_from_slice(new_name.as_bytes());
        let _ = self
            .rpc(14, old_parent, new_parent, 0, 0, 0, &payload)
            .await?;
        Ok(())
    }

    async fn setxattr_expect_gen(
        &mut self,
        ino: u64,
        attr_name: &str,
        value: &[u8],
        expected_gen: u64,
    ) -> Result<(), u32> {
        let mut payload = Vec::with_capacity(4 + attr_name.len() + value.len());
        payload.extend_from_slice(&(attr_name.len() as u32).to_be_bytes());
        payload.extend_from_slice(attr_name.as_bytes());
        payload.extend_from_slice(value);
        let _ = self
            .rpc(
                21,
                ino,
                0,
                expected_gen,
                0,
                DTFS_XATTR_SET_FLAG_EXPECT_GEN,
                &payload,
            )
            .await?;
        Ok(())
    }

    /// Paginates `READDIR_COOKIE(39)` from `cookie = 0` until EOF.
    async fn readdir_cookie_all(&mut self, dir_ino: u64) -> Result<Vec<(String, Dtf1Stat)>, u32> {
        let mut all = Vec::new();
        let mut cursor = 0u64;
        loop {
            let b = self.rpc(39, dir_ino, 0, cursor, 65536, 0, &[]).await?;
            let count = u32::from_be_bytes(b[0..4].try_into().unwrap()) as usize;
            if count == 0 {
                break;
            }
            let mut pos = 4usize;
            for _ in 0..count {
                let nlen = u32::from_be_bytes(b[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                let stat = parse_dtf1_stat(&b[pos..pos + 64]);
                pos += 64;
                let cookie = u64::from_be_bytes(b[pos..pos + 8].try_into().unwrap());
                pos += 8;
                let name = String::from_utf8_lossy(&b[pos..pos + nlen]).into_owned();
                pos += nlen;
                cursor = cookie;
                all.push((name, stat));
            }
        }
        Ok(all)
    }
}

// ============================================================================
// Multi-Plane Cluster Harness
// ============================================================================

async fn wait_for_healthz(addr: SocketAddr, server: &ServerGuard) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(s) = TcpStream::connect(addr).await {
            drop(s);
            let mut hdrs = HeaderMap::new();
            hdrs.insert(
                http::header::HOST,
                HeaderValue::from_str(&addr.to_string()).unwrap(),
            );
            let resp = send_raw_http(addr, Method::GET, "/healthz", hdrs, Vec::new()).await;
            if resp.status == StatusCode::OK {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "dtfs-server unhealthy on {addr}; stderr:\n{}",
            server.read_stderr()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_for_tcp(addr: SocketAddr, server: &ServerGuard) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "dtfs-server TCP listener not ready on {addr}; stderr:\n{}",
            server.read_stderr()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

struct MultiPlaneCluster {
    _dir: TempDir,
    _server: ServerGuard,
    server_listen: SocketAddr,
    coherence_listen: SocketAddr,
    fuse_listen: SocketAddr,
    native_listen: SocketAddr,
    local_backend: PathBuf,
    gateway_handle: GatewayHandle,
}

impl MultiPlaneCluster {
    async fn start(tag: &str) -> Self {
        let dir = TempDir::new(tag);
        let listen_port = alloc_port();
        let coh_port = alloc_port();
        let fuse_port = alloc_port();
        let native_port = alloc_port();

        let server_listen: SocketAddr = format!("127.0.0.1:{listen_port}").parse().unwrap();
        let coherence_listen: SocketAddr = format!("127.0.0.1:{coh_port}").parse().unwrap();
        let fuse_listen: SocketAddr = format!("127.0.0.1:{fuse_port}").parse().unwrap();
        let native_listen: SocketAddr = format!("127.0.0.1:{native_port}").parse().unwrap();

        let cache_dir = dir.path.join("server-cache");
        let local_backend = dir.path.join("local-backend");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&local_backend).unwrap();

        let server_cfg = serde_json::json!({
            "listen": server_listen.to_string(),
            "coherence_listen": coherence_listen.to_string(),
            "fuse_listen": fuse_listen.to_string(),
            "native_listen": native_listen.to_string(),
            "cache_dir": cache_dir,
            "local_backend": local_backend,
            "direct_bos": true,
            "metadata_only": true,
            "checkpoint_disabled": true,
            "exclusive_enforcement": "off",
            "workers": 16,
            "native_workers": 16,
            "users": [
                {
                    "username": "admin",
                    "password_env": "DTFS_ADMIN_PW",
                    "token_env": "DTFS_ADMIN_TOK",
                    "uid": 0,
                    "gid": 0
                }
            ]
        });
        let cfg_path = dir.path.join("dtfs-server.json");
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&server_cfg).unwrap()).unwrap();

        let stderr_path = dir.path.join("dtfs-server.stderr");
        let stderr_file = std::fs::File::create(&stderr_path).unwrap();
        let child = Command::new(dtfs_server_bin())
            .arg(&cfg_path)
            .env("DTFS_ADMIN_PW", "admin-pw")
            .env("DTFS_ADMIN_TOK", ADMIN_TOK)
            .env("DTFS_COHERENCE_REPROMOTE_MS", "400")
            .env("DTFS_COHERENCE_RECALL_TIMEOUT_MS", "500")
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .expect("spawn dtfs-server");
        let server = ServerGuard { child, stderr_path };

        wait_for_healthz(server_listen, &server).await;
        wait_for_healthz(coherence_listen, &server).await;
        wait_for_tcp(fuse_listen, &server).await;
        wait_for_tcp(native_listen, &server).await;

        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let mut gw_cfg = S3GatewayConfig::default();
        gw_cfg.listen = gw_addr.to_string();
        gw_cfg.meta_endpoint = format!("http://{coherence_listen}");
        gw_cfg.coherence_stream_endpoint = Some(format!("http://{coherence_listen}"));
        gw_cfg.region = TEST_REGION.into();
        gw_cfg.admin_bearer_token = Some(ADMIN_TOK.into());
        gw_cfg.credentials = vec![S3CredentialConfig {
            access_key: "AKADMIN".into(),
            secret_key_env: None,
            secret_key: Some("SKADMIN".into()),
            uid: 0,
            gid: 0,
            groups: vec![],
            dtfs_bearer_token_env: None,
            dtfs_bearer_token: Some(ADMIN_TOK.into()),
            is_admin: true,
        }];
        let resolved = gw_cfg.resolve_credentials().unwrap();
        let gateway = S3Gateway::new(resolved).unwrap();
        gateway.init_layout().await.unwrap();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let gw_serve = Arc::clone(&gateway);
        let task = tokio::spawn(async move {
            let _ = gw_serve.serve(gw_listener, shutdown_rx).await;
        });

        // Allow dtfs-s3 background coherence subscriber a brief moment to attach to /api/v1/coherence/stream.
        tokio::time::sleep(Duration::from_millis(50)).await;

        Self {
            _dir: dir,
            _server: server,
            server_listen,
            coherence_listen,
            fuse_listen,
            native_listen,
            local_backend,
            gateway_handle: GatewayHandle {
                addr: gw_addr,
                gateway,
                shutdown_tx,
                task: Some(task),
            },
        }
    }

    fn s3(&self) -> S3Client {
        S3Client::new(self.gateway_handle.addr)
    }

    fn direct(&self) -> DirectPlaneClient {
        DirectPlaneClient::new(self.coherence_listen, ADMIN_TOK, self.local_backend.clone())
    }

    async fn fuse(&self) -> FuseGrpcClient {
        FuseGrpcClient::connect(self.fuse_listen, ADMIN_TOK).await
    }

    async fn kernel(&self, mount_id: u64) -> KernelDtf1Client {
        let (k, _) = KernelDtf1Client::connect_and_auth(self.native_listen, mount_id, ADMIN_TOK).await;
        k
    }

    fn gateway(&self) -> &Arc<S3Gateway> {
        &self.gateway_handle.gateway
    }

    async fn scrape_server_metrics(&self) -> String {
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            http::header::HOST,
            HeaderValue::from_str(&self.server_listen.to_string()).unwrap(),
        );
        let resp = send_raw_http(self.server_listen, Method::GET, "/metrics", hdrs, Vec::new()).await;
        assert_eq!(resp.status, StatusCode::OK);
        resp.text()
    }
}

fn ensure_zero_server_data(metrics: &str) {
    assert!(
        metrics.contains("dtfs_metadata_only 1\n"),
        "expected dtfs_metadata_only 1"
    );
    assert!(
        metrics.contains("dtfs_chunk_backend_put_bytes_total 0\n"),
        "dtfs-server must never upload chunk bytes in metadata_only mode"
    );
    assert!(
        metrics.contains("dtfs_chunk_reads_total 0\n"),
        "dtfs-server must never read chunk bytes in metadata_only mode"
    );
}

// ============================================================================
// Test 1: 6-Direction Same-Directory Visibility + DTF1 CAP_DIGEST_VER / EXPECT_GEN
//         + ReadPlanCache NDJSON Push Invalidation
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coherence_6_direction_same_directory_visibility() {
    let cluster = MultiPlaneCluster::start("6dir-vis").await;
    let s3 = cluster.s3();
    let direct = cluster.direct();
    let fuse = cluster.fuse().await;
    let mut kern = cluster.kernel(501).await;

    // 0. Verify Kernel DTF1 CAPS(34) grants CAP_DIGEST_VER (bit 15)!
    let granted = kern.caps(0xFFFF_FFFF).await;
    assert_ne!(
        granted & CAP_DIGEST_VER,
        0,
        "DTF1 CAPS(34) MUST grant CAP_DIGEST_VER (bit 15), granted=0x{granted:x}"
    );

    // Create shared directory `/shared-dir` via S3 CreateBucket.
    assert_eq!(
        s3.signed_req(Method::PUT, "/shared-dir", &[], Vec::new())
            .await
            .status,
        StatusCode::OK
    );
    let dir_ino = fuse.lookup(1, "shared-dir").await.expect("FUSE lookup shared-dir").ino;
    assert_eq!(kern.lookup(1, "shared-dir").await.expect("Kernel lookup shared-dir").ino, dir_ino);

    // --- Direction 1 & 2: S3 PUT / Copy / DELETE -> FUSE & Kernel ---
    let s3_data_v1 = deterministic_bytes(101, 256 * 1024);
    let s3_sha_v1 = sha256_hex(&s3_data_v1);
    let put_r = s3
        .signed_req(Method::PUT, "/shared-dir/from-s3.bin", &[], s3_data_v1.clone())
        .await;
    assert_eq!(put_r.status, StatusCode::OK);

    // Visible on FUSE gRPC + Direct-BOS
    let fuse_st = fuse.lookup(dir_ino, "from-s3.bin").await.expect("FUSE lookup from-s3.bin");
    assert_eq!(fuse_st.size, s3_data_v1.len() as u64);
    assert!(fuse_st.generation > 0);
    let fuse_bytes = direct.direct_read_file(fuse_st.ino, fuse_st.size).await.unwrap();
    assert_eq!(sha256_hex(&fuse_bytes), s3_sha_v1);

    // Visible on Kernel DTF1 (`LOOKUP`, `GETATTR_FLAG_GEN(2)` 72B reply, `READDIR_COOKIE(39)`, Direct-BOS)
    let kern_lk = kern.lookup(dir_ino, "from-s3.bin").await.expect("Kernel lookup from-s3.bin");
    assert_eq!(kern_lk.ino, fuse_st.ino);
    let (kern_ga, kern_gen) = kern.getattr_with_gen(kern_lk.ino).await.expect("DTF1 GETATTR_FLAG_GEN");
    assert_eq!(kern_ga.size, s3_data_v1.len() as u64);
    assert_eq!(kern_gen, fuse_st.generation);
    let cookie_entries = kern.readdir_cookie_all(dir_ino).await.expect("DTF1 READDIR_COOKIE(39)");
    assert!(cookie_entries.iter().any(|(n, s)| n == "from-s3.bin" && s.ino == fuse_st.ino));

    // Verify DTF1 SETXATTR(21) with EXPECT_GEN (1<<31): stale gen -> EAGAIN, exact gen -> Ok!
    let stale_err = kern
        .setxattr_expect_gen(kern_lk.ino, DIGEST_XATTR, s3_sha_v1.as_bytes(), kern_gen + 999)
        .await
        .expect_err("SETXATTR EXPECT_GEN with stale gen MUST return EAGAIN");
    assert_eq!(stale_err, libc::EAGAIN as u32);
    kern.setxattr_expect_gen(kern_lk.ino, DIGEST_XATTR, s3_sha_v1.as_bytes(), kern_gen)
        .await
        .expect("SETXATTR EXPECT_GEN with matching gen must succeed");

    // S3 CopyObject -> visible on FUSE & Kernel
    let cp_r = s3
        .signed_req(
            Method::PUT,
            "/shared-dir/from-s3-copy.bin",
            &[("x-amz-copy-source", "/shared-dir/from-s3.bin")],
            Vec::new(),
        )
        .await;
    assert_eq!(cp_r.status, StatusCode::OK);
    let fuse_cp = fuse.lookup(dir_ino, "from-s3-copy.bin").await.expect("FUSE sees S3 copy");
    let fuse_cp_bytes = direct.direct_read_file(fuse_cp.ino, fuse_cp.size).await.unwrap();
    assert_eq!(sha256_hex(&fuse_cp_bytes), s3_sha_v1);
    let (kern_cp, _) = kern.getattr_with_gen(fuse_cp.ino).await.expect("Kernel sees S3 copy");
    assert_eq!(kern_cp.size, s3_data_v1.len() as u64);

    // S3 DELETE -> immediately gone on BOTH FUSE & Kernel!
    assert_eq!(
        s3.signed_req(Method::DELETE, "/shared-dir/from-s3-copy.bin", &[], Vec::new())
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        fuse.lookup(dir_ino, "from-s3-copy.bin").await.unwrap_err().0,
        libc::ENOENT
    );
    assert_eq!(
        kern.lookup(dir_ino, "from-s3-copy.bin").await.unwrap_err(),
        libc::ENOENT as u32
    );

    // --- Direction 3 & 4: FUSE create/write/in-place overwrite/shrink/rename/unlink -> S3 & Kernel ---
    let (fuse_f, fh) = fuse
        .create_open(
            dir_ino,
            "from-fuse.bin",
            0o644,
            (libc::O_CREAT | libc::O_RDWR) as u32,
            0,
        )
        .await
        .expect("FUSE CreateOpen");
    let fuse_v1 = deterministic_bytes(201, 200_000);
    direct
        .direct_write_file(fuse_f.ino, &fuse_v1, 0, 0)
        .await
        .expect("FUSE direct write v1");
    fuse.close(fh).await.expect("FUSE close");

    // Visible on S3 (`ListObjectsV2`, `HeadObject`, `GetObject` warms ReadPlanCache!)
    let list_s3 = s3
        .signed_req(Method::GET, "/shared-dir?list-type=2", &[], Vec::new())
        .await;
    assert!(xml_tag_values(&list_s3.text(), "Key").contains(&"from-fuse.bin".to_owned()));
    let head_v1 = s3
        .signed_req(Method::HEAD, "/shared-dir/from-fuse.bin", &[], Vec::new())
        .await;
    assert_eq!(head_v1.status, StatusCode::OK);
    let etag_v1 = head_v1.header("etag").unwrap().to_owned();
    let get_v1 = s3
        .signed_req(Method::GET, "/shared-dir/from-fuse.bin", &[], Vec::new())
        .await;
    assert_eq!(get_v1.status, StatusCode::OK);
    assert_eq!(sha256_hex(&get_v1.body), sha256_hex(&fuse_v1));

    // Also record Kernel gen before in-place overwrite.
    let (_, kern_gen_v1) = kern.getattr_with_gen(fuse_f.ino).await.unwrap();

    // FUSE in-place overwrite (SAME `ino`, new `generation`!) -> verify NDJSON push invalidates `dtfs-s3`'s ReadPlanCache!
    let inval_before = cluster
        .gateway()
        .metrics()
        .coherence_invalidations
        .load(Ordering::Relaxed);
    let fuse_v2 = deterministic_bytes(202, 200_000);
    direct
        .direct_write_file(fuse_f.ino, &fuse_v2, 0, 0)
        .await
        .expect("FUSE in-place overwrite v2");

    // Wait up to 1s for NDJSON coherence push to arrive at dtfs-s3 and invalidate ReadPlanCache!
    let push_deadline = Instant::now() + Duration::from_secs(1);
    while cluster
        .gateway()
        .metrics()
        .coherence_invalidations
        .load(Ordering::Relaxed)
        == inval_before
    {
        assert!(
            Instant::now() < push_deadline,
            "dtfs-s3 did not receive InodeDataChanged over /api/v1/coherence/stream!"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Even querying `data_plane.get_read_plan` with `min_generation = 0` MUST return the new generation
    // (proving NDJSON push ACTUALLY evicted the stale ReadPlanCache entry!).
    let auth = CallerAuth::new(ADMIN_TOK, None);
    let fresh_plan = cluster
        .gateway()
        .data_plane()
        .get_read_plan(&auth, fuse_f.ino, 0, fuse_v2.len(), 0)
        .await
        .expect("fresh read plan");
    assert!(
        fresh_plan.generation > kern_gen_v1,
        "ReadPlanCache returned stale generation {} (old {kern_gen_v1}) after coherence push!",
        fresh_plan.generation
    );

    // S3 GET returns V2 SHA-256 and CHANGED ETag!
    let get_v2 = s3
        .signed_req(Method::GET, "/shared-dir/from-fuse.bin", &[], Vec::new())
        .await;
    assert_eq!(get_v2.status, StatusCode::OK);
    let etag_v2 = get_v2.header("etag").unwrap().to_owned();
    assert_ne!(etag_v2, etag_v1, "ETag MUST change after external in-place overwrite");
    assert_eq!(sha256_hex(&get_v2.body), sha256_hex(&fuse_v2));

    // Kernel sees new generation too.
    let (_, kern_gen_v2) = kern.getattr_with_gen(fuse_f.ino).await.unwrap();
    assert!(kern_gen_v2 > kern_gen_v1);

    // FUSE shrink via gRPC `Truncate(ino, 4096)` -> immediately visible on BOTH S3 & Kernel!
    let shrunk = fuse.truncate(fuse_f.ino, 4096).await.expect("FUSE truncate shrink");
    assert_eq!(shrunk.size, 4096);
    let (kern_shrunk, kern_gen_v3) = kern.getattr_with_gen(fuse_f.ino).await.unwrap();
    assert_eq!(kern_shrunk.size, 4096);
    assert!(kern_gen_v3 > kern_gen_v2);
    let s3_shrunk = s3
        .signed_req(Method::GET, "/shared-dir/from-fuse.bin", &[], Vec::new())
        .await;
    assert_eq!(s3_shrunk.status, StatusCode::OK);
    assert_eq!(s3_shrunk.body.len(), 4096);
    assert_eq!(s3_shrunk.body, &fuse_v2[..4096]);
    assert_ne!(s3_shrunk.header("etag").unwrap(), etag_v2);

    // FUSE Rename -> visible on S3 & Kernel; FUSE Unlink -> gone on S3 & Kernel!
    fuse.rename(dir_ino, "from-fuse.bin", dir_ino, "from-fuse-renamed.bin")
        .await
        .expect("FUSE rename");
    assert_eq!(
        s3.signed_req(Method::HEAD, "/shared-dir/from-fuse.bin", &[], Vec::new())
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s3.signed_req(
            Method::HEAD,
            "/shared-dir/from-fuse-renamed.bin",
            &[],
            Vec::new()
        )
        .await
        .status,
        StatusCode::OK
    );
    assert!(kern.lookup(dir_ino, "from-fuse-renamed.bin").await.is_ok());

    fuse.unlink(dir_ino, "from-fuse-renamed.bin", false)
        .await
        .expect("FUSE unlink");
    assert_eq!(
        s3.signed_req(
            Method::HEAD,
            "/shared-dir/from-fuse-renamed.bin",
            &[],
            Vec::new()
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        kern.lookup(dir_ino, "from-fuse-renamed.bin").await.unwrap_err(),
        libc::ENOENT as u32
    );

    // --- Direction 5 & 6: Kernel DTF1 create/write/in-place overwrite/rename/unlink -> S3 & FUSE ---
    let kern_f = kern
        .create_file(dir_ino, "from-kern.bin")
        .await
        .expect("Kernel DTF1 CREATE");
    let kern_v1 = deterministic_bytes(301, 150_000);
    direct
        .direct_write_file(kern_f.ino, &kern_v1, 501, 0)
        .await
        .expect("Kernel direct write v1");

    // Visible on S3 & FUSE
    let s3_k1 = s3
        .signed_req(Method::GET, "/shared-dir/from-kern.bin", &[], Vec::new())
        .await;
    assert_eq!(s3_k1.status, StatusCode::OK);
    assert_eq!(sha256_hex(&s3_k1.body), sha256_hex(&kern_v1));
    let fuse_k1 = fuse.lookup(dir_ino, "from-kern.bin").await.unwrap();
    assert_eq!(fuse_k1.size, kern_v1.len() as u64);

    // Kernel in-place overwrite (same ino) -> visible on S3 & FUSE
    let kern_v2 = deterministic_bytes(302, 180_000);
    direct
        .direct_write_file(kern_f.ino, &kern_v2, 501, 0)
        .await
        .expect("Kernel direct overwrite v2");
    let s3_k2 = s3
        .signed_req(Method::GET, "/shared-dir/from-kern.bin", &[], Vec::new())
        .await;
    assert_eq!(s3_k2.status, StatusCode::OK);
    assert_eq!(sha256_hex(&s3_k2.body), sha256_hex(&kern_v2));
    assert_ne!(s3_k2.header("etag"), s3_k1.header("etag"));
    let fuse_k2 = fuse.stat(kern_f.ino).await.unwrap();
    assert_eq!(fuse_k2.size, kern_v2.len() as u64);
    assert!(fuse_k2.generation > fuse_k1.generation);

    // Kernel RENAME -> visible on S3 & FUSE; Kernel UNLINK -> gone on S3 & FUSE!
    kern.rename(dir_ino, "from-kern.bin", dir_ino, "from-kern-renamed.bin")
        .await
        .expect("Kernel RENAME");
    assert_eq!(
        s3.signed_req(Method::HEAD, "/shared-dir/from-kern.bin", &[], Vec::new())
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s3.signed_req(
            Method::HEAD,
            "/shared-dir/from-kern-renamed.bin",
            &[],
            Vec::new()
        )
        .await
        .status,
        StatusCode::OK
    );
    assert!(fuse.lookup(dir_ino, "from-kern-renamed.bin").await.is_ok());

    kern.unlink(dir_ino, "from-kern-renamed.bin")
        .await
        .expect("Kernel UNLINK");
    assert_eq!(
        s3.signed_req(
            Method::HEAD,
            "/shared-dir/from-kern-renamed.bin",
            &[],
            Vec::new()
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        fuse.lookup(dir_ino, "from-kern-renamed.bin").await.unwrap_err().0,
        libc::ENOENT
    );

    ensure_zero_server_data(&cluster.scrape_server_metrics().await);
}

// ============================================================================
// Test 2: Concurrent 3-Plane Writes in Same Directory (60 + 60 + 60 = 180 files)
//         + Simultaneous S3 ListObjectsV2 / DTF1 READDIR_COOKIE(39) / FUSE List
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coherence_concurrent_3_plane_writes_same_directory() {
    let cluster = MultiPlaneCluster::start("concurrent-180").await;
    let s3 = cluster.s3();
    let direct = cluster.direct();
    let fuse = cluster.fuse().await;

    assert_eq!(
        s3.signed_req(Method::PUT, "/shared-dir", &[], Vec::new())
            .await
            .status,
        StatusCode::OK
    );
    let dir_ino = fuse.lookup(1, "shared-dir").await.unwrap().ino;

    let stop_readers = Arc::new(AtomicBool::new(false));

    // Concurrent Reader 1: S3 ListObjectsV2
    let r_s3 = s3.clone();
    let stop1 = Arc::clone(&stop_readers);
    let reader_s3 = tokio::spawn(async move {
        let mut count = 0usize;
        while !stop1.load(Ordering::Relaxed) {
            let r = r_s3
                .signed_req(Method::GET, "/shared-dir?list-type=2", &[], Vec::new())
                .await;
            assert_eq!(r.status, StatusCode::OK);
            count += 1;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        count
    });

    // Concurrent Reader 2: Kernel DTF1 READDIR_COOKIE(39)
    let mut r_kern = cluster.kernel(601).await;
    let stop2 = Arc::clone(&stop_readers);
    let reader_kern = tokio::spawn(async move {
        let mut count = 0usize;
        while !stop2.load(Ordering::Relaxed) {
            let _ = r_kern
                .readdir_cookie_all(dir_ino)
                .await
                .expect("concurrent READDIR_COOKIE(39)");
            count += 1;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        count
    });

    // Concurrent Reader 3: FUSE gRPC List
    let r_fuse = cluster.fuse().await;
    let stop3 = Arc::clone(&stop_readers);
    let reader_fuse = tokio::spawn(async move {
        let mut count = 0usize;
        while !stop3.load(Ordering::Relaxed) {
            let _ = r_fuse.list_all(dir_ino).await.expect("concurrent FUSE List");
            count += 1;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        count
    });

    // Writer 1: S3 writes 60 files
    let w_s3 = s3.clone();
    let writer_s3 = tokio::spawn(async move {
        let mut expected = BTreeMap::<String, (usize, String)>::new();
        for i in 0..60u64 {
            let name = format!("s3-{i:02}.bin");
            let size = 4096 + (i as usize * 513);
            let data = deterministic_bytes(1000 + i, size);
            let sha = sha256_hex(&data);
            let r = w_s3
                .signed_req(Method::PUT, &format!("/shared-dir/{name}"), &[], data)
                .await;
            assert_eq!(r.status, StatusCode::OK, "S3 PUT {name} failed: {}", r.text());
            expected.insert(name, (size, sha));
        }
        expected
    });

    // Writer 2: FUSE gRPC + Direct-BOS writes 60 files
    let w_fuse = cluster.fuse().await;
    let w_direct_f = direct.clone();
    let writer_fuse = tokio::spawn(async move {
        let mut expected = BTreeMap::<String, (usize, String)>::new();
        for i in 0..60u64 {
            let name = format!("fuse-{i:02}.bin");
            let size = 4096 + (i as usize * 617);
            let data = deterministic_bytes(2000 + i, size);
            let sha = sha256_hex(&data);
            let (st, fh) = w_fuse
                .create_open(
                    dir_ino,
                    &name,
                    0o644,
                    (libc::O_CREAT | libc::O_RDWR) as u32,
                    0,
                )
                .await
                .expect("FUSE create_open");
            w_direct_f
                .direct_write_file(st.ino, &data, 0, 0)
                .await
                .expect("FUSE direct_write_file");
            w_fuse.close(fh).await.expect("FUSE close");
            expected.insert(name, (size, sha));
        }
        expected
    });

    // Writer 3: Kernel DTF1 + Direct-BOS writes 60 files
    let mut w_kern = cluster.kernel(602).await;
    let w_direct_k = direct.clone();
    let writer_kern = tokio::spawn(async move {
        let mut expected = BTreeMap::<String, (usize, String)>::new();
        for i in 0..60u64 {
            let name = format!("kern-{i:02}.bin");
            let size = 4096 + (i as usize * 709);
            let data = deterministic_bytes(3000 + i, size);
            let sha = sha256_hex(&data);
            let st = w_kern.create_file(dir_ino, &name).await.expect("Kernel CREATE");
            w_direct_k
                .direct_write_file(st.ino, &data, 602, 0)
                .await
                .expect("Kernel direct_write_file");
            expected.insert(name, (size, sha));
        }
        expected
    });

    let (e1, e2, e3) = tokio::join!(writer_s3, writer_fuse, writer_kern);
    stop_readers.store(true, Ordering::Relaxed);
    let _ = tokio::join!(reader_s3, reader_kern, reader_fuse);

    let mut all_expected = BTreeMap::new();
    all_expected.extend(e1.unwrap());
    all_expected.extend(e2.unwrap());
    all_expected.extend(e3.unwrap());
    assert_eq!(all_expected.len(), 180, "expected 180 total files");

    // Verify 180/180 files across ALL 3 planes!
    // 1. S3 ListObjectsV2 + GetObject SHA-256
    let list_s3 = s3
        .signed_req(Method::GET, "/shared-dir?list-type=2&max-keys=1000", &[], Vec::new())
        .await;
    assert_eq!(list_s3.status, StatusCode::OK);
    let s3_keys = xml_tag_values(&list_s3.text(), "Key");
    assert_eq!(s3_keys.len(), 180, "S3 ListObjectsV2 must see all 180 files");

    // 2. FUSE gRPC List
    let fuse_entries = fuse.list_all(dir_ino).await.unwrap();
    assert_eq!(fuse_entries.len(), 180, "FUSE List must see all 180 files");
    let fuse_map: HashMap<String, FuseStat> = fuse_entries.into_iter().collect();

    // 3. Kernel DTF1 READDIR_COOKIE(39)
    let mut verify_kern = cluster.kernel(603).await;
    let kern_entries = verify_kern.readdir_cookie_all(dir_ino).await.unwrap();
    assert_eq!(
        kern_entries.len(),
        180,
        "Kernel READDIR_COOKIE(39) must see all 180 files"
    );
    let kern_map: HashMap<String, Dtf1Stat> = kern_entries.into_iter().collect();

    // Verify exact filenames, sizes, and SHA-256 across all 3 planes for ALL 180 files!
    for (name, (exp_sz, exp_sha)) in &all_expected {
        let fs_st = fuse_map.get(name).expect("FUSE missing file");
        let kn_st = kern_map.get(name).expect("Kernel missing file");
        assert_eq!(fs_st.ino, kn_st.ino);
        assert_eq!(fs_st.size, *exp_sz as u64);
        assert_eq!(kn_st.size, *exp_sz as u64);

        let direct_bytes = direct.direct_read_file(fs_st.ino, fs_st.size).await.unwrap();
        assert_eq!(&sha256_hex(&direct_bytes), exp_sha, "Direct-BOS SHA mismatch for {name}");

        let s3_get = s3
            .signed_req(Method::GET, &format!("/shared-dir/{name}"), &[], Vec::new())
            .await;
        assert_eq!(s3_get.status, StatusCode::OK);
        assert_eq!(s3_get.body.len(), *exp_sz);
        assert_eq!(&sha256_hex(&s3_get.body), exp_sha, "S3 GET SHA mismatch for {name}");
    }

    ensure_zero_server_data(&cluster.scrape_server_metrics().await);
}

// ============================================================================
// Test 3: Contended Same-File Atomic Convergence Across S3 + FUSE + Kernel (30 rounds)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coherence_contended_same_file_atomic_convergence() {
    let cluster = MultiPlaneCluster::start("contended-hot").await;
    let s3 = cluster.s3();
    let direct = cluster.direct();
    let fuse = cluster.fuse().await;

    assert_eq!(
        s3.signed_req(Method::PUT, "/shared-dir", &[], Vec::new())
            .await
            .status,
        StatusCode::OK
    );
    let dir_ino = fuse.lookup(1, "shared-dir").await.unwrap().ino;

    // Seed `/shared-dir/hot.bin` with valid tagged payload.
    let seed_payload = make_tagged_payload(0, 0, 65_536);
    assert_eq!(
        s3.signed_req(Method::PUT, "/shared-dir/hot.bin", &[], seed_payload)
            .await
            .status,
        StatusCode::OK
    );

    let stop_readers = Arc::new(AtomicBool::new(false));

    // Concurrent S3 Reader: every GET must return a complete, uncorrupted tagged payload (never EIO, never spliced!).
    let rs3 = s3.clone();
    let stop_r1 = Arc::clone(&stop_readers);
    let reader_s3 = tokio::spawn(async move {
        let mut verified = 0usize;
        while !stop_r1.load(Ordering::Relaxed) {
            let r = rs3
                .signed_req(Method::GET, "/shared-dir/hot.bin", &[], Vec::new())
                .await;
            assert_eq!(
                r.status,
                StatusCode::OK,
                "concurrent S3 GET hot.bin failed: HTTP {} {}",
                r.status,
                r.text()
            );
            verify_tagged_payload(&r.body).expect("S3 reader saw corrupted/spliced payload!");
            verified += 1;
        }
        verified
    });

    // Concurrent Direct-BOS Reader (FUSE Lookup -> Direct-BOS Read): every read must be valid & uncorrupted!
    let rfuse = cluster.fuse().await;
    let rdirect = direct.clone();
    let stop_r2 = Arc::clone(&stop_readers);
    let reader_direct = tokio::spawn(async move {
        let mut verified = 0usize;
        while !stop_r2.load(Ordering::Relaxed) {
            let st = rfuse.lookup(dir_ino, "hot.bin").await.expect("FUSE lookup hot.bin");
            let bytes = rdirect
                .direct_read_file(st.ino, st.size)
                .await
                .expect("Direct-BOS read hot.bin must not fail");
            verify_tagged_payload(&bytes).expect("Direct-BOS reader saw corrupted/spliced payload!");
            verified += 1;
        }
        verified
    });

    // Writer 1: S3 overwrites `/shared-dir/hot.bin` 30 times
    let ws3 = s3.clone();
    let w1 = tokio::spawn(async move {
        for round in 1..=30u32 {
            let len = 32_768 + ((round as usize % 7) * 16_384);
            let payload = make_tagged_payload(1, round, len);
            let r = ws3
                .signed_req(Method::PUT, "/shared-dir/hot.bin", &[], payload)
                .await;
            assert_eq!(r.status, StatusCode::OK, "S3 hot overwrite round {round} failed");
        }
    });

    // Writer 2: FUSE overwrites `/shared-dir/hot.bin` 30 times atomically (create tmp + direct commit + rename)
    let wfuse = cluster.fuse().await;
    let wdirect_f = direct.clone();
    let w2 = tokio::spawn(async move {
        for round in 1..=30u32 {
            let tmp_name = format!(".fuse-tmp-{round}");
            let len = 40_960 + ((round as usize % 5) * 20_480);
            let payload = make_tagged_payload(2, round, len);
            let (st, fh) = wfuse
                .create_open(
                    dir_ino,
                    &tmp_name,
                    0o644,
                    (libc::O_CREAT | libc::O_RDWR) as u32,
                    0,
                )
                .await
                .expect("FUSE create tmp");
            wdirect_f
                .direct_write_file(st.ino, &payload, 0, 0)
                .await
                .expect("FUSE write tmp");
            wfuse.close(fh).await.expect("FUSE close tmp");
            wfuse
                .rename(dir_ino, &tmp_name, dir_ino, "hot.bin")
                .await
                .expect("FUSE atomic rename over hot.bin");
        }
    });

    // Writer 3: Kernel DTF1 overwrites `/shared-dir/hot.bin` 30 times atomically (CREATE tmp + direct commit + RENAME)
    let mut wkern = cluster.kernel(701).await;
    let wdirect_k = direct.clone();
    let w3 = tokio::spawn(async move {
        for round in 1..=30u32 {
            let tmp_name = format!(".kern-tmp-{round}");
            let len = 49_152 + ((round as usize % 6) * 12_288);
            let payload = make_tagged_payload(3, round, len);
            let st = wkern
                .create_file(dir_ino, &tmp_name)
                .await
                .expect("Kernel CREATE tmp");
            wdirect_k
                .direct_write_file(st.ino, &payload, 701, 0)
                .await
                .expect("Kernel write tmp");
            wkern
                .rename(dir_ino, &tmp_name, dir_ino, "hot.bin")
                .await
                .expect("Kernel atomic RENAME over hot.bin");
        }
    });

    let (r1, r2, r3) = tokio::join!(w1, w2, w3);
    r1.unwrap();
    r2.unwrap();
    r3.unwrap();

    stop_readers.store(true, Ordering::Relaxed);
    let s3_reads = reader_s3.await.unwrap();
    let direct_reads = reader_direct.await.unwrap();
    assert!(s3_reads > 0, "expected concurrent S3 reads during contention");
    assert!(direct_reads > 0, "expected concurrent Direct-BOS reads during contention");

    // Once settled, ALL 3 planes MUST converge to exact same generation, size, and SHA-256!
    let final_s3 = s3
        .signed_req(Method::GET, "/shared-dir/hot.bin", &[], Vec::new())
        .await;
    assert_eq!(final_s3.status, StatusCode::OK);
    verify_tagged_payload(&final_s3.body).expect("final S3 payload must be valid");
    let final_sha = sha256_hex(&final_s3.body);
    let final_size = final_s3.body.len() as u64;

    let final_fuse = fuse.lookup(dir_ino, "hot.bin").await.unwrap();
    let final_fuse_bytes = direct
        .direct_read_file(final_fuse.ino, final_fuse.size)
        .await
        .unwrap();
    assert_eq!(final_fuse.size, final_size);
    assert_eq!(sha256_hex(&final_fuse_bytes), final_sha);

    let mut verify_kern = cluster.kernel(702).await;
    let final_kern_lk = verify_kern.lookup(dir_ino, "hot.bin").await.unwrap();
    let (final_kern_st, final_kern_gen) = verify_kern
        .getattr_with_gen(final_kern_lk.ino)
        .await
        .unwrap();
    assert_eq!(final_kern_st.ino, final_fuse.ino);
    assert_eq!(final_kern_st.size, final_size);
    assert_eq!(final_kern_gen, final_fuse.generation);

    // Also verify S3 ETag embeds the exact converged generation!
    let s3_etag = final_s3.header("etag").unwrap();
    let etag_gen = dtfs_s3::multipart::parse_etag_generation(s3_etag);
    assert_eq!(
        etag_gen, final_fuse.generation,
        "S3 ETag generation {etag_gen} must equal FUSE/Kernel generation {}",
        final_fuse.generation
    );

    ensure_zero_server_data(&cluster.scrape_server_metrics().await);
}

// ============================================================================
// Test 4: Adaptive SingleWriter Fast Path -> Sub-100ms Recall & Concurrent Write
//         -> Automatic Idle Re-Promotion -> Frozen Writer Timeout Fence (ESTALE)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coherence_adaptive_single_writer_fastpath_recall_repromote_and_timeout_fence() {
    let cluster = MultiPlaneCluster::start("adaptive-sw-recall").await;
    let s3 = cluster.s3();
    let direct = cluster.direct();
    let fuse = cluster.fuse().await;

    // Create `/fast-bucket` via S3 BEFORE acquiring SingleWriter lease.
    assert_eq!(
        s3.signed_req(Method::PUT, "/fast-bucket", &[], Vec::new())
            .await
            .status,
        StatusCode::OK
    );
    let fast_ino = fuse.lookup(1, "fast-bucket").await.unwrap().ino;

    // Wait > 450 ms after bucket creation so `last_other_activity_ns` cools down and
    // sole Client A is immediately eligible for SingleWriter fast path!
    tokio::time::sleep(Duration::from_millis(450)).await;

    // =========================================================================
    // Phase A: SingleWriter Fast Path (`mode == SingleWriter`, 0 recalls)
    // =========================================================================
    let status0 = direct.coherence_status().await;
    let (mut stream_rx, stream_task) = direct
        .open_coherence_stream(101, status0.current_seq)
        .await;

    let lease_a = direct
        .coherence_lease(&CoherenceLeaseRequest {
            mount_id: 101,
            root_ino: fast_ino,
            client_kind: CoherenceClientKind::Fuse,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            release: false,
        })
        .await;
    assert_eq!(
        lease_a.mode,
        CoherenceMode::SingleWriter,
        "sole writer on idle /fast-bucket MUST be granted SingleWriter"
    );
    let e1 = lease_a.lease_epoch;
    assert!(e1 > 0);

    // Rapid single-writer writes succeed with 0 recalls!
    let (seed_st, seed_fh) = fuse
        .create_open(
            fast_ino,
            "sw-fast.bin",
            0o644,
            (libc::O_CREAT | libc::O_RDWR) as u32,
            101,
        )
        .await
        .unwrap();
    for round in 0..10u64 {
        let data = deterministic_bytes(900 + round, 16_384);
        direct
            .direct_write_file(seed_st.ino, &data, 101, e1)
            .await
            .expect("SingleWriter fast-path write must succeed");
    }
    fuse.close(seed_fh).await.unwrap();
    assert_eq!(
        direct.coherence_status().await.recalls_total,
        0,
        "SingleWriter fast-path writes must incur 0 recalls"
    );

    // =========================================================================
    // Phase B: S3 Arrival -> Sub-50ms Recall Push -> Flush + Ack -> Seamless S3 Read & Write
    // =========================================================================
    // Client A creates `a.txt` metadata, holding unflushed local bytes in memory buffer.
    let (a_st, a_fh) = fuse
        .create_open(
            fast_ino,
            "a.txt",
            0o644,
            (libc::O_CREAT | libc::O_RDWR) as u32,
            101,
        )
        .await
        .unwrap();
    let unflushed_a = b"freshly-flushed-on-recall-payload-v1".to_vec();

    // Start S3 GET `/fast-bucket/a.txt` while Client A holds SingleWriter!
    let s3_start = Instant::now();
    let s3_for_get = s3.clone();
    let s3_get_task = tokio::spawn(async move {
        s3_for_get
            .signed_req(Method::GET, "/fast-bucket/a.txt", &[], Vec::new())
            .await
    });

    // Client A receives `RecallToShared` over `/api/v1/coherence/stream` in < 50 ms!
    let recall_ev = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let ev = stream_rx.recv().await.expect("coherence stream open");
            if ev.kind == CoherenceEventKind::RecallToShared && ev.target_mount_id == 101 {
                return ev;
            }
        }
    })
    .await
    .expect("Client A MUST receive RecallToShared over /api/v1/coherence/stream");
    let recall_arrival = s3_start.elapsed();
    assert!(
        recall_arrival < Duration::from_millis(50),
        "RecallToShared arrival took {:?}, expected < 50 ms",
        recall_arrival
    );

    // Client A flushes `a.txt` to BOS + `commit-batch`, then sends `coherence/ack`!
    direct
        .direct_write_file(a_st.ino, &unflushed_a, 101, e1)
        .await
        .expect("flush a.txt during recall");
    fuse.close(a_fh).await.unwrap();

    let ack = direct
        .coherence_ack(&CoherenceAckRequest {
            mount_id: 101,
            lease_epoch: recall_ev.lease_epoch,
            flushed: true,
        })
        .await;
    assert!(ack.accepted, "coherence/ack must be accepted");
    assert_eq!(ack.mode, CoherenceMode::SharedCoherent);

    // S3 GET unblocks immediately and reads the exact freshly-flushed `a.txt`!
    let s3_get_resp = s3_get_task.await.unwrap();
    let total_recall_latency = s3_start.elapsed();
    assert_eq!(
        s3_get_resp.status,
        StatusCode::OK,
        "S3 GET a.txt after recall failed: {}",
        s3_get_resp.text()
    );
    assert_eq!(
        s3_get_resp.body, unflushed_a,
        "S3 MUST observe exact bytes flushed by Client A before coherence/ack"
    );
    assert!(
        total_recall_latency < Duration::from_millis(500),
        "total recall+flush+ack+S3 GET latency {:?} exceeded 500 ms",
        total_recall_latency
    );

    // S3 immediately writes `b.txt` concurrently with ZERO EACCES!
    let b_payload = b"written-by-s3-in-shared-coherent-mode".to_vec();
    let s3_put_b = s3
        .signed_req(Method::PUT, "/fast-bucket/b.txt", &[], b_payload.clone())
        .await;
    assert_eq!(
        s3_put_b.status,
        StatusCode::OK,
        "S3 PUT b.txt must succeed with 0 EACCES in SharedCoherent mode: {}",
        s3_put_b.text()
    );
    let b_st = fuse.lookup(fast_ino, "b.txt").await.unwrap();
    assert_eq!(
        direct.direct_read_file(b_st.ino, b_st.size).await.unwrap(),
        b_payload
    );

    // =========================================================================
    // Phase C: Idle Re-Promotion Back to SingleWriter (`DTFS_COHERENCE_REPROMOTE_MS=400`)
    // =========================================================================
    // S3 stops accessing `/fast-bucket`. Wait > 500 ms and watch for automatic `PromoteSingleWriter`
    // (triggered by `dtfs-claim-sweep` every 1s or Client A's periodic lease heartbeat)!
    let promo_ev = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let ev = stream_rx.recv().await.expect("coherence stream open");
            if ev.kind == CoherenceEventKind::PromoteSingleWriter && ev.target_mount_id == 101 {
                return ev;
            }
        }
    })
    .await
    .expect("Client A MUST automatically re-promote to SingleWriter after idle cooldown");
    let e2 = promo_ev.lease_epoch;
    assert!(e2 > e1, "re-promoted lease_epoch {e2} must exceed E1 ({e1})");

    let st_after_promo = direct.coherence_status().await;
    assert!(
        st_after_promo.repromotions_total >= 1,
        "repromotions_total must be >= 1, got {}",
        st_after_promo.repromotions_total
    );
    assert_eq!(st_after_promo.active_single_writers, 1);
    let sess_101 = st_after_promo
        .sessions
        .iter()
        .find(|s| s.mount_id == 101)
        .expect("mount 101 session");
    assert_eq!(sess_101.mode, CoherenceMode::SingleWriter);
    assert_eq!(sess_101.lease_epoch, e2);

    // =========================================================================
    // Phase D: Dead/Frozen Writer Bounded Timeout Fence — Zero Deadlock + ESTALE
    // =========================================================================
    // Client A holds SingleWriter (E2) and intentionally IGNORES `RecallToShared`!
    // S3 fires 16 concurrent requests to `/fast-bucket` — ALL 16 MUST complete in <= 1500 ms!
    let timeouts_before = st_after_promo.recall_timeouts_total;
    let burst_start = Instant::now();
    let mut burst_tasks = Vec::with_capacity(16);
    for idx in 0..16u32 {
        let c = s3.clone();
        burst_tasks.push(tokio::spawn(async move {
            if idx % 2 == 0 {
                c.signed_req(Method::GET, "/fast-bucket/a.txt", &[], Vec::new())
                    .await
            } else {
                c.signed_req(
                    Method::PUT,
                    &format!("/fast-bucket/burst-{idx}.txt"),
                    &[],
                    format!("burst-payload-{idx}").into_bytes(),
                )
                .await
            }
        }));
    }
    for (idx, t) in burst_tasks.into_iter().enumerate() {
        let resp = t.await.unwrap();
        assert_eq!(
            resp.status,
            StatusCode::OK,
            "S3 burst request #{idx} failed during frozen-writer timeout: HTTP {} {}",
            resp.status,
            resp.text()
        );
    }
    let burst_elapsed = burst_start.elapsed();
    assert!(
        burst_elapsed <= Duration::from_millis(1500),
        "16 concurrent S3 requests took {:?}, exceeded bounded 1500 ms timeout fence!",
        burst_elapsed
    );

    let st_after_timeout = direct.coherence_status().await;
    assert!(
        st_after_timeout.recall_timeouts_total > timeouts_before,
        "recall_timeouts_total MUST increment on frozen writer timeout"
    );

    // Frozen Client A later tries `commit-batch` with stale fenced `claim_epoch = E2` -> MUST fail with ESTALE!
    let late_data = b"late-write-from-frozen-client".to_vec();
    let fence_err = direct
        .direct_write_file(a_st.ino, &late_data, 101, e2)
        .await
        .expect_err("frozen Client A late commit-batch with fenced E2 MUST be rejected!");
    assert_eq!(
        fence_err.1,
        libc::ESTALE,
        "expected ESTALE for fenced claim_epoch={e2}, got {:?}",
        fence_err
    );

    // Clean up stream task and verify zero server data bytes.
    stream_task.abort();
    ensure_zero_server_data(&cluster.scrape_server_metrics().await);
}
