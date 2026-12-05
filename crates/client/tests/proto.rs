//! gRPC metadata transport contract (proto/fuse/v1, FROZEN).
//!
//! A real tonic mock server verifies: per-call bearer auth, true concurrent
//! RPCs over the shared connection pool, pool scaling, errno/status mapping,
//! admission retry (EAGAIN/EBUSY) and the no-replay rule for mutations on
//! transport failures.
use dtfs_client::{
    pb, FuseClient, MetaBatcher, MetaOp, DEFAULT_RPC_CONNECTIONS, LIST_MAX_ENTRIES, MAX_BATCH_ITEMS,
};
use std::{
    collections::{HashMap, HashSet},
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use tokio::sync::Notify;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

#[derive(Default)]
struct MockState {
    calls: Mutex<Vec<(String, usize)>>,
    stat_inflight: AtomicUsize,
    stat_max: AtomicUsize,
    stat_target: AtomicUsize,
    stat_gate: Notify,
    stat_unavailable: AtomicUsize,
    stat_busy: AtomicUsize,
    open_eagain: AtomicUsize,
    claim_granted: Mutex<bool>,
    claim_busy: AtomicBool,
    list_total: AtomicUsize,
    /// Entries returned per `List` page (defaults to the historic 2).
    list_page: AtomicUsize,
    /// Ignore the request offset and replay the first `list_page` entries:
    /// models a server whose cursor is stuck.
    list_stuck: AtomicBool,
    /// Every `ListRequest.offset`, in call order.
    list_offsets: Mutex<Vec<u64>>,
    /// Serialize handlers per client connection (a per-connection bottleneck),
    /// so pool scaling is observable in wall-clock time.
    per_connection: AtomicBool,
    rpc_sleep_ms: AtomicU64,
    ports: Mutex<HashSet<u16>>,
    conn_locks: Mutex<HashMap<u16, Arc<tokio::sync::Mutex<()>>>>,
    batch_calls: AtomicUsize,
    batch_sizes: Mutex<Vec<usize>>,
    batch_delay_ms: AtomicU64,
    /// Per-call server hold for `unlink`, consumed front to back (A3-14
    /// permit-wait test: one long-held call saturates the concurrency gate).
    unlink_hold_ms: Mutex<Vec<u64>>,
    /// Observed `x-dtfs-mount` header values on incoming RPCs.
    observed_mounts: Mutex<Vec<Option<String>>>,
}

#[derive(Clone, Default)]
struct Mock {
    state: Arc<MockState>,
}

impl Mock {
    fn bump(&self, op: &str) {
        let mut calls = self.state.calls.lock().unwrap();
        if let Some((_, count)) = calls.iter_mut().find(|(name, _)| name == op) {
            *count += 1;
        } else {
            calls.push((op.to_owned(), 1));
        }
    }

    fn count(&self, op: &str) -> usize {
        self.state
            .calls
            .lock()
            .unwrap()
            .iter()
            .find(|(name, _)| name == op)
            .map(|(_, count)| *count)
            .unwrap_or(0)
    }
}

fn stat_reply(ino: u64) -> pb::Stat {
    pb::Stat {
        ino,
        size: 4096,
        mode: 0o644,
        uid: 0,
        gid: 0,
        nlink: 1,
        kind: 1,
        rdev: 0,
        atime_ns: 1,
        mtime_ns: 2,
        ctime_ns: 3,
        generation: 1,
        xattr_hint: 0,
    }
}

fn ok<T: Default>(payload: T) -> Response<T> {
    Response::new(payload)
}

#[tonic::async_trait]
impl pb::fuse_server::Fuse for Mock {

    // Additive v1 2026-11-16 (`MountPrefetch`): these mocks do not serve
    // mount-time prefetch; the client treats UNIMPLEMENTED as "not supported"
    // and falls back to ordinary RPCs.
    type MountPrefetchStream = std::pin::Pin<
        Box<
            dyn tokio_stream::Stream<
                    Item = std::result::Result<pb::MountPrefetchItem, Status>,
                > + Send
                + 'static,
        >,
    >;

    async fn mount_prefetch(
        &self,
        _: Request<pb::MountPrefetchRequest>,
    ) -> std::result::Result<Response<Self::MountPrefetchStream>, Status> {
        self.bump("mount_prefetch");
        Err(Status::unimplemented("mock"))
    }

    async fn admin_rpc(
        &self,
        _: Request<pb::AdminRpcRequest>,
    ) -> std::result::Result<Response<pb::AdminRpcReply>, Status> {
        Err(Status::unimplemented("mock admin_rpc"))
    }


    async fn stat(
        &self,
        request: Request<pb::StatRequest>,
    ) -> std::result::Result<Response<pb::StatReply>, Status> {
        self.bump("stat");
        self.state.observed_mounts.lock().unwrap().push(
            request
                .metadata()
                .get("x-dtfs-mount")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
        );
        if self
            .state
            .stat_busy
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Ok(ok(pb::StatReply {
                errno: 11, // EAGAIN: admission pressure, not executed
                message: "busy".into(),
                stat: None,
            }));
        }
        if self
            .state
            .stat_unavailable
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(Status::unavailable("authority restarting"));
        }
        let remote = request.remote_addr();
        if let Some(addr) = remote {
            self.state.ports.lock().unwrap().insert(addr.port());
        }
        let inflight = self.state.stat_inflight.fetch_add(1, Ordering::SeqCst) + 1;
        self.state.stat_max.fetch_max(inflight, Ordering::SeqCst);
        let target = self.state.stat_target.load(Ordering::SeqCst);
        if inflight < target {
            // Hold every handler until the full cohort is in flight; this
            // proves requests are multiplexed, not serialized.
            let _ = tokio::time::timeout(Duration::from_secs(3), async {
                while self.state.stat_inflight.load(Ordering::SeqCst) < target {
                    self.state.stat_gate.notified().await;
                }
            })
            .await;
        }
        self.state.stat_gate.notify_waiters();
        if self.state.per_connection.load(Ordering::SeqCst) {
            if let Some(addr) = remote {
                let lock = self
                    .state
                    .conn_locks
                    .lock()
                    .unwrap()
                    .entry(addr.port())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                    .clone();
                let _guard = lock.lock().await;
                tokio::time::sleep(Duration::from_millis(
                    self.state.rpc_sleep_ms.load(Ordering::SeqCst),
                ))
                .await;
            }
        } else {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        self.state.stat_inflight.fetch_sub(1, Ordering::SeqCst);
        Ok(ok(pb::StatReply {
            errno: 0,
            message: String::new(),
            stat: Some(stat_reply(request.into_inner().ino)),
        }))
    }

    async fn open(
        &self,
        request: Request<pb::OpenRequest>,
    ) -> std::result::Result<Response<pb::OpenReply>, Status> {
        self.bump("open");
        if self
            .state
            .open_eagain
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Ok(ok(pb::OpenReply {
                errno: libc::EAGAIN,
                message: "admission backpressure".into(),
                fh: 0,
            }));
        }
        Ok(ok(pb::OpenReply {
            errno: 0,
            message: String::new(),
            fh: 42 + request.into_inner().ino,
        }))
    }

    async fn rename(
        &self,
        _: Request<pb::RenameRequest>,
    ) -> std::result::Result<Response<pb::RenameReply>, Status> {
        self.bump("rename");
        Err(Status::unavailable("connection lost after dispatch"))
    }

    async fn unlink(
        &self,
        _: Request<pb::UnlinkRequest>,
    ) -> std::result::Result<Response<pb::UnlinkReply>, Status> {
        self.bump("unlink");
        let hold = {
            let mut holds = self.state.unlink_hold_ms.lock().unwrap();
            if holds.is_empty() {
                0
            } else {
                holds.remove(0)
            }
        };
        if hold > 0 {
            tokio::time::sleep(Duration::from_millis(hold)).await;
        }
        Ok(ok(pb::UnlinkReply {
            errno: libc::ENOENT,
            message: "no such entry".into(),
        }))
    }

    async fn lookup(
        &self,
        request: Request<pb::LookupRequest>,
    ) -> std::result::Result<Response<pb::LookupReply>, Status> {
        self.bump("lookup");
        let request = request.into_inner();
        if request.name.is_empty() {
            return Ok(ok(pb::LookupReply {
                errno: libc::ENOENT,
                message: "empty name".into(),
                stat: None,
            }));
        }
        Ok(ok(pb::LookupReply {
            errno: 0,
            message: String::new(),
            stat: Some(stat_reply(500 + request.name.len() as u64)),
        }))
    }

    async fn list(
        &self,
        request: Request<pb::ListRequest>,
    ) -> std::result::Result<Response<pb::ListReply>, Status> {
        self.bump("list");
        let request = request.into_inner();
        self.state.list_offsets.lock().unwrap().push(request.offset);
        let total = self.state.list_total.load(Ordering::SeqCst);
        let configured = self.state.list_page.load(Ordering::SeqCst);
        let page = if configured == 0 { 2 } else { configured };
        let offset = if self.state.list_stuck.load(Ordering::SeqCst) {
            0
        } else {
            request.offset as usize
        };
        let mut entries = Vec::new();
        let end = (offset + page).min(total);
        for index in offset..end {
            entries.push(pb::DirEntry {
                name: format!("entry-{index}").into_bytes(),
                stat: Some(stat_reply(100 + index as u64)),
            });
        }
        Ok(ok(pb::ListReply {
            errno: 0,
            message: String::new(),
            entries,
        }))
    }

    async fn claim(
        &self,
        request: Request<pb::ClaimRequest>,
    ) -> std::result::Result<Response<pb::ClaimReply>, Status> {
        self.bump("claim");
        if self.state.claim_busy.load(Ordering::SeqCst) {
            return Ok(ok(pb::ClaimReply {
                errno: libc::EBUSY,
                message: "claim root intersects an existing claim".into(),
                epoch: 0,
                lease_seconds: 0,
                granted_flags: 0,
            }));
        }
        let request = request.into_inner();
        let granted = *self.state.claim_granted.lock().unwrap();
        Ok(ok(pb::ClaimReply {
            errno: 0,
            message: String::new(),
            epoch: 7,
            lease_seconds: 120,
            granted_flags: if granted && request.exclusive { 1 } else { 0 },
        }))
    }

    async fn claim_release(
        &self,
        _: Request<pb::ClaimReleaseRequest>,
    ) -> std::result::Result<Response<pb::ClaimReleaseReply>, Status> {
        self.bump("claim_release");
        Ok(ok(pb::ClaimReleaseReply {
            errno: 0,
            message: String::new(),
        }))
    }

    async fn who_am_i(
        &self,
        _: Request<pb::WhoAmIRequest>,
    ) -> std::result::Result<Response<pb::WhoAmIReply>, Status> {
        self.bump("whoami");
        Ok(ok(pb::WhoAmIReply {
            errno: 0,
            message: String::new(),
            uid: 0,
            gid: 0,
            username: "root".into(),
        }))
    }

    async fn metadata_batch(
        &self,
        request: Request<pb::MetadataBatchRequest>,
    ) -> std::result::Result<Response<pb::MetadataBatchReply>, Status> {
        let request = request.into_inner();
        self.bump("metadata_batch");
        self.state.batch_calls.fetch_add(1, Ordering::SeqCst);
        self.state
            .batch_sizes
            .lock()
            .unwrap()
            .push(request.ops.len());
        let delay = self.state.batch_delay_ms.load(Ordering::SeqCst);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        let mut results = Vec::with_capacity(request.ops.len());
        for op in request.ops {
            results.push(match op.op {
                // Test hook: a create for a file literally named "deny" gets a
                // per-item EACCES while every other item succeeds.
                Some(pb::metadata_op::Op::CreateOpen(create)) if create.name == b"deny" => {
                    pb::MetadataOpResult {
                        errno: 13, // EACCES
                        message: "denied by mock".into(),
                        stat: None,
                        fh: 0,
                        created: false,
                    }
                }
                Some(pb::metadata_op::Op::CreateOpen(_)) => pb::MetadataOpResult {
                    errno: 0,
                    message: String::new(),
                    stat: Some(stat_reply(4242)),
                    fh: 7000,
                    created: true,
                },
                Some(pb::metadata_op::Op::Close(close)) => pb::MetadataOpResult {
                    errno: 0,
                    message: String::new(),
                    stat: None,
                    fh: close.fh,
                    created: false,
                },
                Some(_) => pb::MetadataOpResult {
                    errno: 0,
                    message: String::new(),
                    stat: Some(stat_reply(4242)),
                    fh: 0,
                    created: false,
                },
                None => pb::MetadataOpResult {
                    errno: 22, // EINVAL
                    message: "empty metadata op".into(),
                    stat: None,
                    fh: 0,
                    created: false,
                },
            });
        }
        Ok(ok(pb::MetadataBatchReply {
            errno: 0,
            message: String::new(),
            results,
        }))
    }

    async fn create_open(
        &self,
        _: Request<pb::CreateOpenRequest>,
    ) -> std::result::Result<Response<pb::CreateOpenReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn mkdir(
        &self,
        _: Request<pb::MkdirRequest>,
    ) -> std::result::Result<Response<pb::MkdirReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn mknod(
        &self,
        _: Request<pb::MknodRequest>,
    ) -> std::result::Result<Response<pb::MknodReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn symlink(
        &self,
        _: Request<pb::SymlinkRequest>,
    ) -> std::result::Result<Response<pb::SymlinkReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn readlink(
        &self,
        _: Request<pb::ReadlinkRequest>,
    ) -> std::result::Result<Response<pb::ReadlinkReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn close(
        &self,
        _: Request<pb::CloseRequest>,
    ) -> std::result::Result<Response<pb::CloseReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn truncate(
        &self,
        _: Request<pb::TruncateRequest>,
    ) -> std::result::Result<Response<pb::TruncateReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn set_attr(
        &self,
        _: Request<pb::SetAttrRequest>,
    ) -> std::result::Result<Response<pb::SetAttrReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn link(
        &self,
        _: Request<pb::LinkRequest>,
    ) -> std::result::Result<Response<pb::LinkReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn flush(
        &self,
        _: Request<pb::FlushRequest>,
    ) -> std::result::Result<Response<pb::FlushReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn fsync(
        &self,
        _: Request<pb::FsyncRequest>,
    ) -> std::result::Result<Response<pb::FsyncReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn fallocate(
        &self,
        _: Request<pb::FallocateRequest>,
    ) -> std::result::Result<Response<pb::FallocateReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn lseek(
        &self,
        _: Request<pb::LseekRequest>,
    ) -> std::result::Result<Response<pb::LseekReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn access(
        &self,
        _: Request<pb::AccessRequest>,
    ) -> std::result::Result<Response<pb::AccessReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn stat_fs(
        &self,
        _: Request<pb::StatFsRequest>,
    ) -> std::result::Result<Response<pb::StatFsReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn get_xattr(
        &self,
        _: Request<pb::XattrRequest>,
    ) -> std::result::Result<Response<pb::XattrReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn set_xattr(
        &self,
        _: Request<pb::XattrSetRequest>,
    ) -> std::result::Result<Response<pb::XattrOpReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn list_xattr(
        &self,
        _: Request<pb::XattrRequest>,
    ) -> std::result::Result<Response<pb::XattrListReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn remove_xattr(
        &self,
        _: Request<pb::XattrRequest>,
    ) -> std::result::Result<Response<pb::XattrOpReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn get_acl(
        &self,
        _: Request<pb::AclRequest>,
    ) -> std::result::Result<Response<pb::AclReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn set_acl(
        &self,
        _: Request<pb::AclSetRequest>,
    ) -> std::result::Result<Response<pb::AclReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn snapshot_create(
        &self,
        _: Request<pb::SnapshotCreateRequest>,
    ) -> std::result::Result<Response<pb::SnapshotOpReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn snapshot_list(
        &self,
        _: Request<pb::SnapshotListRequest>,
    ) -> std::result::Result<Response<pb::SnapshotListReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn snapshot_delete(
        &self,
        _: Request<pb::SnapshotDeleteRequest>,
    ) -> std::result::Result<Response<pb::SnapshotOpReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn clone(
        &self,
        _: Request<pb::CloneRequest>,
    ) -> std::result::Result<Response<pb::CloneReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn status(
        &self,
        _: Request<pb::StatusRequest>,
    ) -> std::result::Result<Response<pb::StatusReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn tmpfile(
        &self,
        request: Request<pb::TmpfileRequest>,
    ) -> std::result::Result<Response<pb::CreateOpenReply>, Status> {
        self.bump("tmpfile");
        let req = request.into_inner();
        Ok(ok(pb::CreateOpenReply {
            errno: 0,
            message: String::new(),
            stat: Some(stat_reply(9000 + req.parent)),
            fh: 9001,
            created: true,
        }))
    }

    async fn clone_file(
        &self,
        request: Request<pb::CloneFileRequest>,
    ) -> std::result::Result<Response<pb::StatReply>, Status> {
        self.bump("clone_file");
        let req = request.into_inner();
        Ok(ok(pb::StatReply {
            errno: 0,
            message: String::new(),
            stat: Some(stat_reply(req.dst_ino)),
        }))
    }

    async fn list_cookie(
        &self,
        request: Request<pb::ListCookieRequest>,
    ) -> std::result::Result<Response<pb::ListCookieReply>, Status> {
        self.bump("list_cookie");
        let req = request.into_inner();
        let entry = pb::ListCookieEntry {
            cookie: req.cookie + 1,
            name: format!("c-{}", req.cookie + 1),
            stat: Some(stat_reply(800 + req.cookie + 1)),
        };
        Ok(ok(pb::ListCookieReply {
            errno: 0,
            message: String::new(),
            entries: vec![entry],
            next_cookie: req.cookie + 1,
            eof: true,
        }))
    }
}

struct Fixture {
    endpoint: String,
    mock: Mock,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    server: Option<thread::JoinHandle<()>>,
}

impl Fixture {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mock = Mock::default();
        let service =
            pb::fuse_server::FuseServer::with_interceptor(mock.clone(), |request: Request<()>| {
                match request
                    .metadata()
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                {
                    Some("Bearer secret") => Ok(request),
                    _ => Err(Status::unauthenticated("missing bearer token")),
                }
            });
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(8)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
                let _ = Server::builder()
                    .add_service(service)
                    .serve_with_incoming_shutdown(incoming, async {
                        let _ = shutdown_rx.await;
                    })
                    .await;
            });
        });
        Self {
            endpoint: format!("127.0.0.1:{port}"),
            mock,
            shutdown: Some(shutdown_tx),
            server: Some(server),
        }
    }

    fn client(&self) -> FuseClient {
        self.client_with(DEFAULT_RPC_CONNECTIONS, 32)
    }

    fn client_with(&self, connections: usize, concurrency: usize) -> FuseClient {
        FuseClient::connect(
            &self.endpoint,
            "secret".into(),
            connections,
            concurrency,
            Duration::from_secs(5),
        )
        .unwrap()
    }

    fn client_with_token(&self, token: &str) -> FuseClient {
        FuseClient::connect(
            &self.endpoint,
            token.into(),
            DEFAULT_RPC_CONNECTIONS,
            32,
            Duration::from_secs(5),
        )
        .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(server) = self.server.take() {
            let _ = server.join();
        }
    }
}

#[test]
fn thirty_two_stat_rpcs_run_concurrently_over_the_shared_transport() {
    let fixture = Fixture::start();
    fixture.mock.state.stat_target.store(32, Ordering::SeqCst);
    let client = fixture.client();
    let workers: Vec<_> = (0..32)
        .map(|_| {
            let client = client.clone();
            thread::spawn(move || client.stat(7, false))
        })
        .collect();
    let started = Instant::now();
    for worker in workers {
        let stat = worker.join().unwrap().expect("concurrent stat failed");
        assert_eq!(stat.ino, 7);
    }
    let elapsed = started.elapsed();
    assert_eq!(
        fixture.mock.state.stat_max.load(Ordering::SeqCst),
        32,
        "all 32 Stat RPCs must be in flight at once"
    );
    // 32 serialized RPCs of 100 ms would take >= 3.2 s; the barrier proves
    // they overlapped, and the wall clock stays well below the serial bound.
    assert!(elapsed < Duration::from_secs(3), "elapsed {elapsed:?}");
    assert_eq!(fixture.mock.count("stat"), 32);
}

#[test]
fn every_rpc_carries_the_bearer_token() {
    let fixture = Fixture::start();
    let client = fixture.client();
    // The interceptor rejects anything but "Bearer secret"; a successful
    // call proves the token metadata was attached.
    assert_eq!(client.whoami().unwrap().uid, 0);
    let wrong = fixture.client_with_token("wrong");
    assert_eq!(wrong.whoami().unwrap_err().code, libc::EACCES);
}

#[test]
fn reply_errno_and_status_codes_map_to_linux_errnos() {
    let fixture = Fixture::start();
    let client = fixture.client();
    assert_eq!(
        client.unlink(7, b"missing", false).unwrap_err().code,
        libc::ENOENT
    );
    // A transport failure on a mutation is never replayed.
    let error = client.rename(7, b"a", 7, b"b", 0).unwrap_err();
    assert_eq!(error.code, libc::EHOSTUNREACH);
    assert_eq!(fixture.mock.count("rename"), 1, "mutation must not replay");
}

#[test]
fn admission_pressure_is_retried_for_mutations() {
    let fixture = Fixture::start();
    fixture.mock.state.open_eagain.store(2, Ordering::SeqCst);
    let client = fixture.client();
    let fh = client.open(5, libc::O_RDWR as u32, true).unwrap();
    assert_eq!(fh, 47);
    assert_eq!(fixture.mock.count("open"), 3);
}

#[test]
fn read_only_transport_failures_are_retried() {
    let fixture = Fixture::start();
    fixture.mock.state.stat_target.store(1, Ordering::SeqCst);
    fixture
        .mock
        .state
        .stat_unavailable
        .store(1, Ordering::SeqCst);
    let client = fixture.client();
    let stat = client.stat(9, false).unwrap();
    assert_eq!(stat.ino, 9);
    assert_eq!(fixture.mock.count("stat"), 2);
}

#[test]
fn list_all_advances_by_offset_until_the_empty_page() {
    let fixture = Fixture::start();
    fixture.mock.state.list_total.store(5, Ordering::SeqCst);
    let client = fixture.client();
    let entries = client.list_all(3, 100).unwrap();
    let names: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["entry-0", "entry-1", "entry-2", "entry-3", "entry-4"]
    );
    // Pages: 0..2, 2..4, 4..5, then the empty page at offset 6.
    assert_eq!(fixture.mock.count("list"), 4);
}

#[test]
fn list_all_enumerates_seventy_thousand_entries_across_page_boundaries() {
    // B10 regression: the old client bound (LIST_MAX_ENTRIES = 65536) silently
    // truncated here. The full listing must come back through the paged
    // offset cursor, entry 65535/65536 included.
    let fixture = Fixture::start();
    let state = &fixture.mock.state;
    state.list_total.store(70_000, Ordering::SeqCst);
    state.list_page.store(4_096, Ordering::SeqCst);
    let client = fixture.client();
    let entries = client.list_all(3, LIST_MAX_ENTRIES).unwrap();
    assert_eq!(entries.len(), 70_000);
    assert_eq!(entries[0].name, "entry-0");
    assert_eq!(entries[65_535].name, "entry-65535");
    assert_eq!(entries[65_536].name, "entry-65536");
    assert_eq!(entries[69_999].name, "entry-69999");
    let unique: HashSet<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(unique.len(), 70_000, "no duplicate names across pages");
    // The cursor advances by the previous page length and the listing ends on
    // the empty page at offset = total.
    let offsets = fixture.mock.state.list_offsets.lock().unwrap().clone();
    let mut expected: Vec<u64> = (0u64..70_000).step_by(4_096).collect();
    expected.push(70_000);
    assert_eq!(offsets, expected);
}

#[test]
fn list_all_rejects_an_oversized_listing_instead_of_truncating() {
    let fixture = Fixture::start();
    fixture.mock.state.list_total.store(100, Ordering::SeqCst);
    fixture.mock.state.list_page.store(8, Ordering::SeqCst);
    let client = fixture.client();
    let error = client.list_all(3, 20).unwrap_err();
    assert_eq!(error.code, libc::EOVERFLOW);
    assert!(
        error.message.contains("20-entry"),
        "error must name the bound: {error}"
    );
    // Offsets 0 and 8 fit (16 entries); the page at 16 would cross 20 and is
    // refused before being appended.
    assert_eq!(
        *fixture.mock.state.list_offsets.lock().unwrap(),
        vec![0, 8, 16]
    );
    // One reply that already exceeds the bound fails on the first page.
    let error = client.list_all(3, 4).unwrap_err();
    assert_eq!(error.code, libc::EOVERFLOW);
    assert_eq!(fixture.mock.count("list"), 4);
}

#[test]
fn list_all_fails_loudly_on_a_stuck_offset_cursor() {
    // A server that ignores ListRequest.offset replays the first page forever.
    // The client must stop with a clear protocol error, not keep appending
    // duplicates until the entry bound trips (and never truncate quietly).
    let fixture = Fixture::start();
    fixture.mock.state.list_total.store(100, Ordering::SeqCst);
    fixture.mock.state.list_page.store(2, Ordering::SeqCst);
    fixture.mock.state.list_stuck.store(true, Ordering::SeqCst);
    let client = fixture.client();
    let error = client.list_all(3, 16).unwrap_err();
    assert_eq!(error.code, libc::EPROTO);
    assert!(
        error.message.contains("cursor loop"),
        "error must name the cursor loop: {error}"
    );
    assert_eq!(fixture.mock.count("list"), 2);
    assert_eq!(*fixture.mock.state.list_offsets.lock().unwrap(), vec![0, 2]);
}

#[test]
fn claim_and_release_share_the_frozen_claim_semantics() {
    let fixture = Fixture::start();
    *fixture.mock.state.claim_granted.lock().unwrap() = true;
    let client = fixture.client();
    let grant = client.claim(3, true, 0xABCD).unwrap();
    assert_eq!((grant.epoch, grant.lease_seconds), (7, 120));
    assert!(grant.is_granted());
    client.claim_release(3, 0xABCD).unwrap();
    assert_eq!(fixture.mock.count("claim"), 1);
    assert_eq!(fixture.mock.count("claim_release"), 1);

    *fixture.mock.state.claim_granted.lock().unwrap() = false;
    let error = client.claim(9, true, 0x1234).unwrap_err();
    assert_eq!(error.code, libc::EBUSY);
}

#[test]
fn proto_client_rejects_invalid_settings() {
    for (endpoint, token, connections, concurrency, timeout) in [
        ("", "t".to_owned(), 4usize, 1usize, Duration::from_secs(1)),
        ("127.0.0.1:1", "t".to_owned(), 0, 1, Duration::from_secs(1)),
        ("127.0.0.1:1", "t".to_owned(), 65, 1, Duration::from_secs(1)),
        ("127.0.0.1:1", "t".to_owned(), 4, 0, Duration::from_secs(1)),
        (
            "127.0.0.1:1",
            "t".to_owned(),
            4,
            1025,
            Duration::from_secs(1),
        ),
        ("127.0.0.1:1", "t".to_owned(), 4, 1, Duration::ZERO),
    ] {
        assert_eq!(
            FuseClient::connect(endpoint, token, connections, concurrency, timeout)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
    }
}

#[test]
fn the_connection_pool_spreads_rpcs_and_scales_throughput() {
    let fixture = Fixture::start();
    fixture
        .mock
        .state
        .per_connection
        .store(true, Ordering::SeqCst);
    fixture.mock.state.rpc_sleep_ms.store(20, Ordering::SeqCst);
    let run = |connections: usize| {
        fixture.mock.state.ports.lock().unwrap().clear();
        let client = fixture.client_with(connections, 32);
        let started = Instant::now();
        let workers: Vec<_> = (0..32)
            .map(|_| {
                let client = client.clone();
                thread::spawn(move || client.stat(7, false))
            })
            .collect();
        for worker in workers {
            worker.join().unwrap().expect("pooled stat failed");
        }
        let elapsed = started.elapsed();
        let ports = fixture.mock.state.ports.lock().unwrap().len();
        (elapsed, ports)
    };
    // The mock serializes RPCs per connection (20 ms each): one connection
    // costs about 32 x 20 ms, four connections about 8 x 20 ms each.
    let (single, single_ports) = run(1);
    let (pooled, pooled_ports) = run(4);
    println!(
        "pool scaling: 1 connection {single:?} ({single_ports} conn, {:.0} ops/s), 4 connections {pooled:?} ({pooled_ports} conns, {:.0} ops/s)",
        32.0 / single.as_secs_f64(),
        32.0 / pooled.as_secs_f64()
    );
    assert_eq!(single_ports, 1, "one channel must be one TCP connection");
    assert_eq!(pooled_ports, 4, "every pooled connection must carry RPCs");
    assert!(
        pooled.as_secs_f64() < single.as_secs_f64() * 0.6,
        "connection pool did not scale: 1 conn {single:?}, 4 conns {pooled:?}"
    );
}

#[test]
fn claim_conflicts_fail_fast_without_retry() {
    let fixture = Fixture::start();
    fixture.mock.state.claim_busy.store(true, Ordering::SeqCst);
    let client = fixture.client();
    let started = Instant::now();
    let error = client.claim(3, true, 9).unwrap_err();
    assert_eq!(error.code, libc::EBUSY);
    assert!(
        error.message.contains("intersects an existing claim"),
        "{}",
        error.message
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "claim conflict was retried: {:?}",
        started.elapsed()
    );
    assert_eq!(fixture.mock.count("claim"), 1, "claim must not be retried");
}

#[test]
fn claim_guard_finish_releases_the_claim() {
    let fixture = Fixture::start();
    *fixture.mock.state.claim_granted.lock().unwrap() = true;
    let client = fixture.client();
    let lease = dtfs_client::ClaimLease::acquire(&client, 3, true, 9).unwrap();
    let guard = dtfs_client::ClaimGuard::start(lease).unwrap();
    guard.finish().unwrap();
    assert_eq!(fixture.mock.count("claim"), 1);
    assert_eq!(fixture.mock.count("claim_release"), 1);
}

#[test]
fn metadata_batch_coalesces_concurrent_ops_into_one_round_trip() {
    let fixture = Fixture::start();
    fixture
        .mock
        .state
        .batch_delay_ms
        .store(40, Ordering::SeqCst);
    let batcher = MetaBatcher::with_inflight(Arc::new(fixture.client()), 1);
    let threads: Vec<_> = (0..8u64)
        .map(|index| {
            let batcher = batcher.clone();
            thread::spawn(move || {
                batcher
                    .submit(MetaOp::Close { fh: 100 + index })
                    .recv()
                    .unwrap()
                    .unwrap()
                    .errno
            })
        })
        .collect();
    for thread in threads {
        assert_eq!(thread.join().unwrap(), 0);
    }
    let calls = fixture.mock.count("metadata_batch");
    let sizes = fixture.mock.state.batch_sizes.lock().unwrap().clone();
    assert!(calls >= 1, "batch channel was never used");
    assert!(
        calls < 8,
        "8 concurrent closes must share round trips, saw {calls}: {sizes:?}"
    );
    assert_eq!(sizes.iter().sum::<usize>(), 8);
    assert!(sizes.iter().all(|size| *size <= MAX_BATCH_ITEMS));
}

#[test]
fn metadata_batch_keeps_item_errnos_isolated() {
    let fixture = Fixture::start();
    let client = fixture.client();
    let results = client
        .metadata_batch(vec![
            MetaOp::CreateOpen {
                parent: 2,
                name: b"deny".to_vec(),
                mode: 0o644,
                flags: 0,
                uid: 0,
                gid: 0,
            },
            MetaOp::CreateOpen {
                parent: 2,
                name: b"ok".to_vec(),
                mode: 0o644,
                flags: 0,
                uid: 0,
                gid: 0,
            },
            MetaOp::Close { fh: 9 },
        ])
        .unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(
        results[0].errno,
        libc::EACCES,
        "item errno stays item-local"
    );
    assert!(results[0].stat.is_none());
    assert_eq!(results[1].errno, 0);
    assert_eq!(results[1].stat.as_ref().unwrap().ino, 4242);
    assert_eq!(results[1].fh, 7000);
    assert_eq!(results[2].errno, 0);
}

#[test]
fn metadata_batch_splits_at_the_frozen_item_cap() {
    let fixture = Fixture::start();
    fixture
        .mock
        .state
        .batch_delay_ms
        .store(40, Ordering::SeqCst);
    let batcher = MetaBatcher::with_inflight(Arc::new(fixture.client()), 1);
    let threads: Vec<_> = (0..70u64)
        .map(|index| {
            let batcher = batcher.clone();
            thread::spawn(move || {
                batcher
                    .submit(MetaOp::Close { fh: 1000 + index })
                    .recv()
                    .unwrap()
                    .unwrap()
                    .errno
            })
        })
        .collect();
    for thread in threads {
        assert_eq!(thread.join().unwrap(), 0);
    }
    let sizes = fixture.mock.state.batch_sizes.lock().unwrap().clone();
    assert!(sizes.len() >= 2, "70 items cannot fit one batch: {sizes:?}");
    assert!(
        sizes.iter().all(|size| *size <= MAX_BATCH_ITEMS),
        "{sizes:?}"
    );
    assert_eq!(sizes.iter().sum::<usize>(), 70);
}

#[test]
fn admission_retries_wait_beyond_the_call_timeout() {
    // Wait-first policy A20: reply-errno EAGAIN/EBUSY retries use the pressure
    // window, not the per-call RPC timeout, so a pressured server slows the
    // operation instead of failing it.
    std::env::set_var("DTFS_PRESSURE_TIMEOUT_MS", "5000");
    let fixture = Fixture::start();
    fixture.mock.state.stat_busy.store(5, Ordering::SeqCst);
    let client = FuseClient::connect(
        &fixture.endpoint,
        "secret".into(),
        1,
        2,
        Duration::from_millis(200),
    )
    .unwrap();
    let started = Instant::now();
    let stat = client.stat(1, false).unwrap();
    let elapsed = started.elapsed();
    std::env::remove_var("DTFS_PRESSURE_TIMEOUT_MS");
    assert_eq!(stat.ino, 1);
    assert!(
        elapsed > Duration::from_millis(300),
        "five admission retries must outlive the 200 ms call timeout: {elapsed:?}"
    );
}

#[test]
fn mount_prefetch_unimplemented_returns_once_without_retry() {
    // A server that predates the additive RPC answers UNIMPLEMENTED. The
    // client must report it (the mount then falls back to ordinary RPCs) and
    // must not retry a stream that can never deliver anything.
    let fixture = Fixture::start();
    let client = fixture.client();
    let stop = AtomicBool::new(false);
    let error = match client.mount_prefetch(
        pb::MountPrefetchRequest {
            root: 1,
            ..Default::default()
        },
        Instant::now() + Duration::from_secs(5),
        &stop,
        |_| {},
    ) {
        Ok(_) => panic!("unimplemented prefetch must fail"),
        Err(error) => error,
    };
    assert_eq!(error.code, libc::ENOSYS);
    assert_eq!(
        fixture.mock.count("mount_prefetch"),
        1,
        "prefetch streams must not be retried"
    );
}

#[test]
fn permit_wait_does_not_expire_the_rpc_deadline() {
    // A3-14: an attempt's RPC timeout must start when it holds a permit, not
    // when it enqueued. One mutation (RetryPolicy::Never) holds the only
    // concurrency permit past its own 400 ms timeout; the next queued
    // mutation must still get a full attempt instead of racing an
    // already-expired deadline (which reports a never-sent RPC as a
    // transport error).
    let fixture = Fixture::start();
    {
        let mut holds = fixture.mock.state.unlink_hold_ms.lock().unwrap();
        holds.push(1500); // the permit hog; the client cancels it at 400 ms
        holds.push(150); // the queued attempt; outlives a stale deadline
    }
    let client = FuseClient::connect(
        &fixture.endpoint,
        "secret".into(),
        1,
        1,
        Duration::from_millis(400),
    )
    .unwrap();
    let hog = {
        let client = client.clone();
        thread::spawn(move || client.unlink(7, b"a", false))
    };
    // Wait until the hog's request is on the wire, so the permit is
    // definitely held before the second caller enqueues.
    let deadline = Instant::now() + Duration::from_secs(3);
    while fixture.mock.count("unlink") == 0 {
        assert!(Instant::now() < deadline, "hog never reached the server");
        thread::sleep(Duration::from_millis(1));
    }
    let queued = {
        let client = client.clone();
        thread::spawn(move || client.unlink(7, b"b", false))
    };
    assert_eq!(hog.join().unwrap().unwrap_err().code, libc::ETIMEDOUT);
    let queued = queued.join().unwrap();
    assert_eq!(
        queued.unwrap_err().code,
        libc::ENOENT,
        "the queued mutation must transmit with a fresh RPC deadline"
    );
    assert_eq!(
        fixture.mock.count("unlink"),
        2,
        "the queued mutation must reach the server"
    );
}

#[test]
fn connect_with_handle_scales_on_demand_and_attaches_mount_header() {
    let fixture = Fixture::start();
    *fixture.mock.state.claim_granted.lock().unwrap() = true;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let client = FuseClient::connect_with_handle(
            &fixture.endpoint,
            "secret".into(),
            Duration::from_secs(5),
            4,
            64,
            tokio::runtime::Handle::current(),
        )
        .unwrap();
        assert_eq!(client.active_connections(), 1);
        assert_eq!(client.connections(), 4);

        // Up to ON_DEMAND_INFLIGHT_PER_CONN (2) concurrent RPCs stay on 1 active HTTP/2 connection.
        fixture.mock.state.stat_target.store(2, Ordering::SeqCst);
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let c = client.clone();
            tasks.push(tokio::spawn(async move { c.async_stat(7, false).await }));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap().unwrap().ino, 7);
        }
        assert_eq!(
            client.active_connections(),
            1,
            "<= 2 concurrent RPCs must not open a second connection"
        );

        // Exceeding 2 in-flight RPCs lazily scales up to >= 2 connections.
        fixture.mock.state.stat_target.store(6, Ordering::SeqCst);
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let c = client.clone();
            tasks.push(tokio::spawn(async move { c.async_stat(8, false).await }));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap().unwrap().ino, 8);
        }
        assert!(
            client.active_connections() >= 2,
            "6 concurrent RPCs must trigger on-demand scale-up, got {}",
            client.active_connections()
        );

        // Setting claim_mount attaches x-dtfs-mount header on subsequent calls.
        fixture.mock.state.observed_mounts.lock().unwrap().clear();
        fixture.mock.state.stat_target.store(1, Ordering::SeqCst);
        client.async_stat(1, false).await.unwrap();
        assert_eq!(
            fixture.mock.state.observed_mounts.lock().unwrap().last(),
            Some(&None)
        );
        client.set_claim_mount(4242);
        assert_eq!(client.claim_mount(), 4242);
        client.async_stat(1, false).await.unwrap();
        assert_eq!(
            fixture.mock.state.observed_mounts.lock().unwrap().last().cloned(),
            Some(Some("4242".to_owned()))
        );

        // Additive async RPCs and async_claim_renew epoch fencing check.
        let (tmp_stat, tmp_fh) = client.async_tmpfile(1, 0o644, 0).await.unwrap();
        assert_eq!(tmp_stat.ino, 9001);
        assert_eq!(tmp_fh, 9001);
        let cloned = client.async_clone_file(10, 1, 20, 2).await.unwrap();
        assert_eq!(cloned.ino, 20);
        let page = client.async_list_cookie(1, 5, 10).await.unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].cookie, 6);
        assert_eq!(page.next_cookie, 6);
        assert!(page.eof);

        let grant = client.async_claim(3, true, 4242).await.unwrap();
        assert_eq!(grant.epoch, 7);
        assert_eq!(
            client
                .async_claim_renew(3, true, 4242, 7)
                .await
                .unwrap()
                .epoch,
            7
        );
        assert_eq!(
            client
                .async_claim_renew(3, true, 4242, 99)
                .await
                .unwrap_err()
                .code,
            libc::ESTALE
        );
        client.async_claim_release(3, 4242).await.unwrap();

        // MetaBatcher default max_inflight raised to 8, configurable via with_max_inflight.
        let default_batcher = MetaBatcher::new(Arc::new(client.clone()));
        assert_eq!(default_batcher.max_inflight(), 8);
        let custom_batcher = MetaBatcher::with_max_inflight(Arc::new(client), 12);
        assert_eq!(custom_batcher.max_inflight(), 12);
    });
}
