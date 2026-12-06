//! FUSE metadata/control plane over gRPC (frozen `proto/fuse/v1/fuse.proto`).
//!
//! User directive 2026-11-11: the FUSE daemon must not use the JSON RPC
//! transport; metadata and control operations travel over protobuf/gRPC with
//! multiplexed concurrent RPCs. Every handler translates onto the same
//! `rpc::dispatch` / claim / flush code the JSON path uses — no business logic
//! is duplicated here, so JSON behavior stays byte-identical by construction.
//!
//! Error model (proto/README.md): business errnos travel in `reply.errno` +
//! `reply.message`; gRPC status codes are reserved for transport/auth failures.
//! EAGAIN/EBUSY remain retryable backpressure for the client.
use super::{claim_release_rpc, claim_rpc, flush, rpc, State};
use dtfs_core::{
    fs::{ColdOpenOutcome, Fs, HotOrColdInode, ListCookieEntryHotOrCold, ListEntryHotOrCold},
    model::{Acl, Identity, Inode, Kind},
    Error, Result,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeSet, HashMap},
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{metadata::MetadataMap, Request, Response, Status};

pub mod pb {
    tonic::include_proto!("dtfs.fuse.v1");
}

use pb::fuse_server::Fuse;

const DEFAULT_LIST_BYTES: usize = 64 * 1024;
const MAX_LIST_BYTES: usize = 1 << 20;
const DEFAULT_LIST_COOKIE_LIMIT: usize = 1024;
const MAX_LIST_COOKIE_LIMIT: usize = 4096;
/// Maximum concurrent open gRPC handles leased to any single mount so one
/// runaway client cannot exhaust the server-wide `max_handles` table across
/// 1,000+ concurrent mounts.
pub(crate) const MAX_GRPC_HANDLES_PER_MOUNT: usize = 4_096;
/// gRPC calls wait at most this long for the shared fsync lane before the
/// client receives EBUSY (retryable backpressure), matching native FSYNC.
#[cfg(not(test))]
const GRPC_FSYNC_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(test)]
const GRPC_FSYNC_WAIT: std::time::Duration = std::time::Duration::from_millis(100);

pub struct FuseService {
    state: Arc<State>,
}

impl FuseService {
    pub fn new(state: Arc<State>) -> Self {
        Self { state }
    }
}

struct NoDelayIncoming {
    inner: tokio::net::TcpListener,
}

impl tokio_stream::Stream for NoDelayIncoming {
    type Item = std::io::Result<tokio::net::TcpStream>;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        match self.inner.poll_accept(cx) {
            std::task::Poll::Ready(Ok((stream, _))) => {
                let _ = stream.set_nodelay(true);
                crate::set_tcp_keepalive(&stream, 30, 10, 3);
                std::task::Poll::Ready(Some(Ok(stream)))
            }
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Some(Err(err))),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

struct PermittedTcpStream {
    inner: tokio::net::TcpStream,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl tonic::transport::server::Connected for PermittedTcpStream {
    type ConnectInfo = tonic::transport::server::TcpConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.inner.connect_info()
    }
}

impl tokio::io::AsyncRead for PermittedTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PermittedTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) fn runtime_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .clamp(4, 16)
}

/// Start the gRPC listener on `addr` (config `fuse_listen`). Independent from
/// the HTTP and native listeners; returns immediately after spawning.
pub fn start(addr: &str, state: Arc<State>, max_connections: usize) -> Result<()> {
    if max_connections == 0 || max_connections > crate::MAX_CONNECTIONS_CAP {
        return Err(Error::new(
            libc::EINVAL,
            format!("fuse_grpc max_connections outside 1..={}", crate::MAX_CONNECTIONS_CAP),
        ));
    }
    let listener = crate::bind_listener(addr, max_connections)?;
    listener.set_nonblocking(true)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(runtime_worker_threads())
        .max_blocking_threads(256)
        .enable_all()
        .build()?;
    std::thread::Builder::new()
        .name("dtfs-fuse-grpc".into())
        .stack_size(2 << 20)
        .spawn(move || {
            runtime.block_on(async move {
                let listener = match tokio::net::TcpListener::from_std(listener) {
                    Ok(listener) => listener,
                    Err(_) => return,
                };
                let mut base_incoming = NoDelayIncoming { inner: listener };
                // Enforce active connection cap via Semaphore permits held for the
                // lifetime of each accepted connection, plus per-connection RPC concurrency cap.
                let conn_sem = Arc::new(tokio::sync::Semaphore::new(max_connections));
                let (tx, rx) =
                    tokio::sync::mpsc::channel::<std::io::Result<PermittedTcpStream>>(128);
                tokio::spawn(async move {
                    use tokio_stream::StreamExt as _;
                    loop {
                        let Ok(permit) = Arc::clone(&conn_sem).acquire_owned().await else {
                            break;
                        };
                        match base_incoming.next().await {
                            Some(Ok(stream)) => {
                                let wrapped = PermittedTcpStream {
                                    inner: stream,
                                    _permit: permit,
                                };
                                if tx.send(Ok(wrapped)).await.is_err() {
                                    break;
                                }
                            }
                            Some(Err(err)) => {
                                drop(permit);
                                if tx.send(Err(err)).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                });
                let incoming = ReceiverStream::new(rx);
                let service = pb::fuse_server::FuseServer::new(FuseService::new(state));
                // NOTE: intentionally omit `http2_adaptive_window(Some(true))` because
                // tonic 0.11 / hyper 0.14 applies adaptive_window after initial_*_window_size
                // and silently resets both windows back down to 65,535 bytes.
                let _ = tonic::transport::Server::builder()
                    .tcp_keepalive(Some(std::time::Duration::from_secs(30)))
                    .http2_keepalive_interval(Some(std::time::Duration::from_secs(30)))
                    .http2_keepalive_timeout(Some(std::time::Duration::from_secs(15)))
                    .initial_connection_window_size(Some(16 * 1024 * 1024))
                    .initial_stream_window_size(Some(4 * 1024 * 1024))
                    .concurrency_limit_per_connection(256)
                    .add_service(service)
                    .serve_with_incoming(incoming)
                    .await;
            })
        })?;
    Ok(())
}

fn bearer_token(metadata: &MetadataMap) -> std::result::Result<&str, Status> {
    metadata
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| !token.is_empty())
        .ok_or_else(|| Status::unauthenticated("authentication required"))
}

/// Bearer auth from per-call metadata. Identity semantics match HTTP: the same
/// account token table and session table are consulted without heap-allocating
/// a temporary header map or formatted `"Bearer ..."` string.
fn authenticate(
    state: &State,
    metadata: &MetadataMap,
) -> std::result::Result<super::Account, Status> {
    let token = bearer_token(metadata)?;
    super::authenticate_bearer(state, token).map_err(|error| Status::unauthenticated(error.message))
}

/// Zero-alloc Bearer auth returning only the caller's `Identity`.
fn authenticate_id(
    state: &State,
    metadata: &MetadataMap,
) -> std::result::Result<Identity, Status> {
    let token = bearer_token(metadata)?;
    super::authenticate_bearer_id(state, token)
        .map_err(|error| Status::unauthenticated(error.message))
}

/// Zero-alloc Bearer auth verification for RPCs that do not inspect identity.
fn authenticate_check(state: &State, metadata: &MetadataMap) -> std::result::Result<(), Status> {
    let token = bearer_token(metadata)?;
    super::authenticate_bearer_check(state, token)
        .map_err(|error| Status::unauthenticated(error.message))
}

/// Optional per-mount claim identity attached by `FuseClient` via
/// `x-dtfs-mount`. Absent or malformed headers default to `0` (unclaimed).
fn request_mount(metadata: &MetadataMap) -> u64 {
    metadata
        .get("x-dtfs-mount")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// Optional caller `(uid, gid)` forwarded via gRPC metadata headers
/// `x-dtfs-uid` / `x-dtfs-gid` for multi-UID `allow_other` mounts.
fn request_uid_gid(metadata: &MetadataMap) -> (Option<u32>, Option<u32>) {
    let parse = |key: &str| {
        metadata
            .get(key)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u32>().ok())
    };
    (parse("x-dtfs-uid"), parse("x-dtfs-gid"))
}

fn wire_errno(error: &Error) -> i32 {
    // Pressure is retryable EBUSY; ENOMEM must not leak to clients.
    if error.code == libc::ENOMEM {
        libc::EBUSY
    } else if (1..=4095).contains(&error.code) {
        error.code
    } else {
        libc::EIO
    }
}

trait Reply: Default {
    fn set_error(&mut self, error: &Error);
}

macro_rules! impl_reply {
    ($($ty:ty),* $(,)?) => {
        $(impl Reply for $ty {
            fn set_error(&mut self, error: &Error) {
                self.errno = wire_errno(error);
                self.message = error.message.clone();
            }
        })*
    };
}

impl_reply!(
    pb::StatReply,
    pb::LookupReply,
    pb::ListReply,
    pb::CreateOpenReply,
    pb::MkdirReply,
    pb::MknodReply,
    pb::SymlinkReply,
    pb::ReadlinkReply,
    pb::OpenReply,
    pb::CloseReply,
    pb::TruncateReply,
    pb::SetAttrReply,
    pb::UnlinkReply,
    pb::RenameReply,
    pb::LinkReply,
    pb::FlushReply,
    pb::FsyncReply,
    pb::FallocateReply,
    pb::LseekReply,
    pb::AccessReply,
    pb::StatFsReply,
    pb::XattrReply,
    pb::XattrListReply,
    pb::XattrOpReply,
    pb::AclReply,
    pb::SnapshotOpReply,
    pb::SnapshotListReply,
    pb::CloneReply,
    pb::StatusReply,
    pb::MetadataBatchReply,
    pb::WhoAmIReply,
    pb::ClaimReply,
    pb::ClaimReleaseReply,
    pb::AdminRpcReply,
    pb::ListCookieReply,
);

/// Business errors become reply.errno; the shared error counter matches the
/// JSON path. Only worker failures surface as gRPC status.
fn finish<T: Reply>(state: &State, result: Result<T>) -> T {
    match result {
        Ok(reply) => reply,
        Err(error) => {
            if error.code == libc::ENOMEM {
                state.pressure.note(
                    "grpc_reply",
                    std::time::Duration::ZERO,
                    true,
                    state.inflight.used(),
                    state.inflight.limit(),
                    0,
                );
            }
            state.errors.fetch_add(1, Ordering::Relaxed);
            let mut reply = T::default();
            reply.set_error(&error);
            reply
        }
    }
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::sync::atomic::AtomicU64;

    pub static INFLIGHT: AtomicU64 = AtomicU64::new(0);
    pub static PEAK: AtomicU64 = AtomicU64::new(0);
    /// Artificial per-RPC delay (ms) so concurrency tests can observe overlap.
    pub static DELAY_MS: AtomicU64 = AtomicU64::new(0);
}
/// gRPC in-flight gauge (production metrics) plus the test-only concurrency
/// hooks used by the 32-way parallelism test.
struct GrpcInflight<'a> {
    inflight: &'a AtomicU64,
}

impl<'a> GrpcInflight<'a> {
    fn new(state: &'a State) -> Self {
        let now = state.grpc_inflight.fetch_add(1, Ordering::Relaxed) + 1;
        state.grpc_inflight_peak.fetch_max(now, Ordering::Relaxed);
        #[cfg(test)]
        {
            let now = test_hooks::INFLIGHT.fetch_add(1, Ordering::SeqCst) + 1;
            test_hooks::PEAK.fetch_max(now, Ordering::SeqCst);
            let delay = test_hooks::DELAY_MS.load(Ordering::SeqCst);
            if delay != 0 {
                std::thread::sleep(std::time::Duration::from_millis(delay));
            }
        }
        Self {
            inflight: &state.grpc_inflight,
        }
    }
}

impl Drop for GrpcInflight<'_> {
    fn drop(&mut self) {
        self.inflight.fetch_sub(1, Ordering::Relaxed);
        #[cfg(test)]
        {
            test_hooks::INFLIGHT.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[derive(Clone, Copy)]
enum GrpcOp {
    Stat,
    Lookup,
    Readlink,
    Access,
    GetXattr,
    ListXattr,
    ListCookie,
    CreateOpen,
    Unlink,
    SetAttr,
    Truncate,
    Mkdir,
    Mknod,
    Symlink,
    Open,
    Close,
    Rename,
    Link,
    Fallocate,
    SetXattr,
    RemoveXattr,
    MetadataBatch,
}

fn record_grpc(state: &State, op: GrpcOp, elapsed: std::time::Duration) {
    let timings = &state.timings;
    match op {
        GrpcOp::Stat => timings.grpc_stat.record(elapsed),
        GrpcOp::Lookup => timings.grpc_lookup.record(elapsed),
        GrpcOp::CreateOpen => timings.grpc_create_open.record(elapsed),
        GrpcOp::Unlink => timings.grpc_unlink.record(elapsed),
        GrpcOp::MetadataBatch => timings.grpc_meta_batch.record(elapsed),
        GrpcOp::Readlink
        | GrpcOp::Access
        | GrpcOp::GetXattr
        | GrpcOp::ListXattr
        | GrpcOp::ListCookie
        | GrpcOp::SetAttr
        | GrpcOp::Truncate
        | GrpcOp::Mkdir
        | GrpcOp::Mknod
        | GrpcOp::Symlink
        | GrpcOp::Open
        | GrpcOp::Close
        | GrpcOp::Rename
        | GrpcOp::Link
        | GrpcOp::Fallocate
        | GrpcOp::SetXattr
        | GrpcOp::RemoveXattr => {}
    }
    timings.grpc_tbt.record(elapsed);
}

/// Run blocking metadata work off the tokio worker threads. Every RPC uses
/// this, so gRPC requests execute in parallel on the blocking pool instead of
/// serializing a dispatcher; the Fs mutex remains the single authority.
async fn run_blocking<T: Send + 'static>(
    state: Arc<State>,
    work: impl FnOnce() -> T + Send + 'static,
) -> std::result::Result<T, Status> {
    tokio::task::spawn_blocking(move || {
        let _inflight = GrpcInflight::new(&state);
        work()
    })
    .await
    .map_err(|_| Status::internal("metadata worker failed"))
}

/// Zero-lock single-inode point-read RPC:
/// - Hot inode + uncontended `try_read()` -> executes inline with zero blocking hop.
/// - Cold inode whose raw page body is already cached in `PageStore`'s raw-body
///   LRU -> decodes ONLY `ino` inline (~1 µs, zero disk/BOS I/O, zero `fs.write()`,
///   zero 4,096-inode page promotion).
/// - Cold inode raw-cache miss or contended lock -> resolves on `spawn_blocking`
///   via `PageStore::read_cold_inode` strictly off-lock without promoting the page
///   into `Fs::tree.inodes`.
async fn read_inode_point_rpc<T: Send + 'static>(
    state: Arc<State>,
    op: GrpcOp,
    ino: u64,
    build: impl FnOnce(&Inode) -> Result<T> + Send + 'static,
) -> std::result::Result<Result<T>, Status> {
    let started = std::time::Instant::now();
    let lock_started = std::time::Instant::now();
    let initial_cold: Option<(u64, String)> = match state.fs.try_read() {
        Ok(fs) => {
            state.timings.grpc_lock_wait.record(lock_started.elapsed());
            let _inflight = GrpcInflight::new(&state);
            match fs.inode_or_cold_ref(ino) {
                HotOrColdInode::Hot(node) => {
                    drop(fs);
                    let res = build(&node);
                    record_grpc(&state, op, started.elapsed());
                    return Ok(res);
                }
                HotOrColdInode::Missing => {
                    drop(fs);
                    record_grpc(&state, op, started.elapsed());
                    return Ok(Err(Error::new(libc::ENOENT, "inode missing")));
                }
                HotOrColdInode::Cold { page_id, digest } => {
                    drop(fs);
                    match state
                        .page_store
                        .try_read_cold_inode_raw_hit(page_id, &digest, ino)
                    {
                        Ok(Some(Some(node))) => {
                            let res = build(&node);
                            record_grpc(&state, op, started.elapsed());
                            return Ok(res);
                        }
                        Ok(Some(None)) => {
                            record_grpc(&state, op, started.elapsed());
                            return Ok(Err(Error::new(libc::ENOENT, "inode missing")));
                        }
                        Err(err) => {
                            record_grpc(&state, op, started.elapsed());
                            return Ok(Err(err));
                        }
                        Ok(None) => Some((page_id, digest)),
                    }
                }
            }
        }
        Err(std::sync::TryLockError::Poisoned(_)) => {
            return Ok(Err(Error::new(libc::EIO, "metadata lock poisoned")));
        }
        Err(std::sync::TryLockError::WouldBlock) => None,
    };

    let state2 = Arc::clone(&state);
    let out = tokio::task::spawn_blocking(move || -> Result<T> {
        let _inflight = GrpcInflight::new(&state2);
        let result = (|| -> Result<T> {
            let (page_id, digest) = if let Some(cold) = initial_cold {
                cold
            } else {
                let lock_started = std::time::Instant::now();
                let fs = state2.fs.read()?;
                state2.timings.grpc_lock_wait.record(lock_started.elapsed());
                match fs.inode_or_cold_ref(ino) {
                    HotOrColdInode::Hot(node) => {
                        drop(fs);
                        return build(&node);
                    }
                    HotOrColdInode::Missing => {
                        return Err(Error::new(libc::ENOENT, "inode missing"));
                    }
                    HotOrColdInode::Cold { page_id, digest } => (page_id, digest),
                }
            };
            let node = state2
                .page_store
                .read_cold_inode(page_id, &digest, ino)?
                .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))?;
            build(&node)
        })();
        record_grpc(&state2, op, started.elapsed());
        result
    })
    .await
    .map_err(|_| Status::internal("metadata worker failed"))?;
    Ok(out)
}

/// Zero-lock cold-child `lookup` RPC: validates parent directory kind/ACL/child
/// mapping under brief `fs.read()`, faulting ONLY `parent` if `parent` itself is
/// cold, and point-reads cold children off-lock via `PageStore` without promoting
/// the child's 4,096-inode page into `Fs::tree.inodes`.
async fn read_lookup_point_rpc(
    state: Arc<State>,
    parent: u64,
    raw_name: Vec<u8>,
    id: Identity,
) -> std::result::Result<Result<pb::LookupReply>, Status> {
    let started = std::time::Instant::now();
    let entry = match name(&raw_name) {
        Ok(entry) => entry,
        Err(err) => {
            record_grpc(&state, GrpcOp::Lookup, started.elapsed());
            return Ok(Err(err));
        }
    };

    enum InlineLookup {
        Contended,
        ParentFault(Vec<(u64, String)>),
        ColdChild {
            child_ino: u64,
            page_id: u64,
            digest: String,
        },
    }

    let lock_started = std::time::Instant::now();
    let next = match state.fs.try_read() {
        Ok(fs) => {
            state.timings.grpc_lock_wait.record(lock_started.elapsed());
            let _inflight = GrpcInflight::new(&state);
            match fs.lookup_child_ino_or_cold(parent, &entry, &id) {
                Ok((_, HotOrColdInode::Hot(child))) => {
                    drop(fs);
                    let reply = pb::LookupReply {
                        stat: Some(stat_message_from_inode(&child)),
                        ..Default::default()
                    };
                    record_grpc(&state, GrpcOp::Lookup, started.elapsed());
                    return Ok(Ok(reply));
                }
                Ok((_, HotOrColdInode::Missing)) => {
                    drop(fs);
                    record_grpc(&state, GrpcOp::Lookup, started.elapsed());
                    return Ok(Err(Error::new(libc::ENOENT, "inode missing")));
                }
                Ok((child_ino, HotOrColdInode::Cold { page_id, digest })) => {
                    drop(fs);
                    match state
                        .page_store
                        .try_read_cold_inode_raw_hit(page_id, &digest, child_ino)
                    {
                        Ok(Some(Some(child))) => {
                            let reply = pb::LookupReply {
                                stat: Some(stat_message_from_inode(&child)),
                                ..Default::default()
                            };
                            record_grpc(&state, GrpcOp::Lookup, started.elapsed());
                            return Ok(Ok(reply));
                        }
                        Ok(Some(None)) => {
                            record_grpc(&state, GrpcOp::Lookup, started.elapsed());
                            return Ok(Err(Error::new(libc::ENOENT, "inode missing")));
                        }
                        Err(err) => {
                            record_grpc(&state, GrpcOp::Lookup, started.elapsed());
                            return Ok(Err(err));
                        }
                        Ok(None) => InlineLookup::ColdChild {
                            child_ino,
                            page_id,
                            digest,
                        },
                    }
                }
                Err(err) if err.is_page_fault() => {
                    InlineLookup::ParentFault(err.fault_pages().to_vec())
                }
                Err(err) => {
                    drop(fs);
                    record_grpc(&state, GrpcOp::Lookup, started.elapsed());
                    return Ok(Err(err));
                }
            }
        }
        Err(std::sync::TryLockError::Poisoned(_)) => {
            return Ok(Err(Error::new(libc::EIO, "metadata lock poisoned")));
        }
        Err(std::sync::TryLockError::WouldBlock) => InlineLookup::Contended,
    };

    let state2 = Arc::clone(&state);
    let out = tokio::task::spawn_blocking(move || -> Result<pb::LookupReply> {
        let _inflight = GrpcInflight::new(&state2);
        let result = (|| -> Result<pb::LookupReply> {
            let (child_ino, page_id, digest) = match next {
                InlineLookup::ColdChild {
                    child_ino,
                    page_id,
                    digest,
                } => (child_ino, page_id, digest),
                other => {
                    if let InlineLookup::ParentFault(faults) = other {
                        state2.resolve_cold_page_faults(&faults)?;
                    }
                    let lock_started = std::time::Instant::now();
                    let mut recorded_lock = false;
                    let (child_ino, state_ref) = state2.fs_read_faultable(|fs| {
                        if !recorded_lock {
                            state2.timings.grpc_lock_wait.record(lock_started.elapsed());
                            recorded_lock = true;
                        }
                        fs.lookup_child_ino_or_cold(parent, &entry, &id)
                    })?;
                    match state_ref {
                        HotOrColdInode::Hot(child) => {
                            return Ok(pb::LookupReply {
                                stat: Some(stat_message_from_inode(&child)),
                                ..Default::default()
                            });
                        }
                        HotOrColdInode::Missing => {
                            return Err(Error::new(libc::ENOENT, "inode missing"));
                        }
                        HotOrColdInode::Cold { page_id, digest } => (child_ino, page_id, digest),
                    }
                }
            };
            let child = state2
                .page_store
                .read_cold_inode(page_id, &digest, child_ino)?
                .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))?;
            Ok(pb::LookupReply {
                stat: Some(stat_message_from_inode(&child)),
                ..Default::default()
            })
        })();
        record_grpc(&state2, GrpcOp::Lookup, started.elapsed());
        result
    })
    .await
    .map_err(|_| Status::internal("metadata worker failed"))?;
    Ok(out)
}

/// Coherence mutation captured under `&mut Fs` and emitted strictly AFTER
/// releasing `state.fs.lock()` so `coherence.inner` is never contended inside
/// the exclusive filesystem lock.
enum PendingCoherenceEvent {
    EntryChanged {
        mount: u64,
        parent_ino: u64,
        ino: u64,
        replaced_ino: Option<u64>,
        name: Option<String>,
        new_gen: u64,
        dir_gen: u64,
    },
    DataChanged {
        mount: u64,
        ino: u64,
        new_gen: u64,
    },
    AttrChanged {
        mount: u64,
        ino: u64,
        new_gen: u64,
    },
}

fn emit_pending_coherence(state: &State, events: Vec<PendingCoherenceEvent>) {
    for ev in events {
        match ev {
            PendingCoherenceEvent::EntryChanged {
                mount,
                parent_ino,
                ino,
                replaced_ino,
                name,
                new_gen,
                dir_gen,
            } => {
                state.coherence.emit_entry_changed(
                    mount,
                    parent_ino,
                    ino,
                    replaced_ino,
                    name,
                    new_gen,
                    dir_gen,
                );
            }
            PendingCoherenceEvent::DataChanged {
                mount,
                ino,
                new_gen,
            } => {
                state.coherence.emit_data_changed(mount, ino, new_gen);
            }
            PendingCoherenceEvent::AttrChanged {
                mount,
                ino,
                new_gen,
            } => {
                state.coherence.emit_attr_changed(mount, ino, new_gen);
            }
        }
    }
}

enum PendingHandleOp {
    Insert { fh: u64, mount: u64 },
    Remove(u64),
}

/// Mutating RPC: an uncontended exclusive lock executes inline (no blocking
/// pool hop), contended writes or cold-page faults fall back to the blocking
/// pool where faults are resolved off-lock before retrying. Any collected
/// `PendingCoherenceEvent`s are emitted strictly AFTER releasing `fs.lock()`.
async fn write_rpc<T: Send + 'static>(
    state: Arc<State>,
    op: GrpcOp,
    mut work: impl FnMut(&mut Fs, &mut Vec<PendingCoherenceEvent>) -> Result<T> + Send + 'static,
) -> std::result::Result<Result<T>, Status> {
    let started = std::time::Instant::now();
    let lock_started = std::time::Instant::now();
    let initial_fault: Option<Vec<(u64, String)>> = match state.fs.try_lock() {
        Ok(mut fs) => {
            state.timings.grpc_lock_wait.record(lock_started.elapsed());
            let _inflight = GrpcInflight::new(&state);
            let mut pending = Vec::new();
            match work(&mut fs, &mut pending) {
                Err(err) if err.is_page_fault() => Some(err.fault_pages().to_vec()),
                other => {
                    drop(fs);
                    emit_pending_coherence(&state, pending);
                    record_grpc(&state, op, started.elapsed());
                    return Ok(other);
                }
            }
        }
        Err(std::sync::TryLockError::Poisoned(_)) => {
            return Ok(Err(Error::new(libc::EIO, "metadata lock poisoned")))
        }
        Err(std::sync::TryLockError::WouldBlock) => None,
    };
    let state2 = Arc::clone(&state);
    let out = tokio::task::spawn_blocking(move || -> Result<T> {
        let _inflight = GrpcInflight::new(&state2);
        if let Some(faults) = initial_fault {
            state2.resolve_cold_page_faults(&faults)?;
        }
        let lock_started = std::time::Instant::now();
        let mut recorded_lock = false;
        let mut pending = Vec::new();
        let result = state2.fs_write_faultable(|fs| {
            if !recorded_lock {
                state2.timings.grpc_lock_wait.record(lock_started.elapsed());
                recorded_lock = true;
            }
            pending.clear();
            work(fs, &mut pending)
        });
        emit_pending_coherence(&state2, pending);
        record_grpc(&state2, op, started.elapsed());
        result
    })
    .await
    .map_err(|_| Status::internal("metadata worker failed"))?;
    Ok(out)
}

fn kind_code(kind: &Kind) -> u32 {
    match kind {
        Kind::File => 1,
        Kind::Dir => 2,
        Kind::Symlink => 3,
        Kind::Fifo => 4,
        Kind::Socket => 5,
        Kind::Char => 6,
        Kind::Block => 7,
    }
}

fn stat_from_parts(stat: &dtfs_core::model::Stat, generation: u64, xattr_hint: u8) -> pb::Stat {
    pb::Stat {
        ino: stat.ino,
        size: stat.size,
        mode: stat.mode,
        uid: stat.uid,
        gid: stat.gid,
        nlink: stat.nlink,
        kind: kind_code(&stat.kind),
        rdev: stat.rdev as u64,
        atime_ns: stat.atime_ns,
        mtime_ns: stat.mtime_ns,
        ctime_ns: stat.ctime_ns,
        generation,
        xattr_hint: xattr_hint as u32,
    }
}

fn stat_message_from_inode(node: &Inode) -> pb::Stat {
    let xattr_hint = if node.xattrs.is_empty() { 1 } else { 2 };
    stat_from_parts(&node.stat, node.generation, xattr_hint)
}

fn stat_message(fs: &Fs, ino: u64) -> Result<pb::Stat> {
    Ok(stat_message_from_inode(fs.inode(ino)?))
}

fn stat_from_value(fs: &Fs, value: &Value) -> Result<pb::Stat> {
    let ino = value
        .get("ino")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::new(libc::EIO, "stat reply missing ino"))?;
    stat_message(fs, ino)
}

/// Canonical path for an inode (snapshot/clone targets in the proto are inos).
fn ino_path(fs: &Fs, mut ino: u64, id: &Identity) -> Result<String> {
    let mut parts = Vec::new();
    let mut visited = BTreeSet::new();
    loop {
        if !visited.insert(ino) {
            return Err(Error::new(libc::EIO, "directory ancestry cycle"));
        }
        if ino == fs.tree().root {
            break;
        }
        let node = fs.inode(ino)?;
        node.acl.check(id, 1)?;
        if node.parent == 0 || node.name.is_empty() {
            return Err(Error::new(libc::EINVAL, "inode has no canonical path"));
        }
        parts.push(node.name.clone());
        ino = node.parent;
    }
    let mut path = String::new();
    for part in parts.iter().rev() {
        path.push('/');
        path.push_str(part);
    }
    if path.is_empty() {
        path.push('/');
    }
    Ok(path)
}

fn utf8(bytes: &[u8], what: &str) -> Result<String> {
    if bytes.contains(&0) {
        return Err(Error::new(libc::EINVAL, format!("NUL in {what}")));
    }
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| Error::new(libc::EILSEQ, format!("non UTF-8 {what}")))
}

fn name(bytes: &[u8]) -> Result<String> {
    let name = utf8(bytes, "name")?;
    if name.is_empty() || name == "." || name == ".." || name.len() > 255 || name.contains('/') {
        return Err(Error::new(libc::EINVAL, "invalid dentry name"));
    }
    Ok(name)
}

fn child_path(fs: &Fs, parent: u64, name_bytes: &[u8], id: &Identity) -> Result<String> {
    fs.child_path(parent, &name(name_bytes)?, id)
}

const META_BATCH_MAX_ITEMS: usize = 64;
const META_BATCH_MAX_BYTES: usize = 256 * 1024;

fn check_grpc_mount_handle_cap(state: &State, lease_mount: u64) -> Result<()> {
    if lease_mount == 0 {
        return Ok(());
    }
    let handles = crate::lock(&state.grpc_handles)?;
    if handles.mount_len(lease_mount) >= MAX_GRPC_HANDLES_PER_MOUNT {
        return Err(Error::new(
            libc::EMFILE,
            "per-mount gRPC handle limit exceeded",
        ));
    }
    Ok(())
}

/// Snapshot per-mount handle counts and closed-fh mount owners strictly BEFORE
/// acquiring `state.fs.lock()` so `MetadataBatch` preserves the global lock
/// order (`grpc_handles` never acquired under `fs.lock()`) while accurately
/// accounting `[Close, CreateOpen]` batches at `MAX_GRPC_HANDLES_PER_MOUNT`.
fn snapshot_batch_handle_counts(
    state: &State,
    mount: u64,
    request: &pb::MetadataBatchRequest,
) -> Result<(HashMap<u64, usize>, HashMap<u64, u64>)> {
    use pb::metadata_op::Op;
    let has_create_open = request
        .ops
        .iter()
        .any(|op| matches!(op.op.as_ref(), Some(Op::CreateOpen(_))));
    if !has_create_open {
        return Ok((HashMap::new(), HashMap::new()));
    }
    let handles = crate::lock(&state.grpc_handles)?;
    let mut counts = HashMap::new();
    let mut closed_mounts = HashMap::new();
    for op in &request.ops {
        match op.op.as_ref() {
            Some(Op::CreateOpen(r)) => {
                let lease_mount = if r.mount != 0 { r.mount } else { mount };
                if lease_mount != 0 {
                    counts
                        .entry(lease_mount)
                        .or_insert_with(|| handles.mount_len(lease_mount));
                }
            }
            Some(Op::Close(r)) => {
                if let Some(&(m, _)) = handles.get(&r.fh) {
                    if m != 0 {
                        closed_mounts.insert(r.fh, m);
                    }
                }
            }
            _ => {}
        }
    }
    Ok((counts, closed_mounts))
}

fn collect_batch_target_inos(ops: &[pb::MetadataOp]) -> Vec<u64> {
    let mut inos = Vec::with_capacity(ops.len());
    for op in ops {
        if let Some(kind) = op.op.as_ref() {
            use pb::metadata_op::Op;
            match kind {
                Op::CreateOpen(r) => inos.push(r.parent),
                Op::Mkdir(r) => inos.push(r.parent),
                Op::Mknod(r) => inos.push(r.parent),
                Op::Symlink(r) => inos.push(r.parent),
                Op::Unlink(r) => inos.push(r.parent),
                Op::Rename(r) => {
                    inos.push(r.old_parent);
                    inos.push(r.new_parent);
                }
                Op::Link(r) => {
                    inos.push(r.new_parent);
                    if r.ino != 0 {
                        inos.push(r.ino);
                    }
                }
                Op::SetAttr(r) => {
                    if r.ino != 0 {
                        inos.push(r.ino);
                    }
                }
                Op::Close(_) => {}
            }
        }
    }
    inos.retain(|&ino| ino != 0);
    inos.sort_unstable();
    inos.dedup();
    inos
}

/// Execute `request.ops[*next_idx..]` under an already-held `&mut Fs`.
/// Returns `Some(fault_pages)` when item `*next_idx` hits an evicted cold page
/// so the caller can drop `fs.lock()`, fault the pages off-lock, and resume at
/// `*next_idx` without re-executing earlier completed items.
#[allow(clippy::too_many_arguments)]
fn execute_metadata_batch_step(
    state: &State,
    fs: &mut Fs,
    id: &Identity,
    mount: u64,
    hdr_uid: Option<u32>,
    hdr_gid: Option<u32>,
    request: &pb::MetadataBatchRequest,
    next_idx: &mut usize,
    results: &mut Vec<pb::MetadataOpResult>,
    item_errors: &mut u64,
    pending_coherence: &mut Vec<PendingCoherenceEvent>,
    pending_handles: &mut Vec<PendingHandleOp>,
    mount_handle_counts: &mut HashMap<u64, usize>,
    closed_fh_mounts: &mut HashMap<u64, u64>,
    allow_fault_pause: bool,
) -> Option<Vec<(u64, String)>> {
    while *next_idx < request.ops.len() {
        let op = &request.ops[*next_idx];
        let coh_mark = pending_coherence.len();
        let hdl_mark = pending_handles.len();
        let started = std::time::Instant::now();
        let result = run_metadata_op(
            state,
            fs,
            id,
            mount,
            hdr_uid,
            hdr_gid,
            op,
            pending_coherence,
            pending_handles,
            mount_handle_counts,
            closed_fh_mounts,
        );
        match result {
            Ok(result) => {
                state.timings.grpc_meta_batch_item.record(started.elapsed());
                results.push(result);
                *next_idx += 1;
            }
            Err(error) if allow_fault_pause && error.is_page_fault() => {
                pending_coherence.truncate(coh_mark);
                pending_handles.truncate(hdl_mark);
                return Some(error.fault_pages().to_vec());
            }
            Err(error) => {
                state.timings.grpc_meta_batch_item.record(started.elapsed());
                *item_errors += 1;
                results.push(pb::MetadataOpResult {
                    errno: wire_errno(&error),
                    message: error.message,
                    ..Default::default()
                });
                *next_idx += 1;
            }
        }
    }
    None
}

fn finish_metadata_batch_outside_lock(
    state: &State,
    id: &Identity,
    ops_len: usize,
    results: Vec<pb::MetadataOpResult>,
    item_errors: u64,
    pending_handles: Vec<PendingHandleOp>,
    pending_coherence: Vec<PendingCoherenceEvent>,
) -> pb::MetadataBatchReply {
    if !pending_handles.is_empty() {
        if let Ok(mut handles) = crate::lock(&state.grpc_handles) {
            for op in pending_handles {
                match op {
                    PendingHandleOp::Insert { fh, mount } => {
                        handles.insert(fh, (mount, id.clone()));
                    }
                    PendingHandleOp::Remove(fh) => {
                        handles.remove(&fh);
                    }
                }
            }
        }
    }
    emit_pending_coherence(state, pending_coherence);
    state
        .meta_batch_items
        .fetch_add(ops_len as u64, Ordering::Relaxed);
    state
        .meta_batch_meta_items
        .fetch_add(ops_len as u64, Ordering::Relaxed);
    state
        .meta_batch_item_errors
        .fetch_add(item_errors, Ordering::Relaxed);
    pb::MetadataBatchReply {
        errno: 0,
        message: String::new(),
        results,
    }
}

/// O(1) reserved-root guard equivalent to `rpc::guard_reserved_root` without
/// constructing canonical path strings.
fn guard_reserved_root_at(fs: &Fs, op: &str, parent: u64, entry_name: &str) -> Result<()> {
    if parent == fs.tree().root && entry_name == ".csidata" {
        return Err(Error::new(
            libc::EPERM,
            format!("{op} may not touch reserved root /.csidata"),
        ));
    }
    Ok(())
}

/// Typed claim target resolution mirroring `super::inode_target` without
/// allocating a `serde_json::Value`.
fn typed_inode_target(fs: &Fs, ino: u64, fh: Option<u64>, id: &Identity) -> Option<u64> {
    if let Some(fh) = fh {
        if let Ok(i) = fs.handle_inode(fh, id, true) {
            return Some(i);
        }
        if let Ok(i) = fs.handle_inode(fh, id, false) {
            return Some(i);
        }
    }
    (ino != 0).then_some(ino)
}

/// Typed inode/handle validation mirroring `rpc::inode` without JSON args.
fn resolve_typed_ino(
    fs: &Fs,
    ino: u64,
    fh: Option<u64>,
    id: &Identity,
    write: bool,
) -> Result<u64> {
    if let Some(fh) = fh {
        let i = fs.handle_inode(fh, id, write)?;
        if ino != i {
            return Err(Error::new(libc::EBADF, "inode/handle mismatch"));
        }
        Ok(i)
    } else {
        fs.inode(ino)?;
        Ok(ino)
    }
}

fn execute_create_open(
    state: &State,
    fs: &mut Fs,
    id: &Identity,
    lease_mount: u64,
    req: &pb::CreateOpenRequest,
    pending: &mut Vec<PendingCoherenceEvent>,
) -> Result<pb::CreateOpenReply> {
    let entry_name = name(&req.name)?;
    // Validate parent directory in O(1) without walking ancestors before
    // running dirty-age write admission and strict exclusive-claim checks.
    let existing = {
        let p = fs.inode(req.parent)?;
        if p.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "not directory"));
        }
        p.children.get(&entry_name).copied()
    };
    let flags_i32 = req.flags as i32;
    let write_access = matches!(flags_i32 & libc::O_ACCMODE, libc::O_WRONLY | libc::O_RDWR);
    let truncating = (flags_i32 & libc::O_TRUNC) != 0 && write_access;
    super::admit_write(state, fs, "create_open", req.parent)?;
    if let Some(child_ino) = existing.filter(|&c| truncating && c != 0 && c != req.parent) {
        super::transport_claim_gate_for(state, fs, id, lease_mount, &[req.parent, child_ino])?;
    } else {
        super::transport_claim_gate_for(state, fs, id, lease_mount, &[req.parent])?;
    }
    let owner_override = (id.uid == 0).then_some((req.uid as u32, req.gid as u32));
    let (core_stat, fh, created) = fs.create_open_at_ino(
        req.parent,
        &entry_name,
        req.mode,
        req.flags,
        id,
        owner_override,
    )?;
    let stat = match stat_message(&*fs, core_stat.ino) {
        Ok(stat) => stat,
        Err(error) => {
            if fh != 0 {
                let _ = fs.close(fh, id);
            }
            return Err(error);
        }
    };
    if state.coherence.should_emit_mutation(lease_mount) {
        if created {
            let dir_gen = fs.inode(req.parent).map(|n| n.generation).unwrap_or(0);
            pending.push(PendingCoherenceEvent::EntryChanged {
                mount: lease_mount,
                parent_ino: req.parent,
                ino: stat.ino,
                replaced_ino: None,
                name: Some(entry_name),
                new_gen: stat.generation,
                dir_gen,
            });
        } else if truncating {
            pending.push(PendingCoherenceEvent::DataChanged {
                mount: lease_mount,
                ino: stat.ino,
                new_gen: stat.generation,
            });
        }
    }
    Ok(pb::CreateOpenReply {
        stat: Some(stat),
        fh,
        created,
        ..Default::default()
    })
}

#[allow(clippy::too_many_arguments)]
fn finish_create_node(
    state: &State,
    fs: &mut Fs,
    id: &Identity,
    mount: u64,
    parent: u64,
    entry_name: String,
    kind: Kind,
    mode: u32,
    rdev: u64,
    owner_override: Option<(u32, u32)>,
    target: Option<&str>,
    pending: &mut Vec<PendingCoherenceEvent>,
) -> Result<pb::Stat> {
    let stat = fs.create_node_at(
        parent,
        &entry_name,
        kind,
        mode,
        rdev,
        target,
        id,
        owner_override,
    )?;
    let pb_stat = stat_message(&*fs, stat.ino)?;
    if state.coherence.should_emit_mutation(mount) {
        let dir_gen = fs.inode(parent).map(|n| n.generation).unwrap_or(0);
        pending.push(PendingCoherenceEvent::EntryChanged {
            mount,
            parent_ino: parent,
            ino: pb_stat.ino,
            replaced_ino: None,
            name: Some(entry_name),
            new_gen: pb_stat.generation,
            dir_gen,
        });
    }
    Ok(pb_stat)
}

fn execute_mkdir(
    state: &State,
    fs: &mut Fs,
    id: &Identity,
    mount: u64,
    req: &pb::MkdirRequest,
    pending: &mut Vec<PendingCoherenceEvent>,
) -> Result<pb::Stat> {
    let entry_name = name(&req.name)?;
    if fs.inode(req.parent)?.stat.kind != Kind::Dir {
        return Err(Error::new(libc::ENOTDIR, "not directory"));
    }
    super::admit_write(state, fs, "mkdir", req.parent)?;
    super::transport_claim_gate_for(state, fs, id, mount, &[req.parent])?;
    let owner_override = (id.uid == 0).then_some((req.uid as u32, req.gid as u32));
    finish_create_node(
        state,
        fs,
        id,
        mount,
        req.parent,
        entry_name,
        Kind::Dir,
        req.mode,
        0,
        owner_override,
        None,
        pending,
    )
}

fn execute_mknod(
    state: &State,
    fs: &mut Fs,
    id: &Identity,
    mount: u64,
    req: &pb::MknodRequest,
    hdr_uid: Option<u32>,
    hdr_gid: Option<u32>,
    pending: &mut Vec<PendingCoherenceEvent>,
) -> Result<pb::Stat> {
    let entry_name = name(&req.name)?;
    if fs.inode(req.parent)?.stat.kind != Kind::Dir {
        return Err(Error::new(libc::ENOTDIR, "not directory"));
    }
    super::admit_write(state, fs, "mknod", req.parent)?;
    super::transport_claim_gate_for(state, fs, id, mount, &[req.parent])?;
    let kind = match req.mode & libc::S_IFMT {
        libc::S_IFIFO => Kind::Fifo,
        libc::S_IFSOCK => Kind::Socket,
        libc::S_IFCHR => Kind::Char,
        libc::S_IFBLK => Kind::Block,
        libc::S_IFREG | 0 => Kind::File,
        _ => return Err(Error::new(libc::EOPNOTSUPP, "unsupported node type")),
    };
    let owner_override = if id.uid == 0 {
        if req.set_owner {
            Some((req.uid as u32, req.gid as u32))
        } else {
            Some((hdr_uid.unwrap_or(0), hdr_gid.unwrap_or(0)))
        }
    } else {
        None
    };
    finish_create_node(
        state,
        fs,
        id,
        mount,
        req.parent,
        entry_name,
        kind,
        req.mode,
        req.rdev,
        owner_override,
        None,
        pending,
    )
}

fn execute_symlink(
    state: &State,
    fs: &mut Fs,
    id: &Identity,
    mount: u64,
    req: &pb::SymlinkRequest,
    hdr_uid: Option<u32>,
    hdr_gid: Option<u32>,
    pending: &mut Vec<PendingCoherenceEvent>,
) -> Result<pb::Stat> {
    let entry_name = name(&req.name)?;
    if fs.inode(req.parent)?.stat.kind != Kind::Dir {
        return Err(Error::new(libc::ENOTDIR, "not directory"));
    }
    let target = utf8(&req.target, "symlink target")?;
    super::admit_write(state, fs, "symlink", req.parent)?;
    super::transport_claim_gate_for(state, fs, id, mount, &[req.parent])?;
    let owner_override = if id.uid == 0 {
        if req.set_owner {
            Some((req.uid as u32, req.gid as u32))
        } else {
            Some((hdr_uid.unwrap_or(0), hdr_gid.unwrap_or(0)))
        }
    } else {
        None
    };
    // Linux symlinks are always 0777 (matching `rpc::dispatch_with` and native).
    finish_create_node(
        state,
        fs,
        id,
        mount,
        req.parent,
        entry_name,
        Kind::Symlink,
        0o777,
        0,
        owner_override,
        Some(&target),
        pending,
    )
}

fn execute_unlink(
    state: &State,
    fs: &mut Fs,
    id: &Identity,
    mount: u64,
    req: &pb::UnlinkRequest,
    pending: &mut Vec<PendingCoherenceEvent>,
) -> Result<()> {
    let entry_name = name(&req.name)?;
    let old_ino = {
        let p = fs.inode(req.parent)?;
        if p.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "not directory"));
        }
        p.children.get(&entry_name).copied().unwrap_or(0)
    };
    let op = if req.directory { "rmdir" } else { "unlink" };
    // A3-7: same gate as `dispatch` — dirty-age write admission (EBUSY) and
    // strict exclusive-claim enforcement (EACCES) covering both the parent
    // directory and the target inode (if present), without path walks or JSON.
    super::admit_write(state, fs, op, req.parent)?;
    if old_ino != 0 && old_ino != req.parent {
        super::transport_claim_gate_for(state, fs, id, mount, &[req.parent, old_ino])?;
    } else {
        super::transport_claim_gate_for(state, fs, id, mount, &[req.parent])?;
    }
    guard_reserved_root_at(fs, op, req.parent, &entry_name)?;
    fs.unlink_at(req.parent, &entry_name, req.directory, id)?;
    if state.coherence.should_emit_mutation(mount) {
        let dir_gen = fs.inode(req.parent).map(|n| n.generation).unwrap_or(0);
        pending.push(PendingCoherenceEvent::EntryChanged {
            mount,
            parent_ino: req.parent,
            ino: old_ino,
            replaced_ino: (old_ino != 0).then_some(old_ino),
            name: Some(entry_name),
            new_gen: 0,
            dir_gen,
        });
    }
    Ok(())
}

fn execute_rename(
    state: &State,
    fs: &mut Fs,
    id: &Identity,
    mount: u64,
    req: &pb::RenameRequest,
    pending: &mut Vec<PendingCoherenceEvent>,
) -> Result<()> {
    let old_name = name(&req.old_name)?;
    let new_name = name(&req.new_name)?;
    let src_ino = {
        let p = fs.inode(req.old_parent)?;
        if p.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "not directory"));
        }
        p.children.get(&old_name).copied()
    };
    let dst_replaced = {
        let p = fs.inode(req.new_parent)?;
        if p.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "not directory"));
        }
        p.children.get(&new_name).copied()
    };
    let mut targets = [0u64; 4];
    let mut n_targets = 0usize;
    for ino in [
        Some(req.old_parent),
        src_ino,
        Some(req.new_parent),
        dst_replaced,
    ]
    .into_iter()
    .flatten()
    {
        if ino != 0 && !targets[..n_targets].contains(&ino) {
            targets[n_targets] = ino;
            n_targets += 1;
        }
    }
    super::admit_write(state, fs, "rename", req.old_parent)?;
    super::transport_claim_gate_for(state, fs, id, mount, &targets[..n_targets])?;
    guard_reserved_root_at(fs, "rename", req.old_parent, &old_name)?;
    guard_reserved_root_at(fs, "rename", req.new_parent, &new_name)?;
    fs.rename_at(
        req.old_parent,
        &old_name,
        req.new_parent,
        &new_name,
        req.flags,
        id,
    )?;
    if !state.coherence.should_emit_mutation(mount) {
        return Ok(());
    }
    let moved_ino = src_ino.unwrap_or(0);
    let moved_gen = if moved_ino != 0 {
        fs.inode(moved_ino).map(|n| n.generation).unwrap_or(0)
    } else {
        0
    };
    let src_dir_gen = fs.inode(req.old_parent).map(|n| n.generation).unwrap_or(0);
    let dst_dir_gen = fs.inode(req.new_parent).map(|n| n.generation).unwrap_or(0);
    if (req.flags & 2) != 0 {
        // RENAME_EXCHANGE: `dst_replaced` moved to `old_name` (not deleted),
        // and `moved_ino` moved to `new_name`.
        let swapped_ino = dst_replaced.unwrap_or(0);
        let swapped_gen = if swapped_ino != 0 {
            fs.inode(swapped_ino).map(|n| n.generation).unwrap_or(0)
        } else {
            0
        };
        pending.push(PendingCoherenceEvent::EntryChanged {
            mount,
            parent_ino: req.old_parent,
            ino: swapped_ino,
            replaced_ino: None,
            name: Some(old_name),
            new_gen: swapped_gen,
            dir_gen: src_dir_gen,
        });
        pending.push(PendingCoherenceEvent::EntryChanged {
            mount,
            parent_ino: req.new_parent,
            ino: moved_ino,
            replaced_ino: None,
            name: Some(new_name),
            new_gen: moved_gen,
            dir_gen: dst_dir_gen,
        });
    } else if (req.flags & 4) != 0 {
        // RENAME_WHITEOUT: `old_name` now holds a newly created char 0:0 whiteout
        // inode while `moved_ino` moved to `new_name`.
        let whiteout_ino = fs
            .inode(req.old_parent)
            .ok()
            .and_then(|n| n.children.get(&old_name).copied())
            .unwrap_or(0);
        let whiteout_gen = if whiteout_ino != 0 {
            fs.inode(whiteout_ino).map(|n| n.generation).unwrap_or(0)
        } else {
            0
        };
        pending.push(PendingCoherenceEvent::EntryChanged {
            mount,
            parent_ino: req.old_parent,
            ino: whiteout_ino,
            replaced_ino: None,
            name: Some(old_name),
            new_gen: whiteout_gen,
            dir_gen: src_dir_gen,
        });
        pending.push(PendingCoherenceEvent::EntryChanged {
            mount,
            parent_ino: req.new_parent,
            ino: moved_ino,
            replaced_ino: dst_replaced,
            name: Some(new_name),
            new_gen: moved_gen,
            dir_gen: dst_dir_gen,
        });
    } else {
        pending.push(PendingCoherenceEvent::EntryChanged {
            mount,
            parent_ino: req.old_parent,
            ino: moved_ino,
            replaced_ino: None,
            name: Some(old_name),
            new_gen: moved_gen,
            dir_gen: src_dir_gen,
        });
        pending.push(PendingCoherenceEvent::EntryChanged {
            mount,
            parent_ino: req.new_parent,
            ino: moved_ino,
            replaced_ino: dst_replaced,
            name: Some(new_name),
            new_gen: moved_gen,
            dir_gen: dst_dir_gen,
        });
    }
    Ok(())
}

fn execute_link(
    state: &State,
    fs: &mut Fs,
    id: &Identity,
    mount: u64,
    req: &pb::LinkRequest,
    pending: &mut Vec<PendingCoherenceEvent>,
) -> Result<pb::Stat> {
    let entry_name = name(&req.new_name)?;
    if fs.inode(req.new_parent)?.stat.kind != Kind::Dir {
        return Err(Error::new(libc::ENOTDIR, "not directory"));
    }
    super::admit_write(state, fs, "link", req.ino)?;
    if req.ino != 0 && req.ino != req.new_parent {
        super::transport_claim_gate_for(state, fs, id, mount, &[req.ino, req.new_parent])?;
    } else {
        super::transport_claim_gate_for(state, fs, id, mount, &[req.new_parent])?;
    }
    let stat = fs.link_at(req.ino, req.new_parent, &entry_name, id)?;
    let pb_stat = stat_message(&*fs, stat.ino)?;
    if state.coherence.should_emit_mutation(mount) {
        let dir_gen = fs.inode(req.new_parent).map(|n| n.generation).unwrap_or(0);
        pending.push(PendingCoherenceEvent::EntryChanged {
            mount,
            parent_ino: req.new_parent,
            ino: pb_stat.ino,
            replaced_ino: None,
            name: Some(entry_name),
            new_gen: pb_stat.generation,
            dir_gen,
        });
    }
    Ok(pb_stat)
}

/// Zero-JSON typed `setattr` mirroring `pre_dispatch` + `rpc::dispatch("setattr")`
/// + `collect_grpc_mutation` byte-for-byte.
fn execute_setattr(
    state: &State,
    fs: &mut Fs,
    id: &Identity,
    mount: u64,
    req: &pb::SetAttrRequest,
    pending: &mut Vec<PendingCoherenceEvent>,
) -> Result<pb::Stat> {
    if req.valid & !63 != 0 {
        return Err(Error::new(libc::EINVAL, "setattr mask"));
    }
    let fh = (req.fh != 0).then_some(req.fh);
    let mode = (req.valid & 1 != 0).then_some(req.mode);
    let uid = (req.valid & 2 != 0).then_some(req.uid);
    let gid = (req.valid & 4 != 0).then_some(req.gid);
    let size = (req.valid & 8 != 0).then_some(req.size);
    let atime = (req.valid & 16 != 0).then_some(req.atime_ns);
    let mtime = (req.valid & 32 != 0).then_some(req.mtime_ns);
    // Preserve `writeback_mtime_flush` bypass: mtime-only flush (with optional fh)
    // is allowed to drain under data backpressure when `raw_write_budget` is configured.
    let timestamp_drain = state.raw_write_budget.is_some() && req.valid == 32;
    if !timestamp_drain {
        super::admit_write(state, fs, "setattr", req.ino)?;
    }
    if let Some(target) = typed_inode_target(fs, req.ino, fh, id) {
        super::transport_claim_gate_for(state, fs, id, mount, &[target])?;
    }
    // Linux FUSE writeback can flush timestamps through a write-only handle.
    let timestamps_only = size.is_none()
        && mode.is_none()
        && uid.is_none()
        && gid.is_none()
        && (atime.is_some() || mtime.is_some());
    let ino = if timestamps_only && fh.is_some() {
        resolve_typed_ino(fs, req.ino, fh, id, false).or_else(|error| {
            if error.code == libc::EBADF {
                resolve_typed_ino(fs, req.ino, fh, id, true)
            } else {
                Err(error)
            }
        })?
    } else {
        resolve_typed_ino(fs, req.ino, fh, id, size.is_some())?
    };
    fs.validate_setattr(ino, mode, uid, gid, atime, mtime, id)?;
    if let Some(size) = size {
        fs.truncate_with_handle(ino, size, id, fh)?;
    }
    fs.setattr(ino, mode, uid, gid, atime, mtime, id)?;
    let stat = stat_message(&*fs, ino)?;
    if state.coherence.should_emit_mutation(mount) {
        if size.is_some() {
            pending.push(PendingCoherenceEvent::DataChanged {
                mount,
                ino,
                new_gen: stat.generation,
            });
        } else {
            pending.push(PendingCoherenceEvent::AttrChanged {
                mount,
                ino,
                new_gen: stat.generation,
            });
        }
    }
    Ok(stat)
}

#[allow(clippy::too_many_arguments)]
fn run_metadata_op(
    state: &State,
    fs: &mut Fs,
    id: &Identity,
    mount: u64,
    hdr_uid: Option<u32>,
    hdr_gid: Option<u32>,
    op: &pb::MetadataOp,
    pending_coherence: &mut Vec<PendingCoherenceEvent>,
    pending_handles: &mut Vec<PendingHandleOp>,
    mount_handle_counts: &mut HashMap<u64, usize>,
    closed_fh_mounts: &mut HashMap<u64, u64>,
) -> Result<pb::MetadataOpResult> {
    use pb::metadata_op::Op;
    let kind = op
        .op
        .as_ref()
        .ok_or_else(|| Error::new(libc::EINVAL, "empty metadata op"))?;
    let mut out = pb::MetadataOpResult::default();
    match kind {
        Op::CreateOpen(req) => {
            let lease_mount = if req.mount != 0 { req.mount } else { mount };
            if lease_mount != 0
                && mount_handle_counts.get(&lease_mount).copied().unwrap_or(0)
                    >= MAX_GRPC_HANDLES_PER_MOUNT
            {
                return Err(Error::new(
                    libc::EMFILE,
                    "per-mount gRPC handle limit exceeded",
                ));
            }
            let reply =
                execute_create_open(state, fs, id, lease_mount, req, pending_coherence)?;
            out.stat = reply.stat;
            out.fh = reply.fh;
            out.created = reply.created;
            // A3-26: defer handle lease update until after releasing `fs.lock()`.
            if out.fh != 0 && lease_mount != 0 {
                *mount_handle_counts.entry(lease_mount).or_insert(0) += 1;
                closed_fh_mounts.insert(out.fh, lease_mount);
                pending_handles.push(PendingHandleOp::Insert {
                    fh: out.fh,
                    mount: lease_mount,
                });
            }
        }
        Op::Mkdir(req) => {
            out.stat = Some(execute_mkdir(
                state,
                fs,
                id,
                mount,
                req,
                pending_coherence,
            )?);
        }
        Op::Mknod(req) => {
            out.stat = Some(execute_mknod(
                state,
                fs,
                id,
                mount,
                req,
                hdr_uid,
                hdr_gid,
                pending_coherence,
            )?);
        }
        Op::Symlink(req) => {
            out.stat = Some(execute_symlink(
                state,
                fs,
                id,
                mount,
                req,
                hdr_uid,
                hdr_gid,
                pending_coherence,
            )?);
        }
        Op::Unlink(req) => {
            execute_unlink(state, fs, id, mount, req, pending_coherence)?;
        }
        Op::Rename(req) => {
            execute_rename(state, fs, id, mount, req, pending_coherence)?;
        }
        Op::Link(req) => {
            out.stat = Some(execute_link(
                state,
                fs,
                id,
                mount,
                req,
                pending_coherence,
            )?);
        }
        Op::SetAttr(req) => {
            out.stat = Some(execute_setattr(
                state,
                fs,
                id,
                mount,
                req,
                pending_coherence,
            )?);
        }
        Op::Close(req) => {
            let close_res = fs.close(req.fh, id);
            if close_res.is_ok()
                || close_res
                    .as_ref()
                    .is_err_and(|error| error.code == libc::EBADF)
            {
                pending_handles.push(PendingHandleOp::Remove(req.fh));
                if let Some(m) = closed_fh_mounts.remove(&req.fh) {
                    if let Some(cnt) = mount_handle_counts.get_mut(&m) {
                        *cnt = cnt.saturating_sub(1);
                    }
                }
            }
            close_res?;
        }
    }
    Ok(out)
}
/// Pre-dispatch gate shared with the JSON transport: write admission (dirty
/// age EBUSY) plus strict exclusive-claim enforcement, using the exact same
/// op names/args as `rpc::dispatch`.
fn pre_dispatch(
    state: &State,
    fs: &Fs,
    op: &str,
    args: &Value,
    id: &Identity,
    mount: u64,
) -> Result<()> {
    if super::mutating(op) {
        let timestamp_drain =
            state.raw_write_budget.is_some() && super::writeback_mtime_flush(op, args);
        if !timestamp_drain {
            super::admit_write(
                state,
                fs,
                op,
                args.get("ino")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
            )?;
        }
        super::rpc_claim_gate_for(state, fs, id, mount, op, args)?;
    }
    Ok(())
}

/// Non-blocking coherence gate for async Tonic gRPC point/child handlers:
/// - Fast path (~2 ns): when no `SingleWriter` or non-root `SharedCoherent`
///   repromotion candidate is active, records external activity (for root
///   sessions only) and returns immediately.
/// - Contended path: asynchronously recalls intersecting `SingleWriter` leases held
///   by other mounts (`mount_id != mount`) without blocking any OS thread or holding `fs`.
async fn ensure_grpc_coherence(state: &State, mount: u64, target_ino: u64) -> Result<()> {
    if !state.coherence.needs_access_check() {
        state.coherence.note_external_activity(mount);
        return Ok(());
    }
    let ino = if target_ino == 0 { 1 } else { target_ino };
    state
        .coherence
        .ensure_coherent_access_async(&state.fs, mount, ino)
        .await
}

/// Tree-wide / destructive variant (`rename`, `clone`, `snapshot`) using
/// bidirectional subtree ancestry intersection.
async fn ensure_grpc_coherence_tree(state: &State, mount: u64, target_ino: u64) -> Result<()> {
    if !state.coherence.needs_access_check() {
        state.coherence.note_external_activity(mount);
        return Ok(());
    }
    let ino = if target_ino == 0 { 1 } else { target_ino };
    state
        .coherence
        .ensure_coherent_access_tree_async(&state.fs, mount, ino)
        .await
}

macro_rules! grpc_coherence_gate {
    ($state:expr, $mount:expr, $ino:expr) => {
        if let Err(error) = ensure_grpc_coherence($state, $mount, $ino).await {
            return Ok(Response::new(finish($state, Err(error))));
        }
    };
}

macro_rules! grpc_coherence_tree_gate {
    ($state:expr, $mount:expr, $ino:expr) => {
        if let Err(error) = ensure_grpc_coherence_tree($state, $mount, $ino).await {
            return Ok(Response::new(finish($state, Err(error))));
        }
    };
}

/// Resolve `(parent_ino, leaf_name, existing_child_ino)` under an already-held `Fs` lock.
fn resolve_parent_and_child_locked(fs: &Fs, path: &str) -> (u64, Option<String>, Option<u64>) {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        let root = fs.tree().root;
        return (root, None, Some(root));
    }
    let parts: Vec<&str> = trimmed
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if parts.is_empty() {
        let root = fs.tree().root;
        return (root, None, Some(root));
    }
    let mut parent = fs.tree().root;
    for part in &parts[..parts.len() - 1] {
        let Ok(node) = fs.inode(parent) else {
            return (parent, None, None);
        };
        let Some(&next) = node.children.get(*part) else {
            return (parent, None, None);
        };
        parent = next;
    }
    let leaf = parts[parts.len() - 1];
    let existing = fs
        .inode(parent)
        .ok()
        .and_then(|node| node.children.get(leaf).copied());
    (parent, Some(leaf.to_owned()), existing)
}

/// Capture `PendingCoherenceEvent`s for a completed mutating RPC under `&Fs`
/// so callers can emit them strictly AFTER releasing `state.fs.lock()`.
#[allow(clippy::too_many_arguments)]
fn collect_grpc_mutation(
    state: &State,
    fs: &Fs,
    op: &str,
    args: &Value,
    val: &Value,
    mount: u64,
    pre_unlink: Option<(u64, Option<String>, Option<u64>)>,
    pre_rename: Option<(
        (u64, Option<String>, Option<u64>),
        (u64, Option<String>, Option<u64>),
    )>,
    pending: &mut Vec<PendingCoherenceEvent>,
) {
    if !(super::mutating(op) || matches!(op, "clone" | "write_commit")) {
        return;
    }
    if !state.coherence.should_emit_mutation(mount) {
        return;
    }
    let ino = val
        .get("ino")
        .and_then(Value::as_u64)
        .or_else(|| {
            val.get("stat")
                .and_then(|s| s.get("ino"))
                .and_then(Value::as_u64)
        })
        .or_else(|| args.get("ino").and_then(Value::as_u64))
        .unwrap_or(0);
    let new_gen = if ino != 0 {
        fs.inode(ino).map(|n| n.generation).unwrap_or(0)
    } else {
        0
    };
    match op {
        "write" | "truncate" | "fallocate" | "write_commit" => {
            pending.push(PendingCoherenceEvent::DataChanged {
                mount,
                ino,
                new_gen,
            });
        }
        "setattr" if args.get("size").is_some() => {
            pending.push(PendingCoherenceEvent::DataChanged {
                mount,
                ino,
                new_gen,
            });
        }
        "setattr" | "acl_set" | "xattr_set" | "xattr_remove" => {
            pending.push(PendingCoherenceEvent::AttrChanged {
                mount,
                ino,
                new_gen,
            });
        }
        "unlink" | "rmdir" => {
            if let Some((parent_ino, name, old_ino)) = pre_unlink {
                let dir_gen = fs.inode(parent_ino).map(|n| n.generation).unwrap_or(0);
                let removed = old_ino.unwrap_or(ino);
                pending.push(PendingCoherenceEvent::EntryChanged {
                    mount,
                    parent_ino,
                    ino: removed,
                    replaced_ino: (removed != 0).then_some(removed),
                    name,
                    new_gen: 0,
                    dir_gen,
                });
            }
        }
        "rename" => {
            if let Some(((src_parent, src_name, src_ino), (dst_parent, dst_name, dst_replaced))) =
                pre_rename
            {
                let flags = args.get("flags").and_then(Value::as_u64).unwrap_or(0) as u32;
                let moved_ino = src_ino.unwrap_or(0);
                let moved_gen = if moved_ino != 0 {
                    fs.inode(moved_ino).map(|n| n.generation).unwrap_or(0)
                } else {
                    0
                };
                let src_dir_gen = fs.inode(src_parent).map(|n| n.generation).unwrap_or(0);
                let dst_dir_gen = fs.inode(dst_parent).map(|n| n.generation).unwrap_or(0);
                if (flags & 2) != 0 {
                    // RENAME_EXCHANGE: `dst_replaced` moved to `src_name` (not deleted!),
                    // and `moved_ino` moved to `dst_name`.
                    let swapped_ino = dst_replaced.unwrap_or(0);
                    let swapped_gen = if swapped_ino != 0 {
                        fs.inode(swapped_ino).map(|n| n.generation).unwrap_or(0)
                    } else {
                        0
                    };
                    pending.push(PendingCoherenceEvent::EntryChanged {
                        mount,
                        parent_ino: src_parent,
                        ino: swapped_ino,
                        replaced_ino: None,
                        name: src_name,
                        new_gen: swapped_gen,
                        dir_gen: src_dir_gen,
                    });
                    pending.push(PendingCoherenceEvent::EntryChanged {
                        mount,
                        parent_ino: dst_parent,
                        ino: moved_ino,
                        replaced_ino: None,
                        name: dst_name,
                        new_gen: moved_gen,
                        dir_gen: dst_dir_gen,
                    });
                } else if (flags & 4) != 0 {
                    // RENAME_WHITEOUT: `src_name` now holds a newly created char 0:0 whiteout
                    // inode while `moved_ino` moved to `dst_name`.
                    let whiteout_ino = src_name
                        .as_deref()
                        .and_then(|n| fs.inode(src_parent).ok()?.children.get(n).copied())
                        .unwrap_or(0);
                    let whiteout_gen = if whiteout_ino != 0 {
                        fs.inode(whiteout_ino).map(|n| n.generation).unwrap_or(0)
                    } else {
                        0
                    };
                    pending.push(PendingCoherenceEvent::EntryChanged {
                        mount,
                        parent_ino: src_parent,
                        ino: whiteout_ino,
                        replaced_ino: None,
                        name: src_name,
                        new_gen: whiteout_gen,
                        dir_gen: src_dir_gen,
                    });
                    pending.push(PendingCoherenceEvent::EntryChanged {
                        mount,
                        parent_ino: dst_parent,
                        ino: moved_ino,
                        replaced_ino: dst_replaced,
                        name: dst_name,
                        new_gen: moved_gen,
                        dir_gen: dst_dir_gen,
                    });
                } else {
                    pending.push(PendingCoherenceEvent::EntryChanged {
                        mount,
                        parent_ino: src_parent,
                        ino: moved_ino,
                        replaced_ino: None,
                        name: src_name,
                        new_gen: moved_gen,
                        dir_gen: src_dir_gen,
                    });
                    pending.push(PendingCoherenceEvent::EntryChanged {
                        mount,
                        parent_ino: dst_parent,
                        ino: moved_ino,
                        replaced_ino: dst_replaced,
                        name: dst_name,
                        new_gen: moved_gen,
                        dir_gen: dst_dir_gen,
                    });
                }
            }
        }
        "create_open" => {
            let created = val.get("created").and_then(Value::as_bool).unwrap_or(true);
            if created {
                let (parent_ino, name) = args
                    .get("path")
                    .and_then(Value::as_str)
                    .map(|p| {
                        let (parent, leaf, _) = resolve_parent_and_child_locked(fs, p);
                        (parent, leaf)
                    })
                    .unwrap_or((1, None));
                let dir_gen = fs.inode(parent_ino).map(|n| n.generation).unwrap_or(0);
                pending.push(PendingCoherenceEvent::EntryChanged {
                    mount,
                    parent_ino,
                    ino,
                    replaced_ino: None,
                    name,
                    new_gen,
                    dir_gen,
                });
            } else if (args.get("flags").and_then(Value::as_i64).unwrap_or(0) as i32
                & libc::O_TRUNC)
                != 0
            {
                pending.push(PendingCoherenceEvent::DataChanged {
                    mount,
                    ino,
                    new_gen,
                });
            }
        }
        _ => {
            let (parent_ino, name) = args
                .get("path")
                .or_else(|| args.get("target"))
                .and_then(Value::as_str)
                .map(|p| {
                    let (parent, leaf, _) = resolve_parent_and_child_locked(fs, p);
                    (parent, leaf)
                })
                .unwrap_or((1, None));
            let dir_gen = fs.inode(parent_ino).map(|n| n.generation).unwrap_or(0);
            pending.push(PendingCoherenceEvent::EntryChanged {
                mount,
                parent_ino,
                ino,
                replaced_ino: None,
                name,
                new_gen,
                dir_gen,
            });
        }
    }
}

/// Dispatch one JSON-shaped op under the gates, then map its Value.
fn dispatch(
    state: &State,
    fs: &mut Fs,
    op: &str,
    args: &Value,
    id: &Identity,
    mount: u64,
    pending: &mut Vec<PendingCoherenceEvent>,
) -> Result<Value> {
    pre_dispatch(state, fs, op, args, id, mount)?;
    let pre_unlink = if matches!(op, "unlink" | "rmdir") {
        args.get("path")
            .and_then(Value::as_str)
            .map(|p| resolve_parent_and_child_locked(fs, p))
    } else {
        None
    };
    let pre_rename = if op == "rename" {
        let s = args
            .get("source")
            .and_then(Value::as_str)
            .map(|p| resolve_parent_and_child_locked(fs, p));
        let t = args
            .get("target")
            .and_then(Value::as_str)
            .map(|p| resolve_parent_and_child_locked(fs, p));
        s.zip(t)
    } else {
        None
    };
    let result = match crate::snap_registry::dispatch_if_snapshot_op(state, fs, op, args, id) {
        Some(result) => result,
        None => rpc::dispatch_with(fs, op, args, id, Some(&crate::status_extras(state))),
    };
    if let Ok(ref val) = result {
        collect_grpc_mutation(state, fs, op, args, val, mount, pre_unlink, pre_rename, pending);
    }
    if op == "open"
        && result
            .as_ref()
            .is_err_and(|error| error.code == libc::ENOENT)
    {
        crate::note_open_ino_enoent_locked(
            state,
            fs,
            args.get("ino").and_then(Value::as_u64).unwrap_or(0),
        );
    }
    result
}

#[tonic::async_trait]
impl Fuse for FuseService {
    async fn stat(
        &self,
        request: Request<pb::StatRequest>,
    ) -> std::result::Result<Response<pb::StatReply>, Status> {
        authenticate_check(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.ino);
        // `follow` is not part of the JSON stat contract; the daemon resolves
        // symlinks itself (VFS semantics), so it is ignored like JSON stat.
        let result = read_inode_point_rpc(Arc::clone(&state), GrpcOp::Stat, req.ino, |node| {
            Ok(pb::StatReply {
                stat: Some(stat_message_from_inode(node)),
                ..Default::default()
            })
        })
        .await?;
        state.rpc_stat.fetch_add(1, Ordering::Relaxed);
        Ok(Response::new(finish(&state, result)))
    }

    async fn lookup(
        &self,
        request: Request<pb::LookupRequest>,
    ) -> std::result::Result<Response<pb::LookupReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.parent);
        // Direct BTreeMap child lookup under `&Fs` read guard with zero-lock
        // off-lock point-read for cold child inodes — identical ACL, parent-dir,
        // and ENOENT semantics without contending on `MetaCache` or faulting
        // 4,096-inode child pages into RAM.
        let result = read_lookup_point_rpc(Arc::clone(&state), req.parent, req.name, id).await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn list(
        &self,
        request: Request<pb::ListRequest>,
    ) -> std::result::Result<Response<pb::ListReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let cache = Arc::clone(&state.meta_cache);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.ino);
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::ListReply> {
                let bound = if req.max_bytes == 0 {
                    DEFAULT_LIST_BYTES
                } else {
                    (req.max_bytes as usize).min(MAX_LIST_BYTES)
                };
                enum ListPhase {
                    Hot(pb::ListReply),
                    HotOrCold(Vec<ListEntryHotOrCold>),
                }
                let phase = state.fs_read_faultable(|fs| {
                    if fs.has_cold_pages() {
                        return fs
                            .list_page_hot_or_cold(req.ino, req.offset, bound, &id)
                            .map(ListPhase::HotOrCold);
                    }
                    // Paged directly from the cache/tree: identical byte
                    // accounting and entry order as `Fs::list_page`, but a
                    // directory larger than the listing cache never rebuilds its
                    // full listing per page (sequential pages resume from a
                    // cursor, so one full readdir is O(N), not O(N^2)).
                    let page = cache.list_page(fs, req.ino, req.offset, bound, &id)?;
                    let mut entries = Vec::with_capacity(page.len());
                    for (name, stat) in page {
                        entries.push(pb::DirEntry {
                            name: name.into_bytes(),
                            stat: Some(stat_message(fs, stat.ino)?),
                        });
                    }
                    Ok(ListPhase::Hot(pb::ListReply {
                        entries,
                        ..Default::default()
                    }))
                })?;
                match phase {
                    ListPhase::Hot(reply) => Ok(reply),
                    ListPhase::HotOrCold(raw_entries) => {
                        let cold_reqs: Vec<(u64, String, u64)> = raw_entries
                            .iter()
                            .filter_map(|e| match e {
                                ListEntryHotOrCold::Cold {
                                    child_ino,
                                    page_id,
                                    digest,
                                    ..
                                } => Some((*page_id, digest.clone(), *child_ino)),
                                ListEntryHotOrCold::Hot { .. } => None,
                            })
                            .collect();
                        let decoded = if cold_reqs.is_empty() {
                            HashMap::new()
                        } else {
                            state.page_store.read_cold_inodes_batch(&cold_reqs)?
                        };
                        let mut entries = Vec::with_capacity(raw_entries.len());
                        for item in raw_entries {
                            match item {
                                ListEntryHotOrCold::Hot {
                                    name,
                                    stat,
                                    generation,
                                    xattr_hint,
                                } => {
                                    entries.push(pb::DirEntry {
                                        name: name.into_bytes(),
                                        stat: Some(stat_from_parts(&stat, generation, xattr_hint)),
                                    });
                                }
                                ListEntryHotOrCold::Cold {
                                    name, child_ino, ..
                                } => {
                                    let node = decoded
                                        .get(&child_ino)
                                        .and_then(|opt| opt.as_ref())
                                        .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))?;
                                    let (stat, generation, xattr_hint) = Fs::inode_list_meta(node);
                                    entries.push(pb::DirEntry {
                                        name: name.into_bytes(),
                                        stat: Some(stat_from_parts(&stat, generation, xattr_hint)),
                                    });
                                }
                            }
                        }
                        Ok(pb::ListReply {
                            entries,
                            ..Default::default()
                        })
                    }
                }
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn create_open(
        &self,
        request: Request<pb::CreateOpenRequest>,
    ) -> std::result::Result<Response<pb::CreateOpenReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let lease_mount = if req.mount != 0 { req.mount } else { mount };
        if let Err(error) = check_grpc_mount_handle_cap(&state, lease_mount) {
            return Ok(Response::new(finish(&state, Err(error))));
        }
        grpc_coherence_gate!(&state, lease_mount, req.parent);
        // Direct-by-inode create_open without path walks or serde Value construction.
        let owner = id.clone();
        let gate_state = Arc::clone(&state);
        let result = write_rpc(Arc::clone(&state), GrpcOp::CreateOpen, move |fs, pending| {
            execute_create_open(&gate_state, fs, &id, lease_mount, &req, pending)
        })
        .await?;
        // A3-26: lease the created handle to the caller's claim/coherence mount.
        let result = match result {
            Ok(reply) => {
                if reply.fh != 0 && lease_mount != 0 {
                    match crate::lock(&state.grpc_handles) {
                        Ok(mut handles) => {
                            handles.insert(reply.fh, (lease_mount, owner));
                            Ok(reply)
                        }
                        Err(error) => {
                            if let Ok(mut fs) = state.fs.lock() {
                                let _ = fs.close(reply.fh, &owner);
                            }
                            Err(error)
                        }
                    }
                } else {
                    Ok(reply)
                }
            }
            Err(error) => Err(error),
        };
        Ok(Response::new(finish(&state, result)))
    }

    async fn mkdir(
        &self,
        request: Request<pb::MkdirRequest>,
    ) -> std::result::Result<Response<pb::MkdirReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.parent);
        let gate_state = Arc::clone(&state);
        let result = write_rpc(Arc::clone(&state), GrpcOp::Mkdir, move |fs, pending| {
            let stat = execute_mkdir(&gate_state, fs, &id, mount, &req, pending)?;
            Ok(pb::MkdirReply {
                stat: Some(stat),
                ..Default::default()
            })
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn mknod(
        &self,
        request: Request<pb::MknodRequest>,
    ) -> std::result::Result<Response<pb::MknodReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let (req_uid, req_gid) = request_uid_gid(request.metadata());
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.parent);
        let gate_state = Arc::clone(&state);
        let result = write_rpc(Arc::clone(&state), GrpcOp::Mknod, move |fs, pending| {
            let stat = execute_mknod(
                &gate_state,
                fs,
                &id,
                mount,
                &req,
                req_uid,
                req_gid,
                pending,
            )?;
            Ok(pb::MknodReply {
                stat: Some(stat),
                ..Default::default()
            })
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn symlink(
        &self,
        request: Request<pb::SymlinkRequest>,
    ) -> std::result::Result<Response<pb::SymlinkReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let (req_uid, req_gid) = request_uid_gid(request.metadata());
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.parent);
        let gate_state = Arc::clone(&state);
        let result = write_rpc(Arc::clone(&state), GrpcOp::Symlink, move |fs, pending| {
            let stat = execute_symlink(
                &gate_state,
                fs,
                &id,
                mount,
                &req,
                req_uid,
                req_gid,
                pending,
            )?;
            Ok(pb::SymlinkReply {
                stat: Some(stat),
                ..Default::default()
            })
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn readlink(
        &self,
        request: Request<pb::ReadlinkRequest>,
    ) -> std::result::Result<Response<pb::ReadlinkReply>, Status> {
        authenticate_check(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.ino);
        let result = read_inode_point_rpc(Arc::clone(&state), GrpcOp::Readlink, req.ino, |node| {
            if node.stat.kind != Kind::Symlink {
                return Err(Error::new(libc::EINVAL, "not symlink"));
            }
            Ok(pb::ReadlinkReply {
                target: node.target.as_bytes().to_vec(),
                ..Default::default()
            })
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn open(
        &self,
        request: Request<pb::OpenRequest>,
    ) -> std::result::Result<Response<pb::OpenReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let lease_mount = if req.mount != 0 { req.mount } else { mount };
        if let Err(error) = check_grpc_mount_handle_cap(&state, lease_mount) {
            return Ok(Response::new(finish(&state, Err(error))));
        }
        grpc_coherence_gate!(&state, lease_mount, req.ino);
        let owner = id.clone();
        let flags_i32 = req.flags as i32;
        let access = match flags_i32 & libc::O_ACCMODE {
            libc::O_RDONLY => 4,
            libc::O_WRONLY => 2,
            _ => 6,
        };
        let is_trunc = (flags_i32 & libc::O_TRUNC) != 0 && (access & 2) != 0;
        let result = if is_trunc {
            let gate_state = Arc::clone(&state);
            write_rpc(Arc::clone(&state), GrpcOp::Open, move |fs, pending| {
                // `Fs::open()` truncates the inode to 0 when O_TRUNC is combined
                // with write access: enforce write admission + exclusive claim gate
                // under `lease_mount` BEFORE truncating!
                super::admit_write(&gate_state, fs, "open_trunc", req.ino)?;
                super::transport_claim_gate_for(
                    &gate_state,
                    fs,
                    &id,
                    lease_mount,
                    &[req.ino],
                )?;
                let opened = fs.open(req.ino, flags_i32, &id);
                if opened
                    .as_ref()
                    .is_err_and(|error| error.code == libc::ENOENT)
                {
                    crate::note_open_ino_enoent_locked(&gate_state, fs, req.ino);
                }
                let fh = opened?;
                if gate_state.coherence.should_emit_mutation(lease_mount) {
                    let new_gen = fs.inode(req.ino).map(|n| n.generation).unwrap_or(0);
                    pending.push(PendingCoherenceEvent::DataChanged {
                        mount: lease_mount,
                        ino: req.ino,
                        new_gen,
                    });
                }
                Ok(pb::OpenReply {
                    fh,
                    ..Default::default()
                })
            })
            .await?
        } else {
            // Non-truncating open (e.g. O_RDONLY / O_RDWR without O_TRUNC):
            // never promote a 4,096-inode cold page just to verify ACL/kind and
            // insert an in-memory handle. Point-read cold inodes off-lock via
            // `PageStore` (inline on `RawPageCache` hit, else `spawn_blocking`).
            let started = std::time::Instant::now();
            enum InlineOpen {
                Done(Result<pb::OpenReply>),
                Contended,
                NeedColdRead {
                    page_id: u64,
                    digest: String,
                },
                DecodedCold {
                    page_id: u64,
                    digest: String,
                    node: Option<Arc<Inode>>,
                },
                NeedPageFault(Vec<(u64, String)>),
            }
            let lock_started = std::time::Instant::now();
            let first = match state.fs.try_lock() {
                Ok(mut fs) => {
                    state.timings.grpc_lock_wait.record(lock_started.elapsed());
                    let _inflight = GrpcInflight::new(&state);
                    match fs.open_non_trunc_or_cold(req.ino, flags_i32, &id, None) {
                        Ok(ColdOpenOutcome::Opened(fh)) => {
                            InlineOpen::Done(Ok(pb::OpenReply {
                                fh,
                                ..Default::default()
                            }))
                        }
                        Ok(ColdOpenOutcome::NeedColdRead { page_id, digest }) => {
                            InlineOpen::NeedColdRead { page_id, digest }
                        }
                        Ok(ColdOpenOutcome::NeedPageFault(faults)) => {
                            InlineOpen::NeedPageFault(faults)
                        }
                        Err(error) => {
                            if error.code == libc::ENOENT {
                                crate::note_open_ino_enoent_locked(&state, &fs, req.ino);
                            }
                            InlineOpen::Done(Err(error))
                        }
                    }
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    InlineOpen::Done(Err(Error::new(libc::EIO, "metadata lock poisoned")))
                }
                Err(std::sync::TryLockError::WouldBlock) => InlineOpen::Contended,
            };
            let next = match first {
                InlineOpen::NeedColdRead { page_id, digest } => {
                    match state
                        .page_store
                        .try_read_cold_inode_raw_hit(page_id, &digest, req.ino)
                    {
                        Ok(Some(node_opt)) => match state.fs.try_lock() {
                            Ok(mut fs) => {
                                let _inflight = GrpcInflight::new(&state);
                                match fs.open_non_trunc_or_cold(
                                    req.ino,
                                    flags_i32,
                                    &id,
                                    Some((page_id, &digest, node_opt.as_deref())),
                                ) {
                                    Ok(ColdOpenOutcome::Opened(fh)) => {
                                        InlineOpen::Done(Ok(pb::OpenReply {
                                            fh,
                                            ..Default::default()
                                        }))
                                    }
                                    Ok(ColdOpenOutcome::NeedColdRead { page_id, digest }) => {
                                        InlineOpen::NeedColdRead { page_id, digest }
                                    }
                                    Ok(ColdOpenOutcome::NeedPageFault(faults)) => {
                                        InlineOpen::NeedPageFault(faults)
                                    }
                                    Err(error) => {
                                        if error.code == libc::ENOENT {
                                            crate::note_open_ino_enoent_locked(
                                                &state, &fs, req.ino,
                                            );
                                        }
                                        InlineOpen::Done(Err(error))
                                    }
                                }
                            }
                            Err(std::sync::TryLockError::Poisoned(_)) => InlineOpen::Done(Err(
                                Error::new(libc::EIO, "metadata lock poisoned"),
                            )),
                            Err(std::sync::TryLockError::WouldBlock) => InlineOpen::DecodedCold {
                                page_id,
                                digest,
                                node: node_opt,
                            },
                        },
                        Ok(None) => InlineOpen::NeedColdRead { page_id, digest },
                        Err(error) => InlineOpen::Done(Err(error)),
                    }
                }
                other => other,
            };
            match next {
                InlineOpen::Done(res) => {
                    record_grpc(&state, GrpcOp::Open, started.elapsed());
                    res
                }
                pending_open => {
                    let state2 = Arc::clone(&state);
                    tokio::task::spawn_blocking(move || -> Result<pb::OpenReply> {
                        let _inflight = GrpcInflight::new(&state2);
                        let res = (|| -> Result<pb::OpenReply> {
                            let mut decoded: Option<(u64, String, Option<Arc<Inode>>)> = None;
                            match pending_open {
                                InlineOpen::NeedColdRead { page_id, digest } => {
                                    let node = state2
                                        .page_store
                                        .read_cold_inode(page_id, &digest, req.ino)?;
                                    decoded = Some((page_id, digest, node));
                                }
                                InlineOpen::DecodedCold {
                                    page_id,
                                    digest,
                                    node,
                                } => {
                                    decoded = Some((page_id, digest, node));
                                }
                                InlineOpen::NeedPageFault(faults) => {
                                    state2.resolve_cold_page_faults(&faults)?;
                                }
                                InlineOpen::Contended | InlineOpen::Done(_) => {}
                            }
                            let lock_started = std::time::Instant::now();
                            let mut recorded_lock = false;
                            for _ in 0..=crate::page_store::MAX_PAGE_FAULT_RETRIES {
                                let step = {
                                    let mut fs = state2.fs.lock()?;
                                    if !recorded_lock {
                                        state2
                                            .timings
                                            .grpc_lock_wait
                                            .record(lock_started.elapsed());
                                        recorded_lock = true;
                                    }
                                    let dec_ref = decoded.as_ref().map(|(pid, dig, opt)| {
                                        (*pid, dig.as_str(), opt.as_deref())
                                    });
                                    match fs.open_non_trunc_or_cold(
                                        req.ino, flags_i32, &id, dec_ref,
                                    ) {
                                        Ok(outcome) => Ok(outcome),
                                        Err(error) => {
                                            if error.code == libc::ENOENT {
                                                crate::note_open_ino_enoent_locked(
                                                    &state2, &fs, req.ino,
                                                );
                                            }
                                            Err(error)
                                        }
                                    }
                                }?;
                                match step {
                                    ColdOpenOutcome::Opened(fh) => {
                                        return Ok(pb::OpenReply {
                                            fh,
                                            ..Default::default()
                                        });
                                    }
                                    ColdOpenOutcome::NeedColdRead { page_id, digest } => {
                                        let node = state2
                                            .page_store
                                            .read_cold_inode(page_id, &digest, req.ino)?;
                                        decoded = Some((page_id, digest, node));
                                    }
                                    ColdOpenOutcome::NeedPageFault(faults) => {
                                        state2.resolve_cold_page_faults(&faults)?;
                                    }
                                }
                            }
                            Err(Error::new(
                                libc::EAGAIN,
                                "cold open retries exceeded; retry",
                            ))
                        })();
                        record_grpc(&state2, GrpcOp::Open, started.elapsed());
                        res
                    })
                    .await
                    .map_err(|_| Status::internal("metadata worker failed"))?
                }
            }
        };
        let result = match result {
            Ok(reply) => {
                // A3-26: lease the handle to the caller's claim mount.
                if reply.fh != 0 && lease_mount != 0 {
                    match crate::lock(&state.grpc_handles) {
                        Ok(mut handles) => {
                            handles.insert(reply.fh, (lease_mount, owner));
                            Ok(reply)
                        }
                        Err(error) => {
                            if let Ok(mut fs) = state.fs.lock() {
                                let _ = fs.close(reply.fh, &owner);
                            }
                            Err(error)
                        }
                    }
                } else {
                    Ok(reply)
                }
            }
            Err(error) => Err(error),
        };
        Ok(Response::new(finish(&state, result)))
    }

    async fn close(
        &self,
        request: Request<pb::CloseRequest>,
    ) -> std::result::Result<Response<pb::CloseReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let result = write_rpc(Arc::clone(&state), GrpcOp::Close, move |fs, _pending| {
            fs.close(req.fh, &id)?;
            Ok(pb::CloseReply::default())
        })
        .await?;
        let result = match result {
            Ok(reply) => {
                // A3-26: the lease record follows the client close.
                match crate::lock(&state.grpc_handles) {
                    Ok(mut handles) => {
                        handles.remove(&req.fh);
                        Ok(reply)
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => {
                // If `Fs` already closed/reaped `req.fh` (`EBADF`), drop any
                // stale entry in `grpc_handles` (never on `EACCES`).
                if error.code == libc::EBADF {
                    if let Ok(mut handles) = crate::lock(&state.grpc_handles) {
                        handles.remove(&req.fh);
                    }
                }
                Err(error)
            }
        };
        Ok(Response::new(finish(&state, result)))
    }

    async fn truncate(
        &self,
        request: Request<pb::TruncateRequest>,
    ) -> std::result::Result<Response<pb::TruncateReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.ino);
        let gate_state = Arc::clone(&state);
        let result = write_rpc(Arc::clone(&state), GrpcOp::Truncate, move |fs, pending| {
            let setattr_req = pb::SetAttrRequest {
                ino: req.ino,
                fh: req.fh,
                valid: 8,
                size: req.size,
                ..Default::default()
            };
            let stat = execute_setattr(
                &gate_state,
                fs,
                &id,
                mount,
                &setattr_req,
                pending,
            )?;
            Ok(pb::TruncateReply {
                stat: Some(stat),
                ..Default::default()
            })
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn set_attr(
        &self,
        request: Request<pb::SetAttrRequest>,
    ) -> std::result::Result<Response<pb::SetAttrReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.ino);
        let gate_state = Arc::clone(&state);
        let result = write_rpc(Arc::clone(&state), GrpcOp::SetAttr, move |fs, pending| {
            let stat = execute_setattr(&gate_state, fs, &id, mount, &req, pending)?;
            Ok(pb::SetAttrReply {
                stat: Some(stat),
                ..Default::default()
            })
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn unlink(
        &self,
        request: Request<pb::UnlinkRequest>,
    ) -> std::result::Result<Response<pb::UnlinkReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.parent);
        // Direct-by-inode zero-JSON call into `Fs::unlink_at`.
        let gate_state = Arc::clone(&state);
        let result = write_rpc(Arc::clone(&state), GrpcOp::Unlink, move |fs, pending| {
            execute_unlink(&gate_state, fs, &id, mount, &req, pending)?;
            Ok(pb::UnlinkReply::default())
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn rename(
        &self,
        request: Request<pb::RenameRequest>,
    ) -> std::result::Result<Response<pb::RenameReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_tree_gate!(&state, mount, req.old_parent);
        if req.new_parent != req.old_parent {
            grpc_coherence_tree_gate!(&state, mount, req.new_parent);
        }
        let gate_state = Arc::clone(&state);
        let result = write_rpc(Arc::clone(&state), GrpcOp::Rename, move |fs, pending| {
            execute_rename(&gate_state, fs, &id, mount, &req, pending)?;
            Ok(pb::RenameReply::default())
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn link(
        &self,
        request: Request<pb::LinkRequest>,
    ) -> std::result::Result<Response<pb::LinkReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.new_parent);
        if req.ino != 0 && req.ino != req.new_parent {
            grpc_coherence_gate!(&state, mount, req.ino);
        }
        let gate_state = Arc::clone(&state);
        let result = write_rpc(Arc::clone(&state), GrpcOp::Link, move |fs, pending| {
            let stat = execute_link(&gate_state, fs, &id, mount, &req, pending)?;
            Ok(pb::LinkReply {
                stat: Some(stat),
                ..Default::default()
            })
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn metadata_batch(
        &self,
        request: Request<pb::MetadataBatchRequest>,
    ) -> std::result::Result<Response<pb::MetadataBatchReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let (hdr_uid, hdr_gid) = request_uid_gid(request.metadata());
        let started = std::time::Instant::now();
        let state = Arc::clone(&self.state);
        let request = request.into_inner();
        if !state.coherence.needs_access_check() {
            state.coherence.note_external_activity(mount);
        } else {
            let mut seen_point: BTreeSet<(u64, u64)> = BTreeSet::new();
            let mut seen_tree: BTreeSet<(u64, u64)> = BTreeSet::new();
            for op in &request.ops {
                if let Some(kind) = op.op.as_ref() {
                    use pb::metadata_op::Op;
                    match kind {
                        Op::CreateOpen(r) => {
                            let lease_mount = if r.mount != 0 { r.mount } else { mount };
                            seen_point.insert((lease_mount, r.parent));
                        }
                        Op::Mkdir(r) => {
                            seen_point.insert((mount, r.parent));
                        }
                        Op::Mknod(r) => {
                            seen_point.insert((mount, r.parent));
                        }
                        Op::Symlink(r) => {
                            seen_point.insert((mount, r.parent));
                        }
                        Op::Unlink(r) => {
                            seen_point.insert((mount, r.parent));
                        }
                        Op::Rename(r) => {
                            seen_tree.insert((mount, r.old_parent));
                            seen_tree.insert((mount, r.new_parent));
                        }
                        Op::Link(r) => {
                            seen_point.insert((mount, r.new_parent));
                            if r.ino != 0 {
                                seen_point.insert((mount, r.ino));
                            }
                        }
                        Op::SetAttr(r) => {
                            seen_point.insert((mount, r.ino));
                        }
                        Op::Close(_) => {}
                    }
                }
            }
            for &(gate_mount, target_ino) in &seen_tree {
                grpc_coherence_tree_gate!(&state, gate_mount, target_ino);
            }
            for (gate_mount, target_ino) in seen_point {
                if !seen_tree.contains(&(gate_mount, target_ino)) {
                    grpc_coherence_gate!(&state, gate_mount, target_ino);
                }
            }
        }
        // Frozen additive-v1 contract (arbitrator 2026-11-11): metadata only,
        // <=64 items and <=256 KiB encoded; data never travels here.
        let encoded = prost::Message::encoded_len(&request);
        if request.ops.len() > META_BATCH_MAX_ITEMS {
            let reply = finish(
                &state,
                Err(Error::new(libc::E2BIG, "metadata batch exceeds 64 items")),
            );
            record_grpc(&state, GrpcOp::MetadataBatch, started.elapsed());
            return Ok(Response::new(reply));
        }
        if encoded > META_BATCH_MAX_BYTES {
            let reply = finish(
                &state,
                Err(Error::new(libc::E2BIG, "metadata batch exceeds 256 KiB")),
            );
            record_grpc(&state, GrpcOp::MetadataBatch, started.elapsed());
            return Ok(Response::new(reply));
        }
        state.meta_batch_requests.fetch_add(1, Ordering::Relaxed);
        let (mut mount_handle_counts, mut closed_fh_mounts) =
            match snapshot_batch_handle_counts(&state, mount, &request) {
                Ok(pair) => pair,
                Err(error) => {
                    let reply = finish(&state, Err(error));
                    record_grpc(&state, GrpcOp::MetadataBatch, started.elapsed());
                    return Ok(Response::new(reply));
                }
            };
        let lock_started = std::time::Instant::now();
        let mut next_idx = 0usize;
        let mut results = Vec::with_capacity(request.ops.len());
        let mut item_errors = 0u64;
        let mut pending_coherence = Vec::new();
        let mut pending_handles = Vec::new();
        let initial_fault: Option<Vec<(u64, String)>> = match state.fs.try_lock() {
            Ok(mut fs) => {
                state.timings.grpc_lock_wait.record(lock_started.elapsed());
                let _inflight = GrpcInflight::new(&state);
                match execute_metadata_batch_step(
                    &state,
                    &mut fs,
                    &id,
                    mount,
                    hdr_uid,
                    hdr_gid,
                    &request,
                    &mut next_idx,
                    &mut results,
                    &mut item_errors,
                    &mut pending_coherence,
                    &mut pending_handles,
                    &mut mount_handle_counts,
                    &mut closed_fh_mounts,
                    true,
                ) {
                    None => {
                        drop(fs);
                        let reply = finish_metadata_batch_outside_lock(
                            &state,
                            &id,
                            request.ops.len(),
                            results,
                            item_errors,
                            pending_handles,
                            pending_coherence,
                        );
                        record_grpc(&state, GrpcOp::MetadataBatch, started.elapsed());
                        return Ok(Response::new(reply));
                    }
                    Some(faults) => Some(faults),
                }
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                let reply = finish(&state, Err(Error::new(libc::EIO, "metadata lock poisoned")));
                record_grpc(&state, GrpcOp::MetadataBatch, started.elapsed());
                return Ok(Response::new(reply));
            }
            Err(std::sync::TryLockError::WouldBlock) => None,
        };
        let worker = Arc::clone(&state);
        let reply = run_blocking(Arc::clone(&state), move || {
            let lock_started = std::time::Instant::now();
            let batch_out = (|| -> Result<()> {
                if let Some(faults) = initial_fault {
                    worker.resolve_cold_page_faults(&faults)?;
                }
                if next_idx < request.ops.len() {
                    let rem_inos = collect_batch_target_inos(&request.ops[next_idx..]);
                    worker.prefetch_inodes_faultable(&rem_inos)?;
                    if crate::strict_claims_active(&worker)? {
                        worker.prefetch_ancestors_faultable(&rem_inos)?;
                    }
                }
                let mut recorded_lock = false;
                let mut per_item_faults = 0usize;
                while next_idx < request.ops.len() {
                    let prev_idx = next_idx;
                    let paused = {
                        let mut fs = worker.fs.lock()?;
                        if !recorded_lock {
                            worker.timings.grpc_lock_wait.record(lock_started.elapsed());
                            recorded_lock = true;
                        }
                        execute_metadata_batch_step(
                            &worker,
                            &mut fs,
                            &id,
                            mount,
                            hdr_uid,
                            hdr_gid,
                            &request,
                            &mut next_idx,
                            &mut results,
                            &mut item_errors,
                            &mut pending_coherence,
                            &mut pending_handles,
                            &mut mount_handle_counts,
                            &mut closed_fh_mounts,
                            per_item_faults < crate::page_store::MAX_PAGE_FAULT_RETRIES,
                        )
                    };
                    if let Some(faults) = paused {
                        if next_idx != prev_idx {
                            per_item_faults = 0;
                        }
                        per_item_faults += 1;
                        worker.resolve_cold_page_faults(&faults)?;
                    }
                }
                Ok(())
            })();
            match batch_out {
                Ok(()) => finish_metadata_batch_outside_lock(
                    &worker,
                    &id,
                    request.ops.len(),
                    results,
                    item_errors,
                    pending_handles,
                    pending_coherence,
                ),
                Err(error) => finish(&worker, Err(error)),
            }
        })
        .await?;
        record_grpc(&state, GrpcOp::MetadataBatch, started.elapsed());
        Ok(Response::new(reply))
    }

    async fn flush(
        &self,
        request: Request<pb::FlushRequest>,
    ) -> std::result::Result<Response<pb::FlushReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::FlushReply> {
                let fs = state.fs.read()?;
                if req.fh != 0 {
                    let _ = fs
                        .handle_inode(req.fh, &account.id, true)
                        .or_else(|_| fs.handle_inode(req.fh, &account.id, false));
                } else if req.ino != 0 {
                    let _ = fs.inode(req.ino);
                }
                Ok(pb::FlushReply::default())
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn fsync(
        &self,
        request: Request<pb::FsyncRequest>,
    ) -> std::result::Result<Response<pb::FsyncReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        // Shared fsync lane with the native listener: storms wait here, not in
        // tokio workers; timeout is retryable EBUSY in reply.errno.
        let permit = match tokio::time::timeout(
            GRPC_FSYNC_WAIT,
            Arc::clone(&state.fsync_waiters).acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => Some(permit),
            Ok(Err(_)) => {
                let mut reply = pb::FsyncReply::default();
                reply.set_error(&Error::new(libc::EIO, "fsync lane closed"));
                return Ok(Response::new(reply));
            }
            Err(_) => {
                let mut reply = pb::FsyncReply::default();
                reply.set_error(&Error::new(libc::EBUSY, "native fsync lane busy"));
                return Ok(Response::new(reply));
            }
        };
        let reply = run_blocking(Arc::clone(&state), move || {
            let _permit = permit;
            let gate_deadline = std::time::Instant::now() + GRPC_FSYNC_WAIT;
            let result = (|| -> Result<pb::FsyncReply> {
                // Same blocking fsync channel as native/HTTP; EBUSY when full.
                let _gate = state.fsync_gate.acquire(gate_deadline)?;
                // `data_only` mirrors the server-wide fsync mode choice; read
                // generation under shared read lock (matching native.rs:1426).
                let generation = {
                    let fs = state.fs.read()?;
                    if req.fh != 0 {
                        let _ = fs
                            .handle_inode(req.fh, &account.id, true)
                            .or_else(|_| fs.handle_inode(req.fh, &account.id, false));
                    } else if req.ino != 0 {
                        let _ = fs.inode(req.ino);
                    }
                    fs.tree().generation
                };
                flush::fsync(&state, Some(generation), state.fsync_mode)?;
                Ok(pb::FsyncReply::default())
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn fallocate(
        &self,
        request: Request<pb::FallocateRequest>,
    ) -> std::result::Result<Response<pb::FallocateReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.ino);
        let gate_state = Arc::clone(&state);
        let result = write_rpc(Arc::clone(&state), GrpcOp::Fallocate, move |fs, pending| {
            let fh = (req.fh != 0).then_some(req.fh);
            super::admit_write(&gate_state, fs, "fallocate", req.ino)?;
            if let Some(target) = typed_inode_target(fs, req.ino, fh, &account.id) {
                super::transport_claim_gate_for(&gate_state, fs, &account.id, mount, &[target])?;
            }
            let ino = resolve_typed_ino(fs, req.ino, fh, &account.id, true)?;
            fs.fallocate_with_handle(
                ino,
                req.offset,
                req.length,
                req.mode as i32,
                &account.id,
                fh,
            )?;
            if gate_state.coherence.should_emit_mutation(mount) {
                let new_gen = fs.inode(ino).map(|n| n.generation).unwrap_or(0);
                pending.push(PendingCoherenceEvent::DataChanged {
                    mount,
                    ino,
                    new_gen,
                });
            }
            Ok(pb::FallocateReply::default())
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn lseek(
        &self,
        request: Request<pb::LseekRequest>,
    ) -> std::result::Result<Response<pb::LseekReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let gate_ino = if req.ino != 0 {
            req.ino
        } else if req.fh != 0 {
            state
                .fs
                .read()
                .ok()
                .and_then(|fs| fs.handle_inode_approved(req.fh, &account.id).ok())
                .unwrap_or(0)
        } else {
            0
        };
        grpc_coherence_gate!(&state, mount, gate_ino);
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::LseekReply> {
                let (ino, state_ref) = {
                    let fs = state.fs.read()?;
                    let ino = if req.fh != 0 {
                        // Use `handle_inode_approved` so `O_WRONLY` handles can still perform
                        // `SEEK_DATA` / `SEEK_HOLE` per POSIX `lseek(2)`.
                        let i = fs.handle_inode_approved(req.fh, &account.id)?;
                        if req.ino != 0 && req.ino != i {
                            return Err(Error::new(libc::EBADF, "inode/handle mismatch"));
                        }
                        i
                    } else {
                        req.ino
                    };
                    (ino, fs.inode_or_cold_ref(ino))
                };
                let node = match state_ref {
                    HotOrColdInode::Hot(node) => node,
                    HotOrColdInode::Missing => {
                        return Err(Error::new(libc::ENOENT, "inode missing"));
                    }
                    HotOrColdInode::Cold { page_id, digest } => state
                        .page_store
                        .read_cold_inode(page_id, &digest, ino)?
                        .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))?,
                };
                let offset = Fs::lseek_inode(&node, req.offset, req.whence as i32)?;
                Ok(pb::LseekReply {
                    offset,
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn access(
        &self,
        request: Request<pb::AccessRequest>,
    ) -> std::result::Result<Response<pb::AccessReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let (req_uid, req_gid) = request_uid_gid(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.ino);
        let result = read_inode_point_rpc(Arc::clone(&state), GrpcOp::Access, req.ino, move |node| {
            let mut who = id.clone();
            if who.uid == 0 {
                who.uid = req_uid.unwrap_or(0);
                who.gid = req_gid.unwrap_or(0);
            }
            node.acl.check(&who, req.mask as u8)?;
            Ok(pb::AccessReply::default())
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn stat_fs(
        &self,
        request: Request<pb::StatFsRequest>,
    ) -> std::result::Result<Response<pb::StatFsReply>, Status> {
        authenticate_check(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::StatFsReply> {
                let fs = state.fs.read()?;
                let used = fs.logical_used();
                let total = rpc::STATFS_ADVERTISED_BYTES;
                Ok(pb::StatFsReply {
                    blocks: total / 4096,
                    bfree: total.saturating_sub(used) / 4096,
                    bavail: total.saturating_sub(used) / 4096,
                    files: fs.limits.max_inodes as u64,
                    ffree: fs.limits.max_inodes.saturating_sub(fs.tree().inodes.len()) as u64,
                    bsize: 4096,
                    namelen: 255,
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn get_xattr(
        &self,
        request: Request<pb::XattrRequest>,
    ) -> std::result::Result<Response<pb::XattrReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.ino);
        let name = match utf8(&req.name, "xattr name") {
            Ok(name) => name,
            Err(error) => return Ok(Response::new(finish(&state, Err(error)))),
        };
        let result = if name != dtfs_core::model::DIGEST_XATTR || state.direct.metadata_only {
            read_inode_point_rpc(Arc::clone(&state), GrpcOp::GetXattr, req.ino, move |node| {
                let value = rpc::stored_xattr_from_inode(node, &name, &id)?;
                Ok(pb::XattrReply {
                    value,
                    ..Default::default()
                })
            })
            .await?
        } else {
            let worker = Arc::clone(&state);
            run_blocking(Arc::clone(&state), move || -> Result<pb::XattrReply> {
                let value = worker.fs_write_faultable(|fs| {
                    fs.xattr_or_lazy_digest(req.ino, &name, &id)
                })?;
                Ok(pb::XattrReply {
                    value,
                    ..Default::default()
                })
            })
            .await?
        };
        Ok(Response::new(finish(&state, result)))
    }

    async fn set_xattr(
        &self,
        request: Request<pb::XattrSetRequest>,
    ) -> std::result::Result<Response<pb::XattrOpReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.ino);
        let gate_state = Arc::clone(&state);
        let result = write_rpc(Arc::clone(&state), GrpcOp::SetXattr, move |fs, pending| {
            let name = utf8(&req.name, "xattr name")?;
            super::admit_write(&gate_state, fs, "xattr_set", req.ino)?;
            if req.ino != 0 {
                super::transport_claim_gate_for(
                    &gate_state,
                    fs,
                    &id,
                    mount,
                    &[req.ino],
                )?;
            }
            if req.value.len() > 65536 {
                return Err(Error::new(libc::EFBIG, "data exceeds bound"));
            }
            fs.inode(req.ino)?;
            fs.set_xattr(
                req.ino,
                &name,
                Some(req.value.clone()),
                req.flags as i32,
                &id,
            )?;
            if gate_state.coherence.should_emit_mutation(mount) {
                let new_gen = fs.inode(req.ino).map(|n| n.generation).unwrap_or(0);
                pending.push(PendingCoherenceEvent::AttrChanged {
                    mount,
                    ino: req.ino,
                    new_gen,
                });
            }
            Ok(pb::XattrOpReply::default())
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn list_xattr(
        &self,
        request: Request<pb::XattrRequest>,
    ) -> std::result::Result<Response<pb::XattrListReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.ino);
        let result =
            read_inode_point_rpc(Arc::clone(&state), GrpcOp::ListXattr, req.ino, move |node| {
                node.acl.check(&id, 4)?;
                let names = node
                    .xattrs
                    .keys()
                    .map(|name| name.as_bytes().to_vec())
                    .collect();
                Ok(pb::XattrListReply {
                    names,
                    ..Default::default()
                })
            })
            .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn remove_xattr(
        &self,
        request: Request<pb::XattrRequest>,
    ) -> std::result::Result<Response<pb::XattrOpReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.ino);
        let gate_state = Arc::clone(&state);
        let result = write_rpc(Arc::clone(&state), GrpcOp::RemoveXattr, move |fs, pending| {
            let name = utf8(&req.name, "xattr name")?;
            super::admit_write(&gate_state, fs, "xattr_remove", req.ino)?;
            if req.ino != 0 {
                super::transport_claim_gate_for(
                    &gate_state,
                    fs,
                    &id,
                    mount,
                    &[req.ino],
                )?;
            }
            fs.inode(req.ino)?;
            fs.set_xattr(req.ino, &name, None, 0, &id)?;
            if gate_state.coherence.should_emit_mutation(mount) {
                let new_gen = fs.inode(req.ino).map(|n| n.generation).unwrap_or(0);
                pending.push(PendingCoherenceEvent::AttrChanged {
                    mount,
                    ino: req.ino,
                    new_gen,
                });
            }
            Ok(pb::XattrOpReply::default())
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn get_acl(
        &self,
        request: Request<pb::AclRequest>,
    ) -> std::result::Result<Response<pb::AclReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.ino);
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::AclReply> {
                let state_ref = state.fs.read()?.inode_or_cold_ref(req.ino);
                let node = match state_ref {
                    HotOrColdInode::Hot(node) => node,
                    HotOrColdInode::Missing => {
                        return Err(Error::new(libc::ENOENT, "inode missing"));
                    }
                    HotOrColdInode::Cold { page_id, digest } => state
                        .page_store
                        .read_cold_inode(page_id, &digest, req.ino)?
                        .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))?,
                };
                node.acl.check(&account.id, 4)?;
                Ok(pb::AclReply {
                    policy_json: serde_json::to_vec(&node.acl)?,
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn set_acl(
        &self,
        request: Request<pb::AclSetRequest>,
    ) -> std::result::Result<Response<pb::AclReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.ino);
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::AclReply> {
                let acl: Acl = serde_json::from_slice(&req.policy_json)?;
                let mut pending = Vec::new();
                let canonical = state.fs_write_faultable(|fs| {
                    pending.clear();
                    let args = json!({"ino": req.ino, "acl": acl});
                    dispatch(&state, fs, "acl_set", &args, &account.id, mount, &mut pending)?;
                    dispatch(
                        &state,
                        fs,
                        "acl_get",
                        &json!({"ino": req.ino}),
                        &account.id,
                        mount,
                        &mut pending,
                    )
                })?;
                emit_pending_coherence(&state, pending);
                Ok(pb::AclReply {
                    policy_json: serde_json::to_vec(&canonical)?,
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn admin_rpc(
        &self,
        request: Request<pb::AdminRpcRequest>,
    ) -> std::result::Result<Response<pb::AdminRpcReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        // Recall intersecting SingleWriter leases before `clone` / `snapshot_*` so they
        // never observe stale pre-flush client writeback state.
        if matches!(
            req.op.as_str(),
            "clone"
                | "snapshot_begin"
                | "snapshot_progress"
                | "snapshot_chunk_put"
                | "snapshot_commit"
                | "snapshot_abort"
                | "snapshot_status"
                | "snapshot_list"
                | "snapshot_delete"
        ) {
            if !state.coherence.needs_access_check() {
                state.coherence.note_external_activity(mount);
            } else {
                let mut gate_inos: BTreeSet<u64> = BTreeSet::new();
                if let Ok(args_val) = serde_json::from_slice::<Value>(&req.args_json) {
                    let mut paths = Vec::new();
                    for key in ["path", "source", "target"] {
                        if let Some(p) = args_val.get(key).and_then(Value::as_str) {
                            paths.push(p.to_owned());
                        }
                    }
                    if let Some(ino) = args_val
                        .get("ino")
                        .or_else(|| args_val.get("root"))
                        .and_then(Value::as_u64)
                        .filter(|v| *v != 0)
                    {
                        gate_inos.insert(ino);
                    }
                    if !paths.is_empty() {
                        let st = Arc::clone(&state);
                        let acct = account.id.clone();
                        let resolved = run_blocking(Arc::clone(&state), move || {
                            let mut found = Vec::new();
                            for p in paths {
                                if let Ok(Some(ino)) = st.fs_read_faultable(|fs| {
                                    crate::path_target_checked(fs, &p, &acct)
                                }) {
                                    found.push(ino);
                                }
                            }
                            found
                        })
                        .await?;
                        gate_inos.extend(resolved);
                    }
                }
                if gate_inos.is_empty() {
                    gate_inos.insert(1);
                }
                for target_ino in gate_inos {
                    grpc_coherence_tree_gate!(&state, mount, target_ino);
                }
            }
        }
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::AdminRpcReply> {
                // Only the snapshot registry surface is routable here; the
                // rest of the JSON op set keeps its dedicated typed messages.
                let op = req.op.as_str();
                if !matches!(
                    op,
                    "snapshot_begin"
                        | "snapshot_progress"
                        | "snapshot_chunk_put"
                        | "snapshot_commit"
                        | "snapshot_abort"
                        | "snapshot_status"
                        | "snapshot_list"
                        | "snapshot_delete"
                        | "clone"
                ) {
                    return Err(Error::new(libc::EOPNOTSUPP, "admin op not routable"));
                }
                let args: Value = serde_json::from_slice(&req.args_json)?;
                // Pending-snapshot commits adopt with deferred persistence and
                // must not serialize behind the periodic checkpoint (D-A9);
                // the legacy synchronous `snapshot` op keeps its barrier in
                // the HTTP path.
                if op == "snapshot_commit" {
                    // H10: same three-phase commit as the HTTP path.
                    state.fs_read_faultable(|fs| {
                        pre_dispatch(&state, fs, op, &args, &account.id, mount)
                    })?;
                    let value =
                        crate::snap_registry::commit_verified(&state, &args, &account.id)?;
                    return Ok(pb::AdminRpcReply {
                        result_json: serde_json::to_vec(&value)?,
                        ..Default::default()
                    });
                }
                let _op_gate = if op == "snapshot_delete" {
                    Some(crate::lock(&state.snapshot_op)?)
                } else {
                    None
                };
                let mut pending = Vec::new();
                let value = state.fs_write_faultable(|fs| {
                    pending.clear();
                    pre_dispatch(&state, fs, op, &args, &account.id, mount)?;
                    let value = match crate::snap_registry::dispatch_if_snapshot_op(
                        &state,
                        fs,
                        op,
                        &args,
                        &account.id,
                    ) {
                        Some(result) => result?,
                        // A READY name falls through to the durable ops (the
                        // clone of a committed snapshot is a normal clone).
                        None => rpc::dispatch(fs, op, &args, &account.id)?,
                    };
                    if op == "clone" {
                        collect_grpc_mutation(
                            &state,
                            fs,
                            op,
                            &args,
                            &value,
                            mount,
                            None,
                            None,
                            &mut pending,
                        );
                    }
                    Ok(value)
                })?;
                emit_pending_coherence(&state, pending);
                if op == "snapshot_delete" {
                    // Same durable contract as the HTTP path: acknowledge the
                    // delete only after the coalescing flush publishes it and
                    // restore the snapshot when that flush fails.
                    match crate::flush_state(&state) {
                        Ok(()) => {
                            crate::lock(&state.snapshot_op_rollback)?.take();
                        }
                        Err(error) => {
                            let rollback = crate::lock(&state.snapshot_op_rollback)?.take();
                            if let Some(crate::snap_registry::SnapshotRollback::Deleted(snapshot)) =
                                rollback
                            {
                                state.fs.lock()?.restore_snapshot(snapshot);
                            }
                            return Err(error);
                        }
                    }
                }
                Ok(pb::AdminRpcReply {
                    result_json: serde_json::to_vec(&value)?,
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn snapshot_create(
        &self,
        request: Request<pb::SnapshotCreateRequest>,
    ) -> std::result::Result<Response<pb::SnapshotOpReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_tree_gate!(&state, mount, req.root);
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::SnapshotOpReply> {
                // A3-25: the HTTP legacy durable contract — hold snapshot_op
                // across dispatch + coalescing flush, pre-record the rollback
                // context, and undo the local create when the flush fails.
                let _op_gate = crate::lock(&state.snapshot_op)?;
                *crate::lock(&state.snapshot_op_rollback)? =
                    Some(crate::snap_registry::SnapshotRollback::Created(req.name.clone()));
                let mut pending = Vec::new();
                let dispatched = state.fs_write_faultable(|fs| {
                    pending.clear();
                    let path = ino_path(fs, req.root, &account.id)?;
                    let args = json!({"path": path, "name": req.name});
                    dispatch(&state, fs, "snapshot", &args, &account.id, mount, &mut pending)
                });
                emit_pending_coherence(&state, pending);
                // A3-25 + A05 P1: the shared finisher owns the coalescing
                // flush contract; a transport-class flush failure keeps the
                // snapshot as LOCAL_ONLY instead of rolling it back.
                let value =
                    crate::finish_legacy_snapshot_op(&state, "snapshot", dispatched)?;
                let mut reply = pb::SnapshotOpReply::default();
                if value.get("state").and_then(Value::as_str) == Some("LOCAL_ONLY") {
                    reply.message = value
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("LOCAL_ONLY")
                        .to_owned();
                }
                Ok(reply)
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn snapshot_list(
        &self,
        request: Request<pb::SnapshotListRequest>,
    ) -> std::result::Result<Response<pb::SnapshotListReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::SnapshotListReply> {
                let fs = state.fs.read()?;
                let names = fs
                    .snapshots
                    .values()
                    .filter(|s| {
                        s.tree.inodes.get(&s.root).map_or_else(
                            || {
                                account.id.uid == 0
                                    && s.tree
                                        .inodes
                                        .cold_page_digest(
                                            s.root >> dtfs_core::model::INODE_PAGE_SHIFT,
                                        )
                                        .is_some()
                            },
                            |n| n.acl.check(&account.id, 4).is_ok(),
                        )
                    })
                    .map(|s| s.name.clone())
                    .collect();
                Ok(pb::SnapshotListReply {
                    names,
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn snapshot_delete(
        &self,
        request: Request<pb::SnapshotDeleteRequest>,
    ) -> std::result::Result<Response<pb::SnapshotOpReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::SnapshotOpReply> {
                // A3-25: same durable contract as HTTP and AdminRpc
                // snapshot_delete — acknowledge only after the coalescing
                // flush publishes the delete; restore on flush failure.
                let _op_gate = crate::lock(&state.snapshot_op)?;
                let mut pending = Vec::new();
                let dispatched = state.fs_write_faultable(|fs| {
                    pending.clear();
                    let args = json!({"name": req.name});
                    dispatch(
                        &state,
                        fs,
                        "snapshot_delete",
                        &args,
                        &account.id,
                        mount,
                        &mut pending,
                    )
                });
                emit_pending_coherence(&state, pending);
                if let Err(error) = dispatched {
                    crate::lock(&state.snapshot_op_rollback)?.take();
                    return Err(error);
                }
                match crate::flush_state(&state) {
                    Ok(()) => {
                        crate::lock(&state.snapshot_op_rollback)?.take();
                    }
                    Err(error) => {
                        let rollback = crate::lock(&state.snapshot_op_rollback)?.take();
                        if let Some(crate::snap_registry::SnapshotRollback::Deleted(snapshot)) =
                            rollback
                        {
                            state.fs.lock()?.restore_snapshot(snapshot);
                        }
                        return Err(error);
                    }
                }
                Ok(pb::SnapshotOpReply::default())
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn clone(
        &self,
        request: Request<pb::CloneRequest>,
    ) -> std::result::Result<Response<pb::CloneReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_tree_gate!(&state, mount, req.source);
        if req.target_parent != req.source {
            grpc_coherence_tree_gate!(&state, mount, req.target_parent);
        }
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::CloneReply> {
                let mut pending = Vec::new();
                let stat = state.fs_write_faultable(|fs| {
                    pending.clear();
                    let source = ino_path(fs, req.source, &account.id)?;
                    let target = child_path(fs, req.target_parent, &req.target_name, &account.id)?;
                    let args = json!({"source": source, "target": target});
                    let value = dispatch(
                        &state,
                        fs,
                        "clone",
                        &args,
                        &account.id,
                        mount,
                        &mut pending,
                    )?;
                    stat_from_value(fs, &value)
                })?;
                emit_pending_coherence(&state, pending);
                Ok(pb::CloneReply {
                    stat: Some(stat),
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn status(
        &self,
        request: Request<pb::StatusRequest>,
    ) -> std::result::Result<Response<pb::StatusReply>, Status> {
        let _account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::StatusReply> {
                let mut value = {
                    let fs = state.fs.read()?;
                    rpc::status_json(&fs, Some(&crate::status_extras(&state)))
                };
                value["direct_bos"] = json!(state.direct.enabled);
                value["metadata_only"] = json!(state.direct.metadata_only);
                if let Some(addr) = state.coherence.listen_addr() {
                    value["coherence_listen"] = json!(addr);
                }
                value["claims"] = crate::claim_snapshot_json(&state)?;
                value["dedup"] = crate::dedup_snapshot_json(&state)?;
                value["prefetch"] = crate::prefetch::stats_json(&state);
                Ok(pb::StatusReply {
                    raw_http_io: true,
                    raw_read_batch: true,
                    raw_write_batch: state.raw_write_batch_enabled,
                    generation: value["generation"].as_u64().unwrap_or(0),
                    extras_json: serde_json::to_vec(&value)?,
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn who_am_i(
        &self,
        request: Request<pb::WhoAmIRequest>,
    ) -> std::result::Result<Response<pb::WhoAmIReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        Ok(Response::new(pb::WhoAmIReply {
            uid: account.id.uid,
            gid: account.id.gid,
            username: account.username,
            ..Default::default()
        }))
    }

    async fn claim(
        &self,
        request: Request<pb::ClaimRequest>,
    ) -> std::result::Result<Response<pb::ClaimReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::ClaimReply> {
                let value = claim_rpc(
                    &state,
                    &json!({
                        "ino": req.ino,
                        "exclusive": req.exclusive,
                        "mount": req.mount,
                    }),
                    &account.id,
                )?;
                Ok(pb::ClaimReply {
                    epoch: value["epoch"].as_u64().unwrap_or(0),
                    lease_seconds: value["lease_seconds"].as_u64().unwrap_or(0) as u32,
                    granted_flags: value["granted_flags"].as_u64().unwrap_or(0) as u32,
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn claim_release(
        &self,
        request: Request<pb::ClaimReleaseRequest>,
    ) -> std::result::Result<Response<pb::ClaimReleaseReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::ClaimReleaseReply> {
                claim_release_rpc(
                    &state,
                    &json!({"ino": req.ino, "mount": req.mount}),
                    &account.id,
                )?;
                Ok(pb::ClaimReleaseReply::default())
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    type MountPrefetchStream = Pin<
        Box<
            dyn tokio_stream::Stream<
                    Item = std::result::Result<pb::MountPrefetchItem, Status>,
                > + Send
                + 'static,
        >,
    >;

    /// Additive v1 (2026-11-16): mount-time metadata prefetch plus hot-file
    /// blob push. Streaming keeps server memory bounded by the channel
    /// capacity; a slow or vanished client breaks the send and stops the
    /// stream (cancellation). Failure is advisory: the client mounts and
    /// falls back to ordinary List/Lookup/read RPCs.
    async fn mount_prefetch(
        &self,
        request: Request<pb::MountPrefetchRequest>,
    ) -> std::result::Result<Response<Self::MountPrefetchStream>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        state.prefetch_requests.fetch_add(1, Ordering::Relaxed);
        // A3-27: bounded producers and ledger-backed scratch. Excess streams
        // get an explicit failure (the client falls back to plain RPCs)
        // instead of pinning the shared blocking pool or overrunning the
        // memory ledger's prefetch allowance.
        let permit = match state.prefetch_permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                return Err(Status::resource_exhausted(
                    "prefetch lanes busy; mount without prefetch",
                ))
            }
        };
        let pick = |requested: u64, default: u64, cap: u64| {
            let value = if requested == 0 { default } else { requested };
            value.min(cap)
        };
        let scratch = pick(req.max_file_bytes, 4 << 20, state.prefetch.max_file_bytes).saturating_add(
            pick(req.max_meta_bytes, 4 << 20, state.prefetch.max_meta_bytes).min(8 << 20),
        );
        let reservation = match state.prefetch_budget.reserve(scratch) {
            Ok(reservation) => reservation,
            Err(_) => {
                return Err(Status::resource_exhausted("prefetch scratch budget exhausted"))
            }
        };
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _reservation = reservation;
            // Bounded hand-off: a client that opens the stream but stops
            // reading must not pin this blocking thread forever. Capacity is
            // 4 items, so at most a handful of frames are buffered.
            let send = |item: pb::MountPrefetchItem| {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                let mut item = item;
                loop {
                    match tx.try_send(Ok(item)) {
                        Ok(()) => return true,
                        Err(tokio::sync::mpsc::error::TrySendError::Full(
                            Ok(returned),
                        )) => {
                            if std::time::Instant::now() >= deadline {
                                return false;
                            }
                            item = returned;
                            std::thread::sleep(std::time::Duration::from_millis(2));
                        }
                        Err(_) => return false,
                    }
                }
            };
            if let Err(error) = super::prefetch::run(&state, &account, req, send) {
                state.prefetch_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "dtfs prefetch: request failed errno={} detail={}",
                    error.code, error.message
                );
                let _ = tx.blocking_send(Err(Status::internal(error.message)));
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn tmpfile(
        &self,
        request: Request<pb::TmpfileRequest>,
    ) -> std::result::Result<Response<pb::CreateOpenReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let (req_uid, req_gid) = request_uid_gid(request.metadata());
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let lease_mount = if req.mount != 0 { req.mount } else { mount };
        if let Err(error) = check_grpc_mount_handle_cap(&state, lease_mount) {
            return Ok(Response::new(finish(&state, Err(error))));
        }
        grpc_coherence_gate!(&state, lease_mount, req.parent);
        let owner = account.id.clone();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::CreateOpenReply> {
                let reply = state.fs_write_faultable(|fs| {
                    let path = fs.child_path(req.parent, ".dtfs-unnamed", &account.id)?;
                    super::admit_write(&state, fs, "tmpfile", req.parent)?;
                    super::transport_claim_gate_for(
                        &state,
                        fs,
                        &account.id,
                        lease_mount,
                        &[req.parent],
                    )?;
                    let parent_node = fs.inode(req.parent)?;
                    let inherited_gid =
                        (parent_node.stat.mode & 0o2000 != 0).then_some(parent_node.stat.gid);
                    let default = parent_node
                        .xattrs
                        .get(dtfs_core::acl::DEFAULT)
                        .cloned();
                    let mut mode = req.mode;
                    if default.is_none() {
                        mode &= !req.umask;
                    }
                    let (ino, fh) = fs.create_stage(&path, &account.id)?;
                    let staged = (|| -> Result<pb::CreateOpenReply> {
                        let uid = if account.id.uid == 0 { req_uid } else { None };
                        let gid = if account.id.uid == 0 {
                            inherited_gid.or(req_gid)
                        } else {
                            None
                        };
                        let stat =
                            fs.setattr(ino, Some(mode), uid, gid, None, None, &account.id)?;
                        if let Some(default) = default {
                            let acl = dtfs_core::acl::inherit(
                                &default,
                                stat.uid,
                                stat.gid,
                                stat.mode,
                            )?;
                            fs.set_acl(ino, acl, &account.id)?;
                        }
                        Ok(pb::CreateOpenReply {
                            stat: Some(stat_message(fs, ino)?),
                            fh,
                            created: true,
                            ..Default::default()
                        })
                    })();
                    if staged.is_err() {
                        let _ = fs.close(fh, &account.id);
                    }
                    staged
                })?;
                if reply.fh != 0 && lease_mount != 0 {
                    match crate::lock(&state.grpc_handles) {
                        Ok(mut handles) => {
                            handles.insert(reply.fh, (lease_mount, owner.clone()));
                        }
                        Err(error) => {
                            if let Ok(mut fs) = state.fs.lock() {
                                let _ = fs.close(reply.fh, &owner);
                            }
                            return Err(error);
                        }
                    }
                }
                Ok(reply)
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn clone_file(
        &self,
        request: Request<pb::CloneFileRequest>,
    ) -> std::result::Result<Response<pb::StatReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_tree_gate!(&state, mount, req.src_ino);
        if req.dst_ino != req.src_ino {
            grpc_coherence_tree_gate!(&state, mount, req.dst_ino);
        }
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::StatReply> {
                if req.src_ino == 0 || req.dst_ino == 0 || req.src_ino == req.dst_ino {
                    return Err(Error::new(libc::EINVAL, "invalid clone inode pair"));
                }
                let mut pending = Vec::new();
                let stat = state.fs_write_faultable(|fs| {
                    pending.clear();
                    super::transport_claim_gate_for(
                        &state,
                        fs,
                        &account.id,
                        mount,
                        &[req.dst_ino],
                    )?;
                    super::admit_write(&state, fs, "clone_file", req.dst_ino)?;
                    fs.clone_file_handle(
                        req.src_ino,
                        (req.src_fh != 0).then_some(req.src_fh),
                        req.dst_ino,
                        (req.dst_fh != 0).then_some(req.dst_fh),
                        &account.id,
                    )?;
                    if state.coherence.should_emit_mutation(mount) {
                        let new_gen = fs.inode(req.dst_ino).map(|n| n.generation).unwrap_or(0);
                        pending.push(PendingCoherenceEvent::DataChanged {
                            mount,
                            ino: req.dst_ino,
                            new_gen,
                        });
                    }
                    stat_message(fs, req.dst_ino)
                })?;
                emit_pending_coherence(&state, pending);
                Ok(pb::StatReply {
                    stat: Some(stat),
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn list_cookie(
        &self,
        request: Request<pb::ListCookieRequest>,
    ) -> std::result::Result<Response<pb::ListCookieReply>, Status> {
        let id = authenticate_id(&self.state, request.metadata())?;
        let mount = request_mount(request.metadata());
        let started = std::time::Instant::now();
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        grpc_coherence_gate!(&state, mount, req.ino);
        let limit = if req.limit == 0 {
            DEFAULT_LIST_COOKIE_LIMIT
        } else {
            (req.limit as usize).min(MAX_LIST_COOKIE_LIMIT)
        };
        let fetch_limit = limit.saturating_add(1);
        let req_cookie = req.cookie;
        let build_reply_from_entries =
            move |page: Vec<ListCookieEntryHotOrCold>,
                  eof: bool,
                  decoded: Option<&HashMap<u64, Option<Arc<Inode>>>>|
                  -> Result<pb::ListCookieReply> {
                let mut entries = Vec::with_capacity(page.len());
                for item in page {
                    match item {
                        ListCookieEntryHotOrCold::Hot {
                            name,
                            stat,
                            generation,
                            xattr_hint,
                            cookie,
                        } => {
                            entries.push(pb::ListCookieEntry {
                                cookie,
                                name,
                                stat: Some(stat_from_parts(&stat, generation, xattr_hint)),
                            });
                        }
                        ListCookieEntryHotOrCold::Cold {
                            name,
                            child_ino,
                            cookie,
                            ..
                        } => {
                            let node = decoded
                                .and_then(|map| map.get(&child_ino))
                                .and_then(|opt| opt.as_ref())
                                .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))?;
                            let (stat, generation, xattr_hint) = Fs::inode_list_meta(node);
                            entries.push(pb::ListCookieEntry {
                                cookie,
                                name,
                                stat: Some(stat_from_parts(&stat, generation, xattr_hint)),
                            });
                        }
                    }
                }
                let next_cookie = entries.last().map_or(req_cookie, |entry| entry.cookie);
                Ok(pb::ListCookieReply {
                    entries,
                    next_cookie,
                    eof,
                    ..Default::default()
                })
            };

        const INLINE_RAW_BATCH_MAX: usize = 64;
        enum InlineListCookie {
            Contended,
            DirFault(Vec<(u64, String)>),
            NeedsCookieIndex,
            ColdBatch {
                eof: bool,
                page: Vec<ListCookieEntryHotOrCold>,
                cold_reqs: Vec<(u64, String, u64)>,
            },
        }

        // Inline `try_read()` fast path:
        // - Empty, single-page unindexed, and indexed hot directories finish
        //   inline with zero `fs.lock()` and zero blocking hop.
        // - Cold children NEVER trigger `resolve_cold_page_faults` (only `req.ino`
        //   itself faults if the directory is cold). Small cold batches hitting
        //   `RawPageCache` decode inline off-lock; larger or uncached cold
        //   batches point-read in parallel via `PageStore::read_cold_inodes_batch`
        //   strictly off-lock on `run_blocking`.
        let lock_started = std::time::Instant::now();
        let next = match state.fs.try_read() {
            Ok(fs) => {
                state.timings.grpc_lock_wait.record(lock_started.elapsed());
                let _inflight = GrpcInflight::new(&state);
                match fs.list_cookie_page_hot_or_cold(req.ino, req.cookie, fetch_limit, &id) {
                    Ok(Some(mut page)) => {
                        drop(fs);
                        let eof = page.len() <= limit;
                        if page.len() > limit {
                            page.truncate(limit);
                        }
                        let cold_reqs: Vec<(u64, String, u64)> = page
                            .iter()
                            .filter_map(|e| match e {
                                ListCookieEntryHotOrCold::Cold {
                                    child_ino,
                                    page_id,
                                    digest,
                                    ..
                                } => Some((*page_id, digest.clone(), *child_ino)),
                                ListCookieEntryHotOrCold::Hot { .. } => None,
                            })
                            .collect();
                        if cold_reqs.is_empty() {
                            let reply = finish(&state, build_reply_from_entries(page, eof, None));
                            record_grpc(&state, GrpcOp::ListCookie, started.elapsed());
                            return Ok(Response::new(reply));
                        }
                        if cold_reqs.len() <= INLINE_RAW_BATCH_MAX {
                            match state.page_store.try_read_cold_inodes_raw_batch(&cold_reqs) {
                                Ok(Some(decoded)) => {
                                    let reply = finish(
                                        &state,
                                        build_reply_from_entries(page, eof, Some(&decoded)),
                                    );
                                    record_grpc(&state, GrpcOp::ListCookie, started.elapsed());
                                    return Ok(Response::new(reply));
                                }
                                Err(error) => {
                                    let reply = finish(&state, Err(error));
                                    record_grpc(&state, GrpcOp::ListCookie, started.elapsed());
                                    return Ok(Response::new(reply));
                                }
                                Ok(None) => InlineListCookie::ColdBatch {
                                    eof,
                                    page,
                                    cold_reqs,
                                },
                            }
                        } else {
                            InlineListCookie::ColdBatch {
                                eof,
                                page,
                                cold_reqs,
                            }
                        }
                    }
                    Err(error) if error.is_page_fault() => {
                        InlineListCookie::DirFault(error.fault_pages().to_vec())
                    }
                    Err(error) => {
                        let reply = finish(&state, Err(error));
                        record_grpc(&state, GrpcOp::ListCookie, started.elapsed());
                        return Ok(Response::new(reply));
                    }
                    Ok(None) => {
                        // Non-empty dir missing ordered `dir_cookies`; drop read
                        // guard and build the cookie index on the blocking pool.
                        InlineListCookie::NeedsCookieIndex
                    }
                }
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                let reply = finish(&state, Err(Error::new(libc::EIO, "metadata lock poisoned")));
                record_grpc(&state, GrpcOp::ListCookie, started.elapsed());
                return Ok(Response::new(reply));
            }
            Err(std::sync::TryLockError::WouldBlock) => InlineListCookie::Contended,
        };

        let worker = Arc::clone(&state);
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::ListCookieReply> {
                let (page, eof, cold_reqs) = match next {
                    InlineListCookie::ColdBatch {
                        eof,
                        page,
                        cold_reqs,
                    } => (page, eof, cold_reqs),
                    other => {
                        let mut page = match other {
                            InlineListCookie::NeedsCookieIndex => {
                                worker.fs_write_faultable(|fs| fs.ensure_cookie_index(req.ino))?;
                                worker
                                    .fs_read_faultable(|fs| {
                                        fs.list_cookie_page_hot_or_cold(
                                            req.ino,
                                            req.cookie,
                                            fetch_limit,
                                            &id,
                                        )
                                    })?
                                    .unwrap_or_default()
                            }
                            InlineListCookie::DirFault(faults) => {
                                worker.resolve_cold_page_faults(&faults)?;
                                let lock_started = std::time::Instant::now();
                                let mut recorded_lock = false;
                                let page_opt = worker.fs_read_faultable(|fs| {
                                    if !recorded_lock {
                                        worker
                                            .timings
                                            .grpc_lock_wait
                                            .record(lock_started.elapsed());
                                        recorded_lock = true;
                                    }
                                    fs.list_cookie_page_hot_or_cold(
                                        req.ino,
                                        req.cookie,
                                        fetch_limit,
                                        &id,
                                    )
                                })?;
                                match page_opt {
                                    Some(page) => page,
                                    None => {
                                        worker.fs_write_faultable(|fs| {
                                            fs.ensure_cookie_index(req.ino)
                                        })?;
                                        worker
                                            .fs_read_faultable(|fs| {
                                                fs.list_cookie_page_hot_or_cold(
                                                    req.ino,
                                                    req.cookie,
                                                    fetch_limit,
                                                    &id,
                                                )
                                            })?
                                            .unwrap_or_default()
                                    }
                                }
                            }
                            InlineListCookie::Contended => {
                                let lock_started = std::time::Instant::now();
                                let mut recorded_lock = false;
                                let page_opt = worker.fs_read_faultable(|fs| {
                                    if !recorded_lock {
                                        worker
                                            .timings
                                            .grpc_lock_wait
                                            .record(lock_started.elapsed());
                                        recorded_lock = true;
                                    }
                                    fs.list_cookie_page_hot_or_cold(
                                        req.ino,
                                        req.cookie,
                                        fetch_limit,
                                        &id,
                                    )
                                })?;
                                match page_opt {
                                    Some(page) => page,
                                    None => {
                                        worker.fs_write_faultable(|fs| {
                                            fs.ensure_cookie_index(req.ino)
                                        })?;
                                        worker
                                            .fs_read_faultable(|fs| {
                                                fs.list_cookie_page_hot_or_cold(
                                                    req.ino,
                                                    req.cookie,
                                                    fetch_limit,
                                                    &id,
                                                )
                                            })?
                                            .unwrap_or_default()
                                    }
                                }
                            }
                            InlineListCookie::ColdBatch { .. } => unreachable!(),
                        };
                        let eof = page.len() <= limit;
                        if page.len() > limit {
                            page.truncate(limit);
                        }
                        let cold_reqs: Vec<(u64, String, u64)> = page
                            .iter()
                            .filter_map(|e| match e {
                                ListCookieEntryHotOrCold::Cold {
                                    child_ino,
                                    page_id,
                                    digest,
                                    ..
                                } => Some((*page_id, digest.clone(), *child_ino)),
                                ListCookieEntryHotOrCold::Hot { .. } => None,
                            })
                            .collect();
                        (page, eof, cold_reqs)
                    }
                };
                if cold_reqs.is_empty() {
                    build_reply_from_entries(page, eof, None)
                } else {
                    let decoded = worker.page_store.read_cold_inodes_batch(&cold_reqs)?;
                    build_reply_from_entries(page, eof, Some(&decoded))
                }
            })();
            finish(&worker, result)
        })
        .await?;
        record_grpc(&state, GrpcOp::ListCookie, started.elapsed());
        Ok(Response::new(reply))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtfs_core::{
        model::Limits,
        storage::{Chunks, FileBackend},
    };
    use std::{
        path::PathBuf,
        time::{Duration, Instant},
    };
    use tonic::metadata::MetadataValue;

    const TOKEN: &str = "fuse-token";

    struct Fixture {
        root: PathBuf,
        state: Arc<State>,
        hot_started: Instant,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn fixture(allow_root: bool) -> Fixture {
        let root = std::env::temp_dir().join(format!("dtfs-fuse-grpc-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(root.join("objects")).unwrap());
        let chunks = Chunks::new(
            root.join("cache"),
            backend,
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap();
        let mut fs = Fs::new(Arc::new(chunks), limits.clone()).unwrap();
        let hot_started = Instant::now()
            .checked_sub(Duration::from_secs(3600))
            .expect("monotonic clock has an hour of history");
        let hot = Arc::new(dtfs_core::hot::HotCounts::new_at(
            4096,
            Duration::from_secs(600),
            hot_started,
        ));
        fs.set_hot_counts(hot.clone());
        let mut state = crate::test_support::state(fs, &limits);
        state.hot = Some(hot);
        state.accounts.push(crate::Account {
            username: "fuse".into(),
            password: "unused".into(),
            token: Some(TOKEN.into()),
            s3_secret: None,
            id: Identity {
                uid: 0,
                gid: 0,
                groups: vec![],
            },
        });
        state.claims.lock().unwrap().set_allow_root(allow_root);
        Fixture {
            root,
            state: Arc::new(state),
            hot_started,
        }
    }

    fn authed<T>(message: T) -> Request<T> {
        let mut request = Request::new(message);
        request.metadata_mut().insert(
            "authorization",
            MetadataValue::try_from(format!("Bearer {TOKEN}").as_str()).unwrap(),
        );
        request
    }

    fn runtime() -> tokio::runtime::Runtime {
        // The 32-way test needs one pollable worker per concurrent handler:
        // production handlers hold the read guard for microseconds and share
        // fewer workers, while the test injects a 50ms sleep to observe
        // overlap. The blocking-pool fallback has its own threads.
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(32)
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn auth_required_and_business_errnos_stay_in_the_reply() {
        let f = fixture(true);
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            // Missing token → UNAUTHENTICATED before dispatch.
            let error = service
                .stat(Request::new(pb::StatRequest {
                    ino: 1,
                    follow: false,
                }))
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::Unauthenticated);
            // Wrong token → UNAUTHENTICATED.
            let mut request = Request::new(pb::StatRequest {
                ino: 1,
                follow: false,
            });
            request.metadata_mut().insert(
                "authorization",
                MetadataValue::try_from("Bearer wrong").unwrap(),
            );
            assert_eq!(
                service.stat(request).await.unwrap_err().code(),
                tonic::Code::Unauthenticated
            );
            // Valid token → success with errno 0.
            let reply = service
                .stat(authed(pb::StatRequest {
                    ino: 1,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(reply.errno, 0);
            assert_eq!(reply.stat.unwrap().ino, 1);
            // Business errno (ENOENT) travels in the reply, not gRPC status.
            let reply = service
                .stat(authed(pb::StatRequest {
                    ino: 9999,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(reply.errno, libc::ENOENT);
            assert!(!reply.message.is_empty());
        });
    }

    #[test]
    fn mknod_char_and_block_report_kind_and_rdev() {
        let f = fixture(true);
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            let reply = service
                .mknod(authed(pb::MknodRequest {
                    parent: 1,
                    name: b".wh.target".to_vec(),
                    mode: libc::S_IFCHR,
                    rdev: 0,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(reply.errno, 0, "{}", reply.message);
            let stat = reply.stat.unwrap();
            assert_eq!(stat.kind, 6);
            assert_eq!(stat.rdev, 0);
            let reply = service
                .mknod(authed(pb::MknodRequest {
                    parent: 1,
                    name: b"blk".to_vec(),
                    mode: libc::S_IFBLK,
                    rdev: 0x1234_5678,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(reply.errno, 0, "{}", reply.message);
            let stat = reply.stat.unwrap();
            assert_eq!(stat.kind, 7);
            assert_eq!(stat.rdev, 0x1234_5678);
        });
    }

    #[test]
    fn reserved_csidata_root_is_guarded_on_the_grpc_plane() {
        let f = fixture(true);
        let id = Identity::root();
        let id8_ino = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/.csidata", Kind::Dir, 0o700, &id, None)
                .unwrap();
            fs.create("/.csidata/Ab3dE9xZ", Kind::Dir, 0o700, &id, None)
                .unwrap();
            fs.resolve("/.csidata/Ab3dE9xZ", &id).unwrap()
        };
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            // The direct unlink handler is the only destructive FUSE path
            // outside rpc::dispatch; both unlink and rmdir must be refused.
            for directory in [false, true] {
                let reply = service
                    .unlink(authed(pb::UnlinkRequest {
                        parent: 1,
                        name: b".csidata".to_vec(),
                        directory,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(
                    reply.errno,
                    libc::EPERM,
                    "unlink directory={directory}: {}",
                    reply.message
                );
            }
            // Rename goes through dispatch; both directions must be refused.
            for (old_name, new_name) in [
                (b".csidata".to_vec(), b"other".to_vec()),
                (b"other".to_vec(), b".csidata".to_vec()),
            ] {
                let reply = service
                    .rename(authed(pb::RenameRequest {
                        old_parent: 1,
                        old_name,
                        new_parent: 1,
                        new_name,
                        flags: 0,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(reply.errno, libc::EPERM, "{}", reply.message);
            }
            assert!(
                f.state.fs.lock().unwrap().resolve("/.csidata", &id).is_ok(),
                "the reserved root must survive the refused RPCs"
            );
            // Children of the reserved root stay manageable by the operator.
            let created = service
                .create_open(authed(pb::CreateOpenRequest {
                    parent: id8_ino,
                    name: b"file".to_vec(),
                    mode: 0o600,
                    flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                    uid: 0,
                    gid: 0,
                    mount: 0,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(created.errno, 0, "{}", created.message);
            let unlinked = service
                .unlink(authed(pb::UnlinkRequest {
                    parent: id8_ino,
                    name: b"file".to_vec(),
                    directory: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(unlinked.errno, 0, "{}", unlinked.message);
        });
    }

    #[test]
    fn rename_whiteout_flag_leaves_char_0_0_at_the_source() {
        let f = fixture(true);
        {
            let mut fs = f.state.fs.lock().unwrap();
            let stat = fs
                .create("/a", Kind::File, 0o644, &Identity::root(), None)
                .unwrap();
            assert_eq!(stat.kind, Kind::File);
        }
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            let reply = service
                .rename(authed(pb::RenameRequest {
                    old_parent: 1,
                    old_name: b"a".to_vec(),
                    new_parent: 1,
                    new_name: b"b".to_vec(),
                    flags: 4,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(reply.errno, 0, "{}", reply.message);
            let fs = f.state.fs.lock().unwrap();
            let whiteout = fs.lookup_child(1, "a", &Identity::root()).unwrap();
            assert_eq!(whiteout.kind, Kind::Char);
            assert_eq!(whiteout.rdev, 0);
            assert_eq!(whiteout.size, 0);
        });
    }

    #[test]
    fn claim_registry_is_shared_across_grpc_and_http() {
        let f = fixture(true);
        let sub = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/sub", Kind::Dir, 0o755, &Identity::root(), None)
                .unwrap()
                .ino
        };
        let root_id = Identity::root();
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            let granted = service
                .claim(authed(pb::ClaimRequest {
                    ino: sub,
                    exclusive: true,
                    mount: 500,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(granted.errno, 0);
            assert!(granted.epoch > 0);
            assert_eq!(granted.lease_seconds, 120);
            assert_eq!(granted.granted_flags, crate::claim::GRANTED_EXCLUSIVE);
            // HTTP sees the gRPC claim.
            assert_eq!(
                claim_rpc(
                    &f.state,
                    &json!({"ino":sub,"exclusive":true,"mount":501}),
                    &root_id
                )
                .unwrap_err()
                .code,
                libc::EBUSY
            );
            // Release through gRPC; HTTP may then claim.
            let released = service
                .claim_release(authed(pb::ClaimReleaseRequest {
                    ino: sub,
                    mount: 500,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(released.errno, 0);
            assert!(claim_rpc(
                &f.state,
                &json!({"ino":sub,"exclusive":true,"mount":502}),
                &root_id
            )
            .is_ok());
            // And the gRPC claimant now gets EBUSY in reply.errno.
            let busy = service
                .claim(authed(pb::ClaimRequest {
                    ino: sub,
                    exclusive: true,
                    mount: 503,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(busy.errno, libc::EBUSY);
        });
    }

    #[test]
    fn root_claim_gate_applies_to_grpc() {
        let denied = fixture(false);
        runtime().block_on(async {
            let service = FuseService::new(denied.state.clone());
            let reply = service
                .claim(authed(pb::ClaimRequest {
                    ino: 1,
                    exclusive: true,
                    mount: 600,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(reply.errno, libc::EPERM);
            assert!(reply.message.contains("claim_root_allow"));
        });
        let allowed = fixture(true);
        runtime().block_on(async {
            let service = FuseService::new(allowed.state.clone());
            let reply = service
                .claim(authed(pb::ClaimRequest {
                    ino: 1,
                    exclusive: true,
                    mount: 601,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(reply.errno, 0);
            assert!(reply.epoch > 0);
        });
    }

    #[test]
    fn start_listener_serves_with_bearer_auth() {
        let f = fixture(true);
        // Reserve and release a port for the background listener.
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        start(
            &format!("127.0.0.1:{port}"),
            f.state.clone(),
            crate::DEFAULT_MAX_CONNECTIONS,
        )
        .unwrap();
        runtime().block_on(async {
            let deadline = Instant::now() + Duration::from_secs(5);
            let channel = loop {
                match tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{port}"))
                    .unwrap()
                    .connect()
                    .await
                {
                    Ok(channel) => break channel,
                    Err(error) if Instant::now() < deadline => {
                        let _ = error;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    Err(error) => panic!("gRPC listener did not start: {error}"),
                }
            };
            let mut client = pb::fuse_client::FuseClient::new(channel);
            let reply = client
                .stat(authed(pb::StatRequest {
                    ino: 1,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(reply.errno, 0);
            let error = client
                .stat(Request::new(pb::StatRequest {
                    ino: 1,
                    follow: false,
                }))
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::Unauthenticated);
        });
    }

    #[test]
    fn grpc_fsync_uses_the_shared_native_lane() {
        let f = fixture(true);
        // One lane for kernel (native) and FUSE (gRPC) clients: while the
        // native side holds the only slot, gRPC Fsync answers retryable EBUSY
        // instead of bypassing fairness or occupying a tokio worker.
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        let mut held = Vec::new();
        for _ in 0..crate::FSYNC_LANES {
            held.push(
                f.state
                    .fsync_gate
                    .acquire(deadline)
                    .expect("free fsync lane"),
            );
        }
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            let reply = service
                .fsync(authed(pb::FsyncRequest {
                    ino: 1,
                    fh: 0,
                    data_only: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(reply.errno, libc::EBUSY);
            assert!(reply.message.contains("fsync lane"));
        });
        drop(held);
    }

    #[test]
    fn grpc_hot_path_profile_reports_percentiles() {
        let f = fixture(true);
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            assert_eq!(
                service
                    .mkdir(authed(pb::MkdirRequest {
                        parent: 1,
                        name: b"prof".to_vec(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                    }))
                    .await
                    .unwrap()
                    .into_inner()
                    .errno,
                0
            );
            let dir_ino = service
                .lookup(authed(pb::LookupRequest {
                    parent: 1,
                    name: b"prof".to_vec(),
                }))
                .await
                .unwrap()
                .into_inner()
                .stat
                .unwrap()
                .ino;
            for _ in 0..1000 {
                assert_eq!(
                    service
                        .stat(authed(pb::StatRequest {
                            ino: dir_ino,
                            follow: false,
                        }))
                        .await
                        .unwrap()
                        .into_inner()
                        .errno,
                    0
                );
            }
            for _ in 0..1000 {
                assert_eq!(
                    service
                        .lookup(authed(pb::LookupRequest {
                            parent: 1,
                            name: b"prof".to_vec(),
                        }))
                        .await
                        .unwrap()
                        .into_inner()
                        .errno,
                    0
                );
            }
            for index in 0..500 {
                let name = format!("f{index}").into_bytes();
                let created = service
                    .create_open(authed(pb::CreateOpenRequest {
                        parent: dir_ino,
                        name: name.clone(),
                        mode: 0o644,
                        flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                        uid: 0,
                        gid: 0,
                        mount: 0,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(created.errno, 0, "{}", created.message);
                let unlinked = service
                    .unlink(authed(pb::UnlinkRequest {
                        parent: dir_ino,
                        name,
                        directory: false,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(unlinked.errno, 0, "{}", unlinked.message);
            }
            let timings = &f.state.timings;
            let report = |timing: &crate::Timing| {
                (timing.percentile(50) / 1000, timing.percentile(99) / 1000)
            };
            let stat = report(&timings.grpc_stat);
            let lookup = report(&timings.grpc_lookup);
            let create = report(&timings.grpc_create_open);
            let unlink = report(&timings.grpc_unlink);
            let lock_wait = timings.grpc_lock_wait.percentile(99) / 1000;
            let tbt = timings.grpc_tbt.percentile(99) / 1000;
            eprintln!(
                "grpc profile (server-side, us): stat p50={} p99={} | lookup p50={} p99={} | create_open p50={} p99={} | unlink p50={} p99={} | lock_wait p99={} | tbt p99={}",
                stat.0, stat.1, lookup.0, lookup.1, create.0, create.1, unlink.0, unlink.1, lock_wait, tbt
            );
            // Loose debug-profile regression bounds; the release profile is
            // what the <50us target is reported against.
            assert!(timings.grpc_stat.percentile(99) < 5_000_000);
            assert!(timings.grpc_lookup.percentile(99) < 5_000_000);
            assert!(timings.grpc_create_open.percentile(99) < 20_000_000);
            assert!(timings.grpc_unlink.percentile(99) < 20_000_000);
        });
    }

    #[test]
    fn concurrent_stat_rpcs_run_in_parallel() {
        let f = fixture(true);
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            let service = pb::fuse_server::FuseServer::new(FuseService::new(f.state.clone()));
            let server = tokio::spawn(async move {
                tonic::transport::Server::builder()
                    .add_service(service)
                    .serve_with_incoming(incoming)
                    .await
                    .unwrap();
            });
            let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
                .unwrap()
                .connect()
                .await
                .unwrap();
            test_hooks::PEAK.store(0, Ordering::SeqCst);
            test_hooks::DELAY_MS.store(50, Ordering::SeqCst);
            let started = Instant::now();
            let mut tasks = Vec::new();
            for _ in 0..32 {
                let channel = channel.clone();
                tasks.push(tokio::spawn(async move {
                    let mut client = pb::fuse_client::FuseClient::new(channel);
                    client
                        .stat(authed(pb::StatRequest {
                            ino: 1,
                            follow: false,
                        }))
                        .await
                        .unwrap()
                        .into_inner()
                        .errno
                }));
            }
            for task in tasks {
                assert_eq!(task.await.unwrap(), 0);
            }
            let elapsed = started.elapsed();
            let peak = test_hooks::PEAK.load(Ordering::SeqCst);
            test_hooks::DELAY_MS.store(0, Ordering::SeqCst);
            server.abort();
            // Serialized execution would take 32 * 50ms = 1.6s; real parallel
            // dispatch keeps the wall clock near one delay window.
            assert!(peak >= 16, "peak concurrency was {peak}");
            assert!(
                elapsed < Duration::from_millis(800),
                "32 Stat RPCs took {elapsed:?}"
            );
        });
    }
    #[test]
    fn open_enoent_on_a_missing_ino_is_counted() {
        let f = fixture(true);
        // The ENOENT diagnostics used to re-enter the fs lock while this
        // handler held it, deadlocking the call. Run the open behind a
        // deadline so a regression fails the test instead of hanging the
        // suite (a detached hung worker cannot block process exit).
        let state = f.state.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            runtime().block_on(async {
                let service = FuseService::new(state);
                let reply = service
                    .open(authed(pb::OpenRequest {
                        ino: 999_999,
                        flags: libc::O_RDONLY as u32,
                        writeback: false,
                        mount: 0,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                let _ = tx.send(reply.errno);
            });
        });
        let errno = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("gRPC open on a missing inode deadlocked on the fs lock");
        worker.join().unwrap();
        assert_eq!(errno, libc::ENOENT);
        assert_eq!(f.state.open_ino_enoent.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn flush_tolerates_a_vanished_handle_or_inode() {
        let f = fixture(true);
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            // A FUSE FLUSH for a handle/inode that already vanished (unlinked
            // last close, rename race) must not turn close(2) into an error.
            for request in [
                pb::FlushRequest {
                    ino: 1,
                    fh: 999_999,
                },
                pb::FlushRequest {
                    ino: 999_999,
                    fh: 0,
                },
            ] {
                let reply = service.flush(authed(request)).await.unwrap().into_inner();
                assert_eq!(reply.errno, 0, "{}", reply.message);
            }
        });
    }

    #[test]
    fn metadata_batch_reports_per_item_errno_and_results() {
        let f = fixture(true);
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            let (target, handle) = {
                let mut fs = f.state.fs.lock().unwrap();
                let root = Identity::root();
                let target = fs.create("/d", Kind::File, 0o644, &root, None).unwrap().ino;
                let handle = fs.open(target, libc::O_RDWR, &root).unwrap();
                (target, handle)
            };
            // Missing bearer stays a transport error, never a per-item errno.
            let error = service
                .metadata_batch(Request::new(pb::MetadataBatchRequest::default()))
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::Unauthenticated);
            let ops = vec![
                pb::MetadataOp {
                    op: Some(pb::metadata_op::Op::Mkdir(pb::MkdirRequest {
                        parent: 1,
                        name: b"dir".to_vec(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                    })),
                },
                pb::MetadataOp {
                    op: Some(pb::metadata_op::Op::CreateOpen(pb::CreateOpenRequest {
                        parent: 1,
                        name: b"file".to_vec(),
                        mode: 0o644,
                        flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                        uid: 0,
                        gid: 0,
                        mount: 0,
                    })),
                },
                pb::MetadataOp {
                    op: Some(pb::metadata_op::Op::Unlink(pb::UnlinkRequest {
                        parent: 1,
                        name: b"missing".to_vec(),
                        directory: false,
                    })),
                },
                pb::MetadataOp {
                    op: Some(pb::metadata_op::Op::SetAttr(pb::SetAttrRequest {
                        ino: target,
                        fh: handle,
                        valid: 1,
                        mode: 0o600,
                        ..Default::default()
                    })),
                },
                pb::MetadataOp {
                    op: Some(pb::metadata_op::Op::Close(pb::CloseRequest { fh: handle })),
                },
            ];
            let reply = service
                .metadata_batch(authed(pb::MetadataBatchRequest { ops }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(reply.errno, 0, "{}", reply.message);
            assert_eq!(reply.results.len(), 5);
            assert_eq!(reply.results[0].errno, 0);
            assert_eq!(reply.results[0].stat.as_ref().unwrap().kind, 2);
            assert_eq!(reply.results[1].errno, 0);
            assert!(reply.results[1].fh != 0);
            assert_eq!(reply.results[1].stat.as_ref().unwrap().kind, 1);
            assert_eq!(reply.results[2].errno, libc::ENOENT);
            assert_eq!(reply.results[3].errno, 0);
            assert_eq!(reply.results[3].stat.as_ref().unwrap().mode & 0o777, 0o600);
            assert_eq!(reply.results[4].errno, 0);
            assert_eq!(f.state.meta_batch_requests.load(Ordering::Relaxed), 1);
            assert_eq!(f.state.meta_batch_items.load(Ordering::Relaxed), 5);
            assert_eq!(f.state.meta_batch_meta_items.load(Ordering::Relaxed), 5);
            assert_eq!(f.state.meta_batch_item_errors.load(Ordering::Relaxed), 1);
        });
    }

    #[test]
    fn metadata_batch_enforces_frozen_item_and_size_limits() {
        let f = fixture(true);
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            let mkdir = || pb::MetadataOp {
                op: Some(pb::metadata_op::Op::Mkdir(pb::MkdirRequest {
                    parent: 1,
                    name: b"x".to_vec(),
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                })),
            };
            // 65 items > 64: whole-reply business error, no partial execution.
            let ops = (0..=META_BATCH_MAX_ITEMS).map(|_| mkdir()).collect();
            let reply = service
                .metadata_batch(authed(pb::MetadataBatchRequest { ops }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(reply.errno, libc::E2BIG);
            assert!(reply.results.is_empty());
            // Encoded size > 256 KiB: rejected before any item runs.
            let oversized = pb::MetadataBatchRequest {
                ops: vec![pb::MetadataOp {
                    op: Some(pb::metadata_op::Op::CreateOpen(pb::CreateOpenRequest {
                        parent: 1,
                        name: vec![b'a'; META_BATCH_MAX_BYTES + 1],
                        mode: 0o644,
                        flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                        uid: 0,
                        gid: 0,
                        mount: 0,
                    })),
                }],
            };
            let reply = service
                .metadata_batch(authed(oversized))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(reply.errno, libc::E2BIG);
            assert!(reply.results.is_empty());
        });
    }

    #[test]
    fn mount_prefetch_streams_metadata_and_hot_blobs_over_the_wire() {
        use std::collections::HashMap;
        let f = fixture(true);
        let id = Identity::root();
        let (hot_ino, cold_ino) = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create_node("/hot.bin", Kind::File, 0o644, 0, &id, None)
                .unwrap();
            fs.create_node("/cold.bin", Kind::File, 0o644, 0, &id, None)
                .unwrap();
            let hot = fs.resolve("/hot.bin", &id).unwrap();
            let cold = fs.resolve("/cold.bin", &id).unwrap();
            fs.write(hot, 0, b"hot-data", &id, None).unwrap();
            fs.write(cold, 0, b"cold-data", &id, None).unwrap();
            (hot, cold)
        };
        // The counter dedups per file per minute: use distinct past minutes
        // inside the current/previous epoch window.
        for minute in [55u64, 56, 57] {
            f.state.hot.as_ref().unwrap().note_read_at(
                hot_ino,
                f.hot_started + Duration::from_secs(minute * 60),
            );
        }
        f.state.hot.as_ref().unwrap().note_read_at(
            cold_ino,
            f.hot_started + Duration::from_secs(55 * 60),
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let state = f.state.clone();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = std::thread::spawn(move || {
            let rt = runtime();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
                let _ = tonic::transport::Server::builder()
                    .add_service(pb::fuse_server::FuseServer::new(FuseService::new(state)))
                    .serve_with_incoming_shutdown(incoming, async {
                        let _ = stop_rx.await;
                    })
                    .await;
            });
        });
        let client = dtfs_client::FuseClient::connect(
            &addr.to_string(),
            TOKEN.to_string(),
            1,
            4,
            Duration::from_secs(5),
        )
        .unwrap();
        // The gRPC types are generated per crate; the client speaks its own
        // dtfs_client::pb mirror of the same wire messages.
        let request = dtfs_client::pb::MountPrefetchRequest {
            root: 1,
            max_dirs: 4,
            max_dir_entries: 16,
            max_meta_bytes: 1 << 16,
            max_files: 4,
            max_blob_bytes: 1 << 16,
            max_file_bytes: 1 << 16,
            frame_bytes: 4096,
            min_recent_reads: 2,
        };
        let stop = std::sync::atomic::AtomicBool::new(false);
        let mut dir_items = 0u32;
        let mut blobs: HashMap<u64, Vec<u8>> = HashMap::new();
        let stats = client
            .mount_prefetch(
                request,
                Instant::now() + Duration::from_secs(10),
                &stop,
                |item| match &item.item {
                    Some(dtfs_client::pb::mount_prefetch_item::Item::Dir(_)) => dir_items += 1,
                    Some(dtfs_client::pb::mount_prefetch_item::Item::BlobData(data)) => {
                        blobs
                            .entry(data.ino)
                            .or_default()
                            .extend_from_slice(&data.data);
                    }
                    _ => {}
                },
            )
            .unwrap();
        assert!(dir_items >= 1, "the root listing must be prefetched");
        assert_eq!(stats.blob_files, 1, "only the recently-hot file is pushed");
        assert_eq!(stats.blob_bytes, 8);
        assert_eq!(blobs.get(&hot_ino).map(Vec::as_slice), Some(b"hot-data".as_slice()));
        assert!(!blobs.contains_key(&cold_ino));
        // The stream itself answered with the exact current bytes.
        let ordinary = {
            let fs = f.state.fs.read().unwrap();
            fs.read(hot_ino, 0, 8, &id, false).unwrap()
        };
        assert_eq!(blobs[&hot_ino], ordinary);
        drop(client);
        let _ = stop_tx.send(());
        server.join().unwrap();
    }

    /// A3-7: strict exclusive claims must gate the typed (`write_rpc`
    /// direct) CreateOpen/Unlink handlers exactly like the dispatch-routed
    /// mutations, in both the unlink and rmdir opcode spelling.
    #[test]
    fn strict_claim_rejects_typed_create_open_and_unlink() {
        let f = fixture(true);
        let root_id = Identity::root();
        let claim_root = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/work", Kind::Dir, 0o755, &root_id, None)
                .unwrap();
            let claim_root = fs
                .create("/work/build", Kind::Dir, 0o755, &root_id, None)
                .unwrap()
                .ino;
            fs.create("/work/build/file", Kind::File, 0o644, &root_id, None)
                .unwrap();
            fs.create("/work/build/sub", Kind::Dir, 0o755, &root_id, None)
                .unwrap();
            claim_root
        };
        {
            // Lock order is fs -> claims (claim.rs documents the invariant).
            let fs = f.state.fs.lock().unwrap();
            let mut claims = f.state.claims.lock().unwrap();
            *claims = crate::claim::Registry::new(crate::claim::Enforcement::Strict);
            claims.set_allow_root(true);
            claims
                .grant(
                    &*fs,
                    4242,
                    77,
                    claim_root,
                    crate::claim::EXCLUSIVE,
                    Instant::now(),
                )
                .unwrap();
        }
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            let created = service
                .create_open(authed(pb::CreateOpenRequest {
                    parent: claim_root,
                    name: b"new".to_vec(),
                    mode: 0o644,
                    flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                    uid: 0,
                    gid: 0,
                    mount: 0,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(created.errno, libc::EACCES, "{}", created.message);
            let unlinked = service
                .unlink(authed(pb::UnlinkRequest {
                    parent: claim_root,
                    name: b"file".to_vec(),
                    directory: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(unlinked.errno, libc::EACCES, "{}", unlinked.message);
            let removed_dir = service
                .unlink(authed(pb::UnlinkRequest {
                    parent: claim_root,
                    name: b"sub".to_vec(),
                    directory: true,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(removed_dir.errno, libc::EACCES, "{}", removed_dir.message);
            // The refused calls mutated nothing.
            let fs = f.state.fs.lock().unwrap();
            assert!(fs.resolve("/work/build/new", &root_id).is_err());
            assert!(fs.resolve("/work/build/file", &root_id).is_ok());
            assert!(fs.resolve("/work/build/sub", &root_id).is_ok());
        });
    }

    /// A3-7: dirty-age admission (Busy) must reach the typed CreateOpen and
    /// Unlink exactly as it reaches dispatch-routed mutations — EBUSY, and
    /// no namespace change.
    #[test]
    fn dirty_age_busy_propagates_through_typed_create_open_and_unlink() {
        let f = fixture(true);
        let root_id = Identity::root();
        let dir_ino = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/busy", Kind::Dir, 0o755, &root_id, None)
                .unwrap();
            fs.create("/busy/file", Kind::File, 0o644, &root_id, None)
                .unwrap();
            fs.resolve("/busy", &root_id).unwrap()
        };
        {
            let fs = f.state.fs.lock().unwrap();
            let generation = fs.tree().generation;
            let durable = fs.durable_generation();
            assert!(generation > durable, "fixture must leave the tree dirty");
            // Start the dirty window an hour ago: the next admission check
            // sees a lag far beyond the 30 s default and answers Busy.
            f.state.admission.observe(
                generation,
                durable,
                Instant::now() - Duration::from_secs(3600),
            );
        }
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            let created = service
                .create_open(authed(pb::CreateOpenRequest {
                    parent: dir_ino,
                    name: b"new".to_vec(),
                    mode: 0o644,
                    flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                    uid: 0,
                    gid: 0,
                    mount: 0,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(created.errno, libc::EBUSY, "{}", created.message);
            let unlinked = service
                .unlink(authed(pb::UnlinkRequest {
                    parent: dir_ino,
                    name: b"file".to_vec(),
                    directory: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(unlinked.errno, libc::EBUSY, "{}", unlinked.message);
            let fs = f.state.fs.lock().unwrap();
            assert!(fs.resolve("/busy/new", &root_id).is_err());
            assert!(fs.resolve("/busy/file", &root_id).is_ok());
        });
    }

    #[test]
    fn no_delay_incoming_enables_tcp_nodelay_on_accept() {
        use tokio_stream::Stream as _;
        runtime().block_on(async {
            let std_listener = crate::bind_listener("127.0.0.1:0", 4096).unwrap();
            let addr = std_listener.local_addr().unwrap();
            std_listener.set_nonblocking(true).unwrap();
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            let mut incoming = NoDelayIncoming { inner: listener };
            let client = std::thread::spawn(move || std::net::TcpStream::connect(addr).unwrap());
            let server_stream = std::future::poll_fn(|cx| Pin::new(&mut incoming).poll_next(cx))
                .await
                .unwrap()
                .unwrap();
            assert!(server_stream.nodelay().unwrap());
            let _peer = client.join().unwrap();
        });
    }

    fn authed_mount<T>(message: T, mount: u64) -> Request<T> {
        let mut request = authed(message);
        if mount != 0 {
            request.metadata_mut().insert(
                "x-dtfs-mount",
                MetadataValue::try_from(mount.to_string().as_str()).unwrap(),
            );
        }
        request
    }

    fn fixture_with_direct(allow_root: bool, direct_bos: bool, metadata_only: bool) -> Fixture {
        let root = std::env::temp_dir().join(format!("dtfs-fuse-grpc-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(root.join("objects")).unwrap());
        let chunks = Chunks::new(
            root.join("cache"),
            backend,
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap();
        let mut fs = Fs::new(Arc::new(chunks), limits.clone()).unwrap();
        let hot_started = Instant::now()
            .checked_sub(Duration::from_secs(3600))
            .expect("monotonic clock has an hour of history");
        let hot = Arc::new(dtfs_core::hot::HotCounts::new_at(
            4096,
            Duration::from_secs(600),
            hot_started,
        ));
        fs.set_hot_counts(hot.clone());
        let mut state = crate::test_support::state(fs, &limits);
        state.hot = Some(hot);
        state.direct = crate::direct_api::DirectApi::new(
            direct_bos,
            metadata_only,
            dtfs_core::direct::DirectStorageLayout {
                layout_epoch: 1,
                chunk_bytes: dtfs_core::model::CHUNK,
                max_pack_bytes: dtfs_core::direct::DIRECT_MAX_PACK_BYTES,
                gc_grace_seconds: 900,
                metadata_only,
                targets: Vec::new(),
                local_backend: Some(root.join("objects").to_string_lossy().into_owned()),
            },
        );
        state.accounts.push(crate::Account {
            username: "fuse".into(),
            password: "unused".into(),
            token: Some(TOKEN.into()),
            s3_secret: None,
            id: Identity {
                uid: 0,
                gid: 0,
                groups: vec![],
            },
        });
        state.claims.lock().unwrap().set_allow_root(allow_root);
        Fixture {
            root,
            state: Arc::new(state),
            hot_started,
        }
    }

    #[test]
    fn metadata_only_get_xattr_sha256_never_reads_bos_and_status_exposes_flags() {
        let f = fixture_with_direct(true, true, true);
        let root_id = Identity::root();
        let file_ino = {
            let mut fs = f.state.fs.lock().unwrap();
            let ino = fs
                .create("/payload", Kind::File, 0o644, &root_id, None)
                .unwrap()
                .ino;
            fs.write(ino, 0, b"hello direct bos", &root_id, None)
                .unwrap();
            ino
        };
        let reads_before = f.state.fs.read().unwrap().chunks.reads.load(Ordering::Relaxed);
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            // Status extras_json carries direct_bos & metadata_only flags.
            let status = service
                .status(authed(pb::StatusRequest {}))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(status.errno, 0, "{}", status.message);
            let extras: Value = serde_json::from_slice(&status.extras_json).unwrap();
            assert_eq!(extras["direct_bos"], json!(true));
            assert_eq!(extras["metadata_only"], json!(true));

            // Absent user.sha256 under metadata_only=true returns ENODATA without reading chunks.
            let reply = service
                .get_xattr(authed(pb::XattrRequest {
                    ino: file_ino,
                    name: dtfs_core::model::DIGEST_XATTR.as_bytes().to_vec(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(reply.errno, libc::ENODATA, "{}", reply.message);
            assert_eq!(
                f.state.fs.read().unwrap().chunks.reads.load(Ordering::Relaxed),
                reads_before
            );

            // When user.sha256 is explicitly stored, get_xattr returns it without reading chunks.
            let stored = vec![0x42u8; 32];
            let set_rep = service
                .set_xattr(authed(pb::XattrSetRequest {
                    ino: file_ino,
                    name: dtfs_core::model::DIGEST_XATTR.as_bytes().to_vec(),
                    value: stored.clone(),
                    flags: 0,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(set_rep.errno, 0, "{}", set_rep.message);
            let got = service
                .get_xattr(authed(pb::XattrRequest {
                    ino: file_ino,
                    name: dtfs_core::model::DIGEST_XATTR.as_bytes().to_vec(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(got.errno, 0, "{}", got.message);
            assert_eq!(got.value, stored);
            assert_eq!(
                f.state.fs.read().unwrap().chunks.reads.load(Ordering::Relaxed),
                reads_before
            );
        });

        // metadata_only=false still lazily computes the 32-byte SHA-256 digest.
        let compat = fixture(true);
        let compat_ino = {
            let mut fs = compat.state.fs.lock().unwrap();
            let ino = fs
                .create("/payload", Kind::File, 0o644, &root_id, None)
                .unwrap()
                .ino;
            fs.write(ino, 0, b"hello compat", &root_id, None).unwrap();
            ino
        };
        runtime().block_on(async {
            let service = FuseService::new(compat.state.clone());
            let status = service
                .status(authed(pb::StatusRequest {}))
                .await
                .unwrap()
                .into_inner();
            let extras: Value = serde_json::from_slice(&status.extras_json).unwrap();
            assert_eq!(extras["direct_bos"], json!(false));
            assert_eq!(extras["metadata_only"], json!(false));

            let got = service
                .get_xattr(authed(pb::XattrRequest {
                    ino: compat_ino,
                    name: dtfs_core::model::DIGEST_XATTR.as_bytes().to_vec(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(got.errno, 0, "{}", got.message);
            assert_eq!(got.value.len(), 32);
        });
    }

    #[test]
    fn grpc_tmpfile_link_materializes_and_unlinked_close_reaps() {
        let f = fixture(true);
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            // 1. Tmpfile + Link materializes the staged inode.
            let staged = service
                .tmpfile(authed(pb::TmpfileRequest {
                    parent: 1,
                    mode: 0o666,
                    umask: 0o022,
                    mount: 77,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(staged.errno, 0, "{}", staged.message);
            assert!(staged.created);
            assert_ne!(staged.fh, 0);
            let stat = staged.stat.unwrap();
            assert_eq!(stat.nlink, 0);
            assert_eq!(stat.mode & 0o777, 0o644);
            assert!(
                f.state
                    .grpc_handles
                    .lock()
                    .unwrap()
                    .get(&staged.fh)
                    .is_some_and(|(m, _)| *m == 77),
                "tmpfile handle must be leased to mount"
            );

            let linked = service
                .link(authed(pb::LinkRequest {
                    ino: stat.ino,
                    new_parent: 1,
                    new_name: b"materialized.txt".to_vec(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(linked.errno, 0, "{}", linked.message);
            assert_eq!(linked.stat.unwrap().nlink, 1);

            let closed = service
                .close(authed(pb::CloseRequest { fh: staged.fh }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(closed.errno, 0, "{}", closed.message);
            let found = service
                .lookup(authed(pb::LookupRequest {
                    parent: 1,
                    name: b"materialized.txt".to_vec(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(found.errno, 0, "{}", found.message);
            assert_eq!(found.stat.unwrap().ino, stat.ino);

            // 2. Unlinked Tmpfile cleans up on Close.
            let ephemeral = service
                .tmpfile(authed(pb::TmpfileRequest {
                    parent: 1,
                    mode: 0o600,
                    umask: 0,
                    mount: 0,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(ephemeral.errno, 0, "{}", ephemeral.message);
            let eph_ino = ephemeral.stat.unwrap().ino;
            let stat_live = service
                .stat(authed(pb::StatRequest {
                    ino: eph_ino,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(stat_live.errno, 0);

            let closed2 = service
                .close(authed(pb::CloseRequest { fh: ephemeral.fh }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(closed2.errno, 0, "{}", closed2.message);
            let stat_gone = service
                .stat(authed(pb::StatRequest {
                    ino: eph_ino,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(stat_gone.errno, libc::ENOENT);
        });
    }

    #[test]
    fn grpc_clone_file_cow_reflink_and_errno_checks() {
        let f = fixture(true);
        let root_id = Identity::root();
        let payload = vec![0x5Au8; 8192];
        let (src_ino, src_fh, dst_ino, dst_fh, dst_ro_fh, nonempty_ino, nonempty_fh, dir_ino) = {
            let mut fs = f.state.fs.lock().unwrap();
            let src = fs.create("/src", Kind::File, 0o644, &root_id, None).unwrap().ino;
            fs.write(src, 0, &payload, &root_id, None).unwrap();
            let src_fh = fs.open(src, libc::O_RDONLY, &root_id).unwrap();

            let dst = fs.create("/dst", Kind::File, 0o644, &root_id, None).unwrap().ino;
            let dst_fh = fs.open(dst, libc::O_RDWR, &root_id).unwrap();
            let dst_ro_fh = fs.open(dst, libc::O_RDONLY, &root_id).unwrap();

            let nonempty = fs
                .create("/nonempty", Kind::File, 0o644, &root_id, None)
                .unwrap()
                .ino;
            fs.write(nonempty, 0, b"x", &root_id, None).unwrap();
            let nonempty_fh = fs.open(nonempty, libc::O_RDWR, &root_id).unwrap();

            let dir = fs.create("/dir", Kind::Dir, 0o755, &root_id, None).unwrap().ino;
            (src, src_fh, dst, dst_fh, dst_ro_fh, nonempty, nonempty_fh, dir)
        };

        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());

            // Directory source or destination -> EISDIR.
            let dir_src = service
                .clone_file(authed(pb::CloneFileRequest {
                    src_ino: dir_ino,
                    src_fh: 0,
                    dst_ino,
                    dst_fh,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(dir_src.errno, libc::EISDIR, "{}", dir_src.message);
            let dir_dst = service
                .clone_file(authed(pb::CloneFileRequest {
                    src_ino,
                    src_fh,
                    dst_ino: dir_ino,
                    dst_fh: 0,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(dir_dst.errno, libc::EISDIR, "{}", dir_dst.message);

            // Read-only destination handle or bogus handle -> EBADF.
            let ro_dst = service
                .clone_file(authed(pb::CloneFileRequest {
                    src_ino,
                    src_fh,
                    dst_ino,
                    dst_fh: dst_ro_fh,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(ro_dst.errno, libc::EBADF, "{}", ro_dst.message);
            let bad_fh = service
                .clone_file(authed(pb::CloneFileRequest {
                    src_ino,
                    src_fh: 999_999,
                    dst_ino,
                    dst_fh,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(bad_fh.errno, libc::EBADF, "{}", bad_fh.message);

            // Non-empty destination -> EBUSY; self-clone -> EINVAL.
            let busy = service
                .clone_file(authed(pb::CloneFileRequest {
                    src_ino,
                    src_fh,
                    dst_ino: nonempty_ino,
                    dst_fh: nonempty_fh,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(busy.errno, libc::EBUSY, "{}", busy.message);
            let self_clone = service
                .clone_file(authed(pb::CloneFileRequest {
                    src_ino,
                    src_fh,
                    dst_ino: src_ino,
                    dst_fh: src_fh,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(self_clone.errno, libc::EINVAL, "{}", self_clone.message);

            // Valid O(1) COW reflink succeeds and shares chunk map via Arc.
            let ok = service
                .clone_file(authed(pb::CloneFileRequest {
                    src_ino,
                    src_fh,
                    dst_ino,
                    dst_fh,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(ok.errno, 0, "{}", ok.message);
            assert_eq!(ok.stat.unwrap().size, payload.len() as u64);

            let fs = f.state.fs.read().unwrap();
            let src_node = fs.inode(src_ino).unwrap();
            let dst_node = fs.inode(dst_ino).unwrap();
            assert!(
                Arc::ptr_eq(&src_node.chunks, &dst_node.chunks),
                "CloneFile must share chunk map in O(1) COW"
            );
            assert_eq!(
                fs.read(dst_ino, 0, payload.len(), &root_id, false).unwrap(),
                payload
            );
        });
    }

    #[test]
    fn grpc_list_cookie_paginates_stably_across_concurrent_mutations() {
        let f = fixture(true);
        let root_id = Identity::root();
        let dir_ino = {
            let mut fs = f.state.fs.lock().unwrap();
            let dir = fs.create("/cdir", Kind::Dir, 0o755, &root_id, None).unwrap().ino;
            for i in 0..6 {
                fs.create(&format!("/cdir/f{i}"), Kind::File, 0o644, &root_id, None)
                    .unwrap();
            }
            dir
        };

        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            // Page 1: limit 2 from cookie 0.
            let p1 = service
                .list_cookie(authed(pb::ListCookieRequest {
                    ino: dir_ino,
                    cookie: 0,
                    limit: 2,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(p1.errno, 0, "{}", p1.message);
            assert_eq!(p1.entries.len(), 2);
            assert!(!p1.eof);
            assert_eq!(p1.next_cookie, p1.entries[1].cookie);
            for entry in &p1.entries {
                let st = entry.stat.as_ref().unwrap();
                assert!(st.ino > 0 && st.generation > 0);
            }

            // Concurrent mutations between pages: delete first returned entry,
            // delete an unvisited entry ("f3"), and insert two new files.
            {
                let mut fs = f.state.fs.lock().unwrap();
                fs.unlink(&format!("/cdir/{}", p1.entries[0].name), false, &root_id)
                    .unwrap();
                fs.unlink("/cdir/f3", false, &root_id).unwrap();
                fs.create("/cdir/f6", Kind::File, 0o644, &root_id, None)
                    .unwrap();
                fs.create("/cdir/f7", Kind::File, 0o644, &root_id, None)
                    .unwrap();
            }

            let mut seen_names: Vec<String> =
                p1.entries.iter().map(|e| e.name.clone()).collect();
            let mut prev_cookie = p1.next_cookie;
            let mut cursor = p1.next_cookie;
            loop {
                let page = service
                    .list_cookie(authed(pb::ListCookieRequest {
                        ino: dir_ino,
                        cookie: cursor,
                        limit: 2,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(page.errno, 0, "{}", page.message);
                for entry in &page.entries {
                    assert!(
                        entry.cookie > prev_cookie,
                        "cookies must strictly increase"
                    );
                    prev_cookie = entry.cookie;
                    seen_names.push(entry.name.clone());
                }
                cursor = page.next_cookie;
                if page.eof {
                    break;
                }
            }
            // No duplicate names across the entire paginated scan.
            let unique: BTreeSet<&str> = seen_names.iter().map(String::as_str).collect();
            assert_eq!(unique.len(), seen_names.len(), "duplicates: {seen_names:?}");
            // Every file that existed throughout must appear exactly once.
            for expected in ["f1", "f2", "f4", "f5", "f6", "f7"] {
                assert!(
                    unique.contains(expected),
                    "missing {expected} in {seen_names:?}"
                );
            }
            assert!(!unique.contains("f3"), "deleted f3 must not appear");
        });
    }

    #[test]
    fn grpc_strict_claim_honors_x_dtfs_mount_header() {
        let f = fixture(true);
        let root_id = Identity::root();
        let (claim_root, src_ino, dst_ino, dst_fh) = {
            let mut fs = f.state.fs.lock().unwrap();
            let claim_root = fs
                .create("/claimed", Kind::Dir, 0o755, &root_id, None)
                .unwrap()
                .ino;
            let src = fs
                .create("/claimed/src", Kind::File, 0o644, &root_id, None)
                .unwrap()
                .ino;
            fs.write(src, 0, b"cow", &root_id, None).unwrap();
            let dst = fs
                .create("/claimed/dst", Kind::File, 0o644, &root_id, None)
                .unwrap()
                .ino;
            let dst_fh = fs.open(dst, libc::O_RDWR, &root_id).unwrap();
            (claim_root, src, dst, dst_fh)
        };
        {
            let fs = f.state.fs.lock().unwrap();
            let mut claims = f.state.claims.lock().unwrap();
            *claims = crate::claim::Registry::new(crate::claim::Enforcement::Strict);
            claims.set_allow_root(true);
            claims
                .grant(
                    &*fs,
                    0,
                    777,
                    claim_root,
                    crate::claim::EXCLUSIVE,
                    Instant::now(),
                )
                .unwrap();
        }
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());

            // Missing header (mount=0) and wrong mount (mount=888) both fail with EACCES.
            for bad_mount in [0u64, 888u64] {
                let mk = service
                    .mkdir(authed_mount(
                        pb::MkdirRequest {
                            parent: claim_root,
                            name: b"sub".to_vec(),
                            mode: 0o755,
                            uid: 0,
                            gid: 0,
                        },
                        bad_mount,
                    ))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(mk.errno, libc::EACCES, "mount={bad_mount}: {}", mk.message);

                let co = service
                    .create_open(authed_mount(
                        pb::CreateOpenRequest {
                            parent: claim_root,
                            name: b"a".to_vec(),
                            mode: 0o644,
                            flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                            uid: 0,
                            gid: 0,
                            mount: 0,
                        },
                        bad_mount,
                    ))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(co.errno, libc::EACCES, "mount={bad_mount}: {}", co.message);

                let tmp = service
                    .tmpfile(authed_mount(
                        pb::TmpfileRequest {
                            parent: claim_root,
                            mode: 0o600,
                            umask: 0,
                            mount: bad_mount,
                        },
                        bad_mount,
                    ))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(tmp.errno, libc::EACCES, "mount={bad_mount}: {}", tmp.message);

                let cf = service
                    .clone_file(authed_mount(
                        pb::CloneFileRequest {
                            src_ino,
                            src_fh: 0,
                            dst_ino,
                            dst_fh,
                        },
                        bad_mount,
                    ))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(cf.errno, libc::EACCES, "mount={bad_mount}: {}", cf.message);

                let batch = service
                    .metadata_batch(authed_mount(
                        pb::MetadataBatchRequest {
                            ops: vec![pb::MetadataOp {
                                op: Some(pb::metadata_op::Op::Mkdir(pb::MkdirRequest {
                                    parent: claim_root,
                                    name: b"bsub".to_vec(),
                                    mode: 0o755,
                                    uid: 0,
                                    gid: 0,
                                })),
                            }],
                        },
                        bad_mount,
                    ))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(batch.errno, 0);
                assert_eq!(batch.results[0].errno, libc::EACCES);
            }

            // Matching x-dtfs-mount: 777 succeeds for every mutating RPC.
            let mk = service
                .mkdir(authed_mount(
                    pb::MkdirRequest {
                        parent: claim_root,
                        name: b"sub".to_vec(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                    },
                    777,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(mk.errno, 0, "{}", mk.message);

            let co = service
                .create_open(authed_mount(
                    pb::CreateOpenRequest {
                        parent: claim_root,
                        name: b"a".to_vec(),
                        mode: 0o644,
                        flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                        uid: 0,
                        gid: 0,
                        mount: 777,
                    },
                    777,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(co.errno, 0, "{}", co.message);

            let tmp = service
                .tmpfile(authed_mount(
                    pb::TmpfileRequest {
                        parent: claim_root,
                        mode: 0o600,
                        umask: 0,
                        mount: 777,
                    },
                    777,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(tmp.errno, 0, "{}", tmp.message);

            let cf = service
                .clone_file(authed_mount(
                    pb::CloneFileRequest {
                        src_ino,
                        src_fh: 0,
                        dst_ino,
                        dst_fh,
                    },
                    777,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(cf.errno, 0, "{}", cf.message);

            let ul = service
                .unlink(authed_mount(
                    pb::UnlinkRequest {
                        parent: claim_root,
                        name: b"a".to_vec(),
                        directory: false,
                    },
                    777,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(ul.errno, 0, "{}", ul.message);
        });
    }

    #[test]
    fn grpc_read_lock_rpcs_complete_while_shared_read_guard_is_held() {
        let f = fixture(true);
        let root_id = Identity::root();
        let (file_ino, sym_ino) = {
            let mut fs = f.state.fs.lock().unwrap();
            let file_ino = fs
                .create("/rfile", Kind::File, 0o644, &root_id, None)
                .unwrap()
                .ino;
            fs.write(file_ino, 0, b"data", &root_id, None).unwrap();
            fs.set_xattr(file_ino, "user.k", Some(b"v".to_vec()), 0, &root_id)
                .unwrap();
            let sym_ino = fs
                .create("/rsym", Kind::Symlink, 0o777, &root_id, Some("/rfile"))
                .unwrap()
                .ino;
            fs.ensure_cookie_index(1).unwrap();
            (file_ino, sym_ino)
        };
        // Holding an active `fs.read()` guard would deadlock any handler that
        // tries to acquire `fs.lock()`.
        let _read_guard = f.state.fs.read().unwrap();
        runtime().block_on(async {
            let service = FuseService::new(f.state.clone());
            let run = async {
                assert_eq!(
                    service
                        .readlink(authed(pb::ReadlinkRequest { ino: sym_ino }))
                        .await
                        .unwrap()
                        .into_inner()
                        .target,
                    b"/rfile"
                );
                assert_eq!(
                    service
                        .lseek(authed(pb::LseekRequest {
                            ino: file_ino,
                            fh: 0,
                            offset: 0,
                            whence: libc::SEEK_DATA as u32,
                        }))
                        .await
                        .unwrap()
                        .into_inner()
                        .errno,
                    0
                );
                assert_eq!(
                    service
                        .access(authed(pb::AccessRequest {
                            ino: file_ino,
                            mask: 4,
                        }))
                        .await
                        .unwrap()
                        .into_inner()
                        .errno,
                    0
                );
                assert_eq!(
                    service
                        .stat_fs(authed(pb::StatFsRequest {}))
                        .await
                        .unwrap()
                        .into_inner()
                        .errno,
                    0
                );
                assert_eq!(
                    service
                        .get_xattr(authed(pb::XattrRequest {
                            ino: file_ino,
                            name: b"user.k".to_vec(),
                        }))
                        .await
                        .unwrap()
                        .into_inner()
                        .value,
                    b"v"
                );
                assert_eq!(
                    service
                        .list_xattr(authed(pb::XattrRequest {
                            ino: file_ino,
                            name: Vec::new(),
                        }))
                        .await
                        .unwrap()
                        .into_inner()
                        .errno,
                    0
                );
                assert_eq!(
                    service
                        .get_acl(authed(pb::AclRequest { ino: file_ino }))
                        .await
                        .unwrap()
                        .into_inner()
                        .errno,
                    0
                );
                assert_eq!(
                    service
                        .snapshot_list(authed(pb::SnapshotListRequest {}))
                        .await
                        .unwrap()
                        .into_inner()
                        .errno,
                    0
                );
                assert_eq!(
                    service
                        .status(authed(pb::StatusRequest {}))
                        .await
                        .unwrap()
                        .into_inner()
                        .errno,
                    0
                );
                assert_eq!(
                    service
                        .list_cookie(authed(pb::ListCookieRequest {
                            ino: 1,
                            cookie: 0,
                            limit: 16,
                        }))
                        .await
                        .unwrap()
                        .into_inner()
                        .errno,
                    0
                );
            };
            tokio::time::timeout(Duration::from_secs(5), run)
                .await
                .expect("read-locked gRPC handlers must not block on fs.lock()");
        });
    }

    #[test]
    fn fuse_client_async_methods_work_end_to_end_on_shared_tokio_runtime() {
        let f = fixture_with_direct(true, true, true);
        {
            let mut claims = f.state.claims.lock().unwrap();
            *claims = crate::claim::Registry::new(crate::claim::Enforcement::Strict);
            claims.set_allow_root(true);
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            let service = pb::fuse_server::FuseServer::new(FuseService::new(f.state.clone()));
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let server = tokio::spawn(async move {
                let _ = tonic::transport::Server::builder()
                    .add_service(service)
                    .serve_with_incoming_shutdown(incoming, async {
                        let _ = stop_rx.await;
                    })
                    .await;
            });

            // Share the exact same Tokio runtime handle (no extra runtime created).
            let client = dtfs_client::FuseClient::connect_with_handle(
                &addr.to_string(),
                TOKEN.to_owned(),
                Duration::from_secs(5),
                4,
                32,
                tokio::runtime::Handle::current(),
            )
            .unwrap();
            assert_eq!(client.active_connections(), 1);
            assert_eq!(client.connections(), 4);

            // Status & StatFs
            let status = client.async_status().await.unwrap();
            let extras: Value = serde_json::from_slice(&status.extras_json).unwrap();
            assert_eq!(extras["direct_bos"], json!(true));
            assert_eq!(extras["metadata_only"], json!(true));
            let sfs = client.async_statfs().await.unwrap();
            assert!(sfs.blocks > 0);

            // Claim + renew + x-dtfs-mount strict claim propagation
            let work = client.async_mkdir(1, b"work", 0o755, 0, 0).await.unwrap();
            let grant = client.async_claim(work.ino, true, 9001).await.unwrap();
            let renewed = client
                .async_claim_renew(work.ino, true, 9001, grant.epoch)
                .await
                .unwrap();
            assert_eq!(renewed.epoch, grant.epoch);

            // Without set_claim_mount, strict claim rejects mutation with EACCES.
            assert_eq!(
                client
                    .async_mkdir(work.ino, b"denied", 0o755, 0, 0)
                    .await
                    .unwrap_err()
                    .code,
                libc::EACCES
            );
            client.set_claim_mount(9001);

            // With x-dtfs-mount set, all async metadata operations succeed.
            let sub = client
                .async_mkdir(work.ino, b"sub", 0o755, 0, 0)
                .await
                .unwrap();
            assert_eq!(client.async_stat(sub.ino, false).await.unwrap().ino, sub.ino);
            assert_eq!(
                client.async_lookup(work.ino, b"sub").await.unwrap().ino,
                sub.ino
            );

            let (fstat, fh, created) = client
                .async_create_open(
                    sub.ino,
                    b"a.bin",
                    0o644,
                    (libc::O_CREAT | libc::O_RDWR) as u32,
                    0,
                    0,
                )
                .await
                .unwrap();
            assert!(created);
            let updated = client
                .async_setattr(fstat.ino, fh, 1 | 8, 0o600, 0, 0, 4096, 0, 0)
                .await
                .unwrap();
            assert_eq!(updated.mode & 0o777, 0o600);
            assert_eq!(updated.size, 4096);
            client
                .async_fallocate(fstat.ino, fh, 0, 4096, libc::FALLOC_FL_ZERO_RANGE)
                .await
                .unwrap();
            let seek_pos = client
                .async_lseek(fstat.ino, fh, 0, libc::SEEK_HOLE)
                .await
                .unwrap();
            assert!(seek_pos <= 4096);
            client.async_access(fstat.ino, 4).await.unwrap();
            client.async_flush(fstat.ino, fh).await.unwrap();
            client.async_fsync(fstat.ino, fh, false).await.unwrap();

            // Xattrs
            client
                .async_setxattr(fstat.ino, b"user.tag", b"v0.3", 0)
                .await
                .unwrap();
            assert_eq!(
                client.async_getxattr(fstat.ino, b"user.tag").await.unwrap(),
                b"v0.3"
            );
            assert!(client
                .async_listxattr(fstat.ino)
                .await
                .unwrap()
                .iter()
                .any(|n| n == b"user.tag"));
            client
                .async_removexattr(fstat.ino, b"user.tag")
                .await
                .unwrap();
            assert_eq!(
                client
                    .async_getxattr(fstat.ino, b"user.tag")
                    .await
                    .unwrap_err()
                    .code,
                libc::ENODATA
            );

            // Symlink, readlink, mknod
            let sym = client
                .async_symlink(sub.ino, b"s", b"a.bin")
                .await
                .unwrap();
            assert_eq!(client.async_readlink(sym.ino).await.unwrap(), b"a.bin");
            let fifo = client
                .async_mknod(sub.ino, b"p", libc::S_IFIFO | 0o644, 0)
                .await
                .unwrap();
            assert_eq!(fifo.kind, "fifo");

            // Tmpfile + link + CloneFile
            let (tmp_stat, tmp_fh) = client.async_tmpfile(sub.ino, 0o644, 0o022).await.unwrap();
            assert_eq!(tmp_stat.nlink, 0);
            let linked = client
                .async_link(tmp_stat.ino, sub.ino, b"cloned.bin")
                .await
                .unwrap();
            assert_eq!(linked.nlink, 1);
            let src_ro = client
                .async_open(fstat.ino, libc::O_RDONLY as u32, false)
                .await
                .unwrap();
            let cloned_stat = client
                .async_clone_file(fstat.ino, src_ro, tmp_stat.ino, tmp_fh)
                .await
                .unwrap();
            assert_eq!(cloned_stat.size, 4096);
            client.async_close(src_ro).await.unwrap();
            client.async_close(tmp_fh).await.unwrap();
            client.async_close(fh).await.unwrap();

            // List & ListCookie
            let listed = client.async_list(sub.ino, 0, 65536).await.unwrap();
            assert_eq!(listed.len(), 4);
            let page = client.async_list_cookie(sub.ino, 0, 2).await.unwrap();
            assert_eq!(page.entries.len(), 2);
            assert!(!page.eof);
            let page2 = client
                .async_list_cookie(sub.ino, page.next_cookie, 10)
                .await
                .unwrap();
            assert_eq!(page2.entries.len(), 2);
            assert!(page2.eof);

            // MetadataBatch + Rename + Unlink + Rmdir
            let batch_res = client
                .async_metadata_batch(vec![dtfs_client::MetaOp::Mkdir {
                    parent: sub.ino,
                    name: b"bdir".to_vec(),
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                }])
                .await
                .unwrap();
            assert_eq!(batch_res.len(), 1);
            assert_eq!(batch_res[0].errno, 0);
            client
                .async_rename(sub.ino, b"bdir", sub.ino, b"bdir2", 0)
                .await
                .unwrap();
            client.async_rmdir(sub.ino, b"bdir2").await.unwrap();
            client.async_unlink(sub.ino, b"s", false).await.unwrap();

            client.async_claim_release(work.ino, 9001).await.unwrap();

            let _ = stop_tx.send(());
            let _ = server.await;
        });
    }

    #[test]
    fn fuse_grpc_emits_coherence_events_recalls_other_single_writer_and_advertises_listen() {
        use dtfs_core::direct::{
            CoherenceClientKind, CoherenceEventKind, CoherenceLeaseRequest, CoherenceMode,
        };

        let f = fixture(true);
        f.state
            .coherence
            .set_listen_addr("127.0.0.1:17930".to_owned());
        let svc = FuseService {
            state: Arc::clone(&f.state),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            // 1. Status advertises coherence_listen for zero-config FUSE v2 discovery.
            let status_reply = svc
                .status(authed(pb::StatusRequest {}))
                .await
                .unwrap()
                .into_inner();
            let extras: Value = serde_json::from_slice(&status_reply.extras_json).unwrap();
            assert_eq!(extras["coherence_listen"], json!("127.0.0.1:17930"));

            // Helper attaching x-dtfs-mount metadata.
            fn with_mount<T>(mut req: Request<T>, mount: u64) -> Request<T> {
                req.metadata_mut().insert(
                    "x-dtfs-mount",
                    MetadataValue::try_from(mount.to_string().as_str()).unwrap(),
                );
                req
            }

            // 2. Register mount 101 as SingleWriter on root (ino=1).
            let lease = f
                .state
                .coherence
                .register_or_renew_lease(
                    &f.state.fs,
                    &CoherenceLeaseRequest {
                        mount_id: 101,
                        root_ino: 1,
                        client_kind: CoherenceClientKind::Fuse,
                        wants_single_writer: true,
                        lease_ttl_secs: 60,
                        release: false,
                    },
                    0,
                )
                .unwrap();
            assert_eq!(lease.mode, CoherenceMode::SingleWriter);
            assert_eq!(f.state.coherence.active_single_writers(), 1);

            // 3. Mount 101's own gRPC ops stay in SingleWriter fast path (0 recalls)
            //    and emit exact CoherenceEvents with origin_mount_id=101 whenever an
            //    external observer (mount_id=0 stream/poller) is attached.
            let _anon_observer = f.state.coherence.track_stream_subscriber(0);
            let seq0 = f.state.coherence.current_seq();
            let created = svc
                .create_open(with_mount(
                    authed(pb::CreateOpenRequest {
                        parent: 1,
                        name: b"alpha.txt".to_vec(),
                        flags: libc::O_CREAT as u32 | libc::O_RDWR as u32,
                        mode: 0o644,
                        uid: 0,
                        gid: 0,
                        mount: 101,
                    }),
                    101,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(created.errno, 0);
            let ino = created.stat.unwrap().ino;

            // Self stat/truncate/setattr(mode)/xattr/rename/unlink must NOT recall mount 101.
            let st = svc
                .stat(with_mount(authed(pb::StatRequest { ino, follow: true }), 101))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(st.errno, 0);
            let tr = svc
                .truncate(with_mount(
                    authed(pb::TruncateRequest {
                        ino,
                        fh: created.fh,
                        size: 16,
                    }),
                    101,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(tr.errno, 0);
            let sa = svc
                .set_attr(with_mount(
                    authed(pb::SetAttrRequest {
                        ino,
                        fh: created.fh,
                        valid: 1, // mode only -> InodeAttrChanged
                        mode: 0o600,
                        ..Default::default()
                    }),
                    101,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(sa.errno, 0);
            let sx = svc
                .set_xattr(with_mount(
                    authed(pb::XattrSetRequest {
                        ino,
                        name: b"user.tag".to_vec(),
                        value: b"v1".to_vec(),
                        flags: 0,
                    }),
                    101,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(sx.errno, 0);
            let rn = svc
                .rename(with_mount(
                    authed(pb::RenameRequest {
                        old_parent: 1,
                        old_name: b"alpha.txt".to_vec(),
                        new_parent: 1,
                        new_name: b"beta.txt".to_vec(),
                        flags: 0,
                    }),
                    101,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rn.errno, 0);
            assert_eq!(
                f.state.coherence.active_single_writers(),
                1,
                "mount 101's own gRPC ops must not recall its SingleWriter lease"
            );

            // Inspect emitted events from another observer's view (mount_id=0).
            let evs = f.state.coherence.poll_events(0, seq0).events;
            assert!(evs.iter().any(|e| e.origin_mount_id == 101
                && e.kind == CoherenceEventKind::EntryChanged
                && e.ino == ino
                && e.name.as_deref() == Some("alpha.txt")));
            assert!(evs.iter().any(|e| e.origin_mount_id == 101
                && e.kind == CoherenceEventKind::InodeDataChanged
                && e.ino == ino));
            assert!(evs.iter().any(|e| e.origin_mount_id == 101
                && e.kind == CoherenceEventKind::InodeAttrChanged
                && e.ino == ino));
            assert!(evs.iter().any(|e| e.origin_mount_id == 101
                && e.kind == CoherenceEventKind::EntryChanged
                && e.name.as_deref() == Some("beta.txt")));
            drop(_anon_observer);

            // 4. Another mount (202) invoking gRPC stat triggers async RecallToShared
            //    on mount 101 and completes promptly once mount 101 ACKs.
            let ack_state = Arc::clone(&f.state);
            let acker = tokio::spawn(async move {
                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    let polled = ack_state.coherence.poll_events(101, 0);
                    if let Some(recall) = polled
                        .events
                        .iter()
                        .rev()
                        .find(|e| e.kind == CoherenceEventKind::RecallToShared)
                    {
                        ack_state
                            .coherence
                            .ack_recall(101, 0, recall.lease_epoch, true)
                            .unwrap();
                        return;
                    }
                    assert!(Instant::now() < deadline, "expected RecallToShared for mount 101");
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });

            let st2 = svc
                .stat(with_mount(authed(pb::StatRequest { ino, follow: true }), 202))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(st2.errno, 0);
            acker.await.unwrap();
            assert_eq!(f.state.coherence.active_single_writers(), 0);

            // Unlink emits EntryChanged as well.
            let seq_before_unlink = f.state.coherence.current_seq();
            let ul = svc
                .unlink(with_mount(
                    authed(pb::UnlinkRequest {
                        parent: 1,
                        name: b"beta.txt".to_vec(),
                        directory: false,
                    }),
                    202,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(ul.errno, 0);
            let ul_evs = f.state.coherence.poll_events(0, seq_before_unlink).events;
            assert!(ul_evs.iter().any(|e| e.origin_mount_id == 202
                && e.kind == CoherenceEventKind::EntryChanged
                && e.ino == ino
                && e.replaced_ino == Some(ino)
                && e.name.as_deref() == Some("beta.txt")));
        });
    }

    #[test]
    fn open_o_trunc_enforces_claim_gate_and_emits_inodedatachanged() {
        use dtfs_core::direct::CoherenceEventKind;

        let f = fixture(true);
        {
            let mut claims = f.state.claims.lock().unwrap();
            *claims = crate::claim::Registry::new(crate::claim::Enforcement::Strict);
            claims.set_allow_root(true);
        }
        let (sub_ino, file_ino) = {
            let mut fs = f.state.fs.lock().unwrap();
            let sub = fs
                .create("/sub", Kind::Dir, 0o755, &Identity::root(), None)
                .unwrap()
                .ino;
            let file = fs
                .create("/sub/data.bin", Kind::File, 0o644, &Identity::root(), None)
                .unwrap()
                .ino;
            fs.write(file, 0, b"hello-world", &Identity::root(), None)
                .unwrap();
            (sub, file)
        };
        let gen_before = f.state.fs.read().unwrap().inode(file_ino).unwrap().generation;

        runtime().block_on(async {
            let svc = FuseService::new(f.state.clone());
            // Mount 501 acquires strict exclusive claim on `/sub`.
            let grant = svc
                .claim(authed(pb::ClaimRequest {
                    ino: sub_ino,
                    exclusive: true,
                    mount: 501,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(grant.errno, 0);

            // Different mount (502) calling Open(O_RDWR | O_TRUNC) must be fenced (EACCES)
            // and MUST NOT truncate the file!
            let denied = svc
                .open(authed(pb::OpenRequest {
                    ino: file_ino,
                    flags: (libc::O_RDWR | libc::O_TRUNC) as u32,
                    writeback: false,
                    mount: 502,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(denied.errno, libc::EACCES, "{}", denied.message);
            assert_eq!(
                f.state.fs.read().unwrap().stat(file_ino).unwrap().size,
                11,
                "fenced Open(O_TRUNC) must not truncate data"
            );

            // Claim holder (mount 501 via req.mount, even without x-dtfs-mount header) succeeds,
            // truncates to 0, bumps generation, and emits CoherenceEventKind::InodeDataChanged!
            let seq0 = f.state.coherence.current_seq();
            let ok = svc
                .open(authed(pb::OpenRequest {
                    ino: file_ino,
                    flags: (libc::O_WRONLY | libc::O_TRUNC) as u32,
                    writeback: false,
                    mount: 501,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(ok.errno, 0, "{}", ok.message);
            assert_eq!(f.state.fs.read().unwrap().stat(file_ino).unwrap().size, 0);
            let gen_after = f.state.fs.read().unwrap().inode(file_ino).unwrap().generation;
            assert!(gen_after > gen_before, "Open(O_TRUNC) must bump generation");
            let evs = f.state.coherence.poll_events(0, seq0).events;
            assert!(evs.iter().any(|e| e.origin_mount_id == 501
                && e.kind == CoherenceEventKind::InodeDataChanged
                && e.ino == file_ino
                && e.new_gen == gen_after));

            // lseek on O_WRONLY handle succeeds cleanly!
            let seek_res = svc
                .lseek(authed(pb::LseekRequest {
                    ino: file_ino,
                    fh: ok.fh,
                    offset: 0,
                    whence: libc::SEEK_HOLE as u32,
                }))
                .await
                .unwrap()
                .into_inner();
            // Empty file returns ENXIO (not EBADF from O_WRONLY handle rejection!).
            assert_eq!(seek_res.errno, libc::ENXIO, "{}", seek_res.message);
        });
    }

    #[test]
    fn metadata_batch_close_removes_grpc_handles_and_create_open_uses_lease_mount() {
        use dtfs_core::direct::CoherenceEventKind;

        let f = fixture(true);
        runtime().block_on(async {
            let svc = FuseService::new(f.state.clone());
            // Batch CreateOpen with mount=777 -> inserts into grpc_handles and emits EntryChanged.
            let seq0 = f.state.coherence.current_seq();
            let rep = svc
                .metadata_batch(authed(pb::MetadataBatchRequest {
                    ops: vec![pb::MetadataOp {
                        op: Some(pb::metadata_op::Op::CreateOpen(pb::CreateOpenRequest {
                            parent: 1,
                            name: b"batched.txt".to_vec(),
                            mode: 0o644,
                            flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                            uid: 0,
                            gid: 0,
                            mount: 777,
                        })),
                    }],
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rep.errno, 0);
            assert_eq!(rep.results.len(), 1);
            assert_eq!(rep.results[0].errno, 0);
            let fh1 = rep.results[0].fh;
            assert_ne!(fh1, 0);
            assert!(
                crate::lock(&f.state.grpc_handles).unwrap().contains_key(&fh1),
                "CreateOpen must lease handle into grpc_handles"
            );
            let evs0 = f.state.coherence.poll_events(0, seq0).events;
            assert!(evs0.iter().any(|e| e.origin_mount_id == 777
                && e.kind == CoherenceEventKind::EntryChanged
                && e.name.as_deref() == Some("batched.txt")));

            // Second CreateOpen on existing file (created == false, no O_TRUNC) must NOT emit EntryChanged.
            let seq1 = f.state.coherence.current_seq();
            let rep2 = svc
                .metadata_batch(authed(pb::MetadataBatchRequest {
                    ops: vec![
                        pb::MetadataOp {
                            op: Some(pb::metadata_op::Op::CreateOpen(pb::CreateOpenRequest {
                                parent: 1,
                                name: b"batched.txt".to_vec(),
                                mode: 0o644,
                                flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                                uid: 0,
                                gid: 0,
                                mount: 777,
                            })),
                        },
                        pb::MetadataOp {
                            op: Some(pb::metadata_op::Op::Close(pb::CloseRequest { fh: fh1 })),
                        },
                    ],
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rep2.errno, 0);
            assert_eq!(rep2.results[0].errno, 0);
            assert_eq!(rep2.results[1].errno, 0);
            let evs1 = f.state.coherence.poll_events(0, seq1).events;
            assert!(
                !evs1
                    .iter()
                    .any(|e| e.kind == CoherenceEventKind::EntryChanged),
                "CreateOpen on existing file must not emit EntryChanged"
            );
            assert!(
                !crate::lock(&f.state.grpc_handles).unwrap().contains_key(&fh1),
                "MetadataBatch::Op::Close must remove closed fh from grpc_handles"
            );
        });
    }

    #[test]
    fn multi_uid_headers_set_ownership_and_honor_sgid_for_mknod_symlink_tmpfile() {
        let f = fixture(true);
        let sgid_dir = {
            let mut fs = f.state.fs.lock().unwrap();
            let st = fs
                .create("/sgid", Kind::Dir, 0o2775, &Identity::root(), None)
                .unwrap();
            fs.setattr(st.ino, Some(0o2775), Some(0), Some(3333), None, None, &Identity::root())
                .unwrap();
            st.ino
        };

        fn with_uid_gid<T>(mut req: Request<T>, uid: u32, gid: u32) -> Request<T> {
            req.metadata_mut().insert(
                "x-dtfs-uid",
                MetadataValue::try_from(uid.to_string().as_str()).unwrap(),
            );
            req.metadata_mut().insert(
                "x-dtfs-gid",
                MetadataValue::try_from(gid.to_string().as_str()).unwrap(),
            );
            req
        }

        runtime().block_on(async {
            let svc = FuseService::new(f.state.clone());

            // Non-SGID root: mknod, symlink, tmpfile get exact caller uid:gid.
            let mk = svc
                .mknod(with_uid_gid(
                    authed(pb::MknodRequest {
                        parent: 1,
                        name: b"pipe1".to_vec(),
                        mode: libc::S_IFIFO | 0o644,
                        rdev: 0,
                        ..Default::default()
                    }),
                    1001,
                    2001,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(mk.errno, 0, "{}", mk.message);
            let st = mk.stat.unwrap();
            assert_eq!((st.uid, st.gid), (1001, 2001));

            let sl = svc
                .symlink(with_uid_gid(
                    authed(pb::SymlinkRequest {
                        parent: 1,
                        name: b"sym1".to_vec(),
                        target: b"/target".to_vec(),
                        ..Default::default()
                    }),
                    1002,
                    2002,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(sl.errno, 0, "{}", sl.message);
            let st = sl.stat.unwrap();
            assert_eq!((st.uid, st.gid), (1002, 2002));

            let tf = svc
                .tmpfile(with_uid_gid(
                    authed(pb::TmpfileRequest {
                        parent: 1,
                        mode: 0o600,
                        umask: 0,
                        mount: 0,
                    }),
                    1003,
                    2003,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(tf.errno, 0, "{}", tf.message);
            let st = tf.stat.unwrap();
            assert_eq!((st.uid, st.gid), (1003, 2003));

            // Under SGID dir (gid=3333): uid stays caller uid, gid inherits parent's 3333!
            let mk_sgid = svc
                .mknod(with_uid_gid(
                    authed(pb::MknodRequest {
                        parent: sgid_dir,
                        name: b"pipe2".to_vec(),
                        mode: libc::S_IFIFO | 0o644,
                        rdev: 0,
                        ..Default::default()
                    }),
                    1004,
                    2004,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(mk_sgid.errno, 0, "{}", mk_sgid.message);
            let st = mk_sgid.stat.unwrap();
            assert_eq!((st.uid, st.gid), (1004, 3333));

            let sl_sgid = svc
                .symlink(with_uid_gid(
                    authed(pb::SymlinkRequest {
                        parent: sgid_dir,
                        name: b"sym2".to_vec(),
                        target: b"/target".to_vec(),
                        ..Default::default()
                    }),
                    1005,
                    2005,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(sl_sgid.errno, 0, "{}", sl_sgid.message);
            let st = sl_sgid.stat.unwrap();
            assert_eq!((st.uid, st.gid), (1005, 3333));

            let tf_sgid = svc
                .tmpfile(with_uid_gid(
                    authed(pb::TmpfileRequest {
                        parent: sgid_dir,
                        mode: 0o600,
                        umask: 0,
                        mount: 0,
                    }),
                    1006,
                    2006,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(tf_sgid.errno, 0, "{}", tf_sgid.message);
            let st = tf_sgid.stat.unwrap();
            assert_eq!((st.uid, st.gid), (1006, 3333));
        });
    }

    #[test]
    fn rename_exchange_and_whiteout_emit_accurate_coherence_events() {
        use dtfs_core::direct::CoherenceEventKind;

        let f = fixture(true);
        let (ino_a, ino_b) = {
            let mut fs = f.state.fs.lock().unwrap();
            let a = fs
                .create("/a", Kind::File, 0o644, &Identity::root(), None)
                .unwrap()
                .ino;
            let b = fs
                .create("/b", Kind::File, 0o644, &Identity::root(), None)
                .unwrap()
                .ino;
            (a, b)
        };
        runtime().block_on(async {
            let svc = FuseService::new(f.state.clone());

            // RENAME_EXCHANGE (flags = 2): neither inode is replaced/deleted.
            let seq0 = f.state.coherence.current_seq();
            let ex = svc
                .rename(authed(pb::RenameRequest {
                    old_parent: 1,
                    old_name: b"a".to_vec(),
                    new_parent: 1,
                    new_name: b"b".to_vec(),
                    flags: 2,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(ex.errno, 0, "{}", ex.message);
            let evs_ex = f.state.coherence.poll_events(0, seq0).events;
            assert!(evs_ex.iter().any(|e| e.kind == CoherenceEventKind::EntryChanged
                && e.name.as_deref() == Some("a")
                && e.ino == ino_b
                && e.replaced_ino.is_none()));
            assert!(evs_ex.iter().any(|e| e.kind == CoherenceEventKind::EntryChanged
                && e.name.as_deref() == Some("b")
                && e.ino == ino_a
                && e.replaced_ino.is_none()));

            // RENAME_WHITEOUT (flags = 4): source name gets the new whiteout inode.
            let seq1 = f.state.coherence.current_seq();
            let wh = svc
                .rename(authed(pb::RenameRequest {
                    old_parent: 1,
                    old_name: b"b".to_vec(),
                    new_parent: 1,
                    new_name: b"c".to_vec(),
                    flags: 4,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(wh.errno, 0, "{}", wh.message);
            let wh_ino = f
                .state
                .fs
                .read()
                .unwrap()
                .lookup_child(1, "b", &Identity::root())
                .unwrap()
                .ino;
            let evs_wh = f.state.coherence.poll_events(0, seq1).events;
            assert!(evs_wh.iter().any(|e| e.kind == CoherenceEventKind::EntryChanged
                && e.name.as_deref() == Some("b")
                && e.ino == wh_ino
                && e.replaced_ino.is_none()));
            assert!(evs_wh.iter().any(|e| e.kind == CoherenceEventKind::EntryChanged
                && e.name.as_deref() == Some("c")
                && e.ino == ino_a));
        });
    }

    #[test]
    fn typed_set_attr_updates_mode_uid_gid_size_timestamps_and_rejects_invalid_or_ro() {
        use dtfs_core::direct::CoherenceEventKind;

        const USER_TOKEN: &str = "user-token";
        let root = std::env::temp_dir().join(format!("dtfs-fuse-grpc-sa-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(root.join("objects")).unwrap());
        let chunks = Chunks::new(
            root.join("cache"),
            backend,
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap();
        let fs = Fs::new(Arc::new(chunks), limits.clone()).unwrap();
        let mut state = crate::test_support::state(fs, &limits);
        state.accounts.push(crate::Account {
            username: "fuse".into(),
            password: "unused".into(),
            token: Some(TOKEN.into()),
            s3_secret: None,
            id: Identity::root(),
        });
        state.accounts.push(crate::Account {
            username: "alice".into(),
            password: "unused".into(),
            token: Some(USER_TOKEN.into()),
            s3_secret: None,
            id: Identity {
                uid: 1000,
                gid: 1000,
                groups: vec![],
            },
        });
        let f = Fixture {
            root,
            state: Arc::new(state),
            hot_started: Instant::now(),
        };

        fn authed_user<T>(message: T) -> Request<T> {
            let mut request = Request::new(message);
            request.metadata_mut().insert(
                "authorization",
                MetadataValue::try_from(format!("Bearer {USER_TOKEN}").as_str()).unwrap(),
            );
            request
        }

        runtime().block_on(async {
            let svc = FuseService::new(f.state.clone());

            // Create file via zero-JSON create_open and populate 10 bytes.
            let created = svc
                .create_open(authed_mount(
                    pb::CreateOpenRequest {
                        parent: 1,
                        name: b"target.bin".to_vec(),
                        mode: 0o644,
                        flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                        uid: 0,
                        gid: 0,
                        mount: 11,
                    },
                    11,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(created.errno, 0, "{}", created.message);
            let ino = created.stat.as_ref().unwrap().ino;
            let rw_fh = created.fh;
            {
                let mut fs = f.state.fs.lock().unwrap();
                fs.write(ino, 0, b"0123456789", &Identity::root(), Some(rw_fh))
                    .unwrap();
            }
            let ro_fh = svc
                .open(authed(pb::OpenRequest {
                    ino,
                    flags: libc::O_RDONLY as u32,
                    writeback: false,
                    mount: 0,
                }))
                .await
                .unwrap()
                .into_inner()
                .fh;
            let wo_fh = svc
                .open(authed(pb::OpenRequest {
                    ino,
                    flags: libc::O_WRONLY as u32,
                    writeback: false,
                    mount: 0,
                }))
                .await
                .unwrap()
                .into_inner()
                .fh;

            // 1. Mode update (valid = 1) -> InodeAttrChanged.
            let seq = f.state.coherence.current_seq();
            let rep = svc
                .set_attr(authed_mount(
                    pb::SetAttrRequest {
                        ino,
                        fh: rw_fh,
                        valid: 1,
                        mode: 0o640,
                        ..Default::default()
                    },
                    11,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rep.errno, 0, "{}", rep.message);
            let st = rep.stat.unwrap();
            assert_eq!(st.mode & 0o7777, 0o640);
            let evs = f.state.coherence.poll_events(0, seq).events;
            assert!(evs.iter().any(|e| e.origin_mount_id == 11
                && e.kind == CoherenceEventKind::InodeAttrChanged
                && e.ino == ino
                && e.new_gen == st.generation));

            // 2. Ownership update (valid = 2 | 4) -> InodeAttrChanged.
            let seq = f.state.coherence.current_seq();
            let rep = svc
                .set_attr(authed_mount(
                    pb::SetAttrRequest {
                        ino,
                        fh: 0,
                        valid: 2 | 4,
                        uid: 1001,
                        gid: 2002,
                        ..Default::default()
                    },
                    11,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rep.errno, 0, "{}", rep.message);
            let st = rep.stat.unwrap();
            assert_eq!((st.uid, st.gid), (1001, 2002));
            let evs = f.state.coherence.poll_events(0, seq).events;
            assert!(evs.iter().any(|e| e.kind == CoherenceEventKind::InodeAttrChanged
                && e.ino == ino
                && e.new_gen == st.generation));

            // 3. Size extend (10 -> 32) and shrink (32 -> 4) -> InodeDataChanged.
            let seq = f.state.coherence.current_seq();
            let ext = svc
                .set_attr(authed_mount(
                    pb::SetAttrRequest {
                        ino,
                        fh: rw_fh,
                        valid: 8,
                        size: 32,
                        ..Default::default()
                    },
                    11,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(ext.errno, 0, "{}", ext.message);
            let ext_st = ext.stat.unwrap();
            assert_eq!(ext_st.size, 32);
            let evs = f.state.coherence.poll_events(0, seq).events;
            assert!(evs.iter().any(|e| e.kind == CoherenceEventKind::InodeDataChanged
                && e.ino == ino
                && e.new_gen == ext_st.generation));

            let seq = f.state.coherence.current_seq();
            let shr = svc
                .set_attr(authed_mount(
                    pb::SetAttrRequest {
                        ino,
                        fh: rw_fh,
                        valid: 8,
                        size: 4,
                        ..Default::default()
                    },
                    11,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(shr.errno, 0, "{}", shr.message);
            assert_eq!(shr.stat.unwrap().size, 4);
            assert_eq!(
                f.state
                    .fs
                    .read()
                    .unwrap()
                    .read(ino, 0, 4, &Identity::root(), false)
                    .unwrap(),
                b"0123"
            );
            let evs = f.state.coherence.poll_events(0, seq).events;
            assert!(evs
                .iter()
                .any(|e| e.kind == CoherenceEventKind::InodeDataChanged && e.ino == ino));

            // 4. Explicit atime + mtime (valid = 16 | 32).
            let ts = svc
                .set_attr(authed(pb::SetAttrRequest {
                    ino,
                    fh: 0,
                    valid: 16 | 32,
                    atime_ns: 1_111_000_000,
                    mtime_ns: 2_222_000_000,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(ts.errno, 0, "{}", ts.message);
            let st = ts.stat.unwrap();
            assert_eq!(st.atime_ns, 1_111_000_000);
            assert_eq!(st.mtime_ns, 2_222_000_000);

            // 5. Writeback mtime flush through an O_WRONLY handle succeeds.
            let wo_ts = svc
                .set_attr(authed(pb::SetAttrRequest {
                    ino,
                    fh: wo_fh,
                    valid: 32,
                    mtime_ns: 3_333_000_000,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(wo_ts.errno, 0, "{}", wo_ts.message);
            assert_eq!(wo_ts.stat.unwrap().mtime_ns, 3_333_000_000);

            // 6. Read-only handle cannot truncate (EBADF), and size stays 4.
            let ro_trunc = svc
                .set_attr(authed(pb::SetAttrRequest {
                    ino,
                    fh: ro_fh,
                    valid: 8,
                    size: 1,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(ro_trunc.errno, libc::EBADF, "{}", ro_trunc.message);
            assert_eq!(f.state.fs.read().unwrap().stat(ino).unwrap().size, 4);

            // 7. Inode/handle mismatch -> EBADF; invalid mask -> EINVAL; missing inode -> ENOENT.
            let mismatch = svc
                .set_attr(authed(pb::SetAttrRequest {
                    ino: 1,
                    fh: rw_fh,
                    valid: 1,
                    mode: 0o600,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(mismatch.errno, libc::EBADF, "{}", mismatch.message);

            for bad_mask in [64u32, 128u32, 1 | 64] {
                let bad = svc
                    .set_attr(authed(pb::SetAttrRequest {
                        ino,
                        fh: 0,
                        valid: bad_mask,
                        ..Default::default()
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(bad.errno, libc::EINVAL, "mask={bad_mask}: {}", bad.message);
            }

            let missing = svc
                .set_attr(authed(pb::SetAttrRequest {
                    ino: 999_999,
                    fh: 0,
                    valid: 1,
                    mode: 0o600,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(missing.errno, libc::ENOENT, "{}", missing.message);

            // 8. Non-owner non-root cannot chmod or combined size+chown (EPERM, no partial truncate).
            let denied = svc
                .set_attr(authed_user(pb::SetAttrRequest {
                    ino,
                    fh: 0,
                    valid: 1 | 8,
                    mode: 0o777,
                    size: 0,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(denied.errno, libc::EPERM, "{}", denied.message);
            assert_eq!(
                f.state.fs.read().unwrap().stat(ino).unwrap().size,
                4,
                "failed validate_setattr must not truncate before rejecting"
            );
        });
    }

    #[test]
    fn typed_set_attr_enforces_strict_claim_and_writeback_mtime_drain() {
        let root =
            std::env::temp_dir().join(format!("dtfs-fuse-grpc-sa-gate-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(root.join("objects")).unwrap());
        let chunks = Chunks::new(
            root.join("cache"),
            backend,
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap();
        let fs = Fs::new(Arc::new(chunks), limits.clone()).unwrap();
        let mut state = crate::test_support::state(fs, &limits);
        state.raw_write_budget = Some(crate::Budget::new(1 << 20));
        state.accounts.push(crate::Account {
            username: "fuse".into(),
            password: "unused".into(),
            token: Some(TOKEN.into()),
            s3_secret: None,
            id: Identity::root(),
        });
        let f = Fixture {
            root,
            state: Arc::new(state),
            hot_started: Instant::now(),
        };

        let root_id = Identity::root();
        let (claim_dir, file_ino, fh) = {
            let mut fs = f.state.fs.lock().unwrap();
            let dir = fs
                .create("/claimed", Kind::Dir, 0o755, &root_id, None)
                .unwrap()
                .ino;
            let file = fs
                .create("/claimed/f", Kind::File, 0o644, &root_id, None)
                .unwrap()
                .ino;
            let fh = fs.open(file, libc::O_RDWR, &root_id).unwrap();
            let mut claims = f.state.claims.lock().unwrap();
            *claims = crate::claim::Registry::new(crate::claim::Enforcement::Strict);
            claims.set_allow_root(true);
            claims
                .grant(&*fs, 0, 701, dir, crate::claim::EXCLUSIVE, Instant::now())
                .unwrap();
            (dir, file, fh)
        };
        assert_ne!(claim_dir, 0);

        runtime().block_on(async {
            let svc = FuseService::new(f.state.clone());

            // Non-holder mount is rejected with EACCES by strict claim gate.
            for bad_mount in [0u64, 702u64] {
                let denied = svc
                    .set_attr(authed_mount(
                        pb::SetAttrRequest {
                            ino: file_ino,
                            fh: 0,
                            valid: 1,
                            mode: 0o600,
                            ..Default::default()
                        },
                        bad_mount,
                    ))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(denied.errno, libc::EACCES, "mount={bad_mount}");
            }

            // Holder mount 701 succeeds.
            let ok = svc
                .set_attr(authed_mount(
                    pb::SetAttrRequest {
                        ino: file_ino,
                        fh,
                        valid: 1,
                        mode: 0o600,
                        ..Default::default()
                    },
                    701,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(ok.errno, 0, "{}", ok.message);

            // Force dirty-age admission to Busy (reset window first since earlier
            // set_attr already observed the current generation as dirty).
            {
                let fs = f.state.fs.lock().unwrap();
                f.state.admission.observe(0, 0, Instant::now());
                f.state.admission.observe(
                    fs.tree().generation,
                    fs.durable_generation(),
                    Instant::now() - Duration::from_secs(3600),
                );
            }

            // Non-drain setattr (mode, or size+mtime) returns EBUSY.
            let busy_mode = svc
                .set_attr(authed_mount(
                    pb::SetAttrRequest {
                        ino: file_ino,
                        fh,
                        valid: 1,
                        mode: 0o644,
                        ..Default::default()
                    },
                    701,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(busy_mode.errno, libc::EBUSY, "{}", busy_mode.message);

            let busy_size_mtime = svc
                .set_attr(authed_mount(
                    pb::SetAttrRequest {
                        ino: file_ino,
                        fh,
                        valid: 8 | 32,
                        size: 64,
                        mtime_ns: 9_000_000_000,
                        ..Default::default()
                    },
                    701,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(
                busy_size_mtime.errno,
                libc::EBUSY,
                "{}",
                busy_size_mtime.message
            );

            // Writeback mtime-only flush (valid = 32) bypasses dirty-age EBUSY
            // when raw_write_budget is enabled, while still enforcing strict claims!
            let drained = svc
                .set_attr(authed_mount(
                    pb::SetAttrRequest {
                        ino: file_ino,
                        fh,
                        valid: 32,
                        mtime_ns: 9_999_000_000,
                        ..Default::default()
                    },
                    701,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(drained.errno, 0, "{}", drained.message);
            assert_eq!(drained.stat.unwrap().mtime_ns, 9_999_000_000);

            let claim_denied_drain = svc
                .set_attr(authed_mount(
                    pb::SetAttrRequest {
                        ino: file_ino,
                        fh: 0,
                        valid: 32,
                        mtime_ns: 10_000_000_000,
                        ..Default::default()
                    },
                    702,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(
                claim_denied_drain.errno,
                libc::EACCES,
                "{}",
                claim_denied_drain.message
            );
        });
    }

    #[test]
    fn zero_json_create_open_unlink_rename_enforce_child_and_parent_claims() {
        use dtfs_core::direct::CoherenceEventKind;

        let f = fixture(true);
        let root_id = Identity::root();
        let (parent_dir, claimed_sub) = {
            let mut fs = f.state.fs.lock().unwrap();
            let parent = fs
                .create("/parent", Kind::Dir, 0o755, &root_id, None)
                .unwrap()
                .ino;
            let sub = fs
                .create("/parent/claimed_sub", Kind::Dir, 0o755, &root_id, None)
                .unwrap()
                .ino;
            let mut claims = f.state.claims.lock().unwrap();
            *claims = crate::claim::Registry::new(crate::claim::Enforcement::Strict);
            claims.set_allow_root(true);
            claims
                .grant(&*fs, 0, 801, sub, crate::claim::EXCLUSIVE, Instant::now())
                .unwrap();
            (parent, sub)
        };

        runtime().block_on(async {
            let svc = FuseService::new(f.state.clone());

            // Unclaimed caller attempting rmdir or rename on `/parent/claimed_sub`
            // (whose parent `/parent` is NOT claimed!) MUST be blocked via child target ino!
            let rmdir_denied = svc
                .unlink(authed_mount(
                    pb::UnlinkRequest {
                        parent: parent_dir,
                        name: b"claimed_sub".to_vec(),
                        directory: true,
                    },
                    802,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rmdir_denied.errno, libc::EACCES, "{}", rmdir_denied.message);

            let rename_denied = svc
                .rename(authed_mount(
                    pb::RenameRequest {
                        old_parent: parent_dir,
                        old_name: b"claimed_sub".to_vec(),
                        new_parent: parent_dir,
                        new_name: b"moved_sub".to_vec(),
                        flags: 0,
                    },
                    802,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(
                rename_denied.errno,
                libc::EACCES,
                "{}",
                rename_denied.message
            );

            // Holder (mount 801) creates, closes, unlinks file, and rmdirs claimed_sub.
            let seq = f.state.coherence.current_seq();
            let created = svc
                .create_open(authed_mount(
                    pb::CreateOpenRequest {
                        parent: claimed_sub,
                        name: b"zero.txt".to_vec(),
                        mode: 0o644,
                        flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                        uid: 0,
                        gid: 0,
                        mount: 801,
                    },
                    801,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(created.errno, 0, "{}", created.message);
            assert!(created.created);
            let file_ino = created.stat.unwrap().ino;
            assert!(f.state.grpc_handles.lock().unwrap().contains_key(&created.fh));

            let closed = svc
                .close(authed(pb::CloseRequest { fh: created.fh }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(closed.errno, 0, "{}", closed.message);
            assert!(!f.state.grpc_handles.lock().unwrap().contains_key(&created.fh));

            let unlinked = svc
                .unlink(authed_mount(
                    pb::UnlinkRequest {
                        parent: claimed_sub,
                        name: b"zero.txt".to_vec(),
                        directory: false,
                    },
                    801,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(unlinked.errno, 0, "{}", unlinked.message);

            let rmdir_ok = svc
                .unlink(authed_mount(
                    pb::UnlinkRequest {
                        parent: parent_dir,
                        name: b"claimed_sub".to_vec(),
                        directory: true,
                    },
                    801,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rmdir_ok.errno, 0, "{}", rmdir_ok.message);

            let evs = f.state.coherence.poll_events(0, seq).events;
            assert!(evs.iter().any(|e| e.origin_mount_id == 801
                && e.kind == CoherenceEventKind::EntryChanged
                && e.ino == file_ino
                && e.replaced_ino.is_none()
                && e.name.as_deref() == Some("zero.txt")));
            assert!(evs.iter().any(|e| e.origin_mount_id == 801
                && e.kind == CoherenceEventKind::EntryChanged
                && e.ino == file_ino
                && e.replaced_ino == Some(file_ino)
                && e.name.as_deref() == Some("zero.txt")));
            assert!(evs.iter().any(|e| e.origin_mount_id == 801
                && e.kind == CoherenceEventKind::EntryChanged
                && e.ino == claimed_sub
                && e.replaced_ino == Some(claimed_sub)
                && e.name.as_deref() == Some("claimed_sub")));
        });
    }

    #[test]
    fn wave3_direct_ops_created_flag_batch_set_owner_and_xattr_hint() {
        let f = fixture(true);
        let sgid_dir = {
            let mut fs = f.state.fs.lock().unwrap();
            let st = fs
                .create("/sgid_batch", Kind::Dir, 0o2775, &Identity::root(), None)
                .unwrap();
            fs.setattr(
                st.ino,
                Some(0o2775),
                Some(0),
                Some(4444),
                None,
                None,
                &Identity::root(),
            )
            .unwrap();
            st.ino
        };

        fn with_uid_gid<T>(mut req: Request<T>, uid: u32, gid: u32) -> Request<T> {
            req.metadata_mut().insert(
                "x-dtfs-uid",
                MetadataValue::try_from(uid.to_string().as_str()).unwrap(),
            );
            req.metadata_mut().insert(
                "x-dtfs-gid",
                MetadataValue::try_from(gid.to_string().as_str()).unwrap(),
            );
            req
        }

        runtime().block_on(async {
            let svc = FuseService::new(f.state.clone());

            // 1. Unary CreateOpen: created == true on fresh file, created == false on existing,
            //    and pb::Stat.xattr_hint == 1 when no xattrs exist.
            let c1 = svc
                .create_open(authed(pb::CreateOpenRequest {
                    parent: 1,
                    name: b"direct.txt".to_vec(),
                    mode: 0o644,
                    flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                    uid: 1001,
                    gid: 2001,
                    mount: 91,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(c1.errno, 0, "{}", c1.message);
            assert!(c1.created, "fresh unary create_open must report created=true");
            let st1 = c1.stat.unwrap();
            assert_eq!((st1.uid, st1.gid), (1001, 2001));
            assert_eq!(st1.xattr_hint, 1, "fresh file with no xattrs must report xattr_hint=1");
            assert!(f.state.grpc_handles.lock().unwrap().contains_key(&c1.fh));

            let c2 = svc
                .create_open(authed(pb::CreateOpenRequest {
                    parent: 1,
                    name: b"direct.txt".to_vec(),
                    mode: 0o644,
                    flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                    uid: 1001,
                    gid: 2001,
                    mount: 91,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(c2.errno, 0, "{}", c2.message);
            assert!(!c2.created, "re-opening existing file must report created=false");
            assert_eq!(c2.stat.as_ref().unwrap().ino, st1.ino);
            assert_eq!(c2.stat.as_ref().unwrap().xattr_hint, 1);

            // 2. xattr_hint transitions: 1 -> 2 after set_xattr -> 1 after remove_xattr,
            //    visible via stat, lookup, and inline read_rpc get_xattr/list_xattr.
            let sx = svc
                .set_xattr(authed(pb::XattrSetRequest {
                    ino: st1.ino,
                    name: b"user.wave3".to_vec(),
                    value: b"ok".to_vec(),
                    flags: 0,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(sx.errno, 0, "{}", sx.message);

            let stat_after_set = svc
                .stat(authed(pb::StatRequest {
                    ino: st1.ino,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner()
                .stat
                .unwrap();
            assert_eq!(stat_after_set.xattr_hint, 2);

            let lookup_after_set = svc
                .lookup(authed(pb::LookupRequest {
                    parent: 1,
                    name: b"direct.txt".to_vec(),
                }))
                .await
                .unwrap()
                .into_inner()
                .stat
                .unwrap();
            assert_eq!(lookup_after_set.xattr_hint, 2);

            let gx = svc
                .get_xattr(authed(pb::XattrRequest {
                    ino: st1.ino,
                    name: b"user.wave3".to_vec(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(gx.errno, 0);
            assert_eq!(gx.value, b"ok");

            let lx = svc
                .list_xattr(authed(pb::XattrRequest {
                    ino: st1.ino,
                    name: Vec::new(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(lx.errno, 0);
            assert_eq!(lx.names, vec![b"user.wave3".to_vec()]);

            let rx = svc
                .remove_xattr(authed(pb::XattrRequest {
                    ino: st1.ino,
                    name: b"user.wave3".to_vec(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rx.errno, 0, "{}", rx.message);

            let stat_after_rm = svc
                .stat(authed(pb::StatRequest {
                    ino: st1.ino,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner()
                .stat
                .unwrap();
            assert_eq!(stat_after_rm.xattr_hint, 1);

            // 3. MetadataBatch: CreateOpen (created=true then created=false),
            //    Symlink & Mknod with set_owner=true (per-item owner overrides headers)
            //    and set_owner=false (falls back to caller headers), including SGID dir!
            let batch = svc
                .metadata_batch(with_uid_gid(
                    authed(pb::MetadataBatchRequest {
                        ops: vec![
                            pb::MetadataOp {
                                op: Some(pb::metadata_op::Op::CreateOpen(pb::CreateOpenRequest {
                                    parent: 1,
                                    name: b"b_file.txt".to_vec(),
                                    mode: 0o640,
                                    flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                                    uid: 1111,
                                    gid: 2111,
                                    mount: 92,
                                })),
                            },
                            pb::MetadataOp {
                                op: Some(pb::metadata_op::Op::CreateOpen(pb::CreateOpenRequest {
                                    parent: 1,
                                    name: b"b_file.txt".to_vec(),
                                    mode: 0o640,
                                    flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                                    uid: 1111,
                                    gid: 2111,
                                    mount: 92,
                                })),
                            },
                            pb::MetadataOp {
                                op: Some(pb::metadata_op::Op::Symlink(pb::SymlinkRequest {
                                    parent: 1,
                                    name: b"b_sym_explicit".to_vec(),
                                    target: b"/dest".to_vec(),
                                    uid: 1200,
                                    gid: 2200,
                                    set_owner: true,
                                })),
                            },
                            pb::MetadataOp {
                                op: Some(pb::metadata_op::Op::Mknod(pb::MknodRequest {
                                    parent: 1,
                                    name: b"b_fifo_explicit".to_vec(),
                                    mode: libc::S_IFIFO | 0o600,
                                    rdev: 0,
                                    uid: 1300,
                                    gid: 2300,
                                    set_owner: true,
                                })),
                            },
                            pb::MetadataOp {
                                op: Some(pb::metadata_op::Op::Symlink(pb::SymlinkRequest {
                                    parent: 1,
                                    name: b"b_sym_hdr".to_vec(),
                                    target: b"/dest2".to_vec(),
                                    uid: 9999,
                                    gid: 9999,
                                    set_owner: false,
                                })),
                            },
                            pb::MetadataOp {
                                op: Some(pb::metadata_op::Op::Mknod(pb::MknodRequest {
                                    parent: sgid_dir,
                                    name: b"b_fifo_sgid".to_vec(),
                                    mode: libc::S_IFIFO | 0o600,
                                    rdev: 0,
                                    uid: 1400,
                                    gid: 2400,
                                    set_owner: true,
                                })),
                            },
                        ],
                    }),
                    1500,
                    2500,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(batch.errno, 0, "{}", batch.message);
            assert_eq!(batch.results.len(), 6);
            for (idx, item) in batch.results.iter().enumerate() {
                assert_eq!(item.errno, 0, "batch item {idx}: {}", item.message);
            }
            assert!(batch.results[0].created, "batch fresh create_open must report created=true");
            assert!(!batch.results[1].created, "batch existing create_open must report created=false");
            assert_eq!(batch.results[0].stat.as_ref().unwrap().xattr_hint, 1);

            let sym_exp = batch.results[2].stat.as_ref().unwrap();
            assert_eq!((sym_exp.uid, sym_exp.gid), (1200, 2200));
            assert_eq!(sym_exp.xattr_hint, 1);

            let fifo_exp = batch.results[3].stat.as_ref().unwrap();
            assert_eq!((fifo_exp.uid, fifo_exp.gid), (1300, 2300));

            let sym_hdr = batch.results[4].stat.as_ref().unwrap();
            assert_eq!((sym_hdr.uid, sym_hdr.gid), (1500, 2500), "set_owner=false must fall back to headers");

            let fifo_sgid = batch.results[5].stat.as_ref().unwrap();
            assert_eq!((fifo_sgid.uid, fifo_sgid.gid), (1400, 4444), "SGID parent must override gid");

            // Inline read_rpc readlink + access check.
            let rl = svc
                .readlink(authed(pb::ReadlinkRequest { ino: sym_exp.ino }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rl.errno, 0);
            assert_eq!(rl.target, b"/dest");
            let acc = svc
                .access(authed(pb::AccessRequest {
                    ino: st1.ino,
                    mask: 4,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(acc.errno, 0);
        });
    }

    #[test]
    fn wave3_list_cookie_empty_dir_does_not_dirty_tree_and_populates_xattr_hint() {
        let f = fixture(true);
        let (empty_dir, pop_dir, plain_ino, xattr_ino) = {
            let mut fs = f.state.fs.lock().unwrap();
            let root = Identity::root();
            let empty_dir = fs.create("/empty_lc", Kind::Dir, 0o755, &root, None).unwrap().ino;
            let pop_dir = fs.create("/pop_lc", Kind::Dir, 0o755, &root, None).unwrap().ino;
            let plain_ino = fs
                .create("/pop_lc/plain.txt", Kind::File, 0o644, &root, None)
                .unwrap()
                .ino;
            let xattr_ino = fs
                .create("/pop_lc/tagged.txt", Kind::File, 0o644, &root, None)
                .unwrap()
                .ino;
            fs.set_xattr(xattr_ino, "user.k", Some(b"v".to_vec()), 0, &root)
                .unwrap();
            (empty_dir, pop_dir, plain_ino, xattr_ino)
        };

        runtime().block_on(async {
            let svc = FuseService::new(f.state.clone());

            // 1. list_cookie on an empty dir MUST NOT bump tree_generation or materialize dir_cookies.
            let gen_before = f.state.fs.read().unwrap().tree_generation();
            let rep = svc
                .list_cookie(authed(pb::ListCookieRequest {
                    ino: empty_dir,
                    cookie: 0,
                    limit: 64,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rep.errno, 0, "{}", rep.message);
            assert!(rep.eof);
            assert!(rep.entries.is_empty());
            {
                let fs = f.state.fs.read().unwrap();
                assert_eq!(
                    fs.tree_generation(),
                    gen_before,
                    "list_cookie on empty dir must not mutate tree_generation"
                );
                assert!(
                    !fs.cookie_index_ready(empty_dir).unwrap(),
                    "list_cookie on empty dir must not allocate dir_cookies"
                );
            }

            // 2. list_cookie on a populated dir returns accurate xattr_hint (1 vs 2)
            //    and subsequent reads do NOT bump tree_generation.
            let rep_pop = svc
                .list_cookie(authed(pb::ListCookieRequest {
                    ino: pop_dir,
                    cookie: 0,
                    limit: 64,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rep_pop.errno, 0, "{}", rep_pop.message);
            assert!(rep_pop.eof);
            assert_eq!(rep_pop.entries.len(), 2);
            let mut hints = std::collections::BTreeMap::new();
            for entry in &rep_pop.entries {
                let st = entry.stat.as_ref().unwrap();
                hints.insert(st.ino, st.xattr_hint);
            }
            assert_eq!(hints.get(&plain_ino), Some(&1));
            assert_eq!(hints.get(&xattr_ino), Some(&2));

            let gen_after_first = f.state.fs.read().unwrap().tree_generation();
            let rep_pop2 = svc
                .list_cookie(authed(pb::ListCookieRequest {
                    ino: pop_dir,
                    cookie: 0,
                    limit: 64,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rep_pop2.errno, 0);
            assert_eq!(rep_pop2.entries.len(), 2);
            assert_eq!(
                f.state.fs.read().unwrap().tree_generation(),
                gen_after_first,
                "already-indexed list_cookie must stay read-only"
            );
        });
    }

    #[test]
    fn wave4_list_cookie_single_page_zero_fs_lock_and_multipage_pagination() {
        let f = fixture(true);
        let (single_dir, multi_dir) = {
            let mut fs = f.state.fs.lock().unwrap();
            let root = Identity::root();
            let single_dir = fs
                .create("/single_w4", Kind::Dir, 0o755, &root, None)
                .unwrap()
                .ino;
            for i in 0..10 {
                fs.create(
                    &format!("/single_w4/f{i:02}"),
                    Kind::File,
                    0o644,
                    &root,
                    None,
                )
                .unwrap();
            }
            let multi_dir = fs
                .create("/multi_w4", Kind::Dir, 0o755, &root, None)
                .unwrap()
                .ino;
            for i in 0..20 {
                fs.create(
                    &format!("/multi_w4/m{i:02}"),
                    Kind::File,
                    0o644,
                    &root,
                    None,
                )
                .unwrap();
            }
            (single_dir, multi_dir)
        };

        let gen_before = f.state.fs.read().unwrap().tree_generation();
        runtime().block_on(async {
            let svc = FuseService::new(f.state.clone());

            // 1. Hold an active shared `fs.read()` guard! If `list_cookie` attempted
            //    to acquire exclusive `fs.lock()` / `ensure_cookie_index()`, this
            //    call would deadlock immediately.
            let read_guard = f.state.fs.read().unwrap();
            let rep = tokio::time::timeout(
                Duration::from_secs(5),
                svc.list_cookie(authed(pb::ListCookieRequest {
                    ino: single_dir,
                    cookie: 0,
                    limit: 64,
                })),
            )
            .await
            .expect("single-page unindexed list_cookie must never wait for fs.lock()")
            .unwrap()
            .into_inner();
            assert_eq!(rep.errno, 0, "{}", rep.message);
            assert!(rep.eof);
            assert_eq!(rep.entries.len(), 10);
            let names: Vec<&str> = rep.entries.iter().map(|e| e.name.as_str()).collect();
            let expected: Vec<String> = (0..10).map(|i| format!("f{i:02}")).collect();
            let expected_refs: Vec<&str> = expected.iter().map(String::as_str).collect();
            assert_eq!(names, expected_refs);
            let cookies: Vec<u64> = rep.entries.iter().map(|e| e.cookie).collect();
            assert_eq!(cookies, (1..=10).collect::<Vec<u64>>());
            assert!(
                !read_guard.cookie_index_ready(single_dir).unwrap(),
                "single-page list_cookie must not allocate dir_cookies"
            );
            assert_eq!(
                read_guard.tree_generation(),
                gen_before,
                "single-page list_cookie must not bump tree_generation"
            );
            drop(read_guard);

            // 2. Multi-page unindexed dir (`children.len() == 20 >= limit + 1 == 9`)
            //    materializes `dir_cookies` and paginates seamlessly across pages.
            let mut seen = Vec::new();
            let mut cookie = 0u64;
            let mut pages = 0usize;
            loop {
                pages += 1;
                let page = svc
                    .list_cookie(authed(pb::ListCookieRequest {
                        ino: multi_dir,
                        cookie,
                        limit: 8,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(page.errno, 0, "{}", page.message);
                for entry in &page.entries {
                    assert!(entry.cookie > cookie);
                    cookie = entry.cookie;
                    seen.push(entry.name.clone());
                }
                if page.eof {
                    break;
                }
            }
            assert_eq!(pages, 3);
            let expected_multi: Vec<String> = (0..20).map(|i| format!("m{i:02}")).collect();
            assert_eq!(seen, expected_multi);
            assert!(f.state.fs.read().unwrap().cookie_index_ready(multi_dir).unwrap());
        });
    }

    #[test]
    fn per_mount_grpc_handle_cap_and_ebadf_close_cleanup() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let f = fixture(false);
            let svc = FuseService::new(Arc::clone(&f.state));
            // Create one file and saturate mount 555's handle table up to MAX_GRPC_HANDLES_PER_MOUNT.
            let created = svc
                .create_open(authed_mount(
                    pb::CreateOpenRequest {
                        parent: 1,
                        name: b"cap.bin".to_vec(),
                        mode: 0o644,
                        flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                        uid: 0,
                        gid: 0,
                        mount: 555,
                    },
                    555,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(created.errno, 0);
            let ino = created.stat.unwrap().ino;

            // Pre-populate synthetic handles in grpc_handles to reach MAX_GRPC_HANDLES_PER_MOUNT.
            {
                let mut handles = f.state.grpc_handles.lock().unwrap();
                for synthetic_fh in 1_000_000..(1_000_000 + MAX_GRPC_HANDLES_PER_MOUNT as u64 - 1) {
                    handles.insert(synthetic_fh, (555, Identity::root()));
                }
                assert_eq!(handles.mount_len(555), MAX_GRPC_HANDLES_PER_MOUNT);
            }

            // Mount 555 is now at cap -> Open and CreateOpen return EMFILE without leaking Fs handles.
            let live_before = f.state.fs.read().unwrap().handles_live();
            let blocked_open = svc
                .open(authed_mount(
                    pb::OpenRequest {
                        ino,
                        flags: libc::O_RDONLY as u32,
                        writeback: false,
                        mount: 555,
                    },
                    555,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(blocked_open.errno, libc::EMFILE);
            assert_eq!(f.state.fs.read().unwrap().handles_live(), live_before);

            // Disjoint mount 556 is unaffected and opens cleanly.
            let other_open = svc
                .open(authed_mount(
                    pb::OpenRequest {
                        ino,
                        flags: libc::O_RDONLY as u32,
                        writeback: false,
                        mount: 556,
                    },
                    556,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(other_open.errno, 0);

            // Closing a stale/non-existent fh returns EBADF AND purges the stale grpc_handles entry.
            let stale_fh = 1_000_000u64;
            let closed_stale = svc
                .close(authed(pb::CloseRequest { fh: stale_fh }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(closed_stale.errno, libc::EBADF);
            assert!(
                !f.state.grpc_handles.lock().unwrap().contains_key(&stale_fh),
                "Close(EBADF) must remove stale grpc_handles entry"
            );
        });
    }

    struct CountingColdBackend {
        inner: FileBackend,
        page_gets: std::sync::atomic::AtomicU64,
    }

    impl CountingColdBackend {
        fn new(root: PathBuf) -> Self {
            Self {
                inner: FileBackend::new(root).unwrap(),
                page_gets: std::sync::atomic::AtomicU64::new(0),
            }
        }
    }

    impl dtfs_core::storage::Backend for CountingColdBackend {
        fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
            if key.starts_with("metadata/pg/") {
                self.page_gets.fetch_add(1, Ordering::SeqCst);
            }
            self.inner.get(key, max)
        }
        fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
            self.inner.get_range(key, offset, len)
        }
        fn get_prefix(&self, key: &str, len: usize) -> Result<Vec<u8>> {
            self.inner.get_prefix(key, len)
        }
        fn put(&self, key: &str, value: &[u8]) -> Result<()> {
            self.inner.put(key, value)
        }
        fn put_owned(&self, key: &str, value: Vec<u8>) -> Result<()> {
            self.inner.put_owned(key, value)
        }
        fn name(&self) -> &str {
            "counting-cold-file"
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list_prefix(prefix)
        }
        fn list_prefix_meta(&self, prefix: &str) -> Result<Vec<dtfs_core::storage::ListedObject>> {
            self.inner.list_prefix_meta(prefix)
        }
        fn delete_batch(&self, keys: &[String]) -> Result<()> {
            self.inner.delete_batch(keys)
        }
        fn get_versioned(
            &self,
            key: &str,
            max: usize,
        ) -> Result<(Vec<u8>, Option<dtfs_core::storage::ObjectVersion>)> {
            self.inner.get_versioned(key, max)
        }
        fn put_conditional(
            &self,
            key: &str,
            value: Vec<u8>,
            precondition: dtfs_core::storage::PutPrecondition<'_>,
        ) -> Result<dtfs_core::storage::ConditionalPut> {
            self.inner.put_conditional(key, value, precondition)
        }
    }

    fn build_cold_state(
        cache_dir: PathBuf,
        backend: Arc<CountingColdBackend>,
        limits: &Limits,
        enforcement: crate::claim::Enforcement,
        recover: bool,
    ) -> Arc<State> {
        let chunks = Arc::new(
            Chunks::new(
                cache_dir.clone(),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks.clone(), limits.clone()).unwrap();
        if recover {
            assert!(fs.recover().unwrap(), "expected DTFSC003 recovery");
        }
        let mut state = crate::test_support::state(fs, limits);
        let page_store = Arc::new(
            crate::page_store::PageStore::new(Some(cache_dir), backend, 64 << 20).unwrap(),
        );
        state.page_store = Arc::clone(&page_store);
        let coherence = Arc::new(crate::coherence::CoherenceHub::new());
        coherence.set_page_store(page_store);
        state.coherence = coherence;
        state.direct = crate::direct_api::DirectApi::new(
            true,
            false,
            dtfs_core::direct::DirectStorageLayout {
                layout_epoch: 1,
                chunk_bytes: dtfs_core::model::CHUNK,
                max_pack_bytes: dtfs_core::direct::DIRECT_MAX_PACK_BYTES,
                gc_grace_seconds: dtfs_core::direct::DIRECT_MIN_GC_GRACE_SECS,
                metadata_only: false,
                targets: Vec::new(),
                local_backend: None,
            },
        );
        state.direct.set_chunks(chunks);
        state.claims = std::sync::Mutex::new(crate::claim::Registry::new(enforcement));
        state.accounts.push(crate::Account {
            username: "fuse".into(),
            password: "unused".into(),
            token: Some(TOKEN.into()),
            s3_secret: None,
            id: Identity::root(),
        });
        Arc::new(state)
    }

    #[test]
    fn cold_page_fault_end_to_end_grpc_direct_bos_eviction_and_restart() {
        use dtfs_core::{
            direct::{
                DirectCommitBatchRequest, DirectObjectLoc, DirectPackCommit, DirectPackMember,
                DirectReadPlanBatchReply, DirectReadPlanBatchRequest, DirectReadPlanItem,
                DirectWriteCommit,
            },
            model::INODE_PAGE_SHIFT,
            storage::{digest as sha256_hex, Backend},
        };
        use std::io::Read as _;

        let root = std::env::temp_dir().join(format!(
            "dtfs-cold-e2e-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let backend = Arc::new(CountingColdBackend::new(root.join("objects")));

        let mut limits = Limits::default();
        limits.cold_metadata_enabled = true;
        limits.hot_inode_pages_max = 4;
        limits.max_inodes = 200_000;
        limits.list_entries = 100_000;

        let state = build_cold_state(
            root.join("cache-run1"),
            backend.clone(),
            &limits,
            crate::claim::Enforcement::Advisory,
            false,
        );
        let id = Identity::root();

        // 1. Create 24,500+ files across 7 inode pages (pages 0..=6) inside nested subdirs `/nested/d0..d6`.
        let nested_ino;
        let mut dir_inos = Vec::new();
        let mut sample_files: Vec<(u64, u64, String, u64)> = Vec::new(); // (parent_ino, file_ino, name, page_id)
        {
            let mut fs = state.fs.lock().unwrap();
            nested_ino = fs.create("/nested", Kind::Dir, 0o755, &id, None).unwrap().ino;
            for d in 0..7usize {
                let dname = format!("d{d}");
                let dir_ino = fs
                    .create_node_at(nested_ino, &dname, Kind::Dir, 0o755, 0, None, &id, None)
                    .unwrap()
                    .ino;
                dir_inos.push(dir_ino);
                for f in 0..3_500usize {
                    let fname = format!("f-{d}-{f:04}");
                    let st = fs
                        .create_node_at(dir_ino, &fname, Kind::File, 0o644, 0, None, &id, None)
                        .unwrap();
                    if matches!(f, 100 | 200 | 300 | 400 | 3100 | 3200 | 3300 | 3400) {
                        sample_files.push((dir_ino, st.ino, fname, st.ino >> INODE_PAGE_SHIFT));
                    }
                }
            }
        }

        // 2. Upload packed chunks to BOS and commit via DirectApi::commit_batch across distinct pages.
        let mut pack_blob = Vec::new();
        let mut pack_members = Vec::new();
        let mut writes = Vec::new();
        let mut expected_locs: Vec<(u64, String, u32, u32)> = Vec::new(); // (ino, chunk_digest, offset, len)
        let mut seen_pages = std::collections::BTreeSet::new();
        for &(dir_ino, file_ino, ref _fname, pid) in &sample_files {
            if pid == 0 || !seen_pages.insert(pid) {
                continue;
            }
            let payload = format!("cold-pack-payload-dir-{dir_ino}-ino-{file_ino}").into_bytes();
            let chunk_digest = sha256_hex(&payload);
            let offset = pack_blob.len() as u32;
            let len = payload.len() as u32;
            pack_blob.extend_from_slice(&payload);
            pack_members.push(DirectPackMember {
                id: chunk_digest.clone(),
                offset,
                len,
            });
            writes.push(DirectWriteCommit {
                ino: file_ino,
                chunk_index: 0,
                chunk_len: len,
                file_size: len as u64,
                exact_size: true,
                digest: chunk_digest.clone(),
                mtime_mode: Default::default(),
                mtime_ns: 0,
            });
            expected_locs.push((file_ino, chunk_digest, offset, len));
        }
        assert!(
            expected_locs.len() >= 5,
            "expected sample files across >= 5 non-zero pages, got {}",
            expected_locs.len()
        );
        let pack_digest = sha256_hex(&pack_blob);
        let live_pack_key = format!("group-packs/{pack_digest}");
        backend.put(&live_pack_key, &pack_blob).unwrap();

        let commit_req = DirectCommitBatchRequest {
            mount_id: 1,
            claim_epoch: 0,
            lease_id: None,
            packs: vec![DirectPackCommit {
                pack: pack_digest.clone(),
                members: pack_members,
            }],
            standalone_digests: Vec::new(),
            writes,
        };
        state
            .direct
            .commit_batch_parsed(&state, &commit_req, 0, &id)
            .unwrap();

        // 3. Run DTFSC003 checkpoint -> evicts excess clean hot pages down to hot_inode_pages_max = 4.
        crate::flush_state(&state).unwrap();
        let after_ckpt = state.fs.read().unwrap().cold_meta_stats();
        assert!(
            after_ckpt.cold_pages >= 2,
            "expected >= 2 evicted cold pages, got {after_ckpt:?}"
        );
        assert!(
            after_ckpt.hot_pages <= 4,
            "expected hot_pages <= 4 after checkpoint, got {after_ckpt:?}"
        );

        // Identify at least two evicted cold pages and their sample files.
        let cold_samples: Vec<(u64, u64, String, u64)> = {
            let fs = state.fs.read().unwrap();
            sample_files
                .iter()
                .filter(|&&(_, _, _, pid)| fs.cold_page_ref(pid).is_some())
                .cloned()
                .collect()
        };
        assert!(
            cold_samples.len() >= 4,
            "expected multiple sample files on evicted cold pages"
        );
        let cold_packed_file = expected_locs
            .iter()
            .find(|(ino, _, _, _)| {
                state
                    .fs
                    .read()
                    .unwrap()
                    .cold_page_ref(*ino >> INODE_PAGE_SHIFT)
                    .is_some()
            })
            .cloned()
            .expect("at least one packed file must live on an evicted cold page");
        let cold_packed_meta = sample_files
            .iter()
            .find(|&&(_, ino, _, _)| ino == cold_packed_file.0)
            .cloned()
            .unwrap();

        // 4. Verify cold-safe data_gc_once issues ZERO metadata/pg/* GETs,
        //    preserves the cold page's live pack, and sweeps an orphan pack.
        let orphan_key = format!("group-packs/{}", sha256_hex(b"orphan-pack-for-cold-gc"));
        backend.put(&orphan_key, b"orphan-pack-for-cold-gc").unwrap();
        let page_gets_before_gc = backend.page_gets.load(Ordering::SeqCst);
        let gc_cfg = crate::GcConfig {
            dry_run: false,
            sweep_data: true,
            grace_seconds: 0,
            data_batch: 1024,
            ..Default::default()
        };
        crate::data_gc_once(&state, backend.as_ref(), &gc_cfg, false).unwrap();
        assert_eq!(
            backend.page_gets.load(Ordering::SeqCst),
            page_gets_before_gc,
            "cold-safe data_gc_once must NOT GET any metadata/pg/* object"
        );
        assert!(
            backend.exists(&live_pack_key).unwrap(),
            "live pack referenced by cold page must survive data GC"
        );
        assert!(
            !backend.exists(&orphan_key).unwrap(),
            "orphan pack must be reclaimed by data GC"
        );

        // Pick distinct files on cold pages for Stat, Lookup, Readdir, ReadPlanBatch, Rename, Unlink.
        let stat_target = cold_packed_meta.clone();
        let lookup_target = cold_samples
            .iter()
            .find(|x| x.1 != stat_target.1)
            .unwrap()
            .clone();
        let rename_target = cold_samples
            .iter()
            .find(|x| x.1 != stat_target.1 && x.1 != lookup_target.1)
            .unwrap()
            .clone();
        let unlink_target = cold_samples
            .iter()
            .find(|x| x.1 != stat_target.1 && x.1 != lookup_target.1 && x.1 != rename_target.1)
            .unwrap()
            .clone();

        // 5. Concurrently run gRPC Stat, Lookup, Readdir (List + ListCookie), ReadPlanBatch, Rename, Unlink
        //    against EVICTED cold files!
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(8)
            .enable_all()
            .build()
            .unwrap();
        let svc = Arc::new(FuseService::new(Arc::clone(&state)));

        rt.block_on(async {
            let s1 = Arc::clone(&svc);
            let t_stat = tokio::spawn(async move {
                let rep = s1
                    .stat(authed(pb::StatRequest {
                        ino: stat_target.1,
                        follow: false,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(rep.errno, 0);
                assert_eq!(rep.stat.unwrap().ino, stat_target.1);
            });

            let s2 = Arc::clone(&svc);
            let l_parent = lookup_target.0;
            let l_name = lookup_target.2.clone();
            let l_ino = lookup_target.1;
            let t_lookup = tokio::spawn(async move {
                let rep = s2
                    .lookup(authed(pb::LookupRequest {
                        parent: l_parent,
                        name: l_name.into_bytes(),
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(rep.errno, 0);
                assert_eq!(rep.stat.unwrap().ino, l_ino);
            });

            let s3 = Arc::clone(&svc);
            let readdir_dir = stat_target.0;
            let t_readdir = tokio::spawn(async move {
                let rep = s3
                    .list_cookie(authed(pb::ListCookieRequest {
                        ino: readdir_dir,
                        cookie: 0,
                        limit: 64,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(rep.errno, 0);
                assert_eq!(rep.entries.len(), 64);

                let list_rep = s3
                    .list(authed(pb::ListRequest {
                        ino: readdir_dir,
                        offset: 0,
                        max_bytes: 8192,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(list_rep.errno, 0);
                assert!(!list_rep.entries.is_empty());
            });

            let st_plan = Arc::clone(&state);
            let (p_ino, p_digest, p_off, p_len) = cold_packed_file.clone();
            let p_pack = pack_digest.clone();
            let t_read_plan = tokio::task::spawn_blocking(move || {
                let req = DirectReadPlanBatchRequest {
                    reads: vec![DirectReadPlanItem {
                        ino: p_ino,
                        offset: 0,
                        size: p_len as usize,
                    }],
                };
                let raw = st_plan
                    .direct
                    .read_plan_batch_parsed(&st_plan, &req, &Identity::root())
                    .unwrap();
                let reply: DirectReadPlanBatchReply = serde_json::from_slice(&raw).unwrap();
                assert_eq!(reply.plans.len(), 1);
                assert_eq!(reply.plans[0].errno, 0);
                assert_eq!(reply.plans[0].file_size, p_len as u64);
                assert_eq!(reply.plans[0].extents.len(), 1);
                assert_eq!(
                    reply.plans[0].extents[0].base,
                    Some(DirectObjectLoc::Packed {
                        digest: p_digest,
                        pack: p_pack,
                        pack_offset: p_off,
                        pack_len: p_len,
                    })
                );
            });

            let s4 = Arc::clone(&svc);
            let r_parent = rename_target.0;
            let r_old = rename_target.2.clone();
            let t_rename = tokio::spawn(async move {
                let rep = s4
                    .rename(authed(pb::RenameRequest {
                        old_parent: r_parent,
                        old_name: r_old.into_bytes(),
                        new_parent: r_parent,
                        new_name: b"renamed-cold-file".to_vec(),
                        flags: 0,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(rep.errno, 0);
            });

            let s5 = Arc::clone(&svc);
            let u_parent = unlink_target.0;
            let u_name = unlink_target.2.clone();
            let t_unlink = tokio::spawn(async move {
                let rep = s5
                    .unlink(authed(pb::UnlinkRequest {
                        parent: u_parent,
                        name: u_name.into_bytes(),
                        directory: false,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(rep.errno, 0);
            });

            t_stat.await.unwrap();
            t_lookup.await.unwrap();
            t_readdir.await.unwrap();
            t_read_plan.await.unwrap();
            t_rename.await.unwrap();
            t_unlink.await.unwrap();
        });

        let ps_after_ops = state.page_store.stats();
        assert!(
            ps_after_ops.faults_total > 0,
            "expected cold faults during concurrent ops, got {ps_after_ops:?}"
        );
        assert!(
            ps_after_ops.fault_bos_hits_total > 0,
            "expected BOS hits on initial cold faults, got {ps_after_ops:?}"
        );

        // 6. Re-evict via background evictor + 2nd fault hits local NVMe LZ4 cache!
        //    Pick a clean cold page whose digest is already cached in NVMe (`nvme_cache_pages > 0`):
        //    touch `stat_target`'s page if needed, flush dirty mutations, then evict down to 1 hot page
        //    via `evict_cold_pages_to(1)` (or `maybe_evict_cold_pages` after faulting another page).
        crate::flush_state(&state).unwrap();
        // Fault `stat_target.3` once if cold, then fault 4 other pages so `maybe_evict_cold_pages`
        // evicts `stat_target.3` (clean, already written through to NVMe!) while keeping hot <= 4.
        rt.block_on(async {
            let r = svc
                .stat(authed(pb::StatRequest {
                    ino: stat_target.1,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(r.errno, 0);
        });
        // Ensure `stat_target.3` is definitely evicted cleanly (by faulting 4 other pages so it's LRU-oldest).
        let other_inos: Vec<u64> = expected_locs
            .iter()
            .filter(|(ino, _, _, _)| (*ino >> INODE_PAGE_SHIFT) != stat_target.3)
            .take(4)
            .map(|(ino, _, _, _)| *ino)
            .collect();
        for &other_ino in &other_inos {
            state.fs_read_faultable(|fs| fs.stat(other_ino)).unwrap();
        }
        let evicted = crate::maybe_evict_cold_pages(&state);
        assert!(evicted > 0, "background evictor must evict excess hot pages");
        assert!(state.fs.read().unwrap().cold_meta_stats().hot_pages <= 4);
        // Make sure `stat_target.3` and `other_inos[0]`'s page are cold right now.
        state.fs.lock().unwrap().evict_cold_pages_to(1);
        assert!(
            state
                .fs
                .read()
                .unwrap()
                .cold_page_ref(stat_target.3)
                .is_some(),
            "stat_target page must be cold before point-read test"
        );
        // Zero-lock gRPC Stat on cold `stat_target.1`: leaves page cold (0 page promotions)
        // and hits the content-addressed raw-body LRU on the 2nd Stat (0 BOS GET)!
        let installed_before_stat = state.fs.read().unwrap().cold_meta_stats().faults_installed_total;
        rt.block_on(async {
            let r = svc
                .stat(authed(pb::StatRequest {
                    ino: stat_target.1,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(r.errno, 0);
            assert_eq!(r.stat.unwrap().ino, stat_target.1);
        });
        let raw_hits_before = state.page_store.stats().point_read_raw_hits_total;
        let bos_before_stat2 = state.page_store.stats().fault_bos_hits_total;
        rt.block_on(async {
            let r = svc
                .stat(authed(pb::StatRequest {
                    ino: stat_target.1,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(r.errno, 0);
            assert_eq!(r.stat.unwrap().ino, stat_target.1);
        });
        assert_eq!(
            state.fs.read().unwrap().cold_meta_stats().faults_installed_total,
            installed_before_stat,
            "gRPC Stat on cold file must not promote 4096-inode page"
        );
        assert!(state.fs.read().unwrap().cold_page_ref(stat_target.3).is_some());
        assert_eq!(state.page_store.stats().fault_bos_hits_total, bos_before_stat2);
        assert!(
            state.page_store.stats().point_read_raw_hits_total > raw_hits_before,
            "2nd gRPC Stat on same cold page must hit raw-body LRU"
        );

        // Full-page fault of `other_inos[0]` (evicted clean page already cached in NVMe LZ4,
        // NOT in raw-body LRU) -> GUARANTEED NVMe LZ4 cache hit (0 BOS GET)!
        let nvme_target_ino = other_inos[0];
        assert!(state
            .fs
            .read()
            .unwrap()
            .cold_page_ref(nvme_target_ino >> INODE_PAGE_SHIFT)
            .is_some());
        let bos_before_nvme = state.page_store.stats().fault_bos_hits_total;
        let nvme_before = state.page_store.stats().fault_nvme_hits_total;
        let st = state
            .fs_read_faultable(|fs| fs.stat(nvme_target_ino))
            .unwrap();
        assert_eq!(st.ino, nvme_target_ino);
        let ps_after_nvme = state.page_store.stats();
        assert_eq!(
            ps_after_nvme.fault_bos_hits_total, bos_before_nvme,
            "2nd fault of same clean page must hit NVMe cache, not BOS"
        );
        assert!(
            ps_after_nvme.fault_nvme_hits_total > nvme_before,
            "expected fault_nvme_hits_total > {nvme_before}, got {ps_after_nvme:?}"
        );

        // 7. Verify Prometheus `/metrics` exposes all 19+ cold-meta metrics.
        let metrics_body = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let mut client = std::net::TcpStream::connect(addr).unwrap();
            let (mut server_stream, _) = listener.accept().unwrap();
            let mut req = crate::Request {
                method: "GET".into(),
                path: "/metrics".into(),
                headers: std::collections::BTreeMap::new(),
                body: Vec::new(),
                raw_io: None,
            };
            crate::handle(&state, &mut req, &mut server_stream, false).unwrap();
            drop(server_stream);
            let mut resp = String::new();
            client.read_to_string(&mut resp).unwrap();
            resp
        };
        for metric in [
            "dtfs_cold_meta_hot_pages ",
            "dtfs_cold_meta_cold_pages ",
            "dtfs_cold_meta_dirty_pages ",
            "dtfs_cold_meta_l1_dir_blocks ",
            "dtfs_cold_meta_evictions_total ",
            "dtfs_cold_meta_faults_installed_total ",
            "dtfs_cold_meta_faults_total ",
            "dtfs_cold_meta_fault_nvme_hits_total ",
            "dtfs_cold_meta_fault_bos_hits_total ",
            "dtfs_cold_meta_fault_coalesced_total ",
            "dtfs_cold_meta_fault_errors_total ",
            "dtfs_cold_meta_fault_nanoseconds_total ",
            "dtfs_cold_meta_nvme_cache_bytes ",
            "dtfs_cold_meta_nvme_cache_pages ",
            "dtfs_cold_meta_point_reads_total ",
            "dtfs_cold_meta_point_read_raw_hits_total ",
            "dtfs_cold_meta_raw_cache_bytes ",
            "dtfs_cold_meta_raw_cache_pages ",
            "dtfs_cold_meta_durable_dedup_len ",
        ] {
            assert!(
                metrics_body.contains(metric),
                "missing metric `{metric}` in /metrics output"
            );
        }

        // 8. Simulated server restart from the same object store -> cold boot (hot_pages == 1, cold_pages >= 5)
        //    -> query deep cold file via gRPC Lookup/Stat + read_plan_batch -> verify exact metadata & PackedLocation!
        crate::flush_state(&state).unwrap();
        drop(svc);
        drop(state);

        let restarted = build_cold_state(
            root.join("cache-run2"),
            backend.clone(),
            &limits,
            crate::claim::Enforcement::Advisory,
            true,
        );
        let boot_stats = restarted.fs.read().unwrap().cold_meta_stats();
        assert_eq!(
            boot_stats.hot_pages, 1,
            "cold restart must boot with only page 0 hot, got {boot_stats:?}"
        );
        assert!(
            boot_stats.cold_pages >= 5,
            "cold restart must keep >= 5 pages cold, got {boot_stats:?}"
        );

        let svc2 = FuseService::new(Arc::clone(&restarted));
        rt.block_on(async {
            let look = svc2
                .lookup(authed(pb::LookupRequest {
                    parent: stat_target.0,
                    name: stat_target.2.clone().into_bytes(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(look.errno, 0);
            let st = look.stat.unwrap();
            assert_eq!(st.ino, cold_packed_file.0);
            assert_eq!(st.size, cold_packed_file.3 as u64);

            let stat_rep = svc2
                .stat(authed(pb::StatRequest {
                    ino: cold_packed_file.0,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(stat_rep.errno, 0);
            assert_eq!(stat_rep.stat.unwrap().size, cold_packed_file.3 as u64);
        });

        let plan_req = DirectReadPlanBatchRequest {
            reads: vec![DirectReadPlanItem {
                ino: cold_packed_file.0,
                offset: 0,
                size: cold_packed_file.3 as usize,
            }],
        };
        let raw_plan = restarted
            .direct
            .read_plan_batch_parsed(&restarted, &plan_req, &Identity::root())
            .unwrap();
        let plan_reply: DirectReadPlanBatchReply = serde_json::from_slice(&raw_plan).unwrap();
        assert_eq!(plan_reply.plans[0].errno, 0);
        assert_eq!(
            plan_reply.plans[0].extents[0].base,
            Some(DirectObjectLoc::Packed {
                digest: cold_packed_file.1,
                pack: pack_digest,
                pack_offset: cold_packed_file.2,
                pack_len: cold_packed_file.3,
            })
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cold_ancestry_coherence_and_claim_strict_fault_safety() {
        use dtfs_core::{
            direct::{
                CoherenceClientKind, CoherenceEventKind, CoherenceLeaseRequest, CoherenceMode,
                DirectCommitBatchRequest, DirectWriteCommit,
            },
            model::INODE_PAGE_SHIFT,
            storage::digest as sha256_hex,
        };

        let root = std::env::temp_dir().join(format!(
            "dtfs-cold-ancestry-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let backend = Arc::new(CountingColdBackend::new(root.join("objects")));

        let mut limits = Limits::default();
        limits.cold_metadata_enabled = true;
        limits.hot_inode_pages_max = 2;
        limits.max_inodes = 100_000;
        limits.list_entries = 100_000;

        let state = build_cold_state(
            root.join("cache"),
            backend.clone(),
            &limits,
            crate::claim::Enforcement::Strict,
            false,
        );
        let id = Identity::root();

        // Build deep chain `/pvc/a/b/c/file` where each level lands on a DISTINCT 4096-inode page!
        let (pvc_ino, a_ino, b_ino, c_ino, file_ino) = {
            let mut fs = state.fs.lock().unwrap();
            let pvc = fs.create("/pvc", Kind::Dir, 0o755, &id, None).unwrap().ino;
            let pad_dir = fs.create("/pad", Kind::Dir, 0o755, &id, None).unwrap().ino;
            let mut pad_seq = 0usize;
            let mut pad_to_next_page = |fs: &mut Fs, prev_page: u64| {
                while (fs.tree().next_ino >> INODE_PAGE_SHIFT) <= prev_page {
                    let name = format!("p-{pad_seq}");
                    pad_seq += 1;
                    fs.create_node_at(pad_dir, &name, Kind::File, 0o644, 0, None, &id, None)
                        .unwrap();
                }
            };
            pad_to_next_page(&mut fs, pvc >> INODE_PAGE_SHIFT);
            let a = fs
                .create_node_at(pvc, "a", Kind::Dir, 0o755, 0, None, &id, None)
                .unwrap()
                .ino;
            pad_to_next_page(&mut fs, a >> INODE_PAGE_SHIFT);
            let b = fs
                .create_node_at(a, "b", Kind::Dir, 0o755, 0, None, &id, None)
                .unwrap()
                .ino;
            pad_to_next_page(&mut fs, b >> INODE_PAGE_SHIFT);
            let c = fs
                .create_node_at(b, "c", Kind::Dir, 0o755, 0, None, &id, None)
                .unwrap()
                .ino;
            pad_to_next_page(&mut fs, c >> INODE_PAGE_SHIFT);
            let f = fs
                .create_node_at(c, "file", Kind::File, 0o644, 0, None, &id, None)
                .unwrap()
                .ino;
            (pvc, a, b, c, f)
        };
        assert_eq!(pvc_ino >> INODE_PAGE_SHIFT, 0);
        assert_eq!(a_ino >> INODE_PAGE_SHIFT, 1);
        assert_eq!(b_ino >> INODE_PAGE_SHIFT, 2);
        assert_eq!(c_ino >> INODE_PAGE_SHIFT, 3);
        assert_eq!(file_ino >> INODE_PAGE_SHIFT, 4);

        // Checkpoint -> evict pages down to hot_inode_pages_max = 2, then explicitly evict down to page 0.
        crate::flush_state(&state).unwrap();
        state.fs.lock().unwrap().evict_cold_pages_to(1);
        {
            let fs = state.fs.read().unwrap();
            assert!(fs.cold_page_ref(b_ino >> INODE_PAGE_SHIFT).is_some());
            assert!(fs.cold_page_ref(c_ino >> INODE_PAGE_SHIFT).is_some());
            assert!(fs.cold_page_ref(file_ino >> INODE_PAGE_SHIFT).is_some());
        }

        // Register exclusive claim on `/pvc` (mount 100) AND coherence SingleWriter session on `/pvc` (mount 100).
        crate::claim_rpc(
            &state,
            &json!({"ino": pvc_ino, "mount": 100, "exclusive": true}),
            &id,
        )
        .unwrap();
        let lease = state
            .coherence
            .register_or_renew_lease(
                &state.fs,
                &CoherenceLeaseRequest {
                    mount_id: 100,
                    root_ino: pvc_ino,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                0,
            )
            .unwrap();
        assert_eq!(lease.mode, CoherenceMode::SingleWriter);

        // Ensure `/pvc/a`, `/pvc/a/b`, `/pvc/a/b/c`, and `/pvc/a/b/c/file` are ALL cold before mount 200 accesses!
        state.fs.lock().unwrap().evict_cold_pages_to(1);
        assert!(state
            .fs
            .read()
            .unwrap()
            .cold_page_ref(b_ino >> INODE_PAGE_SHIFT)
            .is_some());
        assert!(state
            .fs
            .read()
            .unwrap()
            .cold_page_ref(file_ino >> INODE_PAGE_SHIFT)
            .is_some());

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let svc = Arc::new(FuseService::new(Arc::clone(&state)));

        fn authed_mount<T>(msg: T, mount_id: u64) -> Request<T> {
            let mut r = authed(msg);
            r.metadata_mut().insert(
                "x-dtfs-mount",
                MetadataValue::try_from(mount_id.to_string().as_str()).unwrap(),
            );
            r
        }

        // 1. CoherenceHub recall test: mount 200 calls gRPC Stat on deep cold `file_ino`.
        //    CoherenceHub MUST traverse cold ancestors (file -> c -> b -> a -> pvc) via
        //    zero-lock point-reads (ZERO full-page promotion!) and recall mount 100!
        rt.block_on(async {
            let s_stat = Arc::clone(&svc);
            let stat_task = tokio::spawn(async move {
                s_stat
                    .stat(authed_mount(
                        pb::StatRequest {
                            ino: file_ino,
                            follow: false,
                        },
                        200,
                    ))
                    .await
                    .unwrap()
                    .into_inner()
            });

            // Poll mount 100 for RecallToShared and acknowledge it.
            let mut saw_recall = false;
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                let evs = state.coherence.poll_events(100, 0);
                if let Some(ev) = evs
                    .events
                    .iter()
                    .find(|e| e.kind == CoherenceEventKind::RecallToShared)
                {
                    saw_recall = true;
                    state
                        .coherence
                        .ack_recall(100, 0, ev.lease_epoch, true)
                        .unwrap();
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(
                saw_recall,
                "CoherenceHub must traverse cold ancestor pages and trigger RecallToShared on /pvc holder"
            );
            let stat_reply = stat_task.await.unwrap();
            assert_eq!(stat_reply.errno, 0);
            assert_eq!(stat_reply.stat.unwrap().ino, file_ino);
        });
        let ps_after_stat = state.page_store.stats();
        assert_eq!(
            ps_after_stat.faults_total, 0,
            "CoherenceHub + Stat on cold ancestry must trigger 0 full-page faults, got {ps_after_stat:?}"
        );
        assert!(
            ps_after_stat.point_reads_total >= 4,
            "expected >= 4 cold ancestor point-reads, got {ps_after_stat:?}"
        );
        assert_eq!(
            state
                .fs
                .read()
                .unwrap()
                .cold_meta_stats()
                .faults_installed_total,
            0,
            "CoherenceHub + Stat must not promote cold ancestor pages into RAM"
        );

        // 2. Strict Claim enforcement test against COLD ancestor pages:
        //    Re-evict all non-zero pages so `/pvc/a`, `/pvc/a/b`, `/pvc/a/b/c`, `file` are cold again!
        state.fs.lock().unwrap().evict_cold_pages_to(1);
        assert!(state
            .fs
            .read()
            .unwrap()
            .cold_page_ref(b_ino >> INODE_PAGE_SHIFT)
            .is_some());
        assert!(state
            .fs
            .read()
            .unwrap()
            .cold_page_ref(file_ino >> INODE_PAGE_SHIFT)
            .is_some());

        // 2a. gRPC SetAttr from mount 200 on cold `file_ino` must fault ancestors and reject with EACCES!
        rt.block_on(async {
            let rep = svc
                .set_attr(authed_mount(
                    pb::SetAttrRequest {
                        ino: file_ino,
                        fh: 0,
                        valid: 1,
                        mode: 0o600,
                        ..Default::default()
                    },
                    200,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(
                rep.errno,
                libc::EACCES,
                "strict exclusive claim on /pvc must block mount 200 SetAttr even when /pvc/a/b is cold"
            );
        });

        // 2b. Re-evict cold pages and test DirectApi::commit_batch_parsed from mount 200 -> MUST reject EACCES!
        state.fs.lock().unwrap().evict_cold_pages_to(1);
        assert!(state
            .fs
            .read()
            .unwrap()
            .cold_page_ref(b_ino >> INODE_PAGE_SHIFT)
            .is_some());
        let chunk_digest = sha256_hex(b"unauthorized-cold-write");
        let commit_err = state
            .direct
            .commit_batch_parsed(
                &state,
                &DirectCommitBatchRequest {
                    mount_id: 200,
                    claim_epoch: 0,
                    lease_id: None,
                    packs: Vec::new(),
                    standalone_digests: vec![chunk_digest.clone()],
                    writes: vec![DirectWriteCommit {
                        ino: file_ino,
                        chunk_index: 0,
                        chunk_len: 23,
                        file_size: 23,
                        exact_size: true,
                        digest: chunk_digest,
                        mtime_mode: Default::default(),
                        mtime_ns: 0,
                    }],
                },
                0,
                &id,
            )
            .unwrap_err();
        assert_eq!(
            commit_err.code,
            libc::EACCES,
            "strict exclusive claim on /pvc must block mount 200 commit_batch even when ancestors are cold"
        );

        // 2c. Re-evict cold pages and test gRPC Unlink from mount 200 on `(c_ino, "file")` -> MUST reject EACCES!
        state.fs.lock().unwrap().evict_cold_pages_to(1);
        assert!(state
            .fs
            .read()
            .unwrap()
            .cold_page_ref(b_ino >> INODE_PAGE_SHIFT)
            .is_some());
        rt.block_on(async {
            let rep = svc
                .unlink(authed_mount(
                    pb::UnlinkRequest {
                        parent: c_ino,
                        name: b"file".to_vec(),
                        directory: false,
                    },
                    200,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(
                rep.errno,
                libc::EACCES,
                "strict exclusive claim on /pvc must block mount 200 Unlink even when /pvc/a/b is cold"
            );
        });

        // 3. Re-evict cold pages and verify the claim OWNER (mount 100) CAN mutate cold `file_ino`!
        state.fs.lock().unwrap().evict_cold_pages_to(1);
        rt.block_on(async {
            let rep = svc
                .set_attr(authed_mount(
                    pb::SetAttrRequest {
                        ino: file_ino,
                        fh: 0,
                        valid: 1,
                        mode: 0o600,
                        ..Default::default()
                    },
                    100,
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rep.errno, 0, "claim owner mount 100 must succeed on cold file");
            assert_eq!(rep.stat.unwrap().mode & 0o777, 0o600);
        });

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn zero_lock_cold_point_reads_preserve_cold_pages_and_allow_mutations() {
        use dtfs_core::{
            direct::{
                DirectCommitBatchRequest, DirectObjectLoc, DirectPackCommit, DirectPackMember,
                DirectReadPlanBatchReply, DirectReadPlanBatchRequest, DirectReadPlanItem,
                DirectWriteCommit,
            },
            model::INODE_PAGE_SHIFT,
            storage::{digest as sha256_hex, Backend},
        };
        use std::io::Read as _;

        let root = std::env::temp_dir().join(format!(
            "dtfs-cold-pt-read-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let backend = Arc::new(CountingColdBackend::new(root.join("objects")));

        let mut limits = Limits::default();
        limits.cold_metadata_enabled = true;
        limits.hot_inode_pages_max = 2;
        limits.max_inodes = 100_000;
        limits.list_entries = 100_000;

        let state = build_cold_state(
            root.join("cache"),
            backend.clone(),
            &limits,
            crate::claim::Enforcement::Advisory,
            false,
        );
        // Add a non-root user account to verify EACCES parity on cold inodes.
        let mut state = Arc::try_unwrap(state).unwrap_or_else(|_| panic!("unique state"));
        state.accounts.push(crate::Account {
            username: "unpriv".into(),
            password: "pw".into(),
            token: Some("tok-unpriv".into()),
            id: Identity {
                uid: 1000,
                gid: 1000,
                groups: vec![1000],
            },
            s3_secret: None,
        });
        let state = Arc::new(state);
        let root_id = Identity::root();
        let unpriv_id = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
        };

        fn authed_unpriv<T>(msg: T) -> Request<T> {
            let mut req = Request::new(msg);
            req.metadata_mut()
                .insert("authorization", MetadataValue::from_static("Bearer tok-unpriv"));
            req
        }

        // Create `/hotdir` on page 0 and populate 6+ inode pages (pages 0..=5) inside `/hotdir`
        // so `/hotdir` stays hot on page 0 while child files/symlinks/subdirs span cold pages 2..=5.
        let hotdir_ino;
        let mut cold_targets: Vec<(u64, String, u64)> = Vec::new(); // (ino, name, page_id)
        let private_file: (u64, String);
        let cold_symlink: (u64, String);
        let cold_subdir: (u64, String);
        let hole_ino_on_cold_page;
        {
            let mut fs = state.fs.lock().unwrap();
            hotdir_ino = fs
                .create("/hotdir", Kind::Dir, 0o755, &root_id, None)
                .unwrap()
                .ino;
            assert_eq!(hotdir_ino >> INODE_PAGE_SHIFT, 0);

            let mut pad_seq = 0usize;
            let mut pad_to_page = |fs: &mut Fs, target_page: u64| {
                while (fs.tree().next_ino >> INODE_PAGE_SHIFT) < target_page {
                    let name = format!("pad-{pad_seq:05}");
                    pad_seq += 1;
                    fs.create_node_at(hotdir_ino, &name, Kind::File, 0o644, 0, None, &root_id, None)
                        .unwrap();
                }
            };

            // Place sample files on pages 2, 3, 4, 5.
            for target_page in 2..=5u64 {
                pad_to_page(&mut fs, target_page);
                for slot in 0..3u64 {
                    let fname = format!("cold-p{target_page}-s{slot}");
                    let st = fs
                        .create_node_at(
                            hotdir_ino,
                            &fname,
                            Kind::File,
                            0o644,
                            0,
                            None,
                            &root_id,
                            None,
                        )
                        .unwrap();
                    assert_eq!(st.ino >> INODE_PAGE_SHIFT, target_page);
                    fs.set_xattr(
                        st.ino,
                        "user.tag",
                        Some(format!("val-{target_page}-{slot}").into_bytes()),
                        0,
                        &root_id,
                    )
                    .unwrap();
                    fs.set_xattr(
                        st.ino,
                        "user.meta",
                        Some(b"cold-point-read".to_vec()),
                        0,
                        &root_id,
                    )
                    .unwrap();
                    cold_targets.push((st.ino, fname, target_page));
                }
            }

            // Create a root-only 0o600 file, a symlink, a subdir, and a deleted hole on page 5.
            let priv_st = fs
                .create_node_at(
                    hotdir_ino,
                    "secret-p5",
                    Kind::File,
                    0o600,
                    0,
                    None,
                    &root_id,
                    None,
                )
                .unwrap();
            assert_eq!(priv_st.ino >> INODE_PAGE_SHIFT, 5);
            fs.set_xattr(
                priv_st.ino,
                "user.secret",
                Some(b"classified".to_vec()),
                0,
                &root_id,
            )
            .unwrap();
            private_file = (priv_st.ino, "secret-p5".to_owned());

            let sym_st = fs
                .create_node_at(
                    hotdir_ino,
                    "sym-p5",
                    Kind::Symlink,
                    0o777,
                    0,
                    Some("../cold-target"),
                    &root_id,
                    None,
                )
                .unwrap();
            assert_eq!(sym_st.ino >> INODE_PAGE_SHIFT, 5);
            cold_symlink = (sym_st.ino, "sym-p5".to_owned());

            let sub_st = fs
                .create_node_at(
                    hotdir_ino,
                    "sub-p5",
                    Kind::Dir,
                    0o755,
                    0,
                    None,
                    &root_id,
                    None,
                )
                .unwrap();
            assert_eq!(sub_st.ino >> INODE_PAGE_SHIFT, 5);
            cold_subdir = (sub_st.ino, "sub-p5".to_owned());

            let temp_st = fs
                .create_node_at(
                    hotdir_ino,
                    "deleted-hole-p5",
                    Kind::File,
                    0o644,
                    0,
                    None,
                    &root_id,
                    None,
                )
                .unwrap();
            assert_eq!(temp_st.ino >> INODE_PAGE_SHIFT, 5);
            hole_ino_on_cold_page = temp_st.ino;
            fs.unlink("/hotdir/deleted-hole-p5", false, &root_id).unwrap();
        }

        // Commit packed chunks to the cold sample files + private file before checkpointing.
        let mut pack_blob = Vec::new();
        let mut pack_members = Vec::new();
        let mut writes = Vec::new();
        let mut expected_packed: HashMap<u64, (String, u32, u32)> = HashMap::new();
        for &(ino, ref name, _) in cold_targets
            .iter()
            .chain(std::iter::once(&(private_file.0, private_file.1.clone(), 5)))
        {
            let payload = format!("payload-for-{name}-ino-{ino}").into_bytes();
            let digest = sha256_hex(&payload);
            let offset = pack_blob.len() as u32;
            let len = payload.len() as u32;
            pack_blob.extend_from_slice(&payload);
            pack_members.push(DirectPackMember {
                id: digest.clone(),
                offset,
                len,
            });
            writes.push(DirectWriteCommit {
                ino,
                chunk_index: 0,
                chunk_len: len,
                file_size: len as u64,
                exact_size: true,
                digest: digest.clone(),
                mtime_mode: Default::default(),
                mtime_ns: 0,
            });
            expected_packed.insert(ino, (digest, offset, len));
        }
        let pack_digest = sha256_hex(&pack_blob);
        backend
            .put(&format!("group-packs/{pack_digest}"), &pack_blob)
            .unwrap();
        state
            .direct
            .commit_batch_parsed(
                &state,
                &DirectCommitBatchRequest {
                    mount_id: 1,
                    claim_epoch: 0,
                    lease_id: None,
                    packs: vec![DirectPackCommit {
                        pack: pack_digest.clone(),
                        members: pack_members,
                    }],
                    standalone_digests: Vec::new(),
                    writes,
                },
                0,
                &root_id,
            )
            .unwrap();

        // Snapshot ground-truth hot stats BEFORE eviction so we verify 100% exact equality!
        let hot_stats: HashMap<u64, dtfs_core::model::Stat> = {
            let fs = state.fs.read().unwrap();
            cold_targets
                .iter()
                .map(|(ino, _, _)| (*ino, fs.stat(*ino).unwrap()))
                .chain(std::iter::once((
                    private_file.0,
                    fs.stat(private_file.0).unwrap(),
                )))
                .chain(std::iter::once((
                    cold_symlink.0,
                    fs.stat(cold_symlink.0).unwrap(),
                )))
                .collect()
        };

        // Checkpoint and evict down to page 0 + 1 page (pages 2..=5 guaranteed COLD!).
        crate::flush_state(&state).unwrap();
        state.fs.lock().unwrap().evict_cold_pages_to(1);
        for pid in 2..=5u64 {
            assert!(
                state.fs.read().unwrap().cold_page_ref(pid).is_some(),
                "page {pid} must be evicted cold before zero-lock point-read test"
            );
        }

        // Capture baselines before all read-only cold point-read operations.
        let meta_base = state.fs.read().unwrap().cold_meta_stats();
        let ps_base = state.page_store.stats();
        assert_eq!(meta_base.faults_installed_total, 0);
        assert_eq!(ps_base.faults_total, 0);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let svc = Arc::new(FuseService::new(Arc::clone(&state)));

        // A. DirectApi::read_plan_batch_parsed against cold pages 2..=5 (cold miss + warm repeat),
        //    plus ENOENT (deleted hole on cold page + missing page), EISDIR, EACCES, and EFBIG.
        let mut batch_reads: Vec<DirectReadPlanItem> = cold_targets
            .iter()
            .map(|(ino, _, _)| DirectReadPlanItem {
                ino: *ino,
                offset: 0,
                size: expected_packed[ino].2 as usize,
            })
            .collect();
        batch_reads.push(DirectReadPlanItem {
            ino: hole_ino_on_cold_page,
            offset: 0,
            size: 64,
        });
        batch_reads.push(DirectReadPlanItem {
            ino: 999_999_999,
            offset: 0,
            size: 64,
        });
        batch_reads.push(DirectReadPlanItem {
            ino: cold_subdir.0,
            offset: 0,
            size: 64,
        });
        batch_reads.push(DirectReadPlanItem {
            ino: cold_targets[0].0,
            offset: 0,
            size: (128 << 20),
        });
        let batch_req = DirectReadPlanBatchRequest { reads: batch_reads };

        for round in 0..2 {
            let raw = state
                .direct
                .read_plan_batch_parsed(&state, &batch_req, &root_id)
                .unwrap();
            let reply: DirectReadPlanBatchReply = serde_json::from_slice(&raw).unwrap();
            assert_eq!(reply.plans.len(), cold_targets.len() + 4);
            for (idx, (ino, _, _)) in cold_targets.iter().enumerate() {
                let p = &reply.plans[idx];
                let (ref exp_dig, exp_off, exp_len) = expected_packed[ino];
                assert_eq!(p.errno, 0, "round {round} ino {ino}");
                assert_eq!(p.file_size, exp_len as u64);
                assert_eq!(p.extents.len(), 1);
                assert_eq!(
                    p.extents[0].base,
                    Some(DirectObjectLoc::Packed {
                        digest: exp_dig.clone(),
                        pack: pack_digest.clone(),
                        pack_offset: exp_off,
                        pack_len: exp_len,
                    })
                );
            }
            assert_eq!(reply.plans[cold_targets.len()].errno, libc::ENOENT);
            assert_eq!(reply.plans[cold_targets.len() + 1].errno, libc::ENOENT);
            assert_eq!(reply.plans[cold_targets.len() + 2].errno, libc::EISDIR);
            assert_eq!(reply.plans[cold_targets.len() + 3].errno, libc::EFBIG);
        }

        // Non-root read_plan_batch on 0o600 root-owned cold file -> EACCES!
        let unpriv_raw = state
            .direct
            .read_plan_batch_parsed(
                &state,
                &DirectReadPlanBatchRequest {
                    reads: vec![DirectReadPlanItem {
                        ino: private_file.0,
                        offset: 0,
                        size: 32,
                    }],
                },
                &unpriv_id,
            )
            .unwrap();
        let unpriv_reply: DirectReadPlanBatchReply = serde_json::from_slice(&unpriv_raw).unwrap();
        assert_eq!(unpriv_reply.plans[0].errno, libc::EACCES);

        // B. gRPC Stat, Lookup, GetXattr, ListXattr, Readlink, Access, GetAcl on cold inodes.
        rt.block_on(async {
            // Stat every cold sample file + deleted hole -> exact parity with hot_stats.
            for (ino, _, _) in &cold_targets {
                let rep = svc
                    .stat(authed(pb::StatRequest {
                        ino: *ino,
                        follow: false,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(rep.errno, 0);
                let got = rep.stat.unwrap();
                let exp = &hot_stats[ino];
                assert_eq!(got.ino, exp.ino);
                assert_eq!(got.size, exp.size);
                assert_eq!(got.mtime_ns, exp.mtime_ns);
                assert_eq!(got.mode, exp.mode);
                assert_eq!(got.xattr_hint, 2);
            }
            let hole_stat = svc
                .stat(authed(pb::StatRequest {
                    ino: hole_ino_on_cold_page,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(hole_stat.errno, libc::ENOENT);

            // Lookup cold child files inside hot `/hotdir` + missing name.
            for (ino, name, _) in &cold_targets {
                let rep = svc
                    .lookup(authed(pb::LookupRequest {
                        parent: hotdir_ino,
                        name: name.as_bytes().to_vec(),
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(rep.errno, 0);
                let got = rep.stat.unwrap();
                let exp = &hot_stats[ino];
                assert_eq!(got.ino, exp.ino);
                assert_eq!(got.size, exp.size);
                assert_eq!(got.mtime_ns, exp.mtime_ns);
            }
            let missing_lookup = svc
                .lookup(authed(pb::LookupRequest {
                    parent: hotdir_ino,
                    name: b"no-such-cold-file".to_vec(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(missing_lookup.errno, libc::ENOENT);

            // GetXattr & ListXattr on cold file (present, ENODATA, EACCES).
            let (x_ino, _, x_pid) = &cold_targets[0];
            let gx = svc
                .get_xattr(authed(pb::XattrRequest {
                    ino: *x_ino,
                    name: b"user.tag".to_vec(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(gx.errno, 0);
            assert_eq!(gx.value, format!("val-{x_pid}-0").into_bytes());

            let gx_miss = svc
                .get_xattr(authed(pb::XattrRequest {
                    ino: *x_ino,
                    name: b"user.nonexistent".to_vec(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(gx_miss.errno, libc::ENODATA);

            let gx_denied = svc
                .get_xattr(authed_unpriv(pb::XattrRequest {
                    ino: private_file.0,
                    name: b"user.secret".to_vec(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(gx_denied.errno, libc::EACCES);

            let lx = svc
                .list_xattr(authed(pb::XattrRequest {
                    ino: *x_ino,
                    name: Vec::new(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(lx.errno, 0);
            assert_eq!(
                lx.names,
                vec![b"user.meta".to_vec(), b"user.tag".to_vec()]
            );

            // Readlink on cold symlink + EINVAL on regular cold file.
            let rl = svc
                .readlink(authed(pb::ReadlinkRequest { ino: cold_symlink.0 }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rl.errno, 0);
            assert_eq!(rl.target, b"../cold-target");

            let rl_file = svc
                .readlink(authed(pb::ReadlinkRequest {
                    ino: cold_targets[0].0,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rl_file.errno, libc::EINVAL);

            // Access & GetAcl on cold 0o600 file.
            let acc_ok = svc
                .access(authed(pb::AccessRequest {
                    ino: private_file.0,
                    mask: 4,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(acc_ok.errno, 0);

            let acc_denied = svc
                .access(authed_unpriv(pb::AccessRequest {
                    ino: private_file.0,
                    mask: 4,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(acc_denied.errno, libc::EACCES);

            let acl_ok = svc
                .get_acl(authed(pb::AclRequest {
                    ino: private_file.0,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(acl_ok.errno, 0);
            assert!(!acl_ok.policy_json.is_empty());
        });

        // C. CRITICAL INVARIANT ASSERTIONS:
        //    ZERO page promotions, ZERO eviction thrashing, all cold pages STAYED cold,
        //    while point-read + raw-LRU metrics increased!
        let meta_after_reads = state.fs.read().unwrap().cold_meta_stats();
        let ps_after_reads = state.page_store.stats();
        assert_eq!(
            meta_after_reads.faults_installed_total, 0,
            "zero-lock point reads must install 0 cold pages, got {meta_after_reads:?}"
        );
        assert_eq!(
            meta_after_reads.evictions_total, meta_base.evictions_total,
            "zero-lock point reads must trigger 0 page evictions, got {meta_after_reads:?}"
        );
        assert_eq!(meta_after_reads.hot_pages, meta_base.hot_pages);
        assert_eq!(meta_after_reads.cold_pages, meta_base.cold_pages);
        assert_eq!(
            ps_after_reads.faults_total, 0,
            "zero-lock point reads must trigger 0 full-page faults, got {ps_after_reads:?}"
        );
        assert!(
            ps_after_reads.point_reads_total > 0,
            "expected point_reads_total > 0, got {ps_after_reads:?}"
        );
        assert!(
            ps_after_reads.point_read_raw_hits_total > 0,
            "expected point_read_raw_hits_total > 0, got {ps_after_reads:?}"
        );
        assert!(ps_after_reads.raw_cache_pages >= 4);
        assert!(ps_after_reads.raw_cache_bytes > 0);
        for pid in 2..=5u64 {
            assert!(
                state.fs.read().unwrap().cold_page_ref(pid).is_some(),
                "page {pid} must remain cold after all read-only point reads"
            );
        }

        // Verify /metrics exposes all 4 new point-read & raw-cache metrics with positive values.
        let metrics_body = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let mut client = std::net::TcpStream::connect(addr).unwrap();
            let (mut server_stream, _) = listener.accept().unwrap();
            let mut req = crate::Request {
                method: "GET".into(),
                path: "/metrics".into(),
                headers: std::collections::BTreeMap::new(),
                body: Vec::new(),
                raw_io: None,
            };
            crate::handle(&state, &mut req, &mut server_stream, false).unwrap();
            drop(server_stream);
            let mut resp = String::new();
            client.read_to_string(&mut resp).unwrap();
            resp
        };
        assert!(metrics_body.contains(&format!(
            "dtfs_cold_meta_point_reads_total {}",
            ps_after_reads.point_reads_total
        )));
        assert!(metrics_body.contains(&format!(
            "dtfs_cold_meta_point_read_raw_hits_total {}",
            ps_after_reads.point_read_raw_hits_total
        )));
        assert!(metrics_body.contains(&format!(
            "dtfs_cold_meta_raw_cache_bytes {}",
            ps_after_reads.raw_cache_bytes
        )));
        assert!(metrics_body.contains(&format!(
            "dtfs_cold_meta_raw_cache_pages {}",
            ps_after_reads.raw_cache_pages
        )));

        // D. Mutations (`set_attr`, `rename`, `unlink`, `commit_batch`) on those exact same
        //    cold inodes still promote cleanly and update state accurately!
        let setattr_target = cold_targets[0].clone();
        let rename_target = cold_targets[1].clone();
        let unlink_target = cold_targets[2].clone();
        let commit_target = cold_targets[3].clone();

        rt.block_on(async {
            // 1. SetAttr (chmod 0o600) on cold file.
            let sa = svc
                .set_attr(authed(pb::SetAttrRequest {
                    ino: setattr_target.0,
                    fh: 0,
                    valid: 1,
                    mode: 0o600,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(sa.errno, 0);
            assert_eq!(sa.stat.unwrap().mode & 0o777, 0o600);

            // 2. Rename cold file.
            let rn = svc
                .rename(authed(pb::RenameRequest {
                    old_parent: hotdir_ino,
                    old_name: rename_target.1.as_bytes().to_vec(),
                    new_parent: hotdir_ino,
                    new_name: b"renamed-after-point-read".to_vec(),
                    flags: 0,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rn.errno, 0);

            // 3. Unlink cold file.
            let ul = svc
                .unlink(authed(pb::UnlinkRequest {
                    parent: hotdir_ino,
                    name: unlink_target.1.as_bytes().to_vec(),
                    directory: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(ul.errno, 0);
        });

        // 4. Direct commit_batch on cold file on page 3.
        let updated_payload = b"updated-cold-file-after-point-read".to_vec();
        let updated_digest = sha256_hex(&updated_payload);
        let updated_len = updated_payload.len() as u32;
        backend
            .put(&format!("chunks/{updated_digest}"), &updated_payload)
            .unwrap();
        state
            .direct
            .commit_batch_parsed(
                &state,
                &DirectCommitBatchRequest {
                    mount_id: 1,
                    claim_epoch: 0,
                    lease_id: None,
                    packs: Vec::new(),
                    standalone_digests: vec![updated_digest.clone()],
                    writes: vec![DirectWriteCommit {
                        ino: commit_target.0,
                        chunk_index: 0,
                        chunk_len: updated_len,
                        file_size: updated_len as u64,
                        exact_size: true,
                        digest: updated_digest.clone(),
                        mtime_mode: Default::default(),
                        mtime_ns: 0,
                    }],
                },
                0,
                &root_id,
            )
            .unwrap();

        assert!(
            state.fs.read().unwrap().cold_meta_stats().faults_installed_total > 0,
            "mutations on cold inodes must promote their pages cleanly"
        );

        // Flush new checkpoint + evict back to page 0, then point-read mutated files again:
        // must observe updated mode/rename/unlink/chunk with ZERO new page promotions!
        crate::flush_state(&state).unwrap();
        state.fs.lock().unwrap().evict_cold_pages_to(1);
        let faults_before_verify = state
            .fs
            .read()
            .unwrap()
            .cold_meta_stats()
            .faults_installed_total;
        let evictions_before_verify = state.fs.read().unwrap().cold_meta_stats().evictions_total;

        rt.block_on(async {
            let sa_check = svc
                .stat(authed(pb::StatRequest {
                    ino: setattr_target.0,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(sa_check.errno, 0);
            assert_eq!(sa_check.stat.unwrap().mode & 0o777, 0o600);

            let rn_new = svc
                .lookup(authed(pb::LookupRequest {
                    parent: hotdir_ino,
                    name: b"renamed-after-point-read".to_vec(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rn_new.errno, 0);
            assert_eq!(rn_new.stat.unwrap().ino, rename_target.0);

            let rn_old = svc
                .lookup(authed(pb::LookupRequest {
                    parent: hotdir_ino,
                    name: rename_target.1.as_bytes().to_vec(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rn_old.errno, libc::ENOENT);

            let ul_check = svc
                .stat(authed(pb::StatRequest {
                    ino: unlink_target.0,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(ul_check.errno, libc::ENOENT);
        });

        let plan_raw = state
            .direct
            .read_plan_batch_parsed(
                &state,
                &DirectReadPlanBatchRequest {
                    reads: vec![DirectReadPlanItem {
                        ino: commit_target.0,
                        offset: 0,
                        size: updated_len as usize,
                    }],
                },
                &root_id,
            )
            .unwrap();
        let plan_rep: DirectReadPlanBatchReply = serde_json::from_slice(&plan_raw).unwrap();
        assert_eq!(plan_rep.plans[0].errno, 0);
        assert_eq!(plan_rep.plans[0].file_size, updated_len as u64);
        assert_eq!(
            plan_rep.plans[0].extents[0].base,
            Some(DirectObjectLoc::Chunk {
                digest: updated_digest,
            })
        );

        assert_eq!(
            state
                .fs
                .read()
                .unwrap()
                .cold_meta_stats()
                .faults_installed_total,
            faults_before_verify,
            "post-mutation cold point reads must not promote pages"
        );
        assert_eq!(
            state.fs.read().unwrap().cold_meta_stats().evictions_total,
            evictions_before_verify,
            "post-mutation cold point reads must not trigger evictions"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn coherence_zero_lock_cold_ancestry_single_batch_and_recall() {
        use dtfs_core::{
            direct::{CoherenceClientKind, CoherenceLeaseRequest, CoherenceMode},
            model::INODE_PAGE_SHIFT,
        };

        let root = std::env::temp_dir().join(format!(
            "dtfs-coh-cold-ancestry-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let backend = Arc::new(CountingColdBackend::new(root.join("objects")));

        let mut limits = Limits::default();
        limits.cold_metadata_enabled = true;
        limits.hot_inode_pages_max = 2;
        limits.max_inodes = 100_000;
        limits.list_entries = 100_000;

        let state = build_cold_state(
            root.join("cache"),
            backend,
            &limits,
            crate::claim::Enforcement::Advisory,
            false,
        );
        let root_id = Identity::root();

        fn authed_mount<T>(msg: T, mount_id: u64) -> Request<T> {
            let mut req = Request::new(msg);
            req.metadata_mut()
                .insert("authorization", MetadataValue::from_static("Bearer fuse-token"));
            req.metadata_mut().insert(
                "x-dtfs-mount",
                MetadataValue::try_from(mount_id.to_string()).unwrap(),
            );
            req
        }

        // Create `/dir_a` and `/dir_b` on page 0 (hot), plus cold files across pages 2..=5
        // and a nested cold directory `/dir_a/cold_sub` on cold page 3 with a child file on page 5!
        let dir_a;
        let dir_b;
        let cold_sub_in_a;
        let cold_nested_file_in_a;
        let mut cold_files_a: Vec<u64> = Vec::new();
        let mut cold_files_b: Vec<u64> = Vec::new();
        {
            let mut fs = state.fs.lock().unwrap();
            dir_a = fs
                .create("/dir_a", Kind::Dir, 0o755, &root_id, None)
                .unwrap()
                .ino;
            dir_b = fs
                .create("/dir_b", Kind::Dir, 0o755, &root_id, None)
                .unwrap()
                .ino;
            assert_eq!(dir_a >> INODE_PAGE_SHIFT, 0);
            assert_eq!(dir_b >> INODE_PAGE_SHIFT, 0);

            let pad_dir = fs
                .create("/pad", Kind::Dir, 0o755, &root_id, None)
                .unwrap()
                .ino;
            let mut pad_seq = 0usize;
            let mut pad_to_page = |fs: &mut Fs, target_page: u64| {
                while (fs.tree().next_ino >> INODE_PAGE_SHIFT) < target_page {
                    let name = format!("p-{pad_seq:05}");
                    pad_seq += 1;
                    fs.create_node_at(pad_dir, &name, Kind::File, 0o644, 0, None, &root_id, None)
                        .unwrap();
                }
            };

            pad_to_page(&mut fs, 2);
            for i in 0..4 {
                let st_a = fs
                    .create_node_at(
                        dir_a,
                        &format!("a2-{i}"),
                        Kind::File,
                        0o644,
                        0,
                        None,
                        &root_id,
                        None,
                    )
                    .unwrap();
                let st_b = fs
                    .create_node_at(
                        dir_b,
                        &format!("b2-{i}"),
                        Kind::File,
                        0o644,
                        0,
                        None,
                        &root_id,
                        None,
                    )
                    .unwrap();
                assert_eq!(st_a.ino >> INODE_PAGE_SHIFT, 2);
                assert_eq!(st_b.ino >> INODE_PAGE_SHIFT, 2);
                cold_files_a.push(st_a.ino);
                cold_files_b.push(st_b.ino);
            }

            pad_to_page(&mut fs, 3);
            cold_sub_in_a = fs
                .create_node_at(
                    dir_a,
                    "cold_sub",
                    Kind::Dir,
                    0o755,
                    0,
                    None,
                    &root_id,
                    None,
                )
                .unwrap()
                .ino;
            assert_eq!(cold_sub_in_a >> INODE_PAGE_SHIFT, 3);
            for i in 0..4 {
                let st_b = fs
                    .create_node_at(
                        dir_b,
                        &format!("b3-{i}"),
                        Kind::File,
                        0o644,
                        0,
                        None,
                        &root_id,
                        None,
                    )
                    .unwrap();
                assert_eq!(st_b.ino >> INODE_PAGE_SHIFT, 3);
                cold_files_b.push(st_b.ino);
            }

            pad_to_page(&mut fs, 4);
            for i in 0..4 {
                let st_a = fs
                    .create_node_at(
                        dir_a,
                        &format!("a4-{i}"),
                        Kind::File,
                        0o644,
                        0,
                        None,
                        &root_id,
                        None,
                    )
                    .unwrap();
                let st_b = fs
                    .create_node_at(
                        dir_b,
                        &format!("b4-{i}"),
                        Kind::File,
                        0o644,
                        0,
                        None,
                        &root_id,
                        None,
                    )
                    .unwrap();
                cold_files_a.push(st_a.ino);
                cold_files_b.push(st_b.ino);
            }

            pad_to_page(&mut fs, 5);
            cold_nested_file_in_a = fs
                .create_node_at(
                    cold_sub_in_a,
                    "nested-leaf",
                    Kind::File,
                    0o644,
                    0,
                    None,
                    &root_id,
                    None,
                )
                .unwrap()
                .ino;
            assert_eq!(cold_nested_file_in_a >> INODE_PAGE_SHIFT, 5);
            for i in 0..4 {
                let st_b = fs
                    .create_node_at(
                        dir_b,
                        &format!("b5-{i}"),
                        Kind::File,
                        0o644,
                        0,
                        None,
                        &root_id,
                        None,
                    )
                    .unwrap();
                cold_files_b.push(st_b.ino);
            }
        }

        // Checkpoint and evict down to page 0 so pages 2..=5 are COLD.
        crate::flush_state(&state).unwrap();
        state.fs.lock().unwrap().evict_cold_pages_to(1);
        for pid in 2..=5u64 {
            assert!(
                state.fs.read().unwrap().cold_page_ref(pid).is_some(),
                "page {pid} must be evicted cold"
            );
        }

        // Register two disjoint SingleWriter mounts: mount 101 on `/dir_a`, mount 102 on `/dir_b`.
        let lease_a = state
            .coherence
            .register_or_renew_lease(
                &state.fs,
                &CoherenceLeaseRequest {
                    mount_id: 101,
                    root_ino: dir_a,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                0,
            )
            .unwrap();
        assert_eq!(lease_a.mode, CoherenceMode::SingleWriter);
        let lease_b = state
            .coherence
            .register_or_renew_lease(
                &state.fs,
                &CoherenceLeaseRequest {
                    mount_id: 102,
                    root_ino: dir_b,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                0,
            )
            .unwrap();
        assert_eq!(lease_b.mode, CoherenceMode::SingleWriter);

        let meta_base = state.fs.read().unwrap().cold_meta_stats();
        let ps_base = state.page_store.stats();
        assert_eq!(meta_base.faults_installed_total, 0);
        assert_eq!(ps_base.faults_total, 0);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let svc = Arc::new(FuseService::new(Arc::clone(&state)));

        // 1. Disjoint single + batch + gRPC reads on cold files in `/dir_b` by mount 102:
        //    must return 0 recalls (mount 101 stays SingleWriter) and 0 full-page faults!
        for &ino_b in &cold_files_b {
            let waits = state
                .coherence
                .collect_recalls_for_access(&state.fs, 102, ino_b)
                .unwrap();
            assert!(waits.is_empty(), "disjoint cold file {ino_b} must not recall mount 101");
        }
        let batch_disjoint = state
            .coherence
            .collect_recalls_for_access_batch(&state.fs, 102, &cold_files_b)
            .unwrap();
        assert!(batch_disjoint.is_empty());

        rt.block_on(async {
            for &ino_b in &cold_files_b {
                state
                    .coherence
                    .ensure_coherent_access_async(&state.fs, 102, ino_b)
                    .await
                    .unwrap();
                // Full gRPC stat + open(O_RDONLY) + close with coherence gate active!
                let st = svc
                    .stat(authed_mount(
                        pb::StatRequest {
                            ino: ino_b,
                            follow: false,
                        },
                        102,
                    ))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(st.errno, 0);
                let op = svc
                    .open(authed_mount(
                        pb::OpenRequest {
                            ino: ino_b,
                            flags: libc::O_RDONLY as u32,
                            writeback: false,
                            mount: 102,
                        },
                        102,
                    ))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(op.errno, 0);
                assert!(op.fh > 0);
                let cl = svc
                    .close(authed_mount(pb::CloseRequest { fh: op.fh }, 102))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(cl.errno, 0);
            }
        });
        assert_eq!(state.coherence.active_single_writers(), 2);

        // 2. Multi-hop cold ancestry (`nested-leaf` on page 5 -> `cold_sub` on page 3 -> `/dir_a` on page 0):
        //    access by mount 102 MUST detect intersection and recall mount 101 with 0 page faults!
        let waits_nested = state
            .coherence
            .collect_recalls_for_access(&state.fs, 102, cold_nested_file_in_a)
            .unwrap();
        assert_eq!(waits_nested.len(), 1);
        assert_eq!(waits_nested[0].mount_id(), 101);
        state
            .coherence
            .ack_recall(101, 0, waits_nested[0].target_epoch(), true)
            .unwrap();
        assert_eq!(state.coherence.active_single_writers(), 1);

        // 3. Re-register a fresh SingleWriter on `/dir_a` (mount 103) and verify intersecting
        //    batch access (`collect_recalls_for_access_batch`) recalls mount 103 with 0 faults!
        let _ = state
            .coherence
            .register_or_renew_lease(
                &state.fs,
                &CoherenceLeaseRequest {
                    mount_id: 101,
                    root_ino: dir_a,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: false,
                    lease_ttl_secs: 60,
                    release: true,
                },
                0,
            )
            .unwrap();
        let lease_c = state
            .coherence
            .register_or_renew_lease(
                &state.fs,
                &CoherenceLeaseRequest {
                    mount_id: 103,
                    root_ino: dir_a,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                0,
            )
            .unwrap();
        assert_eq!(lease_c.mode, CoherenceMode::SingleWriter);

        let mut mixed_batch = cold_files_b.clone();
        mixed_batch.push(cold_files_a[0]);
        let waits_batch = state
            .coherence
            .collect_recalls_for_access_batch(&state.fs, 102, &mixed_batch)
            .unwrap();
        assert_eq!(waits_batch.len(), 1);
        assert_eq!(waits_batch[0].mount_id(), 103);
        state
            .coherence
            .ack_recall(103, 0, waits_batch[0].target_epoch(), true)
            .unwrap();

        // 4. Register a SingleWriter rooted on COLD `/dir_a/cold_sub` (mount 104) after releasing 103,
        //    and verify tree-wide access on `/dir_a` recalls 104 AND `resolve_nearest_existing_ino_faultable`
        //    resolves through cold dir `/dir_a/cold_sub` with 0 page faults!
        let _ = state
            .coherence
            .register_or_renew_lease(
                &state.fs,
                &CoherenceLeaseRequest {
                    mount_id: 103,
                    root_ino: dir_a,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: false,
                    lease_ttl_secs: 60,
                    release: true,
                },
                0,
            )
            .unwrap();
        let lease_cold_root = state
            .coherence
            .register_or_renew_lease(
                &state.fs,
                &CoherenceLeaseRequest {
                    mount_id: 104,
                    root_ino: cold_sub_in_a,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                0,
            )
            .unwrap();
        assert_eq!(lease_cold_root.mode, CoherenceMode::SingleWriter);

        let nearest = state
            .coherence
            .resolve_nearest_existing_ino_faultable(&state.fs, "/dir_a/cold_sub/nested-leaf");
        assert_eq!(nearest, cold_nested_file_in_a);

        let waits_tree = state
            .coherence
            .collect_recalls_for_tree_access(&state.fs, 102, dir_a)
            .unwrap();
        assert_eq!(waits_tree.len(), 1);
        assert_eq!(waits_tree[0].mount_id(), 104);
        state
            .coherence
            .ack_recall(104, 0, waits_tree[0].target_epoch(), true)
            .unwrap();

        // 5. HARD INVARIANT: ZERO full-page faults, ZERO evictions, positive cold point reads!
        let meta_after = state.fs.read().unwrap().cold_meta_stats();
        let ps_after = state.page_store.stats();
        assert_eq!(
            meta_after.faults_installed_total, 0,
            "coherence cold ancestry must install 0 pages, got {meta_after:?}"
        );
        assert_eq!(
            meta_after.evictions_total, meta_base.evictions_total,
            "coherence cold ancestry must trigger 0 evictions, got {meta_after:?}"
        );
        assert_eq!(
            ps_after.faults_total, 0,
            "coherence cold ancestry must trigger 0 full-page faults, got {ps_after:?}"
        );
        assert!(
            ps_after.point_reads_total > ps_base.point_reads_total,
            "expected point_reads_total to advance, got {ps_after:?}"
        );
        for pid in 2..=5u64 {
            assert!(
                state.fs.read().unwrap().cold_page_ref(pid).is_some(),
                "page {pid} must remain cold after coherence ancestry checks"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn fuse_grpc_list_cookie_list_open_lseek_zero_lock_cold_pages() {
        use dtfs_core::model::{CHUNK, INODE_PAGE_SHIFT};

        let root = std::env::temp_dir().join(format!(
            "dtfs-cold-list-open-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let backend = Arc::new(CountingColdBackend::new(root.join("objects")));

        let mut limits = Limits::default();
        limits.cold_metadata_enabled = true;
        limits.hot_inode_pages_max = 2;
        limits.max_inodes = 100_000;
        limits.list_entries = 100_000;

        let state = build_cold_state(
            root.join("cache"),
            backend,
            &limits,
            crate::claim::Enforcement::Advisory,
            false,
        );
        let mut state = Arc::try_unwrap(state).unwrap_or_else(|_| panic!("unique state"));
        state.accounts.push(crate::Account {
            username: "unpriv".into(),
            password: "pw".into(),
            token: Some("tok-unpriv-list".into()),
            id: Identity {
                uid: 1000,
                gid: 1000,
                groups: vec![1000],
            },
            s3_secret: None,
        });
        let state = Arc::new(state);
        let root_id = Identity::root();

        fn authed_unpriv<T>(msg: T) -> Request<T> {
            let mut req = Request::new(msg);
            req.metadata_mut().insert(
                "authorization",
                MetadataValue::from_static("Bearer tok-unpriv-list"),
            );
            req
        }

        let big_dir;
        let small_dir;
        let cold_private_ino;
        let cold_subdir_ino;
        let cold_sparse_ino;
        let cold_hole_ino;
        let cold_trunc_ino;
        {
            let mut fs = state.fs.lock().unwrap();
            big_dir = fs
                .create("/coldlist", Kind::Dir, 0o755, &root_id, None)
                .unwrap()
                .ino;
            small_dir = fs
                .create("/smallcold", Kind::Dir, 0o755, &root_id, None)
                .unwrap()
                .ino;
            let pad_dir = fs
                .create("/pad", Kind::Dir, 0o755, &root_id, None)
                .unwrap()
                .ino;
            assert_eq!(big_dir >> INODE_PAGE_SHIFT, 0);
            assert_eq!(small_dir >> INODE_PAGE_SHIFT, 0);

            let mut pad_seq = 0usize;
            let mut pad_to_page = |fs: &mut Fs, target_page: u64| {
                while (fs.tree().next_ino >> INODE_PAGE_SHIFT) < target_page {
                    let name = format!("p-{pad_seq:05}");
                    pad_seq += 1;
                    fs.create_node_at(pad_dir, &name, Kind::File, 0o644, 0, None, &root_id, None)
                        .unwrap();
                }
            };

            // Populate `/coldlist` (64 entries across pages 2..=5) and `/smallcold` (12 entries across pages 2..=5).
            let mut priv_ino = 0;
            let mut sub_ino = 0;
            let mut sparse_ino = 0;
            let mut hole_ino = 0;
            let mut trunc_ino = 0;
            for target_page in 2..=5u64 {
                pad_to_page(&mut fs, target_page);
                for idx in 0..16 {
                    let name = format!("f-p{target_page}-{idx:02}");
                    let st = fs
                        .create_node_at(
                            big_dir,
                            &name,
                            Kind::File,
                            if idx % 2 == 0 { 0o644 } else { 0o640 },
                            0,
                            None,
                            &root_id,
                            None,
                        )
                        .unwrap();
                    assert_eq!(st.ino >> INODE_PAGE_SHIFT, target_page);
                    if idx % 3 == 0 {
                        fs.set_xattr(
                            st.ino,
                            "user.k",
                            Some(format!("v-{target_page}-{idx}").into_bytes()),
                            0,
                            &root_id,
                        )
                        .unwrap();
                    }
                    if target_page == 2 && idx == 0 {
                        let fh = fs.open(st.ino, libc::O_RDWR, &root_id).unwrap();
                        fs.write(st.ino, 0, b"hello-cold-trunc", &root_id, Some(fh))
                            .unwrap();
                        fs.close(fh, &root_id).unwrap();
                        trunc_ino = st.ino;
                    }
                }
                for idx in 0..3 {
                    let name = format!("s-p{target_page}-{idx:02}");
                    let st = fs
                        .create_node_at(
                            small_dir,
                            &name,
                            Kind::File,
                            0o644,
                            0,
                            None,
                            &root_id,
                            None,
                        )
                        .unwrap();
                    assert_eq!(st.ino >> INODE_PAGE_SHIFT, target_page);
                    if idx == 1 {
                        fs.set_xattr(st.ino, "user.s", Some(b"1".to_vec()), 0, &root_id)
                            .unwrap();
                    }
                }
                if target_page == 3 {
                    priv_ino = fs
                        .create_node_at(
                            big_dir,
                            "z-private",
                            Kind::File,
                            0o600,
                            0,
                            None,
                            &root_id,
                            None,
                        )
                        .unwrap()
                        .ino;
                    sub_ino = fs
                        .create_node_at(
                            big_dir,
                            "z-subdir",
                            Kind::Dir,
                            0o755,
                            0,
                            None,
                            &root_id,
                            None,
                        )
                        .unwrap()
                        .ino;
                    let tmp = fs
                        .create_node_at(
                            pad_dir,
                            "z-hole",
                            Kind::File,
                            0o644,
                            0,
                            None,
                            &root_id,
                            None,
                        )
                        .unwrap()
                        .ino;
                    fs.unlink_at(pad_dir, "z-hole", false, &root_id).unwrap();
                    hole_ino = tmp;
                }
                if target_page == 4 {
                    sparse_ino = fs
                        .create_node_at(
                            big_dir,
                            "z-sparse",
                            Kind::File,
                            0o644,
                            0,
                            None,
                            &root_id,
                            None,
                        )
                        .unwrap()
                        .ino;
                    let fh = fs.open(sparse_ino, libc::O_RDWR, &root_id).unwrap();
                    let data_off = (CHUNK as u64) * 2;
                    fs.write(sparse_ino, data_off, b"sparse-data", &root_id, Some(fh))
                        .unwrap();
                    fs.close(fh, &root_id).unwrap();
                }
            }
            cold_private_ino = priv_ino;
            cold_subdir_ino = sub_ino;
            cold_sparse_ino = sparse_ino;
            cold_hole_ino = hole_ino;
            cold_trunc_ino = trunc_ino;
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let svc = Arc::new(FuseService::new(Arc::clone(&state)));

        // Helper to drain all `list_cookie` pages with a given `limit`.
        let drain_list_cookie = |svc: Arc<FuseService>, dir_ino: u64, limit: u32| -> Vec<(u64, String, pb::Stat)> {
            rt.block_on(async {
                let mut out = Vec::new();
                let mut cookie = 0u64;
                loop {
                    let rep = svc
                        .list_cookie(authed(pb::ListCookieRequest {
                            ino: dir_ino,
                            cookie,
                            limit,
                        }))
                        .await
                        .unwrap()
                        .into_inner();
                    assert_eq!(rep.errno, 0, "list_cookie failed: {}", rep.message);
                    for entry in rep.entries {
                        out.push((entry.cookie, entry.name, entry.stat.unwrap()));
                    }
                    if rep.eof {
                        break;
                    }
                    assert!(rep.next_cookie > cookie, "cookie must advance monotonically");
                    cookie = rep.next_cookie;
                }
                out
            })
        };

        // Snapshot ground-truth HOT listings & lseek BEFORE eviction!
        // Note: `small_dir` is unindexed (`cookie=0, limit=64`), `big_dir` triggers pagination (`limit=17`)
        // AFTER eviction by NOT running `big_dir` before eviction? Wait: snapshot `big_dir` via
        // `Fs::list_cookie_page_with_meta` after `ensure_cookie_index` on a clone or snapshot BOTH:
        // 1) Snapshot `small_dir` unindexed (does NOT create `dir_cookies`!).
        let hot_small = drain_list_cookie(Arc::clone(&svc), small_dir, 64);
        assert_eq!(hot_small.len(), 12);
        // 2) Snapshot `big_dir` sorted expected stats under `&Fs` WITHOUT building `dir_cookies`,
        //    so cold round 1 ALSO exercises the `NeedsCookieIndex` -> `ensure_cookie_index` path!
        let hot_big_by_name: HashMap<String, pb::Stat> = {
            let fs = state.fs.read().unwrap();
            let dir_node = fs.inode(big_dir).unwrap();
            assert!(
                fs.list_cookie_page_hot_or_cold(big_dir, 0, 18, &root_id)
                    .unwrap()
                    .is_none(),
                "big_dir must start unindexed to exercise cold ensure_cookie_index"
            );
            dir_node
                .children
                .iter()
                .map(|(name, &ino)| {
                    let (st, gen, hint) = Fs::inode_list_meta(fs.inode(ino).unwrap());
                    (name.clone(), stat_from_parts(&st, gen, hint))
                })
                .collect()
        };
        assert_eq!(hot_big_by_name.len(), 67);
        let hot_legacy_small: Vec<(Vec<u8>, pb::Stat)> = rt.block_on(async {
            let rep = svc
                .list(authed(pb::ListRequest {
                    ino: small_dir,
                    offset: 0,
                    max_bytes: 65536,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rep.errno, 0);
            rep.entries
                .into_iter()
                .map(|e| (e.name, e.stat.unwrap()))
                .collect()
        });
        assert_eq!(hot_legacy_small.len(), 12);
        let (hot_seek_data, hot_seek_hole) = {
            let fs = state.fs.read().unwrap();
            (
                fs.lseek(cold_sparse_ino, 0, libc::SEEK_DATA).unwrap(),
                fs.lseek(cold_sparse_ino, (CHUNK as u64) * 2, libc::SEEK_HOLE)
                    .unwrap(),
            )
        };
        assert_eq!(hot_seek_data, (CHUNK as u64) * 2);

        // Checkpoint and evict pages 2..=5 to COLD!
        crate::flush_state(&state).unwrap();
        state.fs.lock().unwrap().evict_cold_pages_to(1);
        for pid in 2..=5u64 {
            assert!(
                state.fs.read().unwrap().cold_page_ref(pid).is_some(),
                "page {pid} must be cold"
            );
        }

        let meta_base = state.fs.read().unwrap().cold_meta_stats();
        let ps_base = state.page_store.stats();
        assert_eq!(meta_base.faults_installed_total, 0);
        assert_eq!(ps_base.faults_total, 0);

        // A. Single-page unindexed `list_cookie` on `/smallcold` (round 1 cold miss + round 2 raw-LRU inline hit!).
        for _round in 0..2 {
            let cold_small = drain_list_cookie(Arc::clone(&svc), small_dir, 64);
            assert_eq!(cold_small, hot_small, "cold unindexed list_cookie must match hot byte-for-byte");
        }

        // B. Paginated `list_cookie` (`limit = 17`, 4 pages!) on `/coldlist`:
        //    round 1 builds `dir_cookies` via `ensure_cookie_index` + cold batch point-read;
        //    round 2 hits indexed `cookie == 0` & `cookie > 0` with warm `RawPageCache`!
        let cold_big_r1 = drain_list_cookie(Arc::clone(&svc), big_dir, 17);
        let cold_big_r2 = drain_list_cookie(Arc::clone(&svc), big_dir, 17);
        assert_eq!(cold_big_r1, cold_big_r2, "paginated cold list_cookie must be deterministic");
        assert_eq!(cold_big_r1.len(), hot_big_by_name.len());
        for (_, name, got_stat) in &cold_big_r1 {
            let exp_stat = hot_big_by_name
                .get(name)
                .unwrap_or_else(|| panic!("unexpected entry {name}"));
            assert_eq!(got_stat, exp_stat, "stat mismatch on cold entry {name}");
        }

        // C. Legacy offset-based `list` on `/smallcold` with cold children -> exact parity!
        let cold_legacy_small: Vec<(Vec<u8>, pb::Stat)> = rt.block_on(async {
            let rep = svc
                .list(authed(pb::ListRequest {
                    ino: small_dir,
                    offset: 0,
                    max_bytes: 65536,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(rep.errno, 0);
            rep.entries
                .into_iter()
                .map(|e| (e.name, e.stat.unwrap()))
                .collect()
        });
        assert_eq!(cold_legacy_small, hot_legacy_small);

        // D. Non-truncating `open` (`O_RDONLY`, `O_RDWR`, `EACCES`, `EISDIR`, `ENOENT`) + `close` + `lseek` on cold inodes!
        rt.block_on(async {
            // Open sparse cold file O_RDONLY, run lseek(SEEK_DATA & SEEK_HOLE) via both fh and ino, then close!
            let op = svc
                .open(authed(pb::OpenRequest {
                    ino: cold_sparse_ino,
                    flags: libc::O_RDONLY as u32,
                    writeback: false,
                    mount: 77,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(op.errno, 0);
            assert!(op.fh > 0);

            let sd = svc
                .lseek(authed(pb::LseekRequest {
                    ino: cold_sparse_ino,
                    fh: op.fh,
                    offset: 0,
                    whence: libc::SEEK_DATA as u32,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(sd.errno, 0);
            assert_eq!(sd.offset, hot_seek_data);

            let sh = svc
                .lseek(authed(pb::LseekRequest {
                    ino: cold_sparse_ino,
                    fh: 0,
                    offset: (CHUNK as u64) * 2,
                    whence: libc::SEEK_HOLE as u32,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(sh.errno, 0);
            assert_eq!(sh.offset, hot_seek_hole);

            let cl = svc
                .close(authed(pb::CloseRequest { fh: op.fh }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(cl.errno, 0);

            // EACCES on cold 0o600 file for unprivileged user.
            let denied = svc
                .open(authed_unpriv(pb::OpenRequest {
                    ino: cold_private_ino,
                    flags: libc::O_RDONLY as u32,
                    writeback: false,
                    mount: 0,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(denied.errno, libc::EACCES);

            // EISDIR on cold subdir with O_WRONLY.
            let isdir = svc
                .open(authed(pb::OpenRequest {
                    ino: cold_subdir_ino,
                    flags: libc::O_WRONLY as u32,
                    writeback: false,
                    mount: 0,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(isdir.errno, libc::EISDIR);

            // ENOENT on deleted hole in a cold page.
            let enoent = svc
                .open(authed(pb::OpenRequest {
                    ino: cold_hole_ino,
                    flags: libc::O_RDONLY as u32,
                    writeback: false,
                    mount: 0,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(enoent.errno, libc::ENOENT);
        });

        // E. HARD INVARIANT: ZERO full-page faults, ZERO evictions, positive point reads & raw hits!
        let meta_after = state.fs.read().unwrap().cold_meta_stats();
        let ps_after = state.page_store.stats();
        assert_eq!(
            meta_after.faults_installed_total, 0,
            "cold list_cookie/list/open/lseek must install 0 pages, got {meta_after:?}"
        );
        assert_eq!(
            meta_after.evictions_total, meta_base.evictions_total,
            "cold list_cookie/list/open/lseek must trigger 0 evictions, got {meta_after:?}"
        );
        assert_eq!(
            ps_after.faults_total, 0,
            "cold list_cookie/list/open/lseek must trigger 0 full-page faults, got {ps_after:?}"
        );
        assert!(
            ps_after.point_reads_total > 0,
            "expected point_reads_total > 0, got {ps_after:?}"
        );
        assert!(
            ps_after.point_read_raw_hits_total > 0,
            "expected point_read_raw_hits_total > 0, got {ps_after:?}"
        );
        for pid in 2..=5u64 {
            assert!(
                state.fs.read().unwrap().cold_page_ref(pid).is_some(),
                "page {pid} must remain cold after list_cookie/list/open/lseek"
            );
        }

        // F. Verify mutating `open(O_WRONLY | O_TRUNC)` still properly promotes & truncates a cold file!
        rt.block_on(async {
            let op = svc
                .open(authed(pb::OpenRequest {
                    ino: cold_trunc_ino,
                    flags: (libc::O_WRONLY | libc::O_TRUNC) as u32,
                    writeback: false,
                    mount: 0,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(op.errno, 0);
            let st = svc
                .stat(authed(pb::StatRequest {
                    ino: cold_trunc_ino,
                    follow: false,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(st.errno, 0);
            assert_eq!(st.stat.unwrap().size, 0);
            let cl = svc
                .close(authed(pb::CloseRequest { fh: op.fh }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(cl.errno, 0);
        });
        assert!(
            state
                .fs
                .read()
                .unwrap()
                .cold_meta_stats()
                .faults_installed_total
                > 0,
            "mutating O_TRUNC open must promote the mutated page"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
