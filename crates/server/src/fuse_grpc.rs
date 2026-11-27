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
use super::{account_headers, claim_release_rpc, claim_rpc, flush, rpc, State};
use base64::{engine::general_purpose::STANDARD, Engine};
use dtfs_core::{
    fs::Fs,
    model::{Acl, Identity, Kind},
    Error, Result,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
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
                std::task::Poll::Ready(Some(Ok(stream)))
            }
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Some(Err(err))),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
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
        .worker_threads(4)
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
                let incoming = NoDelayIncoming { inner: listener };
                let service = pb::fuse_server::FuseServer::new(FuseService::new(state));
                let _ = tonic::transport::Server::builder()
                    .add_service(service)
                    .serve_with_incoming(incoming)
                    .await;
            })
        })?;
    Ok(())
}

/// Bearer auth from per-call metadata. Identity semantics match HTTP: the same
/// account token table and session table are consulted via `account_headers`.
fn authenticate(
    state: &State,
    metadata: &MetadataMap,
) -> std::result::Result<super::Account, Status> {
    let token = metadata
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| !token.is_empty())
        .ok_or_else(|| Status::unauthenticated("authentication required"))?;
    let mut headers = BTreeMap::new();
    headers.insert("authorization".to_string(), format!("Bearer {token}"));
    account_headers(state, &headers).map_err(|error| Status::unauthenticated(error.message))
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
    CreateOpen,
    Unlink,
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

/// Pure-read RPC: an uncontended shared lock executes inline (no blocking
/// pool hop), contended reads fall back to the blocking pool. Records the
/// lock-wait and total service time for the profile matrix.
async fn read_rpc<T: Send + 'static>(
    state: Arc<State>,
    op: GrpcOp,
    work: impl FnOnce(&Fs) -> Result<T> + Send + 'static,
) -> std::result::Result<Result<T>, Status> {
    let started = std::time::Instant::now();
    let lock_started = std::time::Instant::now();
    match state.fs.try_read() {
        Ok(fs) => {
            state.timings.grpc_lock_wait.record(lock_started.elapsed());
            let _inflight = GrpcInflight::new(&state);
            let result = work(&fs);
            record_grpc(&state, op, started.elapsed());
            return Ok(result);
        }
        Err(std::sync::TryLockError::Poisoned(_)) => {
            return Ok(Err(Error::new(libc::EIO, "metadata lock poisoned")))
        }
        Err(std::sync::TryLockError::WouldBlock) => {}
    }
    let state2 = Arc::clone(&state);
    let out = tokio::task::spawn_blocking(move || -> Result<T> {
        let _inflight = GrpcInflight::new(&state2);
        let lock_started = std::time::Instant::now();
        let fs = state2.fs.read()?;
        state2.timings.grpc_lock_wait.record(lock_started.elapsed());
        let result = work(&fs);
        record_grpc(&state2, op, started.elapsed());
        result
    })
    .await
    .map_err(|_| Status::internal("metadata worker failed"))?;
    Ok(out)
}

/// Mutating RPC: always runs on the blocking pool under the write guard.
async fn write_rpc<T: Send + 'static>(
    state: Arc<State>,
    op: GrpcOp,
    work: impl FnOnce(&mut Fs) -> Result<T> + Send + 'static,
) -> std::result::Result<Result<T>, Status> {
    let started = std::time::Instant::now();
    let state2 = Arc::clone(&state);
    let out = tokio::task::spawn_blocking(move || -> Result<T> {
        let _inflight = GrpcInflight::new(&state2);
        let lock_started = std::time::Instant::now();
        let mut fs = state2.fs.lock()?;
        state2.timings.grpc_lock_wait.record(lock_started.elapsed());
        let result = work(&mut fs);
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

fn stat_message(fs: &Fs, ino: u64) -> Result<pb::Stat> {
    let node = fs.inode(ino)?;
    let stat = &node.stat;
    Ok(pb::Stat {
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
        generation: node.generation,
    })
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

/// One frozen additive-v1 metadata batch. Batch-level limit violations are
/// business errors on the whole reply (gRPC status stays transport/auth only);
/// per-item failures stay inside their own result.
fn execute_metadata_batch(
    state: &State,
    id: &Identity,
    request: &pb::MetadataBatchRequest,
    encoded: usize,
) -> Result<pb::MetadataBatchReply> {
    if request.ops.len() > META_BATCH_MAX_ITEMS {
        return Err(Error::new(libc::E2BIG, "metadata batch exceeds 64 items"));
    }
    if encoded > META_BATCH_MAX_BYTES {
        return Err(Error::new(libc::E2BIG, "metadata batch exceeds 256 KiB"));
    }
    state.meta_batch_requests.fetch_add(1, Ordering::Relaxed);
    let mut results = Vec::with_capacity(request.ops.len());
    let mut item_errors = 0u64;
    // One authority window for the whole metadata batch; no item performs I/O.
    {
        let mut fs = state.fs.lock()?;
        for op in &request.ops {
            let started = std::time::Instant::now();
            let result = run_metadata_op(state, &mut fs, id, op);
            state.timings.grpc_meta_batch_item.record(started.elapsed());
            match result {
                Ok(result) => results.push(result),
                Err(error) => {
                    item_errors += 1;
                    results.push(pb::MetadataOpResult {
                        errno: wire_errno(&error),
                        message: error.message,
                        ..Default::default()
                    });
                }
            }
        }
    }
    state
        .meta_batch_items
        .fetch_add(request.ops.len() as u64, Ordering::Relaxed);
    state
        .meta_batch_meta_items
        .fetch_add(request.ops.len() as u64, Ordering::Relaxed);
    state
        .meta_batch_item_errors
        .fetch_add(item_errors, Ordering::Relaxed);
    Ok(pb::MetadataBatchReply {
        errno: 0,
        message: String::new(),
        results,
    })
}

fn run_metadata_op(
    state: &State,
    fs: &mut Fs,
    id: &Identity,
    op: &pb::MetadataOp,
) -> Result<pb::MetadataOpResult> {
    use pb::metadata_op::Op;
    let kind = op
        .op
        .as_ref()
        .ok_or_else(|| Error::new(libc::EINVAL, "empty metadata op"))?;
    let mut out = pb::MetadataOpResult::default();
    match kind {
        Op::CreateOpen(req) => {
            let path = child_path(fs, req.parent, &req.name, id)?;
            let args = json!({
                "path": path,
                "flags": req.flags,
                "mode": req.mode,
                "umask": 0,
                "uid": req.uid,
                "gid": req.gid,
            });
            let value = dispatch(state, fs, "create_open", &args, id)?;
            let ino = value
                .get("stat")
                .and_then(|stat| stat.get("ino"))
                .and_then(Value::as_u64)
                .ok_or_else(|| Error::new(libc::EIO, "create_open reply missing stat"))?;
            out.stat = Some(stat_message(&*fs, ino)?);
            out.fh = value.get("fh").and_then(Value::as_u64).unwrap_or(0);
            // A3-26: lease the created handle to the caller's claim mount.
            if out.fh != 0 && req.mount != 0 {
                if let Ok(mut handles) = crate::lock(&state.grpc_handles) {
                    handles.insert(out.fh, (req.mount, id.clone()));
                }
            }
        }
        Op::Mkdir(req) => {
            let path = child_path(fs, req.parent, &req.name, id)?;
            let value = dispatch(
                state,
                fs,
                "mkdir",
                &json!({"path": path, "mode": req.mode, "uid": req.uid, "gid": req.gid}),
                id,
            )?;
            out.stat = Some(stat_from_value(fs, &value)?);
        }
        Op::Mknod(req) => {
            let path = child_path(fs, req.parent, &req.name, id)?;
            let value = dispatch(
                state,
                fs,
                "mknod",
                &json!({"path": path, "mode": req.mode, "rdev": req.rdev}),
                id,
            )?;
            out.stat = Some(stat_from_value(fs, &value)?);
        }
        Op::Symlink(req) => {
            let path = child_path(fs, req.parent, &req.name, id)?;
            let target = utf8(&req.target, "symlink target")?;
            let value = dispatch(
                state,
                fs,
                "symlink",
                &json!({"path": path, "target": target}),
                id,
            )?;
            out.stat = Some(stat_from_value(fs, &value)?);
        }
        Op::Unlink(req) => {
            let path = child_path(fs, req.parent, &req.name, id)?;
            let op = if req.directory { "rmdir" } else { "unlink" };
            dispatch(state, fs, op, &json!({"path": path}), id)?;
        }
        Op::Rename(req) => {
            let source = child_path(fs, req.old_parent, &req.old_name, id)?;
            let target = child_path(fs, req.new_parent, &req.new_name, id)?;
            dispatch(
                state,
                fs,
                "rename",
                &json!({"source": source, "target": target, "flags": req.flags}),
                id,
            )?;
        }
        Op::Link(req) => {
            let target = child_path(fs, req.new_parent, &req.new_name, id)?;
            let value = dispatch(
                state,
                fs,
                "link",
                &json!({"ino": req.ino, "target": target}),
                id,
            )?;
            out.stat = Some(stat_from_value(fs, &value)?);
        }
        Op::SetAttr(req) => {
            if req.valid & !63 != 0 {
                return Err(Error::new(libc::EINVAL, "setattr mask"));
            }
            let mut args = with_fh(json!({"ino": req.ino}), req.fh);
            if req.valid & 1 != 0 {
                args["mode"] = json!(req.mode);
            }
            if req.valid & 2 != 0 {
                args["uid"] = json!(req.uid);
            }
            if req.valid & 4 != 0 {
                args["gid"] = json!(req.gid);
            }
            if req.valid & 8 != 0 {
                args["size"] = json!(req.size);
            }
            if req.valid & 16 != 0 {
                args["atime_ns"] = json!(req.atime_ns);
            }
            if req.valid & 32 != 0 {
                args["mtime_ns"] = json!(req.mtime_ns);
            }
            let value = dispatch(state, fs, "setattr", &args, id)?;
            out.stat = Some(stat_from_value(fs, &value)?);
        }
        Op::Close(req) => {
            dispatch(state, fs, "close", &json!({"fh": req.fh}), id)?;
        }
    }
    Ok(out)
}
/// Pre-dispatch gate shared with the JSON transport: write admission (dirty
/// age EBUSY) plus strict exclusive-claim enforcement, using the exact same
/// op names/args as `rpc::dispatch`.
fn pre_dispatch(state: &State, fs: &Fs, op: &str, args: &Value, id: &Identity) -> Result<()> {
    if super::mutating(op) {
        let timestamp_drain =
            state.raw_write_budget.is_some() && super::writeback_mtime_flush(op, args);
        if !timestamp_drain {
            super::admit_write(state, fs, op, args.get("ino").and_then(serde_json::Value::as_u64).unwrap_or(0))?;
        }
        super::rpc_claim_gate(state, fs, id, op, args)?;
    }
    Ok(())
}

/// Dispatch one JSON-shaped op under the gates, then map its Value.
fn dispatch(state: &State, fs: &mut Fs, op: &str, args: &Value, id: &Identity) -> Result<Value> {
    pre_dispatch(state, fs, op, args, id)?;
    let result = match crate::snap_registry::dispatch_if_snapshot_op(state, fs, op, args, id) {
        Some(result) => result,
        None => rpc::dispatch_with(fs, op, args, id, Some(&crate::status_extras(state))),
    };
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

fn with_fh(mut args: Value, fh: u64) -> Value {
    if fh != 0 {
        args["fh"] = json!(fh);
    }
    args
}

#[tonic::async_trait]
impl Fuse for FuseService {
    async fn stat(
        &self,
        request: Request<pb::StatRequest>,
    ) -> std::result::Result<Response<pb::StatReply>, Status> {
        let _account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        // `follow` is not part of the JSON stat contract; the daemon resolves
        // symlinks itself (VFS semantics), so it is ignored like JSON stat.
        let result = read_rpc(Arc::clone(&state), GrpcOp::Stat, move |fs| {
            Ok(pb::StatReply {
                stat: Some(stat_message(fs, req.ino)?),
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
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let cache = Arc::clone(&state.meta_cache);
        let req = request.into_inner();
        // Single name-resolution RPC; never lists the parent directory. The
        // version-compared metadata cache answers repeat resolutions without
        // re-walking the child map; the ACL check still runs on every hit.
        let result = read_rpc(Arc::clone(&state), GrpcOp::Lookup, move |fs| {
            let entry = name(&req.name)?;
            let stat = cache.lookup(fs, req.parent, &entry, &account.id)?;
            Ok(pb::LookupReply {
                stat: Some(stat_message(fs, stat.ino)?),
                ..Default::default()
            })
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn list(
        &self,
        request: Request<pb::ListRequest>,
    ) -> std::result::Result<Response<pb::ListReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let cache = Arc::clone(&state.meta_cache);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::ListReply> {
                let fs = state.fs.read()?;
                let bound = if req.max_bytes == 0 {
                    DEFAULT_LIST_BYTES
                } else {
                    (req.max_bytes as usize).min(MAX_LIST_BYTES)
                };
                // Paged directly from the cache/tree: identical byte
                // accounting and entry order as `Fs::list_page`, but a
                // directory larger than the listing cache never rebuilds its
                // full listing per page (sequential pages resume from a
                // cursor, so one full readdir is O(N), not O(N^2)).
                let page = cache.list_page(&fs, req.ino, req.offset, bound, &account.id)?;
                let mut entries = Vec::new();
                for (name, stat) in page {
                    entries.push(pb::DirEntry {
                        name: name.into_bytes(),
                        stat: Some(stat_message(&fs, stat.ino)?),
                    });
                }
                Ok(pb::ListReply {
                    entries,
                    ..Default::default()
                })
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
        let account = authenticate(&self.state, request.metadata())?;
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        // Typed call into the same `rpc::create_open_at` implementation the
        // JSON transport uses; no serde Value construction on this path.
        let lease_mount = req.mount;
        let owner = account.id.clone();
        let gate_state = Arc::clone(&state);
        let result = write_rpc(Arc::clone(&state), GrpcOp::CreateOpen, move |fs| {
            let path = fs.child_path(req.parent, &name(&req.name)?, &account.id)?;
            // A3-7: the typed hot path takes the same pre-dispatch gate as
            // every mutating op routed through `dispatch` — dirty-age write
            // admission (EBUSY) and the strict exclusive-claim check
            // (EACCES) — before it creates/opens. Lock order stays
            // fs -> claims, exactly like dispatch.
            pre_dispatch(
                &gate_state,
                fs,
                "create_open",
                &json!({"path": &path}),
                &account.id,
            )?;
            let opened = rpc::create_open_at(
                fs,
                &path,
                req.flags as i32,
                req.mode,
                0,
                req.uid as u32,
                req.gid as u32,
                &account.id,
            )?;
            Ok(pb::CreateOpenReply {
                stat: Some(stat_message(&*fs, opened.stat.ino)?),
                fh: opened.fh,
                created: opened.created,
                ..Default::default()
            })
        })
        .await?;
        // A3-26: lease the created handle to the caller's claim mount.
        if let Ok(reply) = &result {
            if reply.fh != 0 && lease_mount != 0 {
                if let Ok(mut handles) = crate::lock(&state.grpc_handles) {
                    handles.insert(reply.fh, (lease_mount, owner));
                }
            }
        }
        Ok(Response::new(finish(&state, result)))
    }

    async fn mkdir(
        &self,
        request: Request<pb::MkdirRequest>,
    ) -> std::result::Result<Response<pb::MkdirReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::MkdirReply> {
                let mut fs = state.fs.lock()?;
                let path = child_path(&fs, req.parent, &req.name, &account.id)?;
                let args = json!({
                    "path": path,
                    "mode": req.mode,
                    "uid": req.uid,
                    "gid": req.gid,
                });
                let value = dispatch(&state, &mut fs, "mkdir", &args, &account.id)?;
                Ok(pb::MkdirReply {
                    stat: Some(stat_from_value(&fs, &value)?),
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn mknod(
        &self,
        request: Request<pb::MknodRequest>,
    ) -> std::result::Result<Response<pb::MknodReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::MknodReply> {
                let mut fs = state.fs.lock()?;
                let path = child_path(&fs, req.parent, &req.name, &account.id)?;
                // `rdev` is the encoded dev_t for Char/Block nodes (char 0:0
                // is the overlayfs whiteout); other kinds must carry zero.
                let args = json!({"path": path, "mode": req.mode, "rdev": req.rdev});
                let value = dispatch(&state, &mut fs, "mknod", &args, &account.id)?;
                Ok(pb::MknodReply {
                    stat: Some(stat_from_value(&fs, &value)?),
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn symlink(
        &self,
        request: Request<pb::SymlinkRequest>,
    ) -> std::result::Result<Response<pb::SymlinkReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::SymlinkReply> {
                let mut fs = state.fs.lock()?;
                let path = child_path(&fs, req.parent, &req.name, &account.id)?;
                let target = utf8(&req.target, "symlink target")?;
                let args = json!({"path": path, "target": target});
                let value = dispatch(&state, &mut fs, "symlink", &args, &account.id)?;
                Ok(pb::SymlinkReply {
                    stat: Some(stat_from_value(&fs, &value)?),
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn readlink(
        &self,
        request: Request<pb::ReadlinkRequest>,
    ) -> std::result::Result<Response<pb::ReadlinkReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::ReadlinkReply> {
                let mut fs = state.fs.lock()?;
                let value = dispatch(
                    &state,
                    &mut fs,
                    "readlink",
                    &json!({"ino": req.ino}),
                    &account.id,
                )?;
                Ok(pb::ReadlinkReply {
                    target: value["target"].as_str().unwrap_or("").as_bytes().to_vec(),
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn open(
        &self,
        request: Request<pb::OpenRequest>,
    ) -> std::result::Result<Response<pb::OpenReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::OpenReply> {
                let value = {
                    let mut fs = state.fs.lock()?;
                    // `writeback` selects an internal daemon handle; the JSON open
                    // contract carries only ino+flags, so it does not alter the
                    // server-side open (the daemon's raw data path owns writeback).
                    dispatch(
                        &state,
                        &mut fs,
                        "open",
                        &json!({"ino": req.ino, "flags": req.flags}),
                        &account.id,
                    )?
                };
                let fh = value["fh"].as_u64().unwrap_or(0);
                // A3-26: lease the handle to the caller's claim mount.
                if fh != 0 && req.mount != 0 {
                    crate::lock(&state.grpc_handles)?
                        .insert(fh, (req.mount, account.id.clone()));
                }
                Ok(pb::OpenReply {
                    fh,
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn close(
        &self,
        request: Request<pb::CloseRequest>,
    ) -> std::result::Result<Response<pb::CloseReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::CloseReply> {
                {
                    let mut fs = state.fs.lock()?;
                    dispatch(
                        &state,
                        &mut fs,
                        "close",
                        &json!({"fh": req.fh}),
                        &account.id,
                    )?;
                }
                // A3-26: the lease record follows the client close.
                crate::lock(&state.grpc_handles)?.remove(&req.fh);
                Ok(pb::CloseReply::default())
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn truncate(
        &self,
        request: Request<pb::TruncateRequest>,
    ) -> std::result::Result<Response<pb::TruncateReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::TruncateReply> {
                let mut fs = state.fs.lock()?;
                let args = with_fh(json!({"ino": req.ino, "size": req.size}), req.fh);
                let value = dispatch(&state, &mut fs, "setattr", &args, &account.id)?;
                Ok(pb::TruncateReply {
                    stat: Some(stat_from_value(&fs, &value)?),
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn set_attr(
        &self,
        request: Request<pb::SetAttrRequest>,
    ) -> std::result::Result<Response<pb::SetAttrReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::SetAttrReply> {
                if req.valid & !63 != 0 {
                    return Err(Error::new(libc::EINVAL, "setattr mask"));
                }
                let mut fs = state.fs.lock()?;
                let mut args = with_fh(json!({"ino": req.ino}), req.fh);
                if req.valid & 1 != 0 {
                    args["mode"] = json!(req.mode);
                }
                if req.valid & 2 != 0 {
                    args["uid"] = json!(req.uid);
                }
                if req.valid & 4 != 0 {
                    args["gid"] = json!(req.gid);
                }
                if req.valid & 8 != 0 {
                    args["size"] = json!(req.size);
                }
                if req.valid & 16 != 0 {
                    args["atime_ns"] = json!(req.atime_ns);
                }
                if req.valid & 32 != 0 {
                    args["mtime_ns"] = json!(req.mtime_ns);
                }
                let value = dispatch(&state, &mut fs, "setattr", &args, &account.id)?;
                Ok(pb::SetAttrReply {
                    stat: Some(stat_from_value(&fs, &value)?),
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn unlink(
        &self,
        request: Request<pb::UnlinkRequest>,
    ) -> std::result::Result<Response<pb::UnlinkReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        // Direct call into the core operation the JSON `unlink`/`rmdir`
        // handlers use, without the serde Value round trip.
        let gate_state = Arc::clone(&state);
        let result = write_rpc(Arc::clone(&state), GrpcOp::Unlink, move |fs| {
            let path = fs.child_path(req.parent, &name(&req.name)?, &account.id)?;
            let op = if req.directory { "rmdir" } else { "unlink" };
            // A3-7: same gate as `dispatch` would apply — dirty-age write
            // admission (EBUSY) and the strict exclusive-claim check
            // (EACCES) — under the same op name as the JSON transport.
            pre_dispatch(&gate_state, fs, op, &json!({"path": &path}), &account.id)?;
            crate::rpc::guard_reserved_root(op, &[&path])?;
            fs.unlink(&path, req.directory, &account.id)?;
            Ok(pb::UnlinkReply::default())
        })
        .await?;
        Ok(Response::new(finish(&state, result)))
    }

    async fn rename(
        &self,
        request: Request<pb::RenameRequest>,
    ) -> std::result::Result<Response<pb::RenameReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::RenameReply> {
                let mut fs = state.fs.lock()?;
                let source = child_path(&fs, req.old_parent, &req.old_name, &account.id)?;
                let target = child_path(&fs, req.new_parent, &req.new_name, &account.id)?;
                let args = json!({"source": source, "target": target, "flags": req.flags});
                dispatch(&state, &mut fs, "rename", &args, &account.id)?;
                Ok(pb::RenameReply::default())
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn link(
        &self,
        request: Request<pb::LinkRequest>,
    ) -> std::result::Result<Response<pb::LinkReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        self.state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::LinkReply> {
                let mut fs = state.fs.lock()?;
                let target = child_path(&fs, req.new_parent, &req.new_name, &account.id)?;
                let args = json!({"ino": req.ino, "target": target});
                let value = dispatch(&state, &mut fs, "link", &args, &account.id)?;
                Ok(pb::LinkReply {
                    stat: Some(stat_from_value(&fs, &value)?),
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn metadata_batch(
        &self,
        request: Request<pb::MetadataBatchRequest>,
    ) -> std::result::Result<Response<pb::MetadataBatchReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let started = std::time::Instant::now();
        let state = Arc::clone(&self.state);
        let request = request.into_inner();
        // Frozen additive-v1 contract (arbitrator 2026-11-11): metadata only,
        // <=64 items and <=256 KiB encoded; data never travels here.
        let encoded = prost::Message::encoded_len(&request);
        let worker = Arc::clone(&state);
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = execute_metadata_batch(&worker, &account.id, &request, encoded);
            finish(&worker, result)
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
                let mut fs = state.fs.lock()?;
                let args = if req.fh != 0 {
                    json!({"fh": req.fh})
                } else {
                    json!({"ino": req.ino})
                };
                dispatch(&state, &mut fs, "flush", &args, &account.id)?;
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
                // `data_only` mirrors the server-wide fsync mode choice; the
                // JSON path has no per-call override either.
                let generation = {
                    let mut fs = state.fs.lock()?;
                    let args = if req.fh != 0 {
                        json!({"fh": req.fh})
                    } else {
                        json!({"ino": req.ino})
                    };
                    dispatch(&state, &mut fs, "flush", &args, &account.id)?;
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
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::FallocateReply> {
                let mut fs = state.fs.lock()?;
                let args = with_fh(
                    json!({
                        "ino": req.ino,
                        "offset": req.offset,
                        "length": req.length,
                        "mode": req.mode,
                    }),
                    req.fh,
                );
                dispatch(&state, &mut fs, "fallocate", &args, &account.id)?;
                Ok(pb::FallocateReply::default())
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn lseek(
        &self,
        request: Request<pb::LseekRequest>,
    ) -> std::result::Result<Response<pb::LseekReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::LseekReply> {
                let mut fs = state.fs.lock()?;
                let args = with_fh(
                    json!({
                        "ino": req.ino,
                        "offset": req.offset,
                        "whence": req.whence,
                    }),
                    req.fh,
                );
                let value = dispatch(&state, &mut fs, "lseek", &args, &account.id)?;
                Ok(pb::LseekReply {
                    offset: value["offset"].as_u64().unwrap_or(0),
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
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::AccessReply> {
                let mut fs = state.fs.lock()?;
                dispatch(
                    &state,
                    &mut fs,
                    "access",
                    &json!({"ino": req.ino, "mask": req.mask}),
                    &account.id,
                )?;
                Ok(pb::AccessReply::default())
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn stat_fs(
        &self,
        request: Request<pb::StatFsRequest>,
    ) -> std::result::Result<Response<pb::StatFsReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::StatFsReply> {
                let mut fs = state.fs.lock()?;
                let value = dispatch(&state, &mut fs, "statfs", &json!({}), &account.id)?;
                Ok(pb::StatFsReply {
                    blocks: value["blocks"].as_u64().unwrap_or(0),
                    bfree: value["bfree"].as_u64().unwrap_or(0),
                    bavail: value["bavail"].as_u64().unwrap_or(0),
                    files: value["files"].as_u64().unwrap_or(0),
                    ffree: value["ffree"].as_u64().unwrap_or(0),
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
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::XattrReply> {
                let mut fs = state.fs.lock()?;
                let name = utf8(&req.name, "xattr name")?;
                let value = dispatch(
                    &state,
                    &mut fs,
                    "xattr_get",
                    &json!({"ino": req.ino, "name": name}),
                    &account.id,
                )?;
                let data = value["data"]
                    .as_str()
                    .ok_or_else(|| Error::new(libc::EIO, "xattr reply missing data"))?;
                Ok(pb::XattrReply {
                    value: STANDARD
                        .decode(data)
                        .map_err(|_| Error::new(libc::EIO, "xattr reply encoding"))?,
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn set_xattr(
        &self,
        request: Request<pb::XattrSetRequest>,
    ) -> std::result::Result<Response<pb::XattrOpReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::XattrOpReply> {
                let mut fs = state.fs.lock()?;
                let name = utf8(&req.name, "xattr name")?;
                let args = json!({
                    "ino": req.ino,
                    "name": name,
                    "data": STANDARD.encode(&req.value),
                    "flags": req.flags,
                });
                dispatch(&state, &mut fs, "xattr_set", &args, &account.id)?;
                Ok(pb::XattrOpReply::default())
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn list_xattr(
        &self,
        request: Request<pb::XattrRequest>,
    ) -> std::result::Result<Response<pb::XattrListReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::XattrListReply> {
                let mut fs = state.fs.lock()?;
                let value = dispatch(
                    &state,
                    &mut fs,
                    "xattr_list",
                    &json!({"ino": req.ino}),
                    &account.id,
                )?;
                let mut names = Vec::new();
                if let Some(list) = value["names"].as_array() {
                    for name in list {
                        if let Some(name) = name.as_str() {
                            names.push(name.as_bytes().to_vec());
                        }
                    }
                }
                Ok(pb::XattrListReply {
                    names,
                    ..Default::default()
                })
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn remove_xattr(
        &self,
        request: Request<pb::XattrRequest>,
    ) -> std::result::Result<Response<pb::XattrOpReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::XattrOpReply> {
                let mut fs = state.fs.lock()?;
                let name = utf8(&req.name, "xattr name")?;
                let args = json!({"ino": req.ino, "name": name});
                dispatch(&state, &mut fs, "xattr_remove", &args, &account.id)?;
                Ok(pb::XattrOpReply::default())
            })();
            finish(&state, result)
        })
        .await?;
        Ok(Response::new(reply))
    }

    async fn get_acl(
        &self,
        request: Request<pb::AclRequest>,
    ) -> std::result::Result<Response<pb::AclReply>, Status> {
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::AclReply> {
                let mut fs = state.fs.lock()?;
                let value = dispatch(
                    &state,
                    &mut fs,
                    "acl_get",
                    &json!({"ino": req.ino}),
                    &account.id,
                )?;
                Ok(pb::AclReply {
                    policy_json: serde_json::to_vec(&value)?,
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
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::AclReply> {
                let acl: Acl = serde_json::from_slice(&req.policy_json)?;
                let mut fs = state.fs.lock()?;
                let args = json!({"ino": req.ino, "acl": acl});
                dispatch(&state, &mut fs, "acl_set", &args, &account.id)?;
                let canonical = dispatch(
                    &state,
                    &mut fs,
                    "acl_get",
                    &json!({"ino": req.ino}),
                    &account.id,
                )?;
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
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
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
                    {
                        let fs = state.fs.read()?;
                        pre_dispatch(&state, &fs, op, &args, &account.id)?;
                    }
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
                let mut fs = state.fs.lock()?;
                pre_dispatch(&state, &fs, op, &args, &account.id)?;
                let value =
                    match crate::snap_registry::dispatch_if_snapshot_op(
                        &state,
                        &mut fs,
                        op,
                        &args,
                        &account.id,
                    ) {
                        Some(result) => result?,
                        // A READY name falls through to the durable ops (the
                        // clone of a committed snapshot is a normal clone).
                        None => rpc::dispatch(&mut fs, op, &args, &account.id)?,
                    };
                drop(fs);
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
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::SnapshotOpReply> {
                // A3-25: the HTTP legacy durable contract — hold snapshot_op
                // across dispatch + coalescing flush, pre-record the rollback
                // context, and undo the local create when the flush fails.
                let _op_gate = crate::lock(&state.snapshot_op)?;
                *crate::lock(&state.snapshot_op_rollback)? =
                    Some(crate::snap_registry::SnapshotRollback::Created(req.name.clone()));
                let dispatched = {
                    let mut fs = state.fs.lock()?;
                    let path = ino_path(&fs, req.root, &account.id)?;
                    let args = json!({"path": path, "name": req.name});
                    dispatch(&state, &mut fs, "snapshot", &args, &account.id)
                };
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
                let mut fs = state.fs.lock()?;
                let value = dispatch(&state, &mut fs, "snapshots", &json!({}), &account.id)?;
                let mut names = Vec::new();
                if let Some(list) = value.as_array() {
                    for entry in list {
                        if let Some(name) = entry["name"].as_str() {
                            names.push(name.to_owned());
                        }
                    }
                }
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
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::SnapshotOpReply> {
                // A3-25: same durable contract as HTTP and AdminRpc
                // snapshot_delete — acknowledge only after the coalescing
                // flush publishes the delete; restore on flush failure.
                let _op_gate = crate::lock(&state.snapshot_op)?;
                let dispatched = {
                    let mut fs = state.fs.lock()?;
                    let args = json!({"name": req.name});
                    dispatch(&state, &mut fs, "snapshot_delete", &args, &account.id)
                };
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
        let state = Arc::clone(&self.state);
        let req = request.into_inner();
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::CloneReply> {
                let mut fs = state.fs.lock()?;
                let source = ino_path(&fs, req.source, &account.id)?;
                let target = child_path(&fs, req.target_parent, &req.target_name, &account.id)?;
                let args = json!({"source": source, "target": target});
                let value = dispatch(&state, &mut fs, "clone", &args, &account.id)?;
                Ok(pb::CloneReply {
                    stat: Some(stat_from_value(&fs, &value)?),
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
        let account = authenticate(&self.state, request.metadata())?;
        let state = Arc::clone(&self.state);
        let reply = run_blocking(Arc::clone(&state), move || {
            let result = (|| -> Result<pb::StatusReply> {
                let mut fs = state.fs.lock()?;
                let value = dispatch(&state, &mut fs, "status", &json!({}), &account.id)?;
                drop(fs);
                let mut value = value;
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
}
