//! gRPC metadata/control transport for the FUSE daemon (`proto/fuse/v1`).
//!
//! The contract is FROZEN 2026-11-11: the FUSE daemon must not use the JSON
//! RPC transport for metadata or control. A pool of independent HTTP/2
//! connections (default 4) carries concurrent RPCs, each dispatched to the
//! least-loaded connection; every call carries
//! `authorization: Bearer <token>`. Business errors travel in each reply's
//! `errno`/`message`; gRPC status codes are reserved for transport/auth
//! failures.
//!
//! Retry discipline (matches the JSON path): reply errno EAGAIN/EBUSY is
//! admission-level backpressure and is retried with the shared exponential
//! backoff for every operation; transport failures are retried only for
//! read-only RPCs, because replaying a mutation after an ambiguous transport
//! failure could duplicate it. Retries never turn into EIO.
use crate::retry::Backoff;
use crate::{ClaimGrant, Entry, Error, FileStat, Result};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Status};

pub mod pb {
    tonic::include_proto!("dtfs.fuse.v1");
}

type Grpc = pb::fuse_client::FuseClient<InterceptedService<Channel, Bearer>>;

/// Default gRPC endpoint for the FUSE metadata service.
pub const DEFAULT_RPC_ENDPOINT: &str = "127.0.0.1:7921";
/// Default cap of in-flight metadata RPCs.
pub const DEFAULT_RPC_CONCURRENCY: usize = 32;
/// Default number of pooled gRPC connections (UC-036: default 1 HTTP/2
/// connection per client so 100+ clients mount cleanly on one server; explicit
/// `--rpc-connections N` scales up when multi-connection pipelining is needed).
pub const DEFAULT_RPC_CONNECTIONS: usize = 1;
/// Page size requested per `List` call. The server caps one reply at
/// `MAX_LIST_BYTES` = 1 MiB (`crates/server/src/fuse_grpc.rs`), so asking for
/// more only shrinks the effective page.
const LIST_PAGE_BYTES: u32 = 1024 * 1024;
/// Hard bound on directory entries materialized by one full listing
/// (`list_all`).
///
/// The release gate requires enumerating a single parent with 1,000,000
/// entries through the FUSE venue (B10); the guard is twice that so a
/// million-entry directory has headroom and the total stays bounded at
/// ~340 MiB of `Entry` values. The guard is enforced loudly: a listing that
/// reaches it returns `EOVERFLOW` instead of silently truncating, and a
/// repeated page (a server ignoring the offset cursor) returns `EPROTO`.
pub const LIST_MAX_ENTRIES: usize = 2 * 1024 * 1024;

#[derive(Clone)]
struct Bearer {
    token: String,
}

impl tonic::service::Interceptor for Bearer {
    fn call(&mut self, mut request: Request<()>) -> std::result::Result<Request<()>, Status> {
        if !self.token.is_empty() {
            let value: tonic::metadata::MetadataValue<tonic::metadata::Ascii> =
                format!("Bearer {}", self.token)
                    .parse()
                    .map_err(|_| Status::unauthenticated("invalid bearer token"))?;
            request.metadata_mut().insert("authorization", value);
        }
        Ok(request)
    }
}

/// Business reply with an errno/message pair (every frozen reply has both).
pub trait ReplyErrno {
    fn errno(&self) -> i32;
    fn message(&self) -> &str;
}

macro_rules! reply_errno {
    ($($name:ident),* $(,)?) => {
        $(
            impl ReplyErrno for pb::$name {
                fn errno(&self) -> i32 {
                    self.errno
                }
                fn message(&self) -> &str {
                    &self.message
                }
            }
        )*
    };
}
reply_errno!(
    StatReply,
    LookupReply,
    ListReply,
    CreateOpenReply,
    MkdirReply,
    MknodReply,
    SymlinkReply,
    ReadlinkReply,
    OpenReply,
    CloseReply,
    TruncateReply,
    SetAttrReply,
    UnlinkReply,
    RenameReply,
    LinkReply,
    FlushReply,
    FsyncReply,
    FallocateReply,
    LseekReply,
    AccessReply,
    StatFsReply,
    XattrReply,
    XattrListReply,
    XattrOpReply,
    AclReply,
    SnapshotOpReply,
    SnapshotListReply,
    CloneReply,
    StatusReply,
    WhoAmIReply,
    ClaimReply,
    ClaimReleaseReply,
    MetadataBatchReply, AdminRpcReply);

/// Per-call retry policy. Admission pressure (reply errno EAGAIN/EBUSY) is a
/// "not executed" signal and is retried for ordinary calls; claims are a
/// conflict check, so EBUSY there is final. Transport failures are retried
/// only for read-only calls because replaying a mutation is unsafe.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RetryPolicy {
    /// Retry reply-errno EAGAIN/EBUSY; no transport replay.
    Admission,
    /// Admission retry plus transport retry (idempotent reads).
    ReadOnly,
    /// Never retry: return the first error immediately.
    Never,
}

enum Failure {
    Retry {
        error: Error,
        /// True when the failure is at the transport/connection level (the
        /// slot is cooled down and possibly re-dialed); business statuses and
        /// reply errnos never carry it.
        transport: bool,
    },
    Fatal {
        error: Error,
        transport: bool,
    },
}

/// Synchronous facade over a gRPC connection pool. Clones share the runtime,
/// the connections and the in-flight permit budget, so any number of FUSE
/// worker threads can issue RPCs in parallel across multiple TCP connections.
#[derive(Clone)]
pub struct FuseClient {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for FuseClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FuseClient")
            .field("timeout", &self.inner.timeout)
            .field("permits", &self.inner.permits.available_permits())
            .finish_non_exhaustive()
    }
}

/// One pooled HTTP/2 connection with independent load and failure state.
struct Connection {
    channel: std::sync::RwLock<Channel>,
    inflight: AtomicUsize,
    failures: AtomicU32,
    cooldown_until_ns: AtomicU64,
}

struct Inner {
    runtime: tokio::runtime::Runtime,
    /// Reusable endpoint configuration for re-dialing a failed connection.
    endpoint: Endpoint,
    bearer: Bearer,
    /// A3-26: the claim mount id this client's handles belong to (0 until a
    /// ClaimLease registers one); attached to Open/CreateOpen so the server
    /// can reclaim handles when the claim lapses.
    claim_mount: AtomicU64,
    permits: Arc<Semaphore>,
    concurrency: usize,
    connections: Vec<Connection>,
    timeout: Duration,
    base: Instant,
}

impl FuseClient {
    /// Connect a pool of `connections` independent HTTP/2 channels. RPCs are
    /// dispatched to the least-loaded connection; keepalive keeps idle
    /// connections warm; a failed connection cools down with exponential
    /// backoff and is re-dialed after repeated failures.
    pub fn connect(
        endpoint: &str,
        token: String,
        connections: usize,
        concurrency: usize,
        timeout: Duration,
    ) -> Result<Self> {
        if endpoint.is_empty()
            || endpoint.len() > 512
            || token.len() > 8192
            || connections == 0
            || connections > 64
            || concurrency == 0
            || concurrency > 1024
            || timeout.is_zero()
            || timeout > Duration::from_secs(3600)
        {
            return Err(Error::new(libc::EINVAL, "invalid proto rpc settings"));
        }
        let endpoint = if endpoint.contains("://") {
            endpoint.to_owned()
        } else {
            format!("http://{endpoint}")
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("dtfs-grpc")
            .enable_all()
            .build()
            .map_err(|error| Error::new(libc::EIO, error.to_string()))?;
        let endpoint = Endpoint::from_shared(endpoint)
            .map_err(|_| Error::new(libc::EINVAL, "invalid rpc endpoint"))?
            .tcp_nodelay(true)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .timeout(timeout)
            // Keep idle pooled connections alive so a quiet mount does not pay
            // reconnect latency on the next metadata op (NAT/proxy idle cuts).
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(10))
            .keep_alive_while_idle(true);
        let pool = {
            // A lazy channel starts its connector task immediately; that
            // requires an entered tokio runtime context.
            let _guard = runtime.enter();
            (0..connections)
                .map(|_| Connection {
                    channel: std::sync::RwLock::new(endpoint.clone().connect_lazy()),
                    inflight: AtomicUsize::new(0),
                    failures: AtomicU32::new(0),
                    cooldown_until_ns: AtomicU64::new(0),
                })
                .collect::<Vec<_>>()
        };
        Ok(Self {
            inner: Arc::new(Inner {
                runtime,
                endpoint,
                bearer: Bearer { token },
                claim_mount: AtomicU64::new(0),
                permits: Arc::new(Semaphore::new(concurrency)),
                concurrency,
                connections: pool,
                timeout,
                base: Instant::now(),
            }),
        })
    }

    pub fn timeout(&self) -> Duration {
        self.inner.timeout
    }

    /// Register the claim mount id (set by `ClaimLease::acquire`); from then
    /// on Open/CreateOpen carry it so the server can lease the handles to the
    /// mount and reclaim them at claim expiry (A3-26).
    pub fn set_claim_mount(&self, mount: u64) {
        self.inner
            .claim_mount
            .store(mount, std::sync::atomic::Ordering::Relaxed);
    }

    /// Configured cap of in-flight metadata RPCs.
    pub fn concurrency(&self) -> usize {
        self.inner.concurrency
    }

    /// Configured number of pooled gRPC connections.
    pub fn connections(&self) -> usize {
        self.inner.connections.len()
    }

    fn grpc_on(&self, channel: Channel) -> Grpc {
        pb::fuse_client::FuseClient::with_interceptor(channel, self.inner.bearer.clone())
    }

    fn channel_for(&self, slot: usize) -> Channel {
        self.inner.connections[slot]
            .channel
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Least-loaded reservation with a CAS so concurrent callers spread over
    /// the pool instead of piling onto one slot. Cooling slots (recent
    /// transport failure) are skipped unless every slot is cooling.
    fn pick_and_reserve(&self) -> usize {
        let now = self.inner.base.elapsed().as_nanos() as u64;
        loop {
            let mut best: Option<(usize, usize)> = None;
            for (index, connection) in self.inner.connections.iter().enumerate() {
                if now < connection.cooldown_until_ns.load(Ordering::Acquire) {
                    continue;
                }
                let load = connection.inflight.load(Ordering::Acquire);
                if best.is_none_or(|(_, current)| load < current) {
                    best = Some((index, load));
                }
            }
            match best {
                Some((index, load)) => {
                    if self.inner.connections[index]
                        .inflight
                        .compare_exchange(load, load + 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        return index;
                    }
                }
                None => {
                    // All connections are cooling: use the one that recovers
                    // first; the caller's retry loop provides the delay.
                    let mut fallback: Option<(u64, usize)> = None;
                    for (index, connection) in self.inner.connections.iter().enumerate() {
                        let until = connection.cooldown_until_ns.load(Ordering::Acquire);
                        if fallback.is_none_or(|(current, _)| until < current) {
                            fallback = Some((until, index));
                        }
                    }
                    let index = fallback.expect("nonempty connection pool").1;
                    self.inner.connections[index]
                        .inflight
                        .fetch_add(1, Ordering::AcqRel);
                    return index;
                }
            }
        }
    }

    fn release(&self, slot: usize) {
        self.inner.connections[slot]
            .inflight
            .fetch_sub(1, Ordering::AcqRel);
    }

    fn record_success(&self, slot: usize) {
        let connection = &self.inner.connections[slot];
        connection.failures.store(0, Ordering::Release);
        connection.cooldown_until_ns.store(0, Ordering::Release);
    }

    /// Transport failure: cool the slot down with exponential backoff and,
    /// after repeated failures, discard the HTTP/2 connection so tonic opens
    /// a fresh one. Business errors never take this path.
    fn record_transport_failure(&self, slot: usize) {
        let connection = &self.inner.connections[slot];
        let failures = connection.failures.fetch_add(1, Ordering::AcqRel) + 1;
        let shift = failures.saturating_sub(1).min(6);
        let delay = Duration::from_millis(100u64.saturating_mul(1u64 << shift))
            .min(Duration::from_secs(10));
        let until = self.inner.base.elapsed().as_nanos() as u64 + delay.as_nanos() as u64;
        connection.cooldown_until_ns.store(until, Ordering::Release);
        if failures >= 3 {
            // A replaced lazy channel opens a new TCP connection; the old one
            // closes when its last clone drops.
            let _guard = self.inner.runtime.enter();
            let replacement = self.inner.endpoint.clone().connect_lazy();
            *connection
                .channel
                .write()
                .unwrap_or_else(|poison| poison.into_inner()) = replacement;
            connection.failures.store(1, Ordering::Release);
        }
    }

    /// Run one unary RPC on the least-loaded pooled connection, with
    /// admission/transport retry classification.
    fn unary<Req, Rep, F, Fut>(&self, policy: RetryPolicy, request: Req, call: F) -> Result<Rep>
    where
        Req: Clone,
        Rep: ReplyErrno,
        F: Fn(Grpc, Request<Req>) -> Fut,
        Fut: std::future::Future<Output = std::result::Result<tonic::Response<Rep>, Status>>,
    {
        // One call gets the configured RPC timeout, but the *admission*
        // window (waiting for a concurrency permit and retrying reply-errno
        // EAGAIN/EBUSY) follows the wait-first pressure policy: pressure makes
        // operations slow, not failed.
        let started = Instant::now();
        let admission_deadline = started + crate::pressure_timeout();
        let mut backoff = Backoff::new(Duration::from_millis(10), Duration::from_secs(1));
        let mut attempts = 0u32;
        loop {
            attempts += 1;
            let slot = self.pick_and_reserve();
            let channel = self.channel_for(slot);
            let outcome = self.inner.runtime.block_on(async {
                let permit_started = Instant::now();
                let permit = tokio::time::timeout_at(
                    tokio::time::Instant::from_std(admission_deadline),
                    self.inner.permits.clone().acquire_owned(),
                )
                .await;
                if permit_started.elapsed() >= crate::PRESSURE_LOG_WAIT {
                    crate::pressure_log("rpc-permit", || {
                        format!(
                            "waited_ms={} concurrency={}",
                            permit_started.elapsed().as_millis(),
                            self.inner.concurrency
                        )
                    });
                }
                let permit = match permit {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => {
                        return Err(Failure::Fatal {
                            transport: false,
                            error: Error::new(libc::EIO, "rpc concurrency gate closed"),
                        })
                    }
                    Err(_) => {
                        crate::pressure_log("rpc-permit", || {
                            format!(
                                "waited_ms={} concurrency={}",
                                started.elapsed().as_millis(),
                                self.inner.concurrency
                            )
                        });
                        return Err(Failure::Fatal {
                            transport: false,
                            error: Error::new(libc::ETIMEDOUT, "rpc concurrency deadline"),
                        });
                    }
                };
                // A3-14: the per-attempt RPC timeout starts once this attempt
                // holds a permit. Charging the admission wait against the call
                // budget made a saturated pool report never-sent RPCs as
                // transport deadlines (and churned healthy channels).
                let deadline = tokio::time::Instant::now() + self.inner.timeout;
                let response = tokio::time::timeout_at(
                    deadline,
                    call(self.grpc_on(channel), Request::new(request.clone())),
                )
                .await;
                drop(permit);
                match response {
                    Ok(Ok(response)) => Ok(response.into_inner()),
                    Ok(Err(status)) => Err(failure_from_status(status, policy)),
                    Err(_) => Err(Failure::Retry {
                        transport: true,
                        error: Error::new(libc::ETIMEDOUT, "rpc transport deadline"),
                    }),
                }
            });
            self.release(slot);
            match outcome {
                Ok(reply) => {
                    self.record_success(slot);
                    let errno = reply.errno();
                    if errno == 0 {
                        return Ok(reply);
                    }
                    if errno < 0 || errno > 4095 {
                        return Err(Error::new(libc::EPROTO, "invalid errno in rpc reply"));
                    }
                    let error = Error::new(errno, reply.message().to_owned());
                    if policy != RetryPolicy::Never && matches!(errno, libc::EAGAIN | libc::EBUSY) {
                        // Admission-level backpressure: the operation was not
                        // executed, so retrying is safe for mutations too.
                        // Waits under the pressure window, not the call timeout.
                        if sleep_backoff(
                            &mut backoff,
                            admission_deadline,
                            &error,
                            attempts,
                            started,
                        ) {
                            continue;
                        }
                        crate::pressure_log("rpc-admission", || {
                            format!(
                                "errno={} attempts={} waited_ms={}",
                                error.code,
                                attempts,
                                started.elapsed().as_millis()
                            )
                        });
                    }
                    return Err(error);
                }
                Err(Failure::Retry { error, transport }) => {
                    if transport {
                        self.record_transport_failure(slot);
                    }
                    if policy == RetryPolicy::ReadOnly
                        && sleep_backoff(
                            &mut backoff,
                            admission_deadline,
                            &error,
                            attempts,
                            started,
                        )
                    {
                        continue;
                    }
                    return Err(error);
                }
                Err(Failure::Fatal { error, transport }) => {
                    if transport {
                        self.record_transport_failure(slot);
                    }
                    return Err(error);
                }
            }
        }
    }

    pub fn status(&self) -> Result<pb::StatusReply> {
        self.unary(
            RetryPolicy::ReadOnly,
            pb::StatusRequest {},
            |mut client, request| async move { client.status(request).await },
        )
    }

    /// Local-first snapshot control (prd/snapshot-local-clone.md §4.4): the
    /// same ops the HTTP RPC surface exposes, restricted server-side to the
    /// snapshot registry set. Riding the metadata channel keeps capture and
    /// clone control available while the data network is cut.
    pub fn admin_rpc(&self, op: &str, args: &serde_json::Value) -> Result<serde_json::Value> {
        let request = pb::AdminRpcRequest {
            op: op.to_owned(),
            args_json: serde_json::to_vec(args)
                .map_err(|e| Error::new(libc::EINVAL, e.to_string()))?,
        };
        let reply = self.unary(
            RetryPolicy::Admission,
            request,
            |mut client, request| async move { client.admin_rpc(request).await },
        )?;
        if reply.errno != 0 {
            return Err(Error::new(reply.errno, reply.message));
        }
        serde_json::from_slice(&reply.result_json)
            .map_err(|e| Error::new(libc::EPROTO, e.to_string()))
    }

    pub fn whoami(&self) -> Result<pb::WhoAmIReply> {
        self.unary(
            RetryPolicy::ReadOnly,
            pb::WhoAmIRequest {},
            |mut client, request| async move { client.who_am_i(request).await },
        )
    }

    /// Mount-time prefetch (`MountPrefetch`, additive v1 2026-11-16): consume
    /// the server-streaming snapshot, invoking `on_item` for every item in
    /// order, and return the final stats. `deadline` bounds the whole stream;
    /// `stop` is checked between items so an unmount abandons the stream
    /// without waiting for the next frame. One attempt, no retry: pushing the
    /// same blobs twice would only waste bandwidth, and the mount falls back
    /// to ordinary reads on any failure.
    pub fn mount_prefetch(
        &self,
        request: pb::MountPrefetchRequest,
        deadline: Instant,
        stop: &std::sync::atomic::AtomicBool,
        mut on_item: impl FnMut(&pb::MountPrefetchItem),
    ) -> Result<pb::MountPrefetchStats> {
        let slot = self.pick_and_reserve();
        let mut client = self.grpc_on(self.channel_for(slot));
        let mut transport_failure = false;
        let outcome = self.inner.runtime.block_on(async {
            let permit = match tokio::time::timeout(
                self.inner.timeout,
                self.inner.permits.clone().acquire_owned(),
            )
            .await
            {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => {
                    return Err(Error::new(libc::EIO, "rpc concurrency gate closed"))
                }
                Err(_) => return Err(Error::new(libc::ETIMEDOUT, "rpc concurrency deadline")),
            };
            let at = tokio::time::Instant::from_std(deadline);
            let response = match tokio::time::timeout_at(
                at,
                client.mount_prefetch(Request::new(request)),
            )
            .await
            {
                Ok(Ok(response)) => response,
                Ok(Err(status)) => {
                    let failure = failure_from_status(status, RetryPolicy::ReadOnly);
                    let (error, transport) = match failure {
                        Failure::Retry { error, transport }
                        | Failure::Fatal { error, transport } => (error, transport),
                    };
                    transport_failure = transport;
                    return Err(error);
                }
                Err(_) => {
                    transport_failure = true;
                    return Err(Error::new(libc::ETIMEDOUT, "prefetch open deadline"));
                }
            };
            drop(permit);
            let mut stream = response.into_inner();
            let mut stats = None;
            loop {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                match tokio::time::timeout_at(at, stream.message()).await {
                    Ok(Ok(Some(item))) => {
                        if let Some(pb::mount_prefetch_item::Item::Stats(value)) = &item.item {
                            stats = Some(value.clone());
                        }
                        on_item(&item);
                    }
                    Ok(Ok(None)) => break,
                    Ok(Err(status)) => {
                        let failure = failure_from_status(status, RetryPolicy::ReadOnly);
                        let (error, transport) = match failure {
                            Failure::Retry { error, transport }
                            | Failure::Fatal { error, transport } => (error, transport),
                        };
                        transport_failure = transport;
                        return Err(error);
                    }
                    Err(_) => {
                        transport_failure = true;
                        return Err(Error::new(libc::ETIMEDOUT, "prefetch stream deadline"));
                    }
                }
            }
            match stats {
                Some(stats) => Ok(stats),
                // A stop request (unmount) is a clean cancellation, not a
                // protocol failure.
                None if stop.load(Ordering::Acquire) => Ok(pb::MountPrefetchStats::default()),
                None => Err(Error::new(
                    libc::EPROTO,
                    "prefetch stream ended without stats",
                )),
            }
        });
        self.release(slot);
        if transport_failure {
            self.record_transport_failure(slot);
        } else if outcome.is_ok() {
            self.record_success(slot);
        }
        outcome
    }

    pub fn stat(&self, ino: u64, follow: bool) -> Result<FileStat> {
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::StatRequest { ino, follow },
            |mut client, request| async move { client.stat(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "stat reply missing stat"))?,
        )
    }

    pub fn lookup(&self, parent: u64, name: &[u8]) -> Result<FileStat> {
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::LookupRequest {
                parent,
                name: name.to_vec(),
            },
            |mut client, request| async move { client.lookup(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "lookup reply missing stat"))?,
        )
    }

    pub fn list(&self, ino: u64, offset: u64, max_bytes: u32) -> Result<Vec<Entry>> {
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::ListRequest {
                ino,
                offset,
                max_bytes,
            },
            |mut client, request| async move { client.list(request).await },
        )?;
        reply
            .entries
            .into_iter()
            .map(convert_entry)
            .collect::<Result<Vec<_>>>()
    }

    /// Full listing with offset pagination. Convention (the frozen reply has
    /// no cursor): the server returns entries starting at `offset`; an empty
    /// page ends the listing; the client advances by the page length.
    ///
    /// Pagination is followed until exhaustion. A listing larger than
    /// `max_entries` is a loud `EOVERFLOW`, never a silent truncation; a
    /// server that repeats a page instead of advancing the offset cursor is a
    /// loud `EPROTO`.
    pub fn list_all(&self, ino: u64, max_entries: usize) -> Result<Vec<Entry>> {
        collect_listing(max_entries, |offset| {
            self.list(ino, offset, LIST_PAGE_BYTES)
        })
    }

    /// Resolve a host path from the namespace root (ino 1) with per-component
    /// `Lookup` RPCs; the contract has no path-stat RPC.
    pub fn resolve_path(&self, path: &str) -> Result<FileStat> {
        let mut stat = self.stat(1, false)?;
        for component in path.split('/').filter(|part| !part.is_empty()) {
            stat = self.lookup(stat.ino, component.as_bytes())?;
        }
        Ok(stat)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_open(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        flags: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64, bool)> {
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::CreateOpenRequest {
                parent,
                name: name.to_vec(),
                mode,
                flags,
                uid: uid as u64,
                gid: gid as u64,
                mount: self
                    .inner
                    .claim_mount
                    .load(std::sync::atomic::Ordering::Relaxed),
            },
            |mut client, request| async move { client.create_open(request).await },
        )?;
        let stat = convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "create reply missing stat"))?,
        )?;
        if reply.fh == 0 {
            return Err(Error::new(libc::EPROTO, "create reply missing handle"));
        }
        Ok((stat, reply.fh, reply.created))
    }

    pub fn mkdir(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> Result<FileStat> {
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::MkdirRequest {
                parent,
                name: name.to_vec(),
                mode,
                uid: uid as u64,
                gid: gid as u64,
            },
            |mut client, request| async move { client.mkdir(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "mkdir reply missing stat"))?,
        )
    }

    pub fn mknod(&self, parent: u64, name: &[u8], mode: u32, rdev: u64) -> Result<FileStat> {
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::MknodRequest {
                parent,
                name: name.to_vec(),
                mode,
                rdev,
            },
            |mut client, request| async move { client.mknod(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "mknod reply missing stat"))?,
        )
    }

    pub fn symlink(&self, parent: u64, name: &[u8], target: &[u8]) -> Result<FileStat> {
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::SymlinkRequest {
                parent,
                name: name.to_vec(),
                target: target.to_vec(),
            },
            |mut client, request| async move { client.symlink(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "symlink reply missing stat"))?,
        )
    }

    pub fn readlink(&self, ino: u64) -> Result<Vec<u8>> {
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::ReadlinkRequest { ino },
            |mut client, request| async move { client.readlink(request).await },
        )?;
        Ok(reply.target)
    }

    pub fn open(&self, ino: u64, flags: u32, writeback: bool) -> Result<u64> {
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::OpenRequest {
                ino,
                flags,
                writeback,
                mount: self
                    .inner
                    .claim_mount
                    .load(std::sync::atomic::Ordering::Relaxed),
            },
            |mut client, request| async move { client.open(request).await },
        )?;
        if reply.fh == 0 {
            return Err(Error::new(libc::EPROTO, "open reply missing handle"));
        }
        Ok(reply.fh)
    }

    pub fn close(&self, fh: u64) -> Result<()> {
        self.unary(
            RetryPolicy::Admission,
            pb::CloseRequest { fh },
            |mut client, request| async move { client.close(request).await },
        )?;
        Ok(())
    }

    /// One frozen `MetadataBatch` round trip. Item errnos are business
    /// results (one failure never poisons the rest); an `Err` is an envelope
    /// or transport failure — for a mutation batch the caller must not replay
    /// it blindly.
    pub fn metadata_batch(&self, ops: Vec<crate::MetaOp>) -> Result<Vec<crate::MetaOutcome>> {
        let request = pb::MetadataBatchRequest {
            ops: ops
                .iter()
                .map(|op| {
                    op.to_pb(
                        self.inner
                            .claim_mount
                            .load(std::sync::atomic::Ordering::Relaxed),
                    )
                })
                .collect(),
        };
        let reply = self.unary(
            RetryPolicy::Admission,
            request,
            |mut client, request| async move { client.metadata_batch(request).await },
        )?;
        let mut outcomes = Vec::with_capacity(reply.results.len());
        for item in reply.results {
            if !(0..=4095).contains(&item.errno) {
                return Err(Error::new(libc::EPROTO, "invalid errno in batch item"));
            }
            let stat = item.stat.map(convert_stat).transpose()?;
            outcomes.push(crate::MetaOutcome {
                errno: item.errno,
                message: item.message,
                stat,
                fh: item.fh,
            });
        }
        Ok(outcomes)
    }

    pub fn truncate(&self, ino: u64, size: u64, fh: u64) -> Result<FileStat> {
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::TruncateRequest { ino, size, fh },
            |mut client, request| async move { client.truncate(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "truncate reply missing stat"))?,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn setattr(
        &self,
        ino: u64,
        fh: u64,
        valid: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        atime_ns: u64,
        mtime_ns: u64,
    ) -> Result<FileStat> {
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::SetAttrRequest {
                ino,
                fh,
                valid,
                mode,
                uid,
                gid,
                size,
                atime_ns,
                mtime_ns,
            },
            |mut client, request| async move { client.set_attr(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "setattr reply missing stat"))?,
        )
    }

    pub fn unlink(&self, parent: u64, name: &[u8], directory: bool) -> Result<()> {
        self.unary(
            RetryPolicy::Admission,
            pb::UnlinkRequest {
                parent,
                name: name.to_vec(),
                directory,
            },
            |mut client, request| async move { client.unlink(request).await },
        )?;
        Ok(())
    }

    pub fn rename(
        &self,
        old_parent: u64,
        old_name: &[u8],
        new_parent: u64,
        new_name: &[u8],
        flags: u32,
    ) -> Result<()> {
        self.unary(
            RetryPolicy::Admission,
            pb::RenameRequest {
                old_parent,
                old_name: old_name.to_vec(),
                new_parent,
                new_name: new_name.to_vec(),
                flags,
            },
            |mut client, request| async move { client.rename(request).await },
        )?;
        Ok(())
    }

    pub fn link(&self, ino: u64, new_parent: u64, new_name: &[u8]) -> Result<FileStat> {
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::LinkRequest {
                ino,
                new_parent,
                new_name: new_name.to_vec(),
            },
            |mut client, request| async move { client.link(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "link reply missing stat"))?,
        )
    }

    pub fn flush(&self, ino: u64, fh: u64) -> Result<()> {
        self.unary(
            RetryPolicy::Admission,
            pb::FlushRequest { ino, fh },
            |mut client, request| async move { client.flush(request).await },
        )?;
        Ok(())
    }

    pub fn fsync(&self, ino: u64, fh: u64, data_only: bool) -> Result<()> {
        self.unary(
            RetryPolicy::Admission,
            pb::FsyncRequest { ino, fh, data_only },
            |mut client, request| async move { client.fsync(request).await },
        )?;
        Ok(())
    }

    pub fn fallocate(&self, ino: u64, fh: u64, offset: u64, length: u64, mode: i32) -> Result<()> {
        self.unary(
            RetryPolicy::Admission,
            pb::FallocateRequest {
                ino,
                fh,
                offset,
                length,
                mode: mode as u32,
            },
            |mut client, request| async move { client.fallocate(request).await },
        )?;
        Ok(())
    }

    pub fn lseek(&self, ino: u64, fh: u64, offset: u64, whence: i32) -> Result<u64> {
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::LseekRequest {
                ino,
                fh,
                offset,
                whence: whence as u32,
            },
            |mut client, request| async move { client.lseek(request).await },
        )?;
        Ok(reply.offset)
    }

    pub fn access(&self, ino: u64, mask: i32) -> Result<()> {
        self.unary(
            RetryPolicy::ReadOnly,
            pb::AccessRequest {
                ino,
                mask: mask as u32,
            },
            |mut client, request| async move { client.access(request).await },
        )?;
        Ok(())
    }

    pub fn statfs(&self) -> Result<pb::StatFsReply> {
        self.unary(
            RetryPolicy::ReadOnly,
            pb::StatFsRequest {},
            |mut client, request| async move { client.stat_fs(request).await },
        )
    }

    pub fn get_xattr(&self, ino: u64, name: &[u8]) -> Result<Vec<u8>> {
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::XattrRequest {
                ino,
                name: name.to_vec(),
            },
            |mut client, request| async move { client.get_xattr(request).await },
        )?;
        Ok(reply.value)
    }

    pub fn set_xattr(&self, ino: u64, name: &[u8], value: &[u8], flags: u32) -> Result<()> {
        self.unary(
            RetryPolicy::Admission,
            pb::XattrSetRequest {
                ino,
                name: name.to_vec(),
                value: value.to_vec(),
                flags,
            },
            |mut client, request| async move { client.set_xattr(request).await },
        )?;
        Ok(())
    }

    pub fn list_xattr(&self, ino: u64) -> Result<Vec<Vec<u8>>> {
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::XattrRequest {
                ino,
                name: Vec::new(),
            },
            |mut client, request| async move { client.list_xattr(request).await },
        )?;
        Ok(reply.names)
    }

    pub fn remove_xattr(&self, ino: u64, name: &[u8]) -> Result<()> {
        self.unary(
            RetryPolicy::Admission,
            pb::XattrRequest {
                ino,
                name: name.to_vec(),
            },
            |mut client, request| async move { client.remove_xattr(request).await },
        )?;
        Ok(())
    }

    pub fn get_acl(&self, ino: u64) -> Result<Vec<u8>> {
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::AclRequest { ino },
            |mut client, request| async move { client.get_acl(request).await },
        )?;
        Ok(reply.policy_json)
    }

    pub fn set_acl(&self, ino: u64, policy_json: &[u8]) -> Result<Vec<u8>> {
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::AclSetRequest {
                ino,
                policy_json: policy_json.to_vec(),
            },
            |mut client, request| async move { client.set_acl(request).await },
        )?;
        Ok(reply.policy_json)
    }

    pub fn snapshot_create(&self, root: u64, name: &str) -> Result<()> {
        self.unary(
            RetryPolicy::Admission,
            pb::SnapshotCreateRequest {
                root,
                name: name.to_owned(),
            },
            |mut client, request| async move { client.snapshot_create(request).await },
        )?;
        Ok(())
    }

    pub fn snapshot_list(&self) -> Result<Vec<String>> {
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::SnapshotListRequest {},
            |mut client, request| async move { client.snapshot_list(request).await },
        )?;
        Ok(reply.names)
    }

    pub fn snapshot_delete(&self, name: &str) -> Result<()> {
        self.unary(
            RetryPolicy::Admission,
            pb::SnapshotDeleteRequest {
                name: name.to_owned(),
            },
            |mut client, request| async move { client.snapshot_delete(request).await },
        )?;
        Ok(())
    }

    pub fn clone_entry(
        &self,
        source: u64,
        target_parent: u64,
        target_name: &[u8],
    ) -> Result<FileStat> {
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::CloneRequest {
                source,
                target_parent,
                target_name: target_name.to_vec(),
            },
            |mut client, request| async move {
                // The generated RPC is named `clone`, colliding with the
                // derived Clone; the associated-function path selects it.
                pb::fuse_client::FuseClient::clone(&mut client, request).await
            },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "clone reply missing stat"))?,
        )
    }

    pub fn claim(&self, ino: u64, exclusive: bool, mount: u64) -> Result<ClaimGrant> {
        if ino == 0 || mount == 0 {
            return Err(Error::new(
                libc::EINVAL,
                "claim requires a positive inode and mount identity",
            ));
        }
        let reply = self.unary(
            RetryPolicy::Never,
            pb::ClaimRequest {
                ino,
                exclusive,
                mount,
            },
            |mut client, request| async move { client.claim(request).await },
        )?;
        let grant = ClaimGrant {
            epoch: reply.epoch,
            lease_seconds: reply.lease_seconds,
            granted: reply.granted_flags & 1 != 0,
            granted_flags: reply.granted_flags,
        };
        if !grant.is_granted() {
            return Err(Error::new(
                libc::EBUSY,
                "claim denied: an intersecting root is already claimed",
            ));
        }
        if grant.lease_seconds == 0 {
            return Err(Error::new(libc::EPROTO, "claim reply has no lease"));
        }
        Ok(grant)
    }

    pub fn claim_release(&self, ino: u64, mount: u64) -> Result<()> {
        if ino == 0 || mount == 0 {
            return Err(Error::new(
                libc::EINVAL,
                "claim requires a positive inode and mount identity",
            ));
        }
        self.unary(
            RetryPolicy::Never,
            pb::ClaimReleaseRequest { ino, mount },
            |mut client, request| async move { client.claim_release(request).await },
        )?;
        Ok(())
    }
}

fn sleep_backoff(
    backoff: &mut Backoff,
    deadline: Instant,
    error: &Error,
    attempts: u32,
    started: Instant,
) -> bool {
    let now = Instant::now();
    if now >= deadline {
        return false;
    }
    let delay = backoff.next_delay();
    crate::pressure_log("rpc-retry", || {
        format!(
            "errno={} attempt={} waited_ms={} next_delay_ms={}",
            error.code,
            attempts,
            started.elapsed().as_millis(),
            delay.as_millis()
        )
    });
    std::thread::sleep(delay.min(deadline.saturating_duration_since(now)));
    Instant::now() < deadline
}

fn failure_from_status(status: Status, policy: RetryPolicy) -> Failure {
    let code = status.code();
    let message = status.message().to_owned();
    let error = match code {
        Code::Unauthenticated | Code::PermissionDenied => Error::new(libc::EACCES, message),
        Code::NotFound => Error::new(libc::ENOENT, message),
        Code::AlreadyExists => Error::new(libc::EEXIST, message),
        Code::InvalidArgument => Error::new(libc::EINVAL, message),
        Code::OutOfRange => Error::new(libc::ERANGE, message),
        Code::Unimplemented => Error::new(libc::ENOSYS, message),
        Code::ResourceExhausted => Error::new(libc::EBUSY, message),
        Code::FailedPrecondition | Code::Aborted => Error::new(libc::ESTALE, message),
        Code::DeadlineExceeded | Code::Cancelled => Error::new(libc::ETIMEDOUT, message),
        Code::Unavailable => Error::new(libc::EHOSTUNREACH, message),
        _ => Error::new(libc::EIO, message),
    };
    let transport = matches!(
        code,
        Code::Unavailable | Code::DeadlineExceeded | Code::Cancelled
    );
    let transient = matches!(
        error.code,
        libc::EAGAIN | libc::EBUSY | libc::ETIMEDOUT | libc::EHOSTUNREACH
    );
    if transient && policy == RetryPolicy::ReadOnly {
        Failure::Retry { error, transport }
    } else {
        Failure::Fatal { error, transport }
    }
}

fn convert_stat(stat: pb::Stat) -> Result<FileStat> {
    let kind = match stat.kind {
        1 => "file",
        2 => "dir",
        3 => "symlink",
        4 => "fifo",
        5 => "socket",
        6 => "char",
        7 => "block",
        _ => return Err(Error::new(libc::EPROTO, "invalid stat kind")),
    };
    if stat.ino == 0 {
        return Err(Error::new(libc::EPROTO, "stat reply has no inode"));
    }
    Ok(FileStat {
        ino: stat.ino,
        kind: kind.to_owned(),
        size: stat.size,
        mode: stat.mode,
        uid: stat.uid,
        gid: stat.gid,
        nlink: stat.nlink,
        atime_ns: stat.atime_ns,
        mtime_ns: stat.mtime_ns,
        ctime_ns: stat.ctime_ns,
        blocks: None,
        rdev: stat.rdev as u32,
    })
}

fn convert_entry(entry: pb::DirEntry) -> Result<Entry> {
    let name = String::from_utf8(entry.name)
        .map_err(|_| Error::new(libc::EILSEQ, "non UTF-8 directory entry"))?;
    let stat = entry
        .stat
        .ok_or_else(|| Error::new(libc::EPROTO, "directory entry missing stat"))?;
    Ok(Entry {
        name,
        stat: convert_stat(stat)?,
    })
}

/// Follow the frozen offset-cursor `List` protocol until the server answers
/// an empty page, keeping at most two pages of entries alive.
///
/// The server's cursor is the directory entry index (`ListRequest.offset`);
/// the client advances it by the length of every non-empty page. Failures are
/// explicit:
/// - a listing that would exceed `max_entries` returns `EOVERFLOW` (the old
///   behaviour was a silent truncation, which made large directories look
///   shorter than they are);
/// - two consecutive non-empty pages with identical names return `EPROTO`:
///   directory names are unique, so an identical page pair means the server
///   ignored the cursor (or the listing shifted backwards), and continuing
///   would emit duplicates until the entry bound tripped;
/// - a cursor that cannot advance any further returns `EOVERFLOW`.
///
/// `page_at` is one `List` RPC at the given entry offset; it is a closure so
/// the cursor discipline is unit-testable without a transport.
fn collect_listing<F>(max_entries: usize, mut page_at: F) -> Result<Vec<Entry>>
where
    F: FnMut(u64) -> Result<Vec<Entry>>,
{
    let mut entries: Vec<Entry> = Vec::new();
    // One-page lookahead: the previous non-empty page is only appended once
    // the next page proves the cursor advanced. Transient page memory stays
    // at one page beyond the accumulated result the caller asked for.
    let mut pending: Option<Vec<Entry>> = None;
    let mut offset = 0u64;
    let mut pages = 0usize;
    loop {
        let page = page_at(offset)?;
        if page.is_empty() {
            if let Some(previous) = pending.take() {
                entries.extend(previous);
            }
            return Ok(entries);
        }
        if let Some(previous) = &pending {
            if previous.len() == page.len()
                && previous
                    .iter()
                    .zip(&page)
                    .all(|(before, after)| before.name == after.name)
            {
                return Err(Error::new(
                    libc::EPROTO,
                    format!(
                        "directory listing cursor loop detected at offset {offset}: \
                         the server repeated the previous page"
                    ),
                ));
            }
        }
        let held = entries.len() + pending.as_ref().map_or(0, Vec::len);
        if page.len() > max_entries.saturating_sub(held) {
            return Err(Error::new(
                libc::EOVERFLOW,
                format!(
                    "directory listing exceeds the {max_entries}-entry client bound; \
                     refusing to truncate silently"
                ),
            ));
        }
        offset = offset
            .checked_add(page.len() as u64)
            .ok_or_else(|| Error::new(libc::EOVERFLOW, "directory listing offset overflow"))?;
        if let Some(previous) = pending.replace(page) {
            entries.extend(previous);
        }
        pages += 1;
        if pages > max_entries {
            // Every non-empty page contributes at least one entry, so this is
            // unreachable once the entry guard above is correct; it only
            // bounds the loop against arithmetic pathologies.
            return Err(Error::new(
                libc::EPROTO,
                "directory listing did not terminate",
            ));
        }
    }
}

#[cfg(test)]
mod pagination_tests {
    use super::*;

    fn entry(name: String) -> Entry {
        Entry {
            name,
            stat: FileStat {
                ino: 2,
                kind: "file".into(),
                size: 0,
                mode: 0o644,
                uid: 0,
                gid: 0,
                nlink: 1,
                atime_ns: 0,
                mtime_ns: 0,
                ctime_ns: 0,
                blocks: None,
                rdev: 0,
            },
        }
    }

    /// The offset-cursor walk is O(entries): every page is requested exactly
    /// once at its entry offset, nothing is re-scanned client-side, and the
    /// result is the concatenation of the pages. This is the only whole-
    /// directory path left in the client (readdir/prefetch); resolving one
    /// name never calls it (`Lookup` is a single RPC).
    #[test]
    fn pagination_is_linear_and_offsets_advance_exactly() {
        const TOTAL: usize = 100_000;
        const PAGE: usize = 1_000;
        let mut offsets = Vec::new();
        let entries = collect_listing(TOTAL, |offset| {
            offsets.push(offset);
            let start = offset as usize;
            let end = (start + PAGE).min(TOTAL);
            Ok((start..end)
                .map(|index| entry(format!("f{index:09}")))
                .collect())
        })
        .unwrap();
        assert_eq!(entries.len(), TOTAL);
        assert_eq!(
            offsets.len(),
            TOTAL / PAGE + 1,
            "one request per page plus the empty terminator"
        );
        assert!(
            offsets.windows(2).all(|pair| pair[1] - pair[0] == PAGE as u64),
            "each request must advance by exactly one page: {offsets:?}"
        );
        assert_eq!(*offsets.last().unwrap(), TOTAL as u64);
        assert_eq!(entries[0].name, "f000000000");
        assert_eq!(entries[TOTAL - 1].name, format!("f{:09}", TOTAL - 1));
    }

    /// A server that ignores the cursor is a loud EPROTO, never endless
    /// duplicate output.
    #[test]
    fn pagination_rejects_a_stuck_cursor() {
        let error = collect_listing(1_000, |_| Ok(vec![entry("same".into())])).unwrap_err();
        assert_eq!(error.code, libc::EPROTO, "{}", error.message);
    }

    /// The entry bound is enforced from page lengths before appending, so a
    /// listing the client refuses never materializes past its bound.
    #[test]
    fn pagination_enforces_the_entry_bound() {
        let error = collect_listing(10, |offset| {
            Ok((0..6)
                .map(|index| entry(format!("p{offset}-{index}")))
                .collect())
        })
        .unwrap_err();
        assert_eq!(error.code, libc::EOVERFLOW, "{}", error.message);
        // An empty listing is a clean zero-entry answer.
        assert!(collect_listing(10, |_| Ok(Vec::new())).unwrap().is_empty());
    }
}
