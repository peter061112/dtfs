//! v0.3 Cross-Client Coherence Control Plane (`CoherenceHub`) and dedicated
//! async Tokio + hyper listener (`coherence_listen`).
//!
//! ## Hard Lock-Order Invariant (Deadlock-Free Red-Line)
//! Global lock hierarchy: **`fs -> claims -> coherence`**.
//! `coherence.inner` may be locked standalone when `fs` is NOT held, and **`fs`
//! MUST NEVER be acquired while holding `coherence.inner.lock()`**.
//! All subtree ancestry checks (`Ancestry::is_ancestor`) snapshot session state
//! under `coherence.inner`, drop `coherence.inner`, query `fs.read()`, drop
//! `fs`, and re-lock `coherence.inner` to perform transitions.
//!
//! ## Zero Worker-Pool Deadlock on Recall (P0-1)
//! - On `coherence_listen`, recall waiting uses `tokio::sync::Notify` +
//!   `tokio::time::timeout` (0 OS threads blocked!), so `/api/v1/coherence/ack`
//!   and `/api/v1/direct/commit-batch` can NEVER starve behind recall waiters.
//! - On legacy sync `listen`, `/api/v1/coherence/{lease,heartbeat,ack,events,status}`
//!   are strictly non-blocking (`0 ms` wait), and any recall wait on legacy sync
//!   threads is gated by [`SyncRecallGate`] (`(workers / 2).max(1)` permits).

use crate::{account_headers, claim::Ancestry, client_pressure_error, direct_api, direct_s3_api, error_status, FsCell, State};
use bytes::Bytes;
use dtfs_core::{
    budget::{Budget, Reservation},
    direct::{
        CoherenceAckReply, CoherenceAckRequest, CoherenceClientKind, CoherenceEvent,
        CoherenceEventKind, CoherenceEventsReply, CoherenceLeaseReply, CoherenceLeaseRequest,
        CoherenceMode, CoherenceSessionStatus, CoherenceStatusReply, COHERENCE_ACK_PATH,
        COHERENCE_EVENTS_PATH, COHERENCE_HEARTBEAT_PATH, COHERENCE_LEASE_PATH,
        COHERENCE_STATUS_PATH, COHERENCE_STREAM_PATH, DIRECT_CHECK_DIGESTS_PATH,
        DIRECT_COMMIT_BATCH_PATH, DIRECT_LAYOUT_PATH, DIRECT_READ_PLAN_BATCH_PATH,
        DIRECT_S3_COPY_OBJECT_PATH, DIRECT_S3_CREATE_BUCKET_PATH, DIRECT_S3_DELETE_BUCKET_PATH,
        DIRECT_S3_DELETE_OBJECT_PATH, DIRECT_S3_DELETE_OBJECTS_PATH, DIRECT_S3_LIST_BUCKETS_PATH,
        DIRECT_S3_LIST_OBJECTS_PATH, DIRECT_S3_MAKE_DIR_PATH, DIRECT_S3_PUBLISH_OBJECT_PATH,
        DIRECT_S3_STAGE_ABORT_PATH, DIRECT_S3_STAGE_APPEND_PATH, DIRECT_S3_STAGE_BEGIN_PATH,
        DIRECT_S3_STAGE_PUBLISH_PATH, DIRECT_S3_STAT_PATH, DIRECT_UPLOAD_LEASE_PATH,
    },
    fs::HotOrColdInode,
    model::{Inode, Kind},
    now_ns, Error, Result,
};
use http::{header, Method, StatusCode};
use hyper::{
    body::HttpBody as _,
    server::conn::Http,
    service::service_fn,
    Body, Request as HyperRequest, Response as HyperResponse,
};
use serde_json::json;
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    convert::Infallible,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Condvar, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::{broadcast, mpsc, Notify, Semaphore};
use tokio_stream::wrappers::ReceiverStream;

/// Maximum JSON request body for `/api/v1/coherence/*` control endpoints (256 KiB).
pub const COHERENCE_CONTROL_MAX_BODY: usize = 256 * 1024;
/// Event ring buffer capacity for `GET /api/v1/coherence/events` & initial catch-up.
pub const COHERENCE_RING_CAP: usize = 262_144;
/// Live broadcast channel capacity for `GET /api/v1/coherence/stream`.
pub const COHERENCE_BROADCAST_CAP: usize = 262_144;
/// Default recall timeout (`1500 ms`; hard upper cap `10000 ms`).
pub const DEFAULT_RECALL_TIMEOUT_MS: u64 = 1_500;
pub const MAX_RECALL_TIMEOUT_MS: u64 = 10_000;
/// Default idle cooldown before sole client re-promotes to `SingleWriter` (`5000 ms`).
pub const DEFAULT_REPROMOTE_COOLDOWN_MS: u64 = 5_000;
/// Window during which a recent stateless (`mount_id == 0`) `/events` poll keeps
/// sole-session mutation events flowing into the ring buffer (supports `dtfs-s3`
/// polling fallback when `/stream` is unavailable).
const ANONYMOUS_POLL_ACTIVE_WINDOW_NS: u64 = 10_000_000_000;
const LEASE_TTL_MIN_SECS: u64 = 15;
const LEASE_TTL_MAX_SECS: u64 = 300;
const MAX_SESSIONS: usize = 16_384;
const MAX_FENCED_EPOCHS: usize = 16_384;
const MAX_POLL_BATCH: usize = 1_024;
const MAX_TOCTOU_RETRIES: usize = 16;
const MAX_PENDING_EXPIRED_MOUNTS: usize = MAX_SESSIONS * 2;
const MAX_ANCESTRY_DEPTH: usize = 4_096;
/// Bounded per-session relevant-sequence history used to prove whether any
/// session-relevant event was actually lost across a ring or broadcast lag.
const SESSION_RELEVANT_CAP: usize = 4_096;
const STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const STREAM_CHANNEL_CAP: usize = 32;

/// Local cache of cold inodes resolved off-lock via `PageStore` point-reads
/// during a single Phase 2 ancestry walk: `ino -> (page_id, digest, Option<Arc<Inode>>)`.
///
/// Keying and verifying `(page_id, digest)` guarantees freshness if a cold page
/// is concurrently promoted, mutated, checkpointed, and re-evicted with a new
/// digest between retries.
type ColdInodeCache = HashMap<u64, (u64, String, Option<Arc<Inode>>)>;

/// Cold inode miss requiring a zero-lock off-lock point-read `(page_id, digest, ino)`.
type ColdInodeMiss = (u64, String, u64);

enum ResolvedAncestryInode {
    Present(Arc<Inode>),
    Missing,
    ColdMiss,
}

enum ColdAncestryOutcome<T> {
    Ready(T),
    ColdMisses(Vec<ColdInodeMiss>),
}

/// Bounded waiter permit pool for legacy synchronous HTTP/native recall waits,
/// ensuring at least half of the sync worker pool stays free for `ack` and
/// `commit-batch` even under a concurrent read/write burst.
pub struct SyncRecallGate {
    limit: usize,
    in_use: Mutex<usize>,
    cv: Condvar,
}

impl SyncRecallGate {
    pub fn new(workers: usize) -> Self {
        Self {
            limit: (workers / 2).max(1),
            in_use: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    pub fn acquire(&self, timeout: Duration) -> Result<SyncRecallPermit<'_>> {
        let deadline = Instant::now() + timeout;
        let mut count = self
            .in_use
            .lock()
            .map_err(|_| Error::new(libc::EIO, "sync recall gate poisoned"))?;
        while *count >= self.limit {
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::new(
                    libc::EBUSY,
                    "sync coherence recall waiter budget saturated",
                ));
            }
            let (guard, res) = self
                .cv
                .wait_timeout(count, deadline - now)
                .map_err(|_| Error::new(libc::EIO, "sync recall gate poisoned"))?;
            count = guard;
            if res.timed_out() && *count >= self.limit {
                return Err(Error::new(
                    libc::EBUSY,
                    "sync coherence recall waiter budget saturated",
                ));
            }
        }
        *count += 1;
        Ok(SyncRecallPermit { gate: self })
    }
}

pub struct SyncRecallPermit<'a> {
    gate: &'a SyncRecallGate,
}

impl Drop for SyncRecallPermit<'_> {
    fn drop(&mut self) {
        if let Ok(mut count) = self.gate.in_use.lock() {
            *count = count.saturating_sub(1);
            self.gate.cv.notify_one();
        }
    }
}

/// Shared wakeup primitive for an in-flight `RecallToShared` transition.
/// Supports both zero-thread-blocking async waiters (`tokio::sync::Notify`)
/// and bounded sync waiters (`Mutex<bool> + Condvar`) with zero lost wakeups.
struct RecallSignal {
    done: AtomicBool,
    async_notify: Notify,
    sync_done: Mutex<bool>,
    sync_cv: Condvar,
}

impl RecallSignal {
    fn new() -> Self {
        Self {
            done: AtomicBool::new(false),
            async_notify: Notify::new(),
            sync_done: Mutex::new(false),
            sync_cv: Condvar::new(),
        }
    }

    fn mark_done(&self) {
        self.done.store(true, Ordering::Release);
        self.async_notify.notify_waiters();
        if let Ok(mut done) = self.sync_done.lock() {
            *done = true;
            self.sync_cv.notify_all();
        }
    }

    async fn wait_async(&self, deadline: Instant) -> bool {
        loop {
            let notified = self.async_notify.notified();
            tokio::pin!(notified);
            // Register interest BEFORE reading `done` so no wakeup can be missed.
            notified.as_mut().enable();
            if self.done.load(Ordering::Acquire) {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return self.done.load(Ordering::Acquire);
            }
            match tokio::time::timeout(deadline - now, notified).await {
                Ok(()) => {
                    if self.done.load(Ordering::Acquire) {
                        return true;
                    }
                }
                Err(_) => return self.done.load(Ordering::Acquire),
            }
        }
    }

    fn wait_blocking(&self, deadline: Instant) -> bool {
        if self.done.load(Ordering::Acquire) {
            return true;
        }
        let Ok(mut done) = self.sync_done.lock() else {
            return true;
        };
        while !*done {
            let now = Instant::now();
            if now >= deadline {
                return *done;
            }
            let Ok((guard, res)) = self.sync_cv.wait_timeout(done, deadline - now) else {
                return true;
            };
            done = guard;
            if res.timed_out() {
                return *done;
            }
        }
        true
    }
}

struct ActiveRecall {
    target_epoch: u64,
    deadline: Instant,
    signal: Arc<RecallSignal>,
}

struct CoherenceSession {
    mount_id: u64,
    uid: u32,
    root_ino: u64,
    client_kind: CoherenceClientKind,
    wants_single_writer: bool,
    mode: CoherenceMode,
    lease_epoch: u64,
    lease_ttl: Duration,
    last_seen: Instant,
    last_conflict_ns: u64,
    fenced_below_epoch: u64,
    recall: Option<ActiveRecall>,
    /// Other live `mount_id`s whose `root_ino` intersects this session's
    /// `root_ino` (computed in `register_or_renew_lease` Phase 2 under `fs.read()`).
    overlapping_mounts: HashSet<u64>,
    /// `inner.sessions_version` when this session's `overlapping_mounts` was
    /// last computed; paired with `overlap_dirty` to allow O(1) routine heartbeats.
    last_overlap_version: u64,
    /// Set to `true` when another session's insert/root-change/release/expiry
    /// mutated this session's `overlapping_mounts` (or on fail-closed churn).
    overlap_dirty: bool,
    /// Set to `true` if this mount ever accessed an inode intersecting another
    /// registered session, disabling disjoint-origin mutation elision for it.
    touched_foreign_subtree: bool,
    /// Highest `inner.seq` of any event relevant to this session (control
    /// events for it, mutations from overlapping mounts, or external/anonymous
    /// mutations while not in an unbroken `SingleWriter` lease).
    last_relevant_seq: u64,
    /// Strictly increasing bounded log of recent seqs relevant to this session,
    /// plus `relevant_overflow_seq` if the log itself ever rolled past
    /// `SESSION_RELEVANT_CAP`. Enables exact O(log K) lag/overflow checks.
    relevant_seqs: VecDeque<u64>,
    relevant_overflow_seq: u64,
}

impl CoherenceSession {
    fn record_relevant_seq(&mut self, seq: u64) {
        self.last_relevant_seq = seq;
        if self.relevant_seqs.len() >= SESSION_RELEVANT_CAP {
            if let Some(evicted) = self.relevant_seqs.pop_front() {
                self.relevant_overflow_seq = self.relevant_overflow_seq.max(evicted);
            }
        }
        self.relevant_seqs.push_back(seq);
    }

    /// Returns `true` iff any event relevant to this session may have fallen in
    /// the dropped sequence range `(since_seq, dropped_through_seq]`.
    fn missed_relevant_in_range(&self, since_seq: u64, dropped_through_seq: u64) -> bool {
        if dropped_through_seq <= since_seq {
            return false;
        }
        if self.relevant_overflow_seq > since_seq {
            return true;
        }
        let idx = self.relevant_seqs.partition_point(|&seq| seq <= since_seq);
        self.relevant_seqs
            .get(idx)
            .is_some_and(|&first_after| first_after <= dropped_through_seq)
    }
}

struct CoherenceInner {
    sessions: HashMap<u64, CoherenceSession>,
    /// Secondary index mapping `root_ino -> set of mount_ids` rooted at that inode.
    sessions_by_root: HashMap<u64, HashSet<u64>>,
    /// Subset of `mount_id`s rooted at filesystem root (`root_ino == 1`).
    root_mount_ids: HashSet<u64>,
    /// Expired `mount_id`s queued by lazy or periodic expiration until drained
    /// by `CoherenceHub::expire_sessions()` so `reap_grpc_handles` never misses
    /// a lazily-expired session.
    pending_expired_mounts: Vec<u64>,
    pending_expired_set: HashSet<u64>,
    /// Monotonically incremented on every session insert, removal, `root_ino`
    /// change, overlap change, mode transition, or recall initiation to prevent
    /// TOCTOU races across the Phase 1 -> `fs.read()` -> Phase 3 lock-order split.
    sessions_version: u64,
    ring: VecDeque<CoherenceEvent>,
    seq: u64,
    fenced_epochs: HashSet<(u64, u64)>,
    fenced_order: VecDeque<(u64, u64)>,
    /// Active NDJSON stream subscriber refcounts keyed by `mount_id`.
    stream_subscriber_mounts: HashMap<u64, usize>,
}

impl CoherenceInner {
    fn index_insert(&mut self, mount_id: u64, root_ino: u64) {
        self.sessions_by_root
            .entry(root_ino)
            .or_default()
            .insert(mount_id);
        if root_ino == 1 {
            self.root_mount_ids.insert(mount_id);
        }
    }

    fn index_remove(&mut self, mount_id: u64, root_ino: u64) {
        if let Some(set) = self.sessions_by_root.get_mut(&root_ino) {
            set.remove(&mount_id);
            if set.is_empty() {
                self.sessions_by_root.remove(&root_ino);
            }
        }
        if root_ino == 1 {
            self.root_mount_ids.remove(&mount_id);
        }
    }

    fn index_move(&mut self, mount_id: u64, old_root: u64, new_root: u64) {
        if old_root != new_root {
            self.index_remove(mount_id, old_root);
            self.index_insert(mount_id, new_root);
        }
    }

    fn queue_expired_mount(&mut self, mount_id: u64) {
        if mount_id == 0 {
            return;
        }
        if self.pending_expired_set.insert(mount_id) {
            if self.pending_expired_mounts.len() >= MAX_PENDING_EXPIRED_MOUNTS {
                if let Some(evicted) = self.pending_expired_mounts.first().copied() {
                    self.pending_expired_mounts.remove(0);
                    self.pending_expired_set.remove(&evicted);
                }
            }
            self.pending_expired_mounts.push(mount_id);
        }
    }

    fn clear_pending_expired_mount(&mut self, mount_id: u64) {
        if self.pending_expired_set.remove(&mount_id) {
            self.pending_expired_mounts.retain(|&m| m != mount_id);
        }
    }

    fn drain_pending_expired_mounts(&mut self) -> Vec<u64> {
        self.pending_expired_set.clear();
        std::mem::take(&mut self.pending_expired_mounts)
    }

    /// Snapshot compact root-inode index excluding `exclude_mount_id` (if != 0).
    fn snapshot_roots_excluding(&self, exclude_mount_id: u64) -> HashMap<u64, Vec<u64>> {
        let mut by_root = HashMap::with_capacity(self.sessions_by_root.len());
        for (&root_ino, mids) in &self.sessions_by_root {
            let mut list = Vec::with_capacity(mids.len());
            for &mid in mids {
                if exclude_mount_id == 0 || mid != exclude_mount_id {
                    list.push(mid);
                }
            }
            if !list.is_empty() {
                by_root.insert(root_ino, list);
            }
        }
        by_root
    }
}

#[derive(Clone, Copy)]
struct CandidateSession {
    mount_id: u64,
    root_ino: u64,
    is_single_writer: bool,
}

#[derive(Clone)]
struct SessionMeta {
    mount_id: u64,
    root_ino: u64,
    touched_foreign_subtree: bool,
    overlapping_mounts: Vec<u64>,
}

struct SessionTableSnapshot {
    version: u64,
    /// Root-inode indexed lookup of active `SingleWriter` sessions plus
    /// non-root `SharedCoherent` idle re-promotion candidates, enabling
    /// O(depth) ancestry matching during Phase 2.
    candidates_by_root: HashMap<u64, Vec<CandidateSession>>,
    /// Candidates rooted at filesystem root (`root_ino == 1`) for O(1) check.
    root_candidates: Vec<CandidateSession>,
    /// O(1) candidate count & sole-mount shortcuts (avoiding O(M) Phase 1 scan).
    candidate_count: usize,
    sw_candidate_count: usize,
    sole_candidate_mount_id: u64,
    sole_sw_candidate_mount_id: u64,
    /// All live sessions sorted by `mount_id` for O(log N) lock-free lookups.
    sessions: Vec<SessionMeta>,
    /// Sorted `mount_id`s of registered sessions disjoint from every other
    /// registered session (`overlapping_mounts.is_empty() && !touched_foreign_subtree`).
    disjoint_elidable_mounts: Vec<u64>,
    /// Precomputed: `true` iff every pair of live sessions has disjoint subtrees.
    all_sessions_disjoint: bool,
}

impl SessionTableSnapshot {
    fn empty() -> Self {
        Self {
            version: 0,
            candidates_by_root: HashMap::new(),
            root_candidates: Vec::new(),
            candidate_count: 0,
            sw_candidate_count: 0,
            sole_candidate_mount_id: 0,
            sole_sw_candidate_mount_id: 0,
            sessions: Vec::new(),
            disjoint_elidable_mounts: Vec::new(),
            all_sessions_disjoint: true,
        }
    }

    #[inline]
    fn has_other_candidates(&self, caller_mount_id: u64) -> (bool, bool) {
        let has_other = self.candidate_count > 1
            || (self.candidate_count == 1
                && (caller_mount_id == 0 || self.sole_candidate_mount_id != caller_mount_id));
        let has_sw = self.sw_candidate_count > 1
            || (self.sw_candidate_count == 1
                && (caller_mount_id == 0 || self.sole_sw_candidate_mount_id != caller_mount_id));
        (has_other, has_sw)
    }

    #[inline]
    fn find_session(&self, mount_id: u64) -> Option<&SessionMeta> {
        self.sessions
            .binary_search_by_key(&mount_id, |s| s.mount_id)
            .ok()
            .map(|idx| &self.sessions[idx])
    }
}

pub(crate) struct PendingRecallWait {
    mount_id: u64,
    target_epoch: u64,
    deadline: Instant,
    signal: Arc<RecallSignal>,
}

#[cfg(test)]
impl PendingRecallWait {
    pub(crate) fn mount_id(&self) -> u64 {
        self.mount_id
    }

    pub(crate) fn target_epoch(&self) -> u64 {
        self.target_epoch
    }
}

/// RAII guard tracking an active NDJSON coherence stream subscriber.
/// Ensures `total_stream_subscribers`, `anonymous_stream_subscribers`, and
/// `unregistered_stream_subscribers` are always decremented when the stream
/// fails to start, disconnects, times out, or is dropped.
pub(crate) struct StreamSubscriberGuard {
    hub: Arc<CoherenceHub>,
    mount_id: u64,
    is_anonymous: bool,
}

impl Drop for StreamSubscriberGuard {
    fn drop(&mut self) {
        self.hub
            .total_stream_subscribers
            .fetch_sub(1, Ordering::AcqRel);
        if self.is_anonymous {
            self.hub
                .anonymous_stream_subscribers
                .fetch_sub(1, Ordering::AcqRel);
        }
        if let Ok(mut inner) = self.hub.inner.lock() {
            if let Some(cnt) = inner.stream_subscriber_mounts.get_mut(&self.mount_id) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    inner.stream_subscriber_mounts.remove(&self.mount_id);
                }
            }
            self.hub.sync_unregistered_stream_subscribers_locked(&inner);
        }
    }
}

fn parse_recall_timeout_ms(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_RECALL_TIMEOUT_MS)
        .clamp(10, MAX_RECALL_TIMEOUT_MS)
}

pub struct CoherenceHub {
    /// Fast-path atomic count of live `SingleWriter` sessions (~2 ns when 0).
    active_single_writers: AtomicU64,
    /// Fast-path atomic count of live sessions rooted at filesystem root (`root_ino == 1`).
    active_root_sessions: AtomicU64,
    /// Fast-path atomic count of non-root `SharedCoherent` sessions that want
    /// `SingleWriter` and have no active recall (eligible for idle re-promotion).
    shared_repromote_candidates: AtomicU64,
    /// Fast-path atomic count of `SharedCoherent` sessions that want
    /// `SingleWriter`, have no active recall, and have `overlapping_mounts.is_empty()`.
    /// Enables the 1s `try_repromote_idle` timer to return in ~2ns when 0.
    repromotable_shared_sessions: AtomicU64,
    /// Fast-path atomic count of all live coherence sessions (`sessions.len()`).
    active_sessions: AtomicU64,
    /// Monotonic origin timestamp for compact atomic `earliest_expiry_ms`.
    created_at: Instant,
    /// Earliest session lease expiry in ms since `created_at` (`u64::MAX` if no sessions).
    /// Stored atomically outside `SessionTableSnapshot` so refreshing expiry after
    /// O(1) heartbeats never rebuilds the snapshot.
    earliest_expiry_ms: AtomicU64,
    /// Mount ID of the sole live session when `sessions.len() == 1`, else `0`.
    sole_session_mount_id: AtomicU64,
    /// Earliest wall-clock timestamp (ns) when a sole `SharedCoherent` session
    /// that wants `SingleWriter` and has no active recall becomes eligible for
    /// conflict-cooldown re-promotion; `u64::MAX` when not eligible (e.g., already
    /// `SingleWriter`, `!wants_single_writer`, recalling, or `sessions.len() != 1`).
    sole_repromote_eligible_at_ns: AtomicU64,
    /// Active stateless (`mount_id == 0`) NDJSON stream subscribers.
    anonymous_stream_subscribers: AtomicU64,
    /// Active NDJSON stream subscribers whose `mount_id == 0` or not currently
    /// registered in `inner.sessions`.
    unregistered_stream_subscribers: AtomicU64,
    /// Total active NDJSON stream subscribers across all mount IDs.
    total_stream_subscribers: AtomicU64,
    /// Lock-free mirror of `CoherenceInner::sessions_version` (stored with
    /// `SeqCst` before swapping `session_snapshot` so Phase 3 skips are exact).
    sessions_version: AtomicU64,
    /// Read-mostly snapshot of active candidate sessions & pairwise disjointness,
    /// updated ONLY on session register/unregister/expire/promote/demote/recall.
    session_snapshot: std::sync::RwLock<Arc<SessionTableSnapshot>>,
    #[cfg(test)]
    phase3_locks_total: AtomicU64,
    #[cfg(test)]
    heartbeat_fast_paths_total: AtomicU64,
    #[cfg(test)]
    snapshot_rebuilds_total: AtomicU64,
    /// Last timestamp (ns) when a stateless (`mount_id == 0`) observer polled
    /// `/api/v1/coherence/events`. Kept at `0` when no anonymous poller is active.
    last_anonymous_poll_ns: AtomicU64,
    /// Last timestamp (ns) when a client other than `sole_session_mount_id`
    /// (including stateless S3/HTTP with `mount_id == 0`) touched the server.
    last_other_activity_ns: AtomicU64,
    /// Lock-free mirror of the latest emitted event sequence.
    current_seq: AtomicU64,
    /// Strictly monotonic epoch generator for leases and recalls.
    next_epoch: AtomicU64,
    /// Fast-path atomic count of fenced `(mount_id, epoch)` records.
    fenced_count: AtomicU64,
    /// Metrics counters.
    recalls_total: AtomicU64,
    recall_timeouts_total: AtomicU64,
    repromotions_total: AtomicU64,
    events_emitted_total: AtomicU64,
    fenced_rejects_total: AtomicU64,
    /// Configurable timeouts.
    recall_timeout: Duration,
    repromote_cooldown: Duration,
    /// Live async push broadcaster for `GET /api/v1/coherence/stream`.
    tx: broadcast::Sender<CoherenceEvent>,
    /// Actual bound `ip:port` of `coherence_listen`, if started.
    listen_addr: std::sync::OnceLock<String>,
    /// Optional off-lock cold-page loader installed by `State` so ancestry walks
    /// fault cold parent pages without holding `fs` or `coherence.inner`.
    page_store: std::sync::OnceLock<Arc<crate::page_store::PageStore>>,
    /// Protected state — NEVER hold across `fs.read()` or `fs.lock()`!
    inner: Mutex<CoherenceInner>,
}

impl Default for CoherenceHub {
    fn default() -> Self {
        Self::new()
    }
}

impl CoherenceHub {
    pub fn new() -> Self {
        let recall_ms = parse_recall_timeout_ms(
            std::env::var("DTFS_COHERENCE_RECALL_TIMEOUT_MS")
                .ok()
                .as_deref(),
        );
        let repromote_ms = std::env::var("DTFS_COHERENCE_REPROMOTE_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_REPROMOTE_COOLDOWN_MS);
        Self::with_timeouts(
            Duration::from_millis(recall_ms),
            Duration::from_millis(repromote_ms),
        )
    }

    pub fn with_timeouts(recall_timeout: Duration, repromote_cooldown: Duration) -> Self {
        let clamped_recall = recall_timeout
            .max(Duration::from_millis(10))
            .min(Duration::from_millis(MAX_RECALL_TIMEOUT_MS));
        let (tx, _rx) = broadcast::channel(COHERENCE_BROADCAST_CAP);
        Self {
            active_single_writers: AtomicU64::new(0),
            active_root_sessions: AtomicU64::new(0),
            shared_repromote_candidates: AtomicU64::new(0),
            repromotable_shared_sessions: AtomicU64::new(0),
            active_sessions: AtomicU64::new(0),
            created_at: Instant::now(),
            earliest_expiry_ms: AtomicU64::new(u64::MAX),
            sole_session_mount_id: AtomicU64::new(0),
            sole_repromote_eligible_at_ns: AtomicU64::new(u64::MAX),
            anonymous_stream_subscribers: AtomicU64::new(0),
            unregistered_stream_subscribers: AtomicU64::new(0),
            total_stream_subscribers: AtomicU64::new(0),
            sessions_version: AtomicU64::new(0),
            session_snapshot: std::sync::RwLock::new(Arc::new(SessionTableSnapshot::empty())),
            #[cfg(test)]
            phase3_locks_total: AtomicU64::new(0),
            #[cfg(test)]
            heartbeat_fast_paths_total: AtomicU64::new(0),
            #[cfg(test)]
            snapshot_rebuilds_total: AtomicU64::new(0),
            last_anonymous_poll_ns: AtomicU64::new(0),
            last_other_activity_ns: AtomicU64::new(0),
            current_seq: AtomicU64::new(0),
            next_epoch: AtomicU64::new(1),
            fenced_count: AtomicU64::new(0),
            recalls_total: AtomicU64::new(0),
            recall_timeouts_total: AtomicU64::new(0),
            repromotions_total: AtomicU64::new(0),
            events_emitted_total: AtomicU64::new(0),
            fenced_rejects_total: AtomicU64::new(0),
            recall_timeout: clamped_recall,
            repromote_cooldown,
            tx,
            listen_addr: std::sync::OnceLock::new(),
            page_store: std::sync::OnceLock::new(),
            inner: Mutex::new(CoherenceInner {
                sessions: HashMap::new(),
                sessions_by_root: HashMap::new(),
                root_mount_ids: HashSet::new(),
                pending_expired_mounts: Vec::new(),
                pending_expired_set: HashSet::new(),
                sessions_version: 0,
                ring: VecDeque::with_capacity(256),
                seq: 0,
                fenced_epochs: HashSet::new(),
                fenced_order: VecDeque::new(),
                stream_subscriber_mounts: HashMap::new(),
            }),
        }
    }

    fn alloc_epoch(&self) -> u64 {
        self.next_epoch.fetch_add(1, Ordering::AcqRel)
    }

    pub fn current_seq(&self) -> u64 {
        self.current_seq.load(Ordering::Acquire)
    }

    pub fn active_single_writers(&self) -> u64 {
        self.active_single_writers.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    pub fn active_root_sessions(&self) -> u64 {
        self.active_root_sessions.load(Ordering::Acquire)
    }

    pub fn set_page_store(&self, page_store: Arc<crate::page_store::PageStore>) {
        let _ = self.page_store.set(page_store);
    }

    fn dedup_cold_misses(misses: &mut Vec<ColdInodeMiss>) {
        misses.sort_unstable_by_key(|(pid, _, ino)| (*pid, *ino));
        misses.dedup_by_key(|(pid, _, ino)| (*pid, *ino));
    }

    fn cold_misses_to_page_fault(misses: &[ColdInodeMiss]) -> Error {
        let mut pages: Vec<(u64, String)> = misses
            .iter()
            .map(|(pid, dig, _)| (*pid, dig.clone()))
            .collect();
        pages.sort_by_key(|(pid, _)| *pid);
        pages.dedup_by_key(|(pid, _)| *pid);
        Error::page_fault_batch(pages)
    }

    /// Resolve `ino` for read-only ancestry/path traversal WITHOUT promoting
    /// any evicted 4,096-inode cold page into `Fs::tree.inodes`.
    ///
    /// - Hot inode -> `Present(node)`
    /// - Missing inode -> `Missing`
    /// - Cold inode:
    ///   1. Reuses `cold_cache` when `(page_id, digest)` matches.
    ///   2. Otherwise, if `inline_raw_store` is `Some(ps)`, probes `RawPageCache`
    ///      inline (~1 µs, zero disk/BOS I/O) and caches the decoded inode.
    ///   3. On raw-LRU miss (or `inline_raw_store.is_none()`), appends
    ///      `(page_id, digest, ino)` to `cold_misses` and returns `ColdMiss`.
    fn lookup_ancestry_inode(
        fs: &dtfs_core::fs::Fs,
        ino: u64,
        cold_cache: &mut ColdInodeCache,
        inline_raw_store: Option<&crate::page_store::PageStore>,
        cold_misses: &mut Vec<ColdInodeMiss>,
    ) -> Result<ResolvedAncestryInode> {
        match fs.inode_or_cold_ref(ino) {
            HotOrColdInode::Hot(node) => Ok(ResolvedAncestryInode::Present(node)),
            HotOrColdInode::Missing => Ok(ResolvedAncestryInode::Missing),
            HotOrColdInode::Cold { page_id, digest } => {
                if let Some((cached_pid, cached_dig, cached_node)) = cold_cache.get(&ino) {
                    if *cached_pid == page_id && *cached_dig == digest {
                        return Ok(match cached_node {
                            Some(node) => ResolvedAncestryInode::Present(Arc::clone(node)),
                            None => ResolvedAncestryInode::Missing,
                        });
                    }
                }
                if let Some(ps) = inline_raw_store {
                    if let Some(decoded) = ps.try_read_cold_inode_raw_hit(page_id, &digest, ino)? {
                        cold_cache.insert(ino, (page_id, digest, decoded.clone()));
                        return Ok(match decoded {
                            Some(node) => ResolvedAncestryInode::Present(node),
                            None => ResolvedAncestryInode::Missing,
                        });
                    }
                }
                cold_misses.push((page_id, digest, ino));
                Ok(ResolvedAncestryInode::ColdMiss)
            }
        }
    }

    /// Populate `cold_cache` strictly OFF-LOCK using zero-lock single-inode or
    /// batch cold point-reads (NEVER `resolve_cold_page_faults_with`).
    fn populate_cold_cache(
        ps: &crate::page_store::PageStore,
        cold_cache: &mut ColdInodeCache,
        misses: &[ColdInodeMiss],
    ) -> Result<()> {
        if misses.is_empty() {
            return Ok(());
        }
        if misses.len() == 1 {
            let (pid, ref dig, ino) = misses[0];
            let decoded = ps.read_cold_inode(pid, dig, ino)?;
            cold_cache.insert(ino, (pid, dig.clone(), decoded));
            return Ok(());
        }
        let decoded = ps.read_cold_inodes_batch(misses)?;
        for (pid, dig, ino) in misses {
            let opt = decoded.get(ino).cloned().unwrap_or(None);
            cold_cache.insert(*ino, (*pid, dig.clone(), opt));
        }
        Ok(())
    }

    /// Lock-free check for whether an incoming access needs subtree recall or
    /// per-session conflict tracking (`SingleWriter` active OR a non-root
    /// `SharedCoherent` session waiting on idle re-promotion cooldown).
    #[inline]
    pub fn needs_access_check(&self) -> bool {
        self.active_single_writers.load(Ordering::Acquire) > 0
            || self.shared_repromote_candidates.load(Ordering::Acquire) > 0
    }

    pub fn events_emitted_total(&self) -> u64 {
        self.events_emitted_total.load(Ordering::Relaxed)
    }

    pub fn anonymous_stream_subscribers(&self) -> u64 {
        self.anonymous_stream_subscribers.load(Ordering::Acquire)
    }

    pub(crate) fn track_stream_subscriber(
        self: &Arc<Self>,
        mount_id: u64,
    ) -> StreamSubscriberGuard {
        let is_anonymous = mount_id == 0;
        self.total_stream_subscribers.fetch_add(1, Ordering::AcqRel);
        if is_anonymous {
            self.anonymous_stream_subscribers
                .fetch_add(1, Ordering::AcqRel);
        }
        if let Ok(mut inner) = self.inner.lock() {
            *inner.stream_subscriber_mounts.entry(mount_id).or_insert(0) += 1;
            self.sync_unregistered_stream_subscribers_locked(&inner);
        }
        StreamSubscriberGuard {
            hub: Arc::clone(self),
            mount_id,
            is_anonymous,
        }
    }

    fn sync_unregistered_stream_subscribers_locked(&self, inner: &CoherenceInner) {
        let unreg: u64 = inner
            .stream_subscriber_mounts
            .iter()
            .filter(|&(&mid, _)| mid == 0 || !inner.sessions.contains_key(&mid))
            .map(|(_, &cnt)| cnt as u64)
            .sum();
        self.unregistered_stream_subscribers
            .store(unreg, Ordering::Release);
    }

    #[inline]
    fn load_session_snapshot(&self) -> Arc<SessionTableSnapshot> {
        match self.session_snapshot.read() {
            Ok(guard) => Arc::clone(&*guard),
            Err(poisoned) => Arc::clone(&*poisoned.into_inner()),
        }
    }

    #[cfg(test)]
    pub fn all_sessions_disjoint(&self) -> bool {
        self.load_session_snapshot().all_sessions_disjoint
    }

    #[inline]
    fn instant_to_ms(&self, t: Instant) -> u64 {
        t.saturating_duration_since(self.created_at)
            .as_millis()
            .min(u64::MAX as u128 - 1) as u64
    }

    fn refresh_earliest_expiry_locked(&self, inner: &CoherenceInner) {
        let min_ms = inner
            .sessions
            .values()
            .map(|s| self.instant_to_ms(s.last_seen + s.lease_ttl))
            .min()
            .unwrap_or(u64::MAX);
        self.earliest_expiry_ms.store(min_ms, Ordering::Release);
    }

    #[cfg(test)]
    pub fn phase3_locks_total(&self) -> u64 {
        self.phase3_locks_total.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn heartbeat_fast_paths_total(&self) -> u64 {
        self.heartbeat_fast_paths_total.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn snapshot_rebuilds_total(&self) -> u64 {
        self.snapshot_rebuilds_total.load(Ordering::Relaxed)
    }

    pub fn set_listen_addr(&self, addr: String) {
        let _ = self.listen_addr.set(addr);
    }

    pub fn listen_addr(&self) -> Option<&str> {
        self.listen_addr.get().map(String::as_str)
    }

    /// Lock-free recording of activity from `caller_mount_id` for root-mounted
    /// (`root_ino == 1`) sessions so an idle root session does not prematurely
    /// re-promote while stateless S3 or another client is actively reading/writing.
    ///
    /// Ignored when no root-mounted session exists (`active_root_sessions == 0`):
    /// - Pre-mount provisioning calls (e.g. CSI `CreateVolume` / `chown "/"`)
    ///   do not block the first mount from immediately entering `SingleWriter`.
    /// - Disjoint PVC mounts (`/.csidata/<pvc-a>` vs `/.csidata/<pvc-b>`) track
    ///   conflicts strictly per-session (`session.last_conflict_ns`), so activity
    ///   on another PVC never poisons a disjoint PVC's `SingleWriter` grant or
    ///   idle re-promotion.
    pub fn note_external_activity(&self, caller_mount_id: u64) {
        if self.active_root_sessions.load(Ordering::Relaxed) == 0 {
            return;
        }
        let sole = self.sole_session_mount_id.load(Ordering::Relaxed);
        if caller_mount_id == 0 || (sole != 0 && caller_mount_id != sole) {
            self.last_other_activity_ns
                .store(now_ns(), Ordering::Relaxed);
        }
    }

    /// Subtree intersection test under `&Fs`:
    /// - Point/child operations (`tree_wide == false`): true only when `check_ino`
    ///   is AT or INSIDE `session_root_ino` (`fs.is_ancestor(session_root_ino, check_ino)`),
    ///   so `stat("/")` or `readdir("/.csidata")` never falsely recalls child PVCs.
    /// - Tree-wide/destructive operations (`tree_wide == true`, e.g. `rename`,
    ///   `remove_tree`, `clone`, `snapshot`, lease registration): bidirectional
    ///   (`fs.is_ancestor(session_root_ino, check_ino) || fs.is_ancestor(check_ino, session_root_ino)`).
    #[inline]
    fn subtree_intersects(
        fs: &impl Ancestry,
        session_root_ino: u64,
        check_ino: u64,
        tree_wide: bool,
    ) -> bool {
        fs.is_ancestor(session_root_ino, check_ino)
            || (tree_wide && fs.is_ancestor(check_ino, session_root_ino))
    }

    /// Cold-safe ancestry check under `&Fs`: returns `Err(Error::page_fault)`
    /// whenever `fs.has_cold_pages()` is true and any hop hits a cold page,
    /// preventing silent `false` results on evicted parents.
    fn is_ancestor_checked(
        fs: &dtfs_core::fs::Fs,
        ancestor: u64,
        descendant: u64,
    ) -> Result<bool> {
        if !fs.has_cold_pages() {
            return Ok(fs.is_ancestor(ancestor, descendant));
        }
        if ancestor == descendant {
            return Ok(true);
        }
        let mut at = descendant;
        for _ in 0..MAX_ANCESTRY_DEPTH {
            let node = match fs.inode(at) {
                Ok(n) => n,
                Err(err) if err.is_page_fault() => return Err(err),
                Err(_) => return Ok(false),
            };
            if node.parent == 0 || node.parent == at {
                return Ok(false);
            }
            at = node.parent;
            if at == ancestor {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Zero-promotion cold-safe ancestry check under `&Fs`: resolves cold hops
    /// via `cold_cache` / `inline_raw_store`, recording misses in `cold_misses`
    /// without faulting 4,096-inode pages into `Fs::tree.inodes`.
    fn is_ancestor_with_cold(
        fs: &dtfs_core::fs::Fs,
        ancestor: u64,
        descendant: u64,
        cold_cache: &mut ColdInodeCache,
        inline_raw_store: Option<&crate::page_store::PageStore>,
        cold_misses: &mut Vec<ColdInodeMiss>,
    ) -> Result<bool> {
        if !fs.has_cold_pages() {
            return Ok(fs.is_ancestor(ancestor, descendant));
        }
        if ancestor == descendant {
            return Ok(true);
        }
        let mut at = descendant;
        for _ in 0..MAX_ANCESTRY_DEPTH {
            match Self::lookup_ancestry_inode(fs, at, cold_cache, inline_raw_store, cold_misses)? {
                ResolvedAncestryInode::Present(node) => {
                    if node.parent == 0 || node.parent == at {
                        return Ok(false);
                    }
                    at = node.parent;
                    if at == ancestor {
                        return Ok(true);
                    }
                }
                ResolvedAncestryInode::Missing | ResolvedAncestryInode::ColdMiss => {
                    return Ok(false);
                }
            }
        }
        Ok(false)
    }

    /// Hot-only ancestry check for `should_deliver_stream_event`: returns `None`
    /// when a cold page prevents proving disjointness so the caller fails closed
    /// (delivers the event).
    fn subtree_intersects_hot_only(
        fs: &dtfs_core::fs::Fs,
        session_root_ino: u64,
        check_ino: u64,
        tree_wide: bool,
    ) -> Option<bool> {
        if !fs.has_cold_pages() {
            return Some(Self::subtree_intersects(
                fs,
                session_root_ino,
                check_ino,
                tree_wide,
            ));
        }
        let a = Self::is_ancestor_checked(fs, session_root_ino, check_ino).ok()?;
        if a {
            return Some(true);
        }
        if tree_wide {
            return Self::is_ancestor_checked(fs, check_ino, session_root_ino).ok();
        }
        Some(false)
    }

    /// Resolve the deepest existing ancestor inode of `path` under a brief
    /// `fs.read()` (called ONLY when `coherence.inner` is NOT held!).
    #[allow(dead_code)]
    pub fn resolve_nearest_existing_ino(fs_cell: &FsCell, path: &str) -> u64 {
        Self::resolve_nearest_existing_ino_with(fs_cell, None, path)
    }

    /// Cold-page fault-safe variant of [`Self::resolve_nearest_existing_ino`]
    /// using this hub's installed [`crate::page_store::PageStore`].
    pub fn resolve_nearest_existing_ino_faultable(&self, fs_cell: &FsCell, path: &str) -> u64 {
        Self::resolve_nearest_existing_ino_with(fs_cell, self.page_store.get().map(Arc::as_ref), path)
    }

    fn resolve_nearest_existing_ino_with(
        fs_cell: &FsCell,
        page_store: Option<&crate::page_store::PageStore>,
        path: &str,
    ) -> u64 {
        let trimmed = path.trim_end_matches('/');
        let mut cold_cache = ColdInodeCache::new();
        for _ in 0..=crate::page_store::MAX_PAGE_FAULT_RETRIES {
            let outcome: std::result::Result<u64, Vec<ColdInodeMiss>> = {
                let Ok(fs) = fs_cell.read() else {
                    return 1;
                };
                let mut at = fs.tree().root;
                if trimmed.is_empty() || trimmed == "/" {
                    return at;
                }
                let mut cold_misses: Vec<ColdInodeMiss> = Vec::new();
                for part in trimmed.trim_start_matches('/').split('/') {
                    if part.is_empty() || part == "." || part == ".." {
                        break;
                    }
                    let node = match Self::lookup_ancestry_inode(
                        &*fs,
                        at,
                        &mut cold_cache,
                        page_store,
                        &mut cold_misses,
                    ) {
                        Ok(ResolvedAncestryInode::Present(n)) => n,
                        Ok(ResolvedAncestryInode::Missing | ResolvedAncestryInode::ColdMiss) => {
                            break;
                        }
                        Err(_) => return 1,
                    };
                    if node.stat.kind != Kind::Dir {
                        break;
                    }
                    match node.children.get(part) {
                        Some(&child) => at = child,
                        None => break,
                    }
                }
                if !cold_misses.is_empty() {
                    Self::dedup_cold_misses(&mut cold_misses);
                    Err(cold_misses)
                } else {
                    Ok(at)
                }
            };
            match outcome {
                Ok(ino) => return ino,
                Err(misses) => {
                    let Some(ps) = page_store else {
                        return 1;
                    };
                    if Self::populate_cold_cache(ps, &mut cold_cache, &misses).is_err() {
                        return 1;
                    }
                }
            }
        }
        1
    }

    fn sync_gauges_locked(&self, inner: &CoherenceInner) {
        #[cfg(test)]
        self.snapshot_rebuilds_total.fetch_add(1, Ordering::Relaxed);
        let mut sw = 0u64;
        let mut shared_repromote = 0u64;
        let mut repromotable_shared = 0u64;
        let mut candidates_by_root: HashMap<u64, Vec<CandidateSession>> = HashMap::new();
        let mut root_candidates: Vec<CandidateSession> = Vec::new();
        let mut candidate_count: usize = 0;
        let mut sw_candidate_count: usize = 0;
        let mut sole_candidate_mount_id: u64 = 0;
        let mut sole_sw_candidate_mount_id: u64 = 0;
        let mut sessions = Vec::with_capacity(inner.sessions.len());
        let mut disjoint_elidable_mounts = Vec::new();
        let mut earliest_expiry_ms: u64 = u64::MAX;
        let mut all_sessions_disjoint = true;

        for s in inner.sessions.values() {
            let mut push_candidate = |cand: CandidateSession| {
                candidate_count += 1;
                sole_candidate_mount_id = if candidate_count == 1 {
                    cand.mount_id
                } else {
                    0
                };
                if cand.is_single_writer {
                    sw_candidate_count += 1;
                    sole_sw_candidate_mount_id = if sw_candidate_count == 1 {
                        cand.mount_id
                    } else {
                        0
                    };
                }
                if cand.root_ino == 1 {
                    root_candidates.push(cand);
                } else {
                    candidates_by_root
                        .entry(cand.root_ino)
                        .or_default()
                        .push(cand);
                }
            };
            if s.mode == CoherenceMode::SingleWriter {
                sw += 1;
                push_candidate(CandidateSession {
                    mount_id: s.mount_id,
                    root_ino: s.root_ino,
                    is_single_writer: true,
                });
            }
            if s.root_ino != 1
                && s.mode == CoherenceMode::SharedCoherent
                && s.wants_single_writer
                && s.recall.is_none()
            {
                shared_repromote += 1;
                push_candidate(CandidateSession {
                    mount_id: s.mount_id,
                    root_ino: s.root_ino,
                    is_single_writer: false,
                });
            }
            if s.mode == CoherenceMode::SharedCoherent
                && s.wants_single_writer
                && s.recall.is_none()
                && s.overlapping_mounts.is_empty()
            {
                repromotable_shared += 1;
            }
            let exp_ms = self.instant_to_ms(s.last_seen + s.lease_ttl);
            earliest_expiry_ms = earliest_expiry_ms.min(exp_ms);
            if !s.overlapping_mounts.is_empty() {
                all_sessions_disjoint = false;
            } else if !s.touched_foreign_subtree {
                disjoint_elidable_mounts.push(s.mount_id);
            }
            let mut overlapping_mounts: Vec<u64> = s.overlapping_mounts.iter().copied().collect();
            overlapping_mounts.sort_unstable();
            sessions.push(SessionMeta {
                mount_id: s.mount_id,
                root_ino: s.root_ino,
                touched_foreign_subtree: s.touched_foreign_subtree,
                overlapping_mounts,
            });
        }
        sessions.sort_unstable_by_key(|s| s.mount_id);
        disjoint_elidable_mounts.sort_unstable();

        // Publish `sessions_version` with `SeqCst` BEFORE swapping `session_snapshot`
        // so any concurrent lock-free reader holding an older snapshot observes
        // `self.sessions_version.load(SeqCst) != snap.version` and retries.
        self.sessions_version
            .store(inner.sessions_version, Ordering::SeqCst);
        let snapshot = Arc::new(SessionTableSnapshot {
            version: inner.sessions_version,
            candidates_by_root,
            root_candidates,
            candidate_count,
            sw_candidate_count,
            sole_candidate_mount_id,
            sole_sw_candidate_mount_id,
            sessions,
            disjoint_elidable_mounts,
            all_sessions_disjoint,
        });
        match self.session_snapshot.write() {
            Ok(mut guard) => *guard = snapshot,
            Err(poisoned) => *poisoned.into_inner() = snapshot,
        }

        let root_sessions = inner.root_mount_ids.len() as u64;
        self.earliest_expiry_ms
            .store(earliest_expiry_ms, Ordering::Release);
        self.active_single_writers.store(sw, Ordering::Release);
        self.active_root_sessions
            .store(root_sessions, Ordering::Release);
        self.shared_repromote_candidates
            .store(shared_repromote, Ordering::Release);
        self.repromotable_shared_sessions
            .store(repromotable_shared, Ordering::Release);
        self.active_sessions
            .store(inner.sessions.len() as u64, Ordering::Release);
        self.sync_unregistered_stream_subscribers_locked(inner);
        let (sole, eligible_at) = if inner.sessions.len() == 1 {
            if let Some(s) = inner.sessions.values().next() {
                let eligible = if s.mode == CoherenceMode::SharedCoherent
                    && s.wants_single_writer
                    && s.recall.is_none()
                {
                    if s.last_conflict_ns == 0 {
                        0
                    } else {
                        let cooldown_ns =
                            self.repromote_cooldown.as_nanos().min(u64::MAX as u128) as u64;
                        s.last_conflict_ns
                            .saturating_add(cooldown_ns)
                            .min(u64::MAX - 1)
                    }
                } else {
                    u64::MAX
                };
                (s.mount_id, eligible)
            } else {
                (0, u64::MAX)
            }
        } else {
            (0, u64::MAX)
        };
        self.sole_repromote_eligible_at_ns
            .store(eligible_at, Ordering::Release);
        self.sole_session_mount_id.store(sole, Ordering::Release);
        self.fenced_count
            .store(inner.fenced_epochs.len() as u64, Ordering::Release);
    }

    fn push_event_locked(&self, inner: &mut CoherenceInner, mut ev: CoherenceEvent) -> u64 {
        inner.seq = inner.seq.saturating_add(1);
        let seq = inner.seq;
        ev.seq = seq;

        // Track per-session `last_relevant_seq` so foreign-PVC bursts that
        // roll the shared ring/broadcast never trigger spurious `FullResync`s
        // on unrelated sessions.
        match ev.kind {
            CoherenceEventKind::RecallToShared
            | CoherenceEventKind::PromoteSingleWriter
            | CoherenceEventKind::FullResync => {
                if ev.target_mount_id != 0 {
                    if let Some(s) = inner.sessions.get_mut(&ev.target_mount_id) {
                        s.record_relevant_seq(seq);
                    }
                } else {
                    for s in inner.sessions.values_mut() {
                        s.record_relevant_seq(seq);
                    }
                }
            }
            CoherenceEventKind::EntryChanged
            | CoherenceEventKind::InodeDataChanged
            | CoherenceEventKind::InodeAttrChanged => {
                let origin_overlap: Option<Vec<u64>> = if ev.origin_mount_id != 0 {
                    inner
                        .sessions
                        .get(&ev.origin_mount_id)
                        .filter(|orig| !orig.touched_foreign_subtree)
                        .map(|orig| orig.overlapping_mounts.iter().copied().collect())
                } else {
                    None
                };
                if let Some(overlaps) = origin_overlap {
                    for mid in overlaps {
                        if let Some(s) = inner.sessions.get_mut(&mid) {
                            s.record_relevant_seq(seq);
                        }
                    }
                } else {
                    // Anonymous (`origin_mount_id == 0`), unregistered mount
                    // (e.g. `dtfs.ko`), or cross-subtree origin:
                    // unbroken `SingleWriter` sessions (`mode == SingleWriter &&
                    // recall.is_none()`) are guaranteed by the recall gate not
                    // to have been mutated inside their subtree without first
                    // receiving `RecallToShared`, so their relevant log stays
                    // unchanged.
                    for s in inner.sessions.values_mut() {
                        if ev.origin_mount_id != 0 && s.mount_id == ev.origin_mount_id {
                            continue;
                        }
                        if s.mode == CoherenceMode::SingleWriter && s.recall.is_none() {
                            continue;
                        }
                        s.record_relevant_seq(seq);
                    }
                }
            }
        }

        if inner.ring.len() >= COHERENCE_RING_CAP {
            inner.ring.pop_front();
        }
        // Avoid cloning `ev` (including `Option<String>` `name`) and calling
        // `broadcast::Sender::send` when no live stream receiver exists.
        // Because `subscribe_stream` holds `self.inner.lock()` before calling
        // `self.tx.subscribe()`, `receiver_count()` cannot grow from 0 here.
        if self.tx.receiver_count() > 0 {
            inner.ring.push_back(ev.clone());
            self.current_seq.store(seq, Ordering::Release);
            self.events_emitted_total.fetch_add(1, Ordering::Relaxed);
            let _ = self.tx.send(ev);
        } else {
            inner.ring.push_back(ev);
            self.current_seq.store(seq, Ordering::Release);
            self.events_emitted_total.fetch_add(1, Ordering::Relaxed);
        }
        seq
    }

    fn expire_sessions_locked(&self, inner: &mut CoherenceInner, now: Instant) -> Vec<u64> {
        let expired: Vec<u64> = inner
            .sessions
            .iter()
            .filter(|(_, s)| now.saturating_duration_since(s.last_seen) > s.lease_ttl)
            .map(|(&mid, _)| mid)
            .collect();
        if expired.is_empty() {
            return expired;
        }
        for &mid in &expired {
            let fence_epoch = inner.sessions.get(&mid).and_then(|s| {
                (s.mode == CoherenceMode::SingleWriter || s.recall.is_some())
                    .then_some(s.lease_epoch)
            });
            if let Some(epoch) = fence_epoch {
                self.record_fenced_locked(inner, mid, epoch);
            }
            if let Some(session) = inner.sessions.remove(&mid) {
                inner.index_remove(mid, session.root_ino);
                inner.queue_expired_mount(mid);
                if let Some(recall) = session.recall {
                    recall.signal.mark_done();
                }
                for other_id in session.overlapping_mounts {
                    if let Some(other) = inner.sessions.get_mut(&other_id) {
                        if other.overlapping_mounts.remove(&mid) {
                            other.overlap_dirty = true;
                        }
                    }
                }
            }
        }
        inner.sessions_version = inner.sessions_version.wrapping_add(1);
        self.sync_gauges_locked(inner);
        expired
    }

    /// Expire any timed-out coherence sessions and return ALL `mount_id`s that
    /// expired since the last drain (including sessions lazily expired by
    /// concurrent access/poll paths) so the background sweeper can reap their
    /// `state.grpc_handles` without leaking file handles.
    ///
    /// Zero no-op overhead: when 0 sessions expired, does NOT call
    /// `sync_gauges_locked()` or rebuild `SessionTableSnapshot`.
    pub fn expire_sessions(&self) -> Vec<u64> {
        let Ok(mut inner) = self.inner.lock() else {
            return Vec::new();
        };
        let now = Instant::now();
        let expired_now = self.expire_sessions_locked(&mut inner, now);
        if expired_now.is_empty()
            && !inner.sessions.is_empty()
            && self.instant_to_ms(now) > self.earliest_expiry_ms.load(Ordering::Relaxed)
        {
            // Refresh atomic `earliest_expiry_ms` when `last_seen` was extended
            // by O(1) fast-path heartbeats / `poll_events` / `ack_recall`,
            // without rebuilding `SessionTableSnapshot`.
            self.refresh_earliest_expiry_locked(&inner);
        }
        inner.drain_pending_expired_mounts()
    }

    /// Lazy expiry helper for access-check paths: expires stale sessions and
    /// queues them in `pending_expired_mounts` WITHOUT draining the queue so
    /// the background reaper still reaps their `grpc_handles`.
    fn expire_sessions_lazy(&self) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let now = Instant::now();
        let expired_now = self.expire_sessions_locked(&mut inner, now);
        if expired_now.is_empty() && !inner.sessions.is_empty() {
            self.refresh_earliest_expiry_locked(&inner);
        }
    }

    fn record_fenced_locked(&self, inner: &mut CoherenceInner, mount_id: u64, epoch: u64) {
        if mount_id == 0 || epoch == 0 {
            return;
        }
        if inner.fenced_epochs.insert((mount_id, epoch)) {
            inner.fenced_order.push_back((mount_id, epoch));
            while inner.fenced_order.len() > MAX_FENCED_EPOCHS {
                if let Some(old) = inner.fenced_order.pop_front() {
                    inner.fenced_epochs.remove(&old);
                }
            }
        }
        self.fenced_count
            .store(inner.fenced_epochs.len() as u64, Ordering::Release);
    }

    fn trigger_recall_locked(
        &self,
        inner: &mut CoherenceInner,
        mount_id: u64,
        now: Instant,
        now_wall_ns: u64,
    ) -> Option<PendingRecallWait> {
        let (should_emit, root_ino, target_epoch, deadline, signal) = {
            let session = inner.sessions.get_mut(&mount_id)?;
            session.last_conflict_ns = now_wall_ns;
            if session.mode != CoherenceMode::SingleWriter {
                return None;
            }
            if let Some(ref active) = session.recall {
                (
                    false,
                    session.root_ino,
                    active.target_epoch,
                    active.deadline,
                    Arc::clone(&active.signal),
                )
            } else {
                let target_epoch = self.alloc_epoch();
                let deadline = now + self.recall_timeout;
                let signal = Arc::new(RecallSignal::new());
                session.recall = Some(ActiveRecall {
                    target_epoch,
                    deadline,
                    signal: Arc::clone(&signal),
                });
                (true, session.root_ino, target_epoch, deadline, signal)
            }
        };
        if should_emit {
            inner.sessions_version = inner.sessions_version.wrapping_add(1);
            self.sessions_version
                .store(inner.sessions_version, Ordering::SeqCst);
            self.recalls_total.fetch_add(1, Ordering::Relaxed);
            self.push_event_locked(
                inner,
                CoherenceEvent {
                    seq: 0,
                    origin_mount_id: 0,
                    kind: CoherenceEventKind::RecallToShared,
                    parent_ino: 0,
                    ino: root_ino,
                    replaced_ino: None,
                    name: None,
                    new_gen: 0,
                    dir_gen: 0,
                    target_mount_id: mount_id,
                    lease_epoch: target_epoch,
                },
            );
        }
        Some(PendingRecallWait {
            mount_id,
            target_epoch,
            deadline,
            signal,
        })
    }

    fn fence_timed_out_recall(&self, mount_id: u64, target_epoch: u64) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let to_fence = inner.sessions.get_mut(&mount_id).and_then(|session| {
            let matches = session
                .recall
                .as_ref()
                .is_some_and(|r| r.target_epoch == target_epoch);
            if !matches {
                return None;
            }
            let old_epoch = session.lease_epoch;
            let recall = session.recall.take();
            session.mode = CoherenceMode::SharedCoherent;
            session.lease_epoch = target_epoch;
            session.fenced_below_epoch = session.fenced_below_epoch.max(target_epoch);
            Some((old_epoch, recall))
        });
        if let Some((old_epoch, recall)) = to_fence {
            inner.sessions_version = inner.sessions_version.wrapping_add(1);
            self.record_fenced_locked(&mut inner, mount_id, old_epoch);
            self.recall_timeouts_total.fetch_add(1, Ordering::Relaxed);
            self.sync_gauges_locked(&inner);
            if let Some(r) = recall {
                r.signal.mark_done();
            }
        }
    }

    /// Snapshot live `SingleWriter` candidates (and non-root `SharedCoherent`
    /// idle-repromotion candidates) excluding `caller_mount_id`, test subtree
    /// ancestry under a brief `fs.read()` with NO coherence lock held, then
    /// re-lock coherence (verifying `sessions_version` to prevent TOCTOU races)
    /// to initiate recalls and record per-session conflict timestamps.
    ///
    /// Point/child variant (`tree_wide = false`): only affects sessions whose
    /// `root_ino` is an ancestor of (or equal to) `target_ino`.
    pub(crate) fn collect_recalls_for_access(
        &self,
        fs_cell: &FsCell,
        caller_mount_id: u64,
        target_ino: u64,
    ) -> Result<Vec<PendingRecallWait>> {
        self.collect_recalls_for_access_scoped(fs_cell, caller_mount_id, target_ino, false)
    }

    /// Tree-wide / destructive variant (`tree_wide = true`, e.g. `rename`,
    /// `remove_tree`, `clone`, `snapshot`, lease registration): uses
    /// bidirectional ancestry (`is_ancestor(root, target) || is_ancestor(target, root)`).
    pub(crate) fn collect_recalls_for_tree_access(
        &self,
        fs_cell: &FsCell,
        caller_mount_id: u64,
        target_ino: u64,
    ) -> Result<Vec<PendingRecallWait>> {
        self.collect_recalls_for_access_scoped(fs_cell, caller_mount_id, target_ino, true)
    }

    fn snapshot_for_access_check(&self) -> Arc<SessionTableSnapshot> {
        let exp_ms = self.earliest_expiry_ms.load(Ordering::Acquire);
        if exp_ms != u64::MAX && self.instant_to_ms(Instant::now()) > exp_ms {
            self.expire_sessions_lazy();
        }
        self.load_session_snapshot()
    }

    /// O(depth) root-indexed candidate matching for a single target inode.
    /// Walks UP from `check_ino` to filesystem root ONCE checking
    /// `snap.candidates_by_root` at each hop. For `tree_wide == true`, checks
    /// strict descendants ONLY when `check_ino` is a non-empty directory,
    /// testing each unique registered candidate root at most once.
    ///
    /// Zero-promotion cold path: never faults 4,096-inode cold pages into
    /// `Fs::tree.inodes`; resolves cold hops via `cold_cache` / inline
    /// `RawPageCache`, returning `ColdAncestryOutcome::ColdMisses` on miss so
    /// callers point-read only the needed cold inodes strictly off-lock.
    fn find_intersecting_candidates_with_cold(
        fs: &dtfs_core::fs::Fs,
        snap: &SessionTableSnapshot,
        caller_mount_id: u64,
        target_ino: u64,
        tree_wide: bool,
        cold_cache: &mut ColdInodeCache,
        inline_raw_store: Option<&crate::page_store::PageStore>,
    ) -> Result<ColdAncestryOutcome<Vec<u64>>> {
        let mut intersecting = Vec::new();
        let mut matched_set = HashSet::new();
        let mut cold_misses = Vec::new();
        Self::find_intersecting_candidates_into(
            fs,
            snap,
            caller_mount_id,
            target_ino,
            tree_wide,
            None,
            &mut matched_set,
            &mut intersecting,
            cold_cache,
            inline_raw_store,
            &mut cold_misses,
        )?;
        if !cold_misses.is_empty() {
            Self::dedup_cold_misses(&mut cold_misses);
            return Ok(ColdAncestryOutcome::ColdMisses(cold_misses));
        }
        Ok(ColdAncestryOutcome::Ready(intersecting))
    }

    /// O(T + depth) root-indexed candidate matching across a deduplicated batch
    /// of target inodes under ONE `fs.read()`, caching already-walked ancestor
    /// inodes so 512 files in the same directory walk to `/` only once, and
    /// collecting all cold-inode misses in ONE pass for parallel off-lock
    /// `PageStore::read_cold_inodes_batch` point-reads.
    fn find_intersecting_candidates_batch_with_cold(
        fs: &dtfs_core::fs::Fs,
        snap: &SessionTableSnapshot,
        caller_mount_id: u64,
        targets: &[u64],
        tree_wide: bool,
        cold_cache: &mut ColdInodeCache,
        inline_raw_store: Option<&crate::page_store::PageStore>,
    ) -> Result<ColdAncestryOutcome<Vec<u64>>> {
        if targets.len() == 1 {
            return Self::find_intersecting_candidates_with_cold(
                fs,
                snap,
                caller_mount_id,
                targets[0],
                tree_wide,
                cold_cache,
                inline_raw_store,
            );
        }
        let mut intersecting = Vec::new();
        let mut matched_set = HashSet::new();
        let mut visited_ancestors = HashSet::with_capacity(targets.len().min(64));
        let mut cold_misses = Vec::new();
        for &target_ino in targets {
            Self::find_intersecting_candidates_into(
                fs,
                snap,
                caller_mount_id,
                target_ino,
                tree_wide,
                Some(&mut visited_ancestors),
                &mut matched_set,
                &mut intersecting,
                cold_cache,
                inline_raw_store,
                &mut cold_misses,
            )?;
        }
        if !cold_misses.is_empty() {
            Self::dedup_cold_misses(&mut cold_misses);
            return Ok(ColdAncestryOutcome::ColdMisses(cold_misses));
        }
        Ok(ColdAncestryOutcome::Ready(intersecting))
    }

    #[allow(clippy::too_many_arguments)]
    fn find_intersecting_candidates_into(
        fs: &dtfs_core::fs::Fs,
        snap: &SessionTableSnapshot,
        caller_mount_id: u64,
        target_ino: u64,
        tree_wide: bool,
        mut visited_ancestors: Option<&mut HashSet<u64>>,
        matched_set: &mut HashSet<u64>,
        out: &mut Vec<u64>,
        cold_cache: &mut ColdInodeCache,
        inline_raw_store: Option<&crate::page_store::PageStore>,
        cold_misses: &mut Vec<ColdInodeMiss>,
    ) -> Result<()> {
        let fs_root = fs.tree().root;
        let check_ino = if target_ino == 0 { fs_root } else { target_ino };
        let has_cold = fs.has_cold_pages();

        // 1. Ancestor-of-target walk: O(depth) hops from `check_ino` up to `/`.
        let mut at = check_ino;
        for step in 0..=MAX_ANCESTRY_DEPTH {
            if let Some(ref mut visited) = visited_ancestors {
                if !visited.insert(at) {
                    break;
                }
            }
            let cands: Option<&[CandidateSession]> = if at == 1 {
                (!snap.root_candidates.is_empty()).then_some(snap.root_candidates.as_slice())
            } else {
                snap.candidates_by_root.get(&at).map(Vec::as_slice)
            };
            if let Some(cands) = cands {
                for cand in cands {
                    if (caller_mount_id == 0 || cand.mount_id != caller_mount_id)
                        && matched_set.insert(cand.mount_id)
                    {
                        out.push(cand.mount_id);
                    }
                }
            }
            if step == MAX_ANCESTRY_DEPTH {
                break;
            }
            let parent = if has_cold {
                match Self::lookup_ancestry_inode(
                    fs,
                    at,
                    cold_cache,
                    inline_raw_store,
                    cold_misses,
                )? {
                    ResolvedAncestryInode::Present(node)
                        if node.parent != 0 && node.parent != at =>
                    {
                        Some(node.parent)
                    }
                    ResolvedAncestryInode::Present(_)
                    | ResolvedAncestryInode::Missing
                    | ResolvedAncestryInode::ColdMiss => None,
                }
            } else {
                fs.parent_of(at)
            };
            let Some(parent) = parent else {
                break;
            };
            at = parent;
        }

        // 2. Descendant-of-target check ONLY for `tree_wide == true` on a
        //    non-empty directory (files and empty dirs cannot have descendants).
        if tree_wide {
            let check_is_nonempty_dir = if has_cold {
                match Self::lookup_ancestry_inode(
                    fs,
                    check_ino,
                    cold_cache,
                    inline_raw_store,
                    cold_misses,
                )? {
                    ResolvedAncestryInode::Present(node) => {
                        node.stat.kind == Kind::Dir && !node.children.is_empty()
                    }
                    ResolvedAncestryInode::Missing | ResolvedAncestryInode::ColdMiss => false,
                }
            } else {
                match fs.inode(check_ino) {
                    Ok(node) => node.stat.kind == Kind::Dir && !node.children.is_empty(),
                    Err(_) => false,
                }
            };
            if check_is_nonempty_dir {
                for (&cand_root, cands) in &snap.candidates_by_root {
                    if cand_root == check_ino || cand_root == fs_root {
                        continue;
                    }
                    let has_unmatched = cands.iter().any(|c| {
                        (caller_mount_id == 0 || c.mount_id != caller_mount_id)
                            && !matched_set.contains(&c.mount_id)
                    });
                    if !has_unmatched {
                        continue;
                    }
                    if Self::is_ancestor_with_cold(
                        fs,
                        check_ino,
                        cand_root,
                        cold_cache,
                        inline_raw_store,
                        cold_misses,
                    )? {
                        for cand in cands {
                            if (caller_mount_id == 0 || cand.mount_id != caller_mount_id)
                                && matched_set.insert(cand.mount_id)
                            {
                                out.push(cand.mount_id);
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Root-indexed bidirectional overlap lookup for `register_or_renew_lease`
    /// and `try_repromote_idle` under `&Fs`, testing each unique `other_root`
    /// at most once without promoting cold pages.
    fn find_overlapping_mounts_by_root_with_cold(
        fs: &dtfs_core::fs::Fs,
        by_root: &HashMap<u64, Vec<u64>>,
        exclude_mount_id: u64,
        root_ino: u64,
        cold_cache: &mut ColdInodeCache,
        inline_raw_store: Option<&crate::page_store::PageStore>,
    ) -> Result<ColdAncestryOutcome<Vec<u64>>> {
        let fs_root = fs.tree().root;
        let has_cold = fs.has_cold_pages();
        let mut matched_set = HashSet::new();
        let mut out = Vec::new();
        let mut cold_misses = Vec::new();

        // 1. Walk UP from `root_ino` checking `by_root` at each hop: O(depth).
        let mut at = root_ino;
        for step in 0..=MAX_ANCESTRY_DEPTH {
            if let Some(mids) = by_root.get(&at) {
                for &mid in mids {
                    if (exclude_mount_id == 0 || mid != exclude_mount_id)
                        && matched_set.insert(mid)
                    {
                        out.push(mid);
                    }
                }
            }
            if step == MAX_ANCESTRY_DEPTH {
                break;
            }
            let parent = if has_cold {
                match Self::lookup_ancestry_inode(
                    fs,
                    at,
                    cold_cache,
                    inline_raw_store,
                    &mut cold_misses,
                )? {
                    ResolvedAncestryInode::Present(node)
                        if node.parent != 0 && node.parent != at =>
                    {
                        Some(node.parent)
                    }
                    ResolvedAncestryInode::Present(_)
                    | ResolvedAncestryInode::Missing
                    | ResolvedAncestryInode::ColdMiss => None,
                }
            } else {
                fs.parent_of(at)
            };
            let Some(parent) = parent else {
                break;
            };
            at = parent;
        }

        // 2. Check strict descendants ONLY if `root_ino` is a non-empty directory.
        let root_is_nonempty_dir = if has_cold {
            match Self::lookup_ancestry_inode(
                fs,
                root_ino,
                cold_cache,
                inline_raw_store,
                &mut cold_misses,
            )? {
                ResolvedAncestryInode::Present(node) => {
                    node.stat.kind == Kind::Dir && !node.children.is_empty()
                }
                ResolvedAncestryInode::Missing | ResolvedAncestryInode::ColdMiss => false,
            }
        } else {
            match fs.inode(root_ino) {
                Ok(node) => node.stat.kind == Kind::Dir && !node.children.is_empty(),
                Err(_) => false,
            }
        };
        if root_is_nonempty_dir {
            for (&other_root, mids) in by_root {
                if other_root == root_ino || other_root == fs_root {
                    continue;
                }
                let has_unmatched = mids.iter().any(|&mid| {
                    (exclude_mount_id == 0 || mid != exclude_mount_id)
                        && !matched_set.contains(&mid)
                });
                if !has_unmatched {
                    continue;
                }
                if Self::is_ancestor_with_cold(
                    fs,
                    root_ino,
                    other_root,
                    cold_cache,
                    inline_raw_store,
                    &mut cold_misses,
                )? {
                    for &mid in mids {
                        if (exclude_mount_id == 0 || mid != exclude_mount_id)
                            && matched_set.insert(mid)
                        {
                            out.push(mid);
                        }
                    }
                }
            }
        }
        if !cold_misses.is_empty() {
            Self::dedup_cold_misses(&mut cold_misses);
            return Ok(ColdAncestryOutcome::ColdMisses(cold_misses));
        }
        Ok(ColdAncestryOutcome::Ready(out))
    }

    /// Batched point/child recall collection: acquires `fs.read()` ONCE across
    /// all deduplicated `target_inos` (e.g. up to 512 writes in `commit-batch`).
    pub(crate) fn collect_recalls_for_access_batch(
        &self,
        fs_cell: &FsCell,
        caller_mount_id: u64,
        target_inos: &[u64],
    ) -> Result<Vec<PendingRecallWait>> {
        self.note_external_activity(caller_mount_id);
        if target_inos.is_empty() || !self.needs_access_check() {
            return Ok(Vec::new());
        }
        if caller_mount_id != 0
            && self.sole_session_mount_id.load(Ordering::Acquire) == caller_mount_id
        {
            return Ok(Vec::new());
        }
        let no_root_sessions = self.active_root_sessions.load(Ordering::Acquire) == 0;
        let filtered: Vec<u64> = if no_root_sessions {
            target_inos
                .iter()
                .copied()
                .filter(|&ino| ino != 0 && ino != 1)
                .collect()
        } else {
            target_inos.to_vec()
        };
        if filtered.is_empty() {
            return Ok(Vec::new());
        }

        for attempt in 0..MAX_TOCTOU_RETRIES {
            let snap = self.snapshot_for_access_check();
            let (has_other_candidates, has_sw_candidates) =
                snap.has_other_candidates(caller_mount_id);
            if !has_other_candidates {
                if self.sessions_version.load(Ordering::SeqCst) == snap.version {
                    return Ok(Vec::new());
                }
                if attempt + 1 < MAX_TOCTOU_RETRIES {
                    std::thread::yield_now();
                    continue;
                }
                return Ok(Vec::new());
            }

            let intersecting: Vec<u64> = {
                let ps = self.page_store.get().map(Arc::as_ref);
                let inline_ps = if filtered.len() == 1 { ps } else { None };
                let mut cold_cache = ColdInodeCache::new();
                let mut res = Err(Error::new(libc::EAGAIN, "coherence batch fault retry"));
                for _ in 0..=crate::page_store::MAX_PAGE_FAULT_RETRIES {
                    let phase2 = {
                        let fs = fs_cell.read()?;
                        Self::find_intersecting_candidates_batch_with_cold(
                            &*fs,
                            &snap,
                            caller_mount_id,
                            &filtered,
                            false,
                            &mut cold_cache,
                            inline_ps,
                        )?
                    };
                    match phase2 {
                        ColdAncestryOutcome::Ready(list) => {
                            res = Ok(list);
                            break;
                        }
                        ColdAncestryOutcome::ColdMisses(misses) => {
                            let Some(ps) = ps else {
                                res = Err(Self::cold_misses_to_page_fault(&misses));
                                break;
                            };
                            Self::populate_cold_cache(ps, &mut cold_cache, &misses)?;
                        }
                    }
                }
                res?
            };

            if intersecting.is_empty() {
                if self.sessions_version.load(Ordering::SeqCst) == snap.version {
                    return Ok(Vec::new());
                }
                if !has_sw_candidates {
                    return Ok(Vec::new());
                }
                if attempt + 1 < MAX_TOCTOU_RETRIES {
                    std::thread::yield_now();
                    continue;
                }
                return Err(Error::new(
                    libc::EAGAIN,
                    "coherence session table changed during recall; retry",
                ));
            }

            match self.commit_phase3_recalls(
                snap.version,
                has_sw_candidates,
                caller_mount_id,
                intersecting,
                attempt,
            )? {
                Some(waits) => return Ok(waits),
                None => {
                    std::thread::yield_now();
                    continue;
                }
            }
        }
        Err(Error::new(
            libc::EAGAIN,
            "coherence session table changed during recall; retry",
        ))
    }

    /// Bounded synchronous batched recall enforcement for legacy sync HTTP
    /// `listen` (`commit-batch`, `read-plan-batch`).
    pub fn ensure_coherent_access_batch_blocking(
        &self,
        fs_cell: &FsCell,
        caller_mount_id: u64,
        target_inos: &[u64],
        sync_gate: &SyncRecallGate,
    ) -> Result<()> {
        let waits = self.collect_recalls_for_access_batch(fs_cell, caller_mount_id, target_inos)?;
        if waits.is_empty() {
            return Ok(());
        }
        let _permit = sync_gate.acquire(self.recall_timeout)?;
        for wait in waits {
            let acked = wait.signal.wait_blocking(wait.deadline);
            if !acked {
                self.fence_timed_out_recall(wait.mount_id, wait.target_epoch);
            }
        }
        Ok(())
    }

    fn commit_phase3_recalls(
        &self,
        snap_version: u64,
        has_sw_candidates: bool,
        caller_mount_id: u64,
        intersecting: Vec<u64>,
        attempt: usize,
    ) -> Result<Option<Vec<PendingRecallWait>>> {
        #[cfg(test)]
        self.phase3_locks_total.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let now_wall = now_ns();
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Error::new(libc::EIO, "coherence lock poisoned"))?;
        self.expire_sessions_locked(&mut inner, now);
        if inner.sessions_version != snap_version {
            if attempt + 1 < MAX_TOCTOU_RETRIES {
                return Ok(None);
            }
            if !has_sw_candidates {
                return Ok(Some(Vec::new()));
            }
            return Err(Error::new(
                libc::EAGAIN,
                "coherence session table changed during recall; retry",
            ));
        }
        if intersecting.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let mut waits = Vec::new();
        let mut needs_sync = false;
        // If a registered session accessed an inode intersecting another
        // session's subtree, mark `touched_foreign_subtree` so its mutations
        // are never elided as disjoint-only.
        if caller_mount_id != 0 {
            if let Some(caller) = inner.sessions.get_mut(&caller_mount_id) {
                if !caller.touched_foreign_subtree {
                    caller.touched_foreign_subtree = true;
                    needs_sync = true;
                }
            }
        }
        for mid in intersecting {
            if let Some(wait) = self.trigger_recall_locked(&mut inner, mid, now, now_wall) {
                waits.push(wait);
                needs_sync = true;
            } else if inner.sessions.contains_key(&mid) {
                needs_sync = true;
            }
        }
        if needs_sync {
            self.sync_gauges_locked(&inner);
        }
        Ok(Some(waits))
    }

    fn collect_recalls_for_access_scoped(
        &self,
        fs_cell: &FsCell,
        caller_mount_id: u64,
        target_ino: u64,
        tree_wide: bool,
    ) -> Result<Vec<PendingRecallWait>> {
        self.note_external_activity(caller_mount_id);
        if !self.needs_access_check() {
            return Ok(Vec::new());
        }
        // Zero-contention fast path when the sole active session is the caller itself.
        if caller_mount_id != 0
            && self.sole_session_mount_id.load(Ordering::Acquire) == caller_mount_id
        {
            return Ok(Vec::new());
        }
        // Point/child op at filesystem root (`ino == 1`) cannot fall inside any
        // non-root subtree; when no root-mounted session exists, skip locking.
        if !tree_wide
            && (target_ino == 0 || target_ino == 1)
            && self.active_root_sessions.load(Ordering::Acquire) == 0
        {
            return Ok(Vec::new());
        }

        for attempt in 0..MAX_TOCTOU_RETRIES {
            // Phase 1 (lock-free): read read-mostly `SessionTableSnapshot` without
            // acquiring `self.inner.lock()`.
            let snap = self.snapshot_for_access_check();
            let (has_other_candidates, has_sw_candidates) =
                snap.has_other_candidates(caller_mount_id);
            if !has_other_candidates {
                if self.sessions_version.load(Ordering::SeqCst) == snap.version {
                    return Ok(Vec::new());
                }
                if attempt + 1 < MAX_TOCTOU_RETRIES {
                    std::thread::yield_now();
                    continue;
                }
                return Ok(Vec::new());
            }

            // Phase 2: brief `fs.read()` to find intersecting subtrees in O(depth)
            // (coherence NOT held!). Cold leaf/ancestor inodes are point-read
            // off-lock via `PageStore` without promoting 4,096-inode pages.
            let intersecting: Vec<u64> = {
                let ps = self.page_store.get().map(Arc::as_ref);
                let mut cold_cache = ColdInodeCache::new();
                let mut res = Err(Error::new(libc::EAGAIN, "coherence access fault retry"));
                for _ in 0..=crate::page_store::MAX_PAGE_FAULT_RETRIES {
                    let phase2 = {
                        let fs = fs_cell.read()?;
                        Self::find_intersecting_candidates_with_cold(
                            &*fs,
                            &snap,
                            caller_mount_id,
                            target_ino,
                            tree_wide,
                            &mut cold_cache,
                            ps,
                        )?
                    };
                    match phase2 {
                        ColdAncestryOutcome::Ready(list) => {
                            res = Ok(list);
                            break;
                        }
                        ColdAncestryOutcome::ColdMisses(misses) => {
                            let Some(ps) = ps else {
                                res = Err(Self::cold_misses_to_page_fault(&misses));
                                break;
                            };
                            Self::populate_cold_cache(ps, &mut cold_cache, &misses)?;
                        }
                    }
                }
                res?
            };

            // Phase 3 lock-free fast path: if nothing intersected AND
            // `sessions_version` has not changed since Phase 1, skip `inner.lock()`!
            if intersecting.is_empty() {
                if self.sessions_version.load(Ordering::SeqCst) == snap.version {
                    return Ok(Vec::new());
                }
                if !has_sw_candidates {
                    return Ok(Vec::new());
                }
                if attempt + 1 < MAX_TOCTOU_RETRIES {
                    std::thread::yield_now();
                    continue;
                }
                return Err(Error::new(
                    libc::EAGAIN,
                    "coherence session table changed during recall; retry",
                ));
            }

            // Phase 3: actual intersection -> lock `inner`, verify `sessions_version`,
            // and trigger recalls / record conflict timestamps.
            match self.commit_phase3_recalls(
                snap.version,
                has_sw_candidates,
                caller_mount_id,
                intersecting,
                attempt,
            )? {
                Some(waits) => return Ok(waits),
                None => {
                    std::thread::yield_now();
                    continue;
                }
            }
        }
        Err(Error::new(
            libc::EAGAIN,
            "coherence session table changed during recall; retry",
        ))
    }

    async fn collect_recalls_for_access_scoped_async(
        &self,
        fs_cell: &FsCell,
        caller_mount_id: u64,
        target_ino: u64,
        tree_wide: bool,
    ) -> Result<Vec<PendingRecallWait>> {
        for attempt in 0..MAX_TOCTOU_RETRIES {
            // Phase 1 (lock-free): read `SessionTableSnapshot` without `inner.lock()`.
            let snap = self.snapshot_for_access_check();
            let (has_other_candidates, has_sw_candidates) =
                snap.has_other_candidates(caller_mount_id);
            if !has_other_candidates {
                if self.sessions_version.load(Ordering::SeqCst) == snap.version {
                    return Ok(Vec::new());
                }
                if attempt + 1 < MAX_TOCTOU_RETRIES {
                    tokio::task::yield_now().await;
                    continue;
                }
                return Ok(Vec::new());
            }

            // Phase 2 (zero `block_in_place`, zero full-page promotion):
            // inline `fs_cell.try_read()` resolves hot inodes AND `RawPageCache`
            // cold hits right inline (~1 µs), falling back to `spawn_blocking`
            // strictly on `WouldBlock` or raw-cache miss to point-read only the
            // needed cold inodes off-lock.
            enum Phase2Try {
                Ready(Vec<u64>),
                Contended,
                ColdMisses {
                    misses: Vec<ColdInodeMiss>,
                    cold_cache: ColdInodeCache,
                },
            }
            let try_res: Phase2Try = match fs_cell.try_read() {
                Ok(fs) => {
                    let ps = self.page_store.get().map(Arc::as_ref);
                    let mut cold_cache = ColdInodeCache::new();
                    match Self::find_intersecting_candidates_with_cold(
                        &*fs,
                        &snap,
                        caller_mount_id,
                        target_ino,
                        tree_wide,
                        &mut cold_cache,
                        ps,
                    )? {
                        ColdAncestryOutcome::Ready(list) => Phase2Try::Ready(list),
                        ColdAncestryOutcome::ColdMisses(misses) => {
                            if ps.is_none() {
                                return Err(Self::cold_misses_to_page_fault(&misses));
                            }
                            Phase2Try::ColdMisses { misses, cold_cache }
                        }
                    }
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(Error::new(libc::EIO, "metadata lock poisoned"));
                }
                Err(std::sync::TryLockError::WouldBlock) => Phase2Try::Contended,
            };
            let intersecting: Vec<u64> = match try_res {
                Phase2Try::Ready(list) => list,
                Phase2Try::Contended => {
                    let fs_clone = fs_cell.clone();
                    let snap_clone = Arc::clone(&snap);
                    let page_store = self.page_store.get().cloned();
                    tokio::task::spawn_blocking(move || -> Result<Vec<u64>> {
                        let mut cold_cache = ColdInodeCache::new();
                        for _ in 0..=crate::page_store::MAX_PAGE_FAULT_RETRIES {
                            let phase2 = {
                                let fs = fs_clone.read()?;
                                Self::find_intersecting_candidates_with_cold(
                                    &*fs,
                                    &snap_clone,
                                    caller_mount_id,
                                    target_ino,
                                    tree_wide,
                                    &mut cold_cache,
                                    page_store.as_deref(),
                                )?
                            };
                            match phase2 {
                                ColdAncestryOutcome::Ready(list) => return Ok(list),
                                ColdAncestryOutcome::ColdMisses(misses) => {
                                    let Some(ps) = page_store.as_deref() else {
                                        return Err(Self::cold_misses_to_page_fault(&misses));
                                    };
                                    Self::populate_cold_cache(ps, &mut cold_cache, &misses)?;
                                }
                            }
                        }
                        Err(Error::new(
                            libc::EAGAIN,
                            "coherence ancestry cold-page fault retries exceeded",
                        ))
                    })
                    .await
                    .map_err(|_| Error::new(libc::EIO, "coherence ancestry worker failed"))??
                }
                Phase2Try::ColdMisses {
                    misses: initial_misses,
                    mut cold_cache,
                } => {
                    let fs_clone = fs_cell.clone();
                    let snap_clone = Arc::clone(&snap);
                    let page_store = self.page_store.get().cloned();
                    tokio::task::spawn_blocking(move || -> Result<Vec<u64>> {
                        let Some(ps) = page_store.as_deref() else {
                            return Err(Self::cold_misses_to_page_fault(&initial_misses));
                        };
                        Self::populate_cold_cache(ps, &mut cold_cache, &initial_misses)?;
                        for _ in 0..=crate::page_store::MAX_PAGE_FAULT_RETRIES {
                            let phase2 = {
                                let fs = fs_clone.read()?;
                                Self::find_intersecting_candidates_with_cold(
                                    &*fs,
                                    &snap_clone,
                                    caller_mount_id,
                                    target_ino,
                                    tree_wide,
                                    &mut cold_cache,
                                    Some(ps),
                                )?
                            };
                            match phase2 {
                                ColdAncestryOutcome::Ready(list) => return Ok(list),
                                ColdAncestryOutcome::ColdMisses(misses) => {
                                    Self::populate_cold_cache(ps, &mut cold_cache, &misses)?;
                                }
                            }
                        }
                        Err(Error::new(
                            libc::EAGAIN,
                            "coherence ancestry cold-page fault retries exceeded",
                        ))
                    })
                    .await
                    .map_err(|_| Error::new(libc::EIO, "coherence ancestry worker failed"))??
                }
            };

            // Phase 3 lock-free fast path: skip `inner.lock()` completely when
            // disjoint and `sessions_version` is unchanged!
            if intersecting.is_empty() {
                if self.sessions_version.load(Ordering::SeqCst) == snap.version {
                    return Ok(Vec::new());
                }
                if !has_sw_candidates {
                    return Ok(Vec::new());
                }
                if attempt + 1 < MAX_TOCTOU_RETRIES {
                    tokio::task::yield_now().await;
                    continue;
                }
                return Err(Error::new(
                    libc::EAGAIN,
                    "coherence session table changed during recall; retry",
                ));
            }

            match self.commit_phase3_recalls(
                snap.version,
                has_sw_candidates,
                caller_mount_id,
                intersecting,
                attempt,
            )? {
                Some(waits) => return Ok(waits),
                None => {
                    tokio::task::yield_now().await;
                    continue;
                }
            }
        }
        Err(Error::new(
            libc::EAGAIN,
            "coherence session table changed during recall; retry",
        ))
    }

    /// Asynchronously await pending recall signals via `tokio::sync::Notify`
    /// (0 OS threads blocked!) and fence any holder that exceeds its deadline.
    pub(crate) async fn await_recalls_async(&self, waits: Vec<PendingRecallWait>) {
        for wait in waits {
            let acked = wait.signal.wait_async(wait.deadline).await;
            if !acked {
                self.fence_timed_out_recall(wait.mount_id, wait.target_epoch);
            }
        }
    }

    /// Async zero-blocking-thread recall enforcement for point/child operations
    /// on `coherence_listen` and gRPC (P0-1).
    pub async fn ensure_coherent_access_async(
        &self,
        fs_cell: &FsCell,
        caller_mount_id: u64,
        target_ino: u64,
    ) -> Result<()> {
        self.ensure_coherent_access_scoped_async(fs_cell, caller_mount_id, target_ino, false)
            .await
    }

    /// Async zero-blocking-thread recall enforcement for tree-wide/destructive
    /// operations (`rename`, `remove_tree`, `clone`, `snapshot`).
    pub async fn ensure_coherent_access_tree_async(
        &self,
        fs_cell: &FsCell,
        caller_mount_id: u64,
        target_ino: u64,
    ) -> Result<()> {
        self.ensure_coherent_access_scoped_async(fs_cell, caller_mount_id, target_ino, true)
            .await
    }

    async fn ensure_coherent_access_scoped_async(
        &self,
        fs_cell: &FsCell,
        caller_mount_id: u64,
        target_ino: u64,
        tree_wide: bool,
    ) -> Result<()> {
        self.note_external_activity(caller_mount_id);
        if !self.needs_access_check() {
            return Ok(());
        }
        if caller_mount_id != 0
            && self.sole_session_mount_id.load(Ordering::Acquire) == caller_mount_id
        {
            return Ok(());
        }
        if !tree_wide
            && (target_ino == 0 || target_ino == 1)
            && self.active_root_sessions.load(Ordering::Acquire) == 0
        {
            return Ok(());
        }
        let waits = self
            .collect_recalls_for_access_scoped_async(
                fs_cell,
                caller_mount_id,
                target_ino,
                tree_wide,
            )
            .await?;
        if !waits.is_empty() {
            self.await_recalls_async(waits).await;
        }
        Ok(())
    }

    /// Bounded synchronous recall enforcement for point/child ops on legacy
    /// `listen` / `native.rs`, gated by `sync_gate` (`(workers / 2).max(1)`).
    pub fn ensure_coherent_access_blocking(
        &self,
        fs_cell: &FsCell,
        caller_mount_id: u64,
        target_ino: u64,
        sync_gate: &SyncRecallGate,
    ) -> Result<()> {
        self.ensure_coherent_access_scoped_blocking(
            fs_cell,
            caller_mount_id,
            target_ino,
            sync_gate,
            false,
        )
    }

    /// Bounded synchronous recall enforcement for tree-wide/destructive ops
    /// (`rename`, `remove_tree`, `clone`, `snapshot`) on legacy `listen`.
    pub fn ensure_coherent_access_tree_blocking(
        &self,
        fs_cell: &FsCell,
        caller_mount_id: u64,
        target_ino: u64,
        sync_gate: &SyncRecallGate,
    ) -> Result<()> {
        self.ensure_coherent_access_scoped_blocking(
            fs_cell,
            caller_mount_id,
            target_ino,
            sync_gate,
            true,
        )
    }

    fn ensure_coherent_access_scoped_blocking(
        &self,
        fs_cell: &FsCell,
        caller_mount_id: u64,
        target_ino: u64,
        sync_gate: &SyncRecallGate,
        tree_wide: bool,
    ) -> Result<()> {
        let waits = self.collect_recalls_for_access_scoped(
            fs_cell,
            caller_mount_id,
            target_ino,
            tree_wide,
        )?;
        if waits.is_empty() {
            return Ok(());
        }
        let _permit = sync_gate.acquire(self.recall_timeout)?;
        for wait in waits {
            let acked = wait.signal.wait_blocking(wait.deadline);
            if !acked {
                self.fence_timed_out_recall(wait.mount_id, wait.target_epoch);
            }
        }
        Ok(())
    }

    /// Lock-order-safe lease registration / renewal / release (`POST /api/v1/coherence/lease`
    /// and `/heartbeat`). Strictly non-blocking (`0 ms` wait).
    pub fn register_or_renew_lease(
        &self,
        fs_cell: &FsCell,
        req: &CoherenceLeaseRequest,
        uid: u32,
    ) -> Result<CoherenceLeaseReply> {
        let ttl_secs = req
            .lease_ttl_secs
            .clamp(LEASE_TTL_MIN_SECS, LEASE_TTL_MAX_SECS);
        let ttl = Duration::from_secs(ttl_secs);
        let root_ino = if req.root_ino == 0 { 1 } else { req.root_ino };

        if req.release {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| Error::new(libc::EIO, "coherence lock poisoned"))?;
            if let Some(existing) = inner.sessions.get(&req.mount_id) {
                if uid != 0 && existing.uid != uid {
                    return Err(Error::new(libc::EACCES, "coherence lease owner mismatch"));
                }
            }
            let mut changed = false;
            if let Some(removed) = inner.sessions.remove(&req.mount_id) {
                changed = true;
                inner.index_remove(req.mount_id, removed.root_ino);
                inner.clear_pending_expired_mount(req.mount_id);
                inner.sessions_version = inner.sessions_version.wrapping_add(1);
                if let Some(recall) = removed.recall {
                    recall.signal.mark_done();
                }
                for other_id in removed.overlapping_mounts {
                    if let Some(other) = inner.sessions.get_mut(&other_id) {
                        if other.overlapping_mounts.remove(&req.mount_id) {
                            other.overlap_dirty = true;
                        }
                    }
                }
            }
            if changed {
                self.sync_gauges_locked(&inner);
            }
            return Ok(CoherenceLeaseReply {
                mount_id: req.mount_id,
                root_ino,
                mode: CoherenceMode::SharedCoherent,
                lease_epoch: 0,
                coherence_seq: inner.seq,
                lease_ttl_secs: 0,
                recall_pending: false,
            });
        }

        // `mount_id == 0` can NEVER register `SingleWriter` and ALWAYS triggers recall
        // on intersecting `SingleWriter`s.
        if req.mount_id == 0 {
            let _ = self.collect_recalls_for_tree_access(fs_cell, 0, root_ino)?;
            return Ok(CoherenceLeaseReply {
                mount_id: 0,
                root_ino,
                mode: CoherenceMode::SharedCoherent,
                lease_epoch: 0,
                coherence_seq: self.current_seq(),
                lease_ttl_secs: ttl_secs,
                recall_pending: false,
            });
        }

        for attempt in 0..MAX_TOCTOU_RETRIES {
            let now = Instant::now();
            // Phase 1: check O(1) routine heartbeat fast path, else snapshot
            // `sessions_version` and compact root-indexed OTHER sessions under
            // coherence lock, then DROP it before touching `fs`.
            let (snap_version, others_by_root): (u64, HashMap<u64, Vec<u64>>) = {
                let mut inner = self
                    .inner
                    .lock()
                    .map_err(|_| Error::new(libc::EIO, "coherence lock poisoned"))?;
                if self.instant_to_ms(now) > self.earliest_expiry_ms.load(Ordering::Acquire) {
                    self.expire_sessions_locked(&mut inner, now);
                }
                let seq_now = inner.seq;
                let cur_version = inner.sessions_version;
                if let Some(existing) = inner.sessions.get_mut(&req.mount_id) {
                    if uid != 0 && existing.uid != uid {
                        return Err(Error::new(libc::EACCES, "coherence lease owner mismatch"));
                    }
                    // O(1) routine heartbeat fast path: same `(root_ino, wants_single_writer,
                    // client_kind)`, no active recall, no overlap state change, and not
                    // ready to re-promote -> bump `last_seen` with ZERO `fs.read()` and
                    // ZERO `sync_gauges_locked()` / `SessionTableSnapshot` rebuild!
                    let same_shape = existing.root_ino == root_ino
                        && existing.wants_single_writer == req.wants_single_writer
                        && existing.client_kind == req.client_kind
                        && existing.recall.is_none()
                        && (!existing.overlap_dirty || existing.last_overlap_version == cur_version);
                    if same_shape {
                        let ready_to_repromote = existing.mode == CoherenceMode::SharedCoherent
                            && existing.wants_single_writer
                            && existing.overlapping_mounts.is_empty()
                            && {
                                let now_wall = now_ns();
                                let cooldown_ns = self.repromote_cooldown.as_nanos() as u64;
                                let last_ext = self.last_other_activity_ns.load(Ordering::Relaxed);
                                let ext_quiet = root_ino != 1
                                    || last_ext == 0
                                    || now_wall.saturating_sub(last_ext) >= cooldown_ns;
                                ext_quiet
                                    && (existing.last_conflict_ns == 0
                                        || now_wall.saturating_sub(existing.last_conflict_ns)
                                            >= cooldown_ns)
                            };
                        if !ready_to_repromote {
                            existing.last_seen = now;
                            if existing.lease_ttl != ttl {
                                existing.lease_ttl = ttl;
                                self.earliest_expiry_ms
                                    .fetch_min(self.instant_to_ms(now + ttl), Ordering::Release);
                            }
                            #[cfg(test)]
                            self.heartbeat_fast_paths_total
                                .fetch_add(1, Ordering::Relaxed);
                            return Ok(CoherenceLeaseReply {
                                mount_id: req.mount_id,
                                root_ino,
                                mode: existing.mode,
                                lease_epoch: existing.lease_epoch,
                                coherence_seq: seq_now,
                                lease_ttl_secs: ttl_secs,
                                recall_pending: false,
                            });
                        }
                    }
                }
                let snap_version = inner.sessions_version;
                let by_root = inner.snapshot_roots_excluding(req.mount_id);
                (snap_version, by_root)
            };

            // Phase 2: validate `root_ino` exists and find intersecting sessions
            // using root-indexed O(depth) ancestry lookup under brief `fs.read()`.
            // Cold root/ancestor inodes are point-read strictly off-lock (`inner` NOT held!).
            let intersecting_others: Vec<u64> = {
                let ps = self.page_store.get().map(Arc::as_ref);
                let mut cold_cache = ColdInodeCache::new();
                let mut res = Err(Error::new(libc::EAGAIN, "coherence lease fault retry"));
                for _ in 0..=crate::page_store::MAX_PAGE_FAULT_RETRIES {
                    let phase2: Result<ColdAncestryOutcome<Vec<u64>>> = (|| {
                        let fs = fs_cell.read()?;
                        // Validate root_ino exists if non-root (root 1 always exists).
                        if root_ino != fs.tree().root {
                            let mut root_misses = Vec::new();
                            match Self::lookup_ancestry_inode(
                                &*fs,
                                root_ino,
                                &mut cold_cache,
                                ps,
                                &mut root_misses,
                            )? {
                                ResolvedAncestryInode::Present(_) => {}
                                ResolvedAncestryInode::Missing => {
                                    return Err(Error::new(libc::ENOENT, "inode missing"));
                                }
                                ResolvedAncestryInode::ColdMiss => {
                                    Self::dedup_cold_misses(&mut root_misses);
                                    return Ok(ColdAncestryOutcome::ColdMisses(root_misses));
                                }
                            }
                        }
                        if others_by_root.is_empty() {
                            return Ok(ColdAncestryOutcome::Ready(Vec::new()));
                        }
                        Self::find_overlapping_mounts_by_root_with_cold(
                            &*fs,
                            &others_by_root,
                            req.mount_id,
                            root_ino,
                            &mut cold_cache,
                            ps,
                        )
                    })();
                    match phase2? {
                        ColdAncestryOutcome::Ready(list) => {
                            res = Ok(list);
                            break;
                        }
                        ColdAncestryOutcome::ColdMisses(misses) => {
                            let Some(ps) = ps else {
                                res = Err(Self::cold_misses_to_page_fault(&misses));
                                break;
                            };
                            Self::populate_cold_cache(ps, &mut cold_cache, &misses)?;
                        }
                    }
                }
                res?
            };

            // Phase 3: re-lock coherence (fs NOT held!), verify `sessions_version`, and commit.
            let now = Instant::now();
            let now_wall = now_ns();
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| Error::new(libc::EIO, "coherence lock poisoned"))?;
            if self.instant_to_ms(now) > self.earliest_expiry_ms.load(Ordering::Acquire) {
                self.expire_sessions_locked(&mut inner, now);
            }

            let version_stale = inner.sessions_version != snap_version;
            if version_stale && attempt + 1 < MAX_TOCTOU_RETRIES {
                drop(inner);
                std::thread::yield_now();
                continue;
            }

            if let Some(existing) = inner.sessions.get(&req.mount_id) {
                if uid != 0 && existing.uid != uid {
                    return Err(Error::new(libc::EACCES, "coherence lease owner mismatch"));
                }
            } else if inner.sessions.len() >= MAX_SESSIONS {
                return Err(Error::new(libc::ENOSPC, "coherence session table full"));
            }

            let prev_overlaps: HashSet<u64> = inner
                .sessions
                .get(&req.mount_id)
                .map(|s| s.overlapping_mounts.clone())
                .unwrap_or_default();

            // Recall any intersecting SingleWriter holders non-blockingly.
            // If TOCTOU retries were exhausted under heavy session churn, fall back
            // safely to `SharedCoherent` and recall any other active SingleWriters so
            // overlapping mounts can NEVER both hold `SingleWriter`.
            let mut has_live_intersection = version_stale;
            let mut my_overlaps: HashSet<u64> = HashSet::new();
            if version_stale {
                let sw_others: Vec<u64> = inner
                    .sessions
                    .values()
                    .filter(|s| {
                        s.mount_id != req.mount_id && s.mode == CoherenceMode::SingleWriter
                    })
                    .map(|s| s.mount_id)
                    .collect();
                for mid in sw_others {
                    let _ = self.trigger_recall_locked(&mut inner, mid, now, now_wall);
                }
                // Fail-closed under extreme TOCTOU churn: conservatively mark
                // overlap with all other live sessions.
                for (&other_id, other_sess) in inner.sessions.iter_mut() {
                    if other_id != req.mount_id {
                        if other_sess.overlapping_mounts.insert(req.mount_id) {
                            other_sess.overlap_dirty = true;
                        }
                        my_overlaps.insert(other_id);
                    }
                }
            } else {
                for &other_id in &intersecting_others {
                    if inner.sessions.contains_key(&other_id) {
                        has_live_intersection = true;
                        my_overlaps.insert(other_id);
                        let _ = self.trigger_recall_locked(&mut inner, other_id, now, now_wall);
                    }
                }
                for &other_id in &my_overlaps {
                    if let Some(other_sess) = inner.sessions.get_mut(&other_id) {
                        if other_sess.overlapping_mounts.insert(req.mount_id) {
                            other_sess.overlap_dirty = true;
                        }
                    }
                }
                for &old_id in &prev_overlaps {
                    if !my_overlaps.contains(&old_id) {
                        if let Some(other_sess) = inner.sessions.get_mut(&old_id) {
                            if other_sess.overlapping_mounts.remove(&req.mount_id) {
                                other_sess.overlap_dirty = true;
                            }
                        }
                    }
                }
            }

            let cooldown_ns = self.repromote_cooldown.as_nanos() as u64;
            let last_ext = self.last_other_activity_ns.load(Ordering::Relaxed);
            // Global `last_other_activity_ns` only gates sessions rooted at `/` (`root_ino == 1`);
            // subtree mounts (e.g. `/.csidata/<pvc>`) use per-session `last_conflict_ns`.
            let ext_quiet = root_ino != 1
                || last_ext == 0
                || now_wall.saturating_sub(last_ext) >= cooldown_ns;

            let mut promoted = false;
            let mut session_table_changed = false;
            let init_seq = inner.seq;
            let mut moved_root: Option<(u64, u64)> = None;
            let mut inserted_new = false;
            let (mode, lease_epoch, recall_pending) =
                if let Some(existing) = inner.sessions.get_mut(&req.mount_id) {
                    let prev_root_ino = existing.root_ino;
                    let prev_mode = existing.mode;
                    let overlaps_changed = existing.overlapping_mounts != my_overlaps;
                    existing.root_ino = root_ino;
                    existing.client_kind = req.client_kind;
                    existing.wants_single_writer = req.wants_single_writer;
                    existing.lease_ttl = ttl;
                    existing.last_seen = now;
                    existing.overlapping_mounts = my_overlaps;
                    existing.overlap_dirty = false;

                    if has_live_intersection {
                        existing.last_conflict_ns = now_wall;
                        if existing.mode == CoherenceMode::SingleWriter && existing.recall.is_none()
                        {
                            existing.mode = CoherenceMode::SharedCoherent;
                            existing.lease_epoch = self.alloc_epoch();
                        }
                    } else if !req.wants_single_writer {
                        if existing.mode == CoherenceMode::SingleWriter {
                            existing.mode = CoherenceMode::SharedCoherent;
                            existing.lease_epoch = self.alloc_epoch();
                            if let Some(r) = existing.recall.take() {
                                r.signal.mark_done();
                            }
                        }
                    } else if existing.mode == CoherenceMode::SharedCoherent
                        && existing.recall.is_none()
                        && ext_quiet
                        && (existing.last_conflict_ns == 0
                            || now_wall.saturating_sub(existing.last_conflict_ns) >= cooldown_ns)
                    {
                        // Eligible for idle re-promotion back to SingleWriter!
                        existing.mode = CoherenceMode::SingleWriter;
                        existing.lease_epoch = self.alloc_epoch();
                        promoted = true;
                    }
                    if existing.root_ino != prev_root_ino {
                        moved_root = Some((prev_root_ino, existing.root_ino));
                        session_table_changed = true;
                    } else if existing.mode != prev_mode || overlaps_changed {
                        session_table_changed = true;
                    }
                    (
                        existing.mode,
                        existing.lease_epoch,
                        existing.recall.is_some(),
                    )
                } else {
                    let grant_sw = req.wants_single_writer && !has_live_intersection && ext_quiet;
                    let mode = if grant_sw {
                        CoherenceMode::SingleWriter
                    } else {
                        CoherenceMode::SharedCoherent
                    };
                    let lease_epoch = self.alloc_epoch();
                    inner.sessions.insert(
                        req.mount_id,
                        CoherenceSession {
                            mount_id: req.mount_id,
                            uid,
                            root_ino,
                            client_kind: req.client_kind,
                            wants_single_writer: req.wants_single_writer,
                            mode,
                            lease_epoch,
                            lease_ttl: ttl,
                            last_seen: now,
                            last_conflict_ns: if has_live_intersection { now_wall } else { 0 },
                            fenced_below_epoch: 0,
                            recall: None,
                            overlapping_mounts: my_overlaps,
                            last_overlap_version: 0,
                            overlap_dirty: false,
                            touched_foreign_subtree: false,
                            last_relevant_seq: init_seq,
                            relevant_seqs: VecDeque::new(),
                            relevant_overflow_seq: 0,
                        },
                    );
                    inserted_new = true;
                    session_table_changed = true;
                    (mode, lease_epoch, false)
                };

            if inserted_new {
                inner.index_insert(req.mount_id, root_ino);
                inner.clear_pending_expired_mount(req.mount_id);
            } else if let Some((old_r, new_r)) = moved_root {
                inner.index_move(req.mount_id, old_r, new_r);
            }

            if session_table_changed {
                inner.sessions_version = inner.sessions_version.wrapping_add(1);
            }
            let updated_version = inner.sessions_version;
            if let Some(sess) = inner.sessions.get_mut(&req.mount_id) {
                sess.last_overlap_version = updated_version;
            }

            if promoted {
                self.repromotions_total.fetch_add(1, Ordering::Relaxed);
                self.push_event_locked(
                    &mut inner,
                    CoherenceEvent {
                        seq: 0,
                        origin_mount_id: 0,
                        kind: CoherenceEventKind::PromoteSingleWriter,
                        parent_ino: 0,
                        ino: root_ino,
                        replaced_ino: None,
                        name: None,
                        new_gen: 0,
                        dir_gen: 0,
                        target_mount_id: req.mount_id,
                        lease_epoch,
                    },
                );
            }
            self.sync_gauges_locked(&inner);
            return Ok(CoherenceLeaseReply {
                mount_id: req.mount_id,
                root_ino,
                mode,
                lease_epoch,
                coherence_seq: inner.seq,
                lease_ttl_secs: ttl_secs,
                recall_pending,
            });
        }
        Err(Error::new(
            libc::EAGAIN,
            "coherence session table busy; retry lease",
        ))
    }

    /// Acknowledge a `RecallToShared` (`POST /api/v1/coherence/ack`).
    /// Strictly non-blocking; immediately transitions `Revoking -> SharedCoherent`
    /// and wakes all async + sync waiters.
    pub fn ack_recall(
        &self,
        mount_id: u64,
        uid: u32,
        lease_epoch: u64,
        _flushed: bool,
    ) -> Result<CoherenceAckReply> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Error::new(libc::EIO, "coherence lock poisoned"))?;
        let now = Instant::now();
        let Some(session) = inner.sessions.get_mut(&mount_id) else {
            return Err(Error::new(libc::ENOENT, "unknown coherence mount_id"));
        };
        if uid != 0 && session.uid != uid {
            return Err(Error::new(libc::EACCES, "coherence ack owner mismatch"));
        }
        session.last_seen = now;
        if let Some(active) = session.recall.as_ref() {
            if lease_epoch == active.target_epoch || lease_epoch == session.lease_epoch {
                let target_epoch = active.target_epoch;
                let recall = session.recall.take();
                session.mode = CoherenceMode::SharedCoherent;
                session.lease_epoch = target_epoch;
                inner.sessions_version = inner.sessions_version.wrapping_add(1);
                let seq = inner.seq;
                self.sync_gauges_locked(&inner);
                if let Some(r) = recall {
                    r.signal.mark_done();
                }
                return Ok(CoherenceAckReply {
                    accepted: true,
                    mode: CoherenceMode::SharedCoherent,
                    lease_epoch: target_epoch,
                    coherence_seq: seq,
                });
            }
            return Ok(CoherenceAckReply {
                accepted: false,
                mode: session.mode,
                lease_epoch: active.target_epoch,
                coherence_seq: inner.seq,
            });
        }
        let accepted = session.mode == CoherenceMode::SharedCoherent
            && lease_epoch >= session.fenced_below_epoch
            && lease_epoch == session.lease_epoch;
        let mode = session.mode;
        let cur_epoch = session.lease_epoch;
        let seq = inner.seq;
        Ok(CoherenceAckReply {
            accepted,
            mode,
            lease_epoch: cur_epoch,
            coherence_seq: seq,
        })
    }

    /// Reject late commits carrying an epoch that was forcibly fenced on recall timeout.
    pub fn check_fenced_epoch(&self, mount_id: u64, lease_epoch: u64) -> Result<()> {
        if mount_id == 0 || lease_epoch == 0 || self.fenced_count.load(Ordering::Acquire) == 0 {
            return Ok(());
        }
        let inner = self
            .inner
            .lock()
            .map_err(|_| Error::new(libc::EIO, "coherence lock poisoned"))?;
        let is_fenced = inner.fenced_epochs.contains(&(mount_id, lease_epoch))
            || inner
                .sessions
                .get(&mount_id)
                .is_some_and(|s| lease_epoch < s.fenced_below_epoch);
        if is_fenced {
            self.fenced_rejects_total.fetch_add(1, Ordering::Relaxed);
            return Err(Error::new(
                libc::ESTALE,
                "coherence lease epoch was fenced after recall timeout",
            ));
        }
        Ok(())
    }

    /// opportunistically re-promote a sole idle `SharedCoherent` session inside `inner`
    /// without needing `fs.read()` (only when `sessions.len() == 1`).
    fn maybe_repromote_sole_locked(&self, inner: &mut CoherenceInner, now_wall: u64) {
        if inner.sessions.len() != 1 {
            return;
        }
        let cooldown_ns = self.repromote_cooldown.as_nanos() as u64;
        let last_ext = self.last_other_activity_ns.load(Ordering::Relaxed);
        let promote_info = inner.sessions.values_mut().next().and_then(|s| {
            let ext_quiet = s.root_ino != 1
                || last_ext == 0
                || now_wall.saturating_sub(last_ext) >= cooldown_ns;
            if s.mode == CoherenceMode::SharedCoherent
                && s.wants_single_writer
                && s.recall.is_none()
                && ext_quiet
                && (s.last_conflict_ns == 0
                    || now_wall.saturating_sub(s.last_conflict_ns) >= cooldown_ns)
            {
                let new_epoch = self.alloc_epoch();
                s.mode = CoherenceMode::SingleWriter;
                s.lease_epoch = new_epoch;
                Some((s.mount_id, s.root_ino, new_epoch))
            } else {
                None
            }
        });
        if let Some((mid, root_ino, new_epoch)) = promote_info {
            inner.sessions_version = inner.sessions_version.wrapping_add(1);
            self.repromotions_total.fetch_add(1, Ordering::Relaxed);
            self.push_event_locked(
                inner,
                CoherenceEvent {
                    seq: 0,
                    origin_mount_id: 0,
                    kind: CoherenceEventKind::PromoteSingleWriter,
                    parent_ino: 0,
                    ino: root_ino,
                    replaced_ino: None,
                    name: None,
                    new_gen: 0,
                    dir_gen: 0,
                    target_mount_id: mid,
                    lease_epoch: new_epoch,
                },
            );
            self.sync_gauges_locked(inner);
        }
    }

    /// Lock-order-safe periodic idle re-promotion check supporting multiple
    /// sessions on disjoint subtrees as well as a sole remaining session.
    ///
    /// - Lock-free O(1) fast path (~2 ns, 0 `inner.lock()`, 0 `fs.read()`)
    ///   when no `SharedCoherent` session has `wants_single_writer == true &&
    ///   overlapping_mounts.is_empty()` and no session has reached expiry.
    /// - Never runs an O(N^2) nested `fs.is_ancestor` loop across all sessions.
    pub fn try_repromote_idle(&self, fs_cell: &FsCell) {
        let now_pre = Instant::now();
        let exp_ms = self.earliest_expiry_ms.load(Ordering::Acquire);
        let maybe_expired = exp_ms != u64::MAX && self.instant_to_ms(now_pre) > exp_ms;
        if self.repromotable_shared_sessions.load(Ordering::Acquire) == 0 && !maybe_expired {
            return;
        }
        let cooldown_ns = self.repromote_cooldown.as_nanos() as u64;
        for attempt in 0..MAX_TOCTOU_RETRIES {
            let now = Instant::now();
            let now_wall = now_ns();
            let last_ext = self.last_other_activity_ns.load(Ordering::Relaxed);

            // Phase 1: check ONLY `SharedCoherent` sessions whose
            // `wants_single_writer == true && overlapping_mounts.is_empty()`
            // and whose cooldown has elapsed.
            let (snap_version, candidates, by_root): (
                u64,
                Vec<(u64, u64)>,
                HashMap<u64, Vec<u64>>,
            ) = {
                let Ok(mut inner) = self.inner.lock() else {
                    return;
                };
                if self.instant_to_ms(now) > self.earliest_expiry_ms.load(Ordering::Acquire) {
                    self.expire_sessions_locked(&mut inner, now);
                }
                if inner.sessions.len() == 1 {
                    self.maybe_repromote_sole_locked(&mut inner, now_wall);
                    return;
                }
                let candidates: Vec<(u64, u64)> = inner
                    .sessions
                    .values()
                    .filter(|s| {
                        let ext_quiet = s.root_ino != 1
                            || last_ext == 0
                            || now_wall.saturating_sub(last_ext) >= cooldown_ns;
                        s.mode == CoherenceMode::SharedCoherent
                            && s.wants_single_writer
                            && s.recall.is_none()
                            && s.overlapping_mounts.is_empty()
                            && ext_quiet
                            && (s.last_conflict_ns == 0
                                || now_wall.saturating_sub(s.last_conflict_ns) >= cooldown_ns)
                    })
                    .map(|s| (s.mount_id, s.root_ino))
                    .collect();
                if candidates.is_empty() {
                    return;
                }
                let snap_version = inner.sessions_version;
                let by_root = inner.snapshot_roots_excluding(0);
                (snap_version, candidates, by_root)
            };

            // Phase 2: verify ONLY the cooldown-elapsed `overlapping_mounts.is_empty()`
            // candidates against the root-indexed session table under brief `fs.read()`.
            // Cold ancestor inodes are point-read off-lock (`inner` is NOT held).
            let (eligible, newly_overlapping): (Vec<u64>, Vec<(u64, Vec<u64>)>) = {
                let ps = self.page_store.get().map(Arc::as_ref);
                let mut cold_cache = ColdInodeCache::new();
                let mut resolved: Option<(Vec<u64>, Vec<(u64, Vec<u64>)>)> = None;
                for _ in 0..=crate::page_store::MAX_PAGE_FAULT_RETRIES {
                    let phase2: Result<ColdAncestryOutcome<(Vec<u64>, Vec<(u64, Vec<u64>)>)>> =
                        (|| {
                            let Ok(fs) = fs_cell.read() else {
                                return Err(Error::new(libc::EIO, "metadata lock poisoned"));
                            };
                            let mut eligible = Vec::with_capacity(candidates.len());
                            let mut newly_overlapping = Vec::new();
                            let mut cold_misses: Vec<ColdInodeMiss> = Vec::new();
                            for &(cand_mid, cand_root) in &candidates {
                                match Self::find_overlapping_mounts_by_root_with_cold(
                                    &*fs,
                                    &by_root,
                                    cand_mid,
                                    cand_root,
                                    &mut cold_cache,
                                    ps,
                                )? {
                                    ColdAncestryOutcome::Ready(overlaps) => {
                                        if overlaps.is_empty() {
                                            eligible.push(cand_mid);
                                        } else {
                                            newly_overlapping.push((cand_mid, overlaps));
                                        }
                                    }
                                    ColdAncestryOutcome::ColdMisses(misses) => {
                                        cold_misses.extend(misses);
                                    }
                                }
                            }
                            if !cold_misses.is_empty() {
                                Self::dedup_cold_misses(&mut cold_misses);
                                Ok(ColdAncestryOutcome::ColdMisses(cold_misses))
                            } else {
                                Ok(ColdAncestryOutcome::Ready((eligible, newly_overlapping)))
                            }
                        })();
                    match phase2 {
                        Ok(ColdAncestryOutcome::Ready(pair)) => {
                            resolved = Some(pair);
                            break;
                        }
                        Ok(ColdAncestryOutcome::ColdMisses(misses)) => {
                            let Some(ps) = ps else {
                                return;
                            };
                            if Self::populate_cold_cache(ps, &mut cold_cache, &misses).is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let Some(pair) = resolved else {
                    return;
                };
                pair
            };
            if eligible.is_empty() && newly_overlapping.is_empty() {
                return;
            }

            // Phase 3: re-lock coherence, verify `sessions_version`, and promote.
            let now = Instant::now();
            let now_wall = now_ns();
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            if self.instant_to_ms(now) > self.earliest_expiry_ms.load(Ordering::Acquire) {
                self.expire_sessions_locked(&mut inner, now);
            }
            if inner.sessions_version != snap_version {
                if attempt + 1 < MAX_TOCTOU_RETRIES {
                    drop(inner);
                    std::thread::yield_now();
                    continue;
                }
                // Retries exhausted: safely stay `SharedCoherent`.
                return;
            }
            let mut changed = false;
            for (cand_mid, overlaps) in newly_overlapping {
                for other_id in overlaps {
                    if inner.sessions.contains_key(&other_id) {
                        if let Some(s) = inner.sessions.get_mut(&cand_mid) {
                            if s.overlapping_mounts.insert(other_id) {
                                s.overlap_dirty = true;
                                changed = true;
                            }
                        }
                        if let Some(other) = inner.sessions.get_mut(&other_id) {
                            if other.overlapping_mounts.insert(cand_mid) {
                                other.overlap_dirty = true;
                                changed = true;
                            }
                        }
                    }
                }
            }
            let last_ext_now = self.last_other_activity_ns.load(Ordering::Relaxed);
            let mut promoted = Vec::new();
            for mid in eligible {
                if let Some(s) = inner.sessions.get_mut(&mid) {
                    let ext_quiet = s.root_ino != 1
                        || last_ext_now == 0
                        || now_wall.saturating_sub(last_ext_now) >= cooldown_ns;
                    if s.mode == CoherenceMode::SharedCoherent
                        && s.wants_single_writer
                        && s.recall.is_none()
                        && s.overlapping_mounts.is_empty()
                        && ext_quiet
                        && (s.last_conflict_ns == 0
                            || now_wall.saturating_sub(s.last_conflict_ns) >= cooldown_ns)
                    {
                        let new_epoch = self.alloc_epoch();
                        s.mode = CoherenceMode::SingleWriter;
                        s.lease_epoch = new_epoch;
                        promoted.push((mid, s.root_ino, new_epoch));
                        changed = true;
                    }
                }
            }
            if !changed {
                return;
            }
            inner.sessions_version = inner.sessions_version.wrapping_add(1);
            for (mid, root_ino, new_epoch) in promoted {
                self.repromotions_total.fetch_add(1, Ordering::Relaxed);
                self.push_event_locked(
                    &mut inner,
                    CoherenceEvent {
                        seq: 0,
                        origin_mount_id: 0,
                        kind: CoherenceEventKind::PromoteSingleWriter,
                        parent_ino: 0,
                        ino: root_ino,
                        replaced_ino: None,
                        name: None,
                        new_gen: 0,
                        dir_gen: 0,
                        target_mount_id: mid,
                        lease_epoch: new_epoch,
                    },
                );
            }
            self.sync_gauges_locked(&inner);
            return;
        }
    }

    #[inline]
    fn has_recent_anonymous_poller(&self) -> bool {
        let last = self.last_anonymous_poll_ns.load(Ordering::Acquire);
        if last == 0 {
            return false;
        }
        if now_ns().saturating_sub(last) < ANONYMOUS_POLL_ACTIVE_WINDOW_NS {
            return true;
        }
        let _ = self.last_anonymous_poll_ns.compare_exchange(
            last,
            0,
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
        false
    }

    #[inline]
    fn is_sole_self_mutation_fast_path(&self, origin_mount_id: u64) -> bool {
        origin_mount_id != 0
            && self.sole_session_mount_id.load(Ordering::Acquire) == origin_mount_id
            && self.anonymous_stream_subscribers.load(Ordering::Acquire) == 0
            && self.total_stream_subscribers.load(Ordering::Acquire) <= 1
            && !self.has_recent_anonymous_poller()
    }

    #[inline]
    fn is_disjoint_self_mutation_fast_path(&self, origin_mount_id: u64) -> bool {
        if origin_mount_id == 0
            || self.anonymous_stream_subscribers.load(Ordering::Acquire) > 0
            || self.unregistered_stream_subscribers.load(Ordering::Acquire) > 0
            || self.has_recent_anonymous_poller()
        {
            return false;
        }
        if self.active_sessions.load(Ordering::Acquire) <= 1 {
            return false;
        }
        let snap = self.load_session_snapshot();
        snap.disjoint_elidable_mounts
            .binary_search(&origin_mount_id)
            .is_ok()
    }

    /// Lock-free hint indicating whether a mutation from `origin_mount_id` needs
    /// to construct and emit a `CoherenceEvent`. Returns `false` when the sole
    /// active session (or a registered session proven disjoint from all other
    /// registered sessions) is mutating its own files, is not waiting on sole
    /// idle re-promotion, and no anonymous/unregistered observer is active.
    #[inline]
    pub fn should_emit_mutation(&self, origin_mount_id: u64) -> bool {
        if self.is_sole_self_mutation_fast_path(origin_mount_id)
            && self.sole_repromote_eligible_at_ns.load(Ordering::Acquire) == u64::MAX
        {
            return false;
        }
        !self.is_disjoint_self_mutation_fast_path(origin_mount_id)
    }

    #[inline]
    fn try_sole_self_fast_path(&self, origin_mount_id: u64) -> Option<u64> {
        if self.is_sole_self_mutation_fast_path(origin_mount_id) {
            // Sole session mutating its own files with no other observer:
            // `event_visible_to` filters out `ev.origin_mount_id == mount_id` for
            // `mount_id != 0`, so no consumer can ever observe this mutation event.
            // Skip locking `inner`, ring-buffer mutation, `ev.clone()`, and broadcast.
            //
            // Only lock `inner` if the sole session is currently `SharedCoherent`,
            // wants `SingleWriter`, and both its conflict and external-activity
            // cooldowns have elapsed so we can opportunistically re-promote it.
            let eligible_at = self.sole_repromote_eligible_at_ns.load(Ordering::Acquire);
            if eligible_at != u64::MAX {
                let now_wall = now_ns();
                let cooldown_ns = self.repromote_cooldown.as_nanos().min(u64::MAX as u128) as u64;
                let ext_quiet = if self.active_root_sessions.load(Ordering::Acquire) > 0 {
                    let last_ext = self.last_other_activity_ns.load(Ordering::Relaxed);
                    last_ext == 0 || now_wall.saturating_sub(last_ext) >= cooldown_ns
                } else {
                    true
                };
                if now_wall >= eligible_at && ext_quiet {
                    if let Ok(mut inner) = self.inner.lock() {
                        self.maybe_repromote_sole_locked(&mut inner, now_wall);
                    }
                }
            }
            return Some(self.current_seq());
        }
        if self.is_disjoint_self_mutation_fast_path(origin_mount_id) {
            return Some(self.current_seq());
        }
        None
    }

    fn emit_slow(&self, event: CoherenceEvent) -> u64 {
        let now_wall = now_ns();
        self.note_external_activity(event.origin_mount_id);
        let Ok(mut inner) = self.inner.lock() else {
            return self.current_seq();
        };
        let seq = self.push_event_locked(&mut inner, event);
        self.maybe_repromote_sole_locked(&mut inner, now_wall);
        seq
    }

    /// Append a mutation/control event to the ring buffer and broadcast it to
    /// async subscribers (`GET /api/v1/coherence/stream`). Also opportunistically
    /// checks sole-session idle re-promotion.
    ///
    /// Lock-free fast path: when the sole active session mutates its own files
    /// (`origin_mount_id == sole_session_mount_id`) and no anonymous (`mount_id == 0`)
    /// stream/poll observer is active, skips `inner.lock()`, ring push, and broadcast.
    pub fn emit(&self, event: CoherenceEvent) -> u64 {
        if matches!(
            event.kind,
            CoherenceEventKind::EntryChanged
                | CoherenceEventKind::InodeDataChanged
                | CoherenceEventKind::InodeAttrChanged
        ) {
            if let Some(seq) = self.try_sole_self_fast_path(event.origin_mount_id) {
                return seq;
            }
        }
        self.emit_slow(event)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_entry_changed(
        &self,
        origin_mount_id: u64,
        parent_ino: u64,
        ino: u64,
        replaced_ino: Option<u64>,
        name: Option<String>,
        new_gen: u64,
        dir_gen: u64,
    ) -> u64 {
        if let Some(seq) = self.try_sole_self_fast_path(origin_mount_id) {
            return seq;
        }
        self.emit_slow(CoherenceEvent {
            seq: 0,
            origin_mount_id,
            kind: CoherenceEventKind::EntryChanged,
            parent_ino,
            ino,
            replaced_ino,
            name,
            new_gen,
            dir_gen,
            target_mount_id: 0,
            lease_epoch: 0,
        })
    }

    pub fn emit_data_changed(&self, origin_mount_id: u64, ino: u64, new_gen: u64) -> u64 {
        if let Some(seq) = self.try_sole_self_fast_path(origin_mount_id) {
            return seq;
        }
        self.emit_slow(CoherenceEvent {
            seq: 0,
            origin_mount_id,
            kind: CoherenceEventKind::InodeDataChanged,
            parent_ino: 0,
            ino,
            replaced_ino: None,
            name: None,
            new_gen,
            dir_gen: 0,
            target_mount_id: 0,
            lease_epoch: 0,
        })
    }

    pub fn emit_attr_changed(&self, origin_mount_id: u64, ino: u64, new_gen: u64) -> u64 {
        if let Some(seq) = self.try_sole_self_fast_path(origin_mount_id) {
            return seq;
        }
        self.emit_slow(CoherenceEvent {
            seq: 0,
            origin_mount_id,
            kind: CoherenceEventKind::InodeAttrChanged,
            parent_ino: 0,
            ino,
            replaced_ino: None,
            name: None,
            new_gen,
            dir_gen: 0,
            target_mount_id: 0,
            lease_epoch: 0,
        })
    }

    fn event_visible_to(ev: &CoherenceEvent, mount_id: u64) -> bool {
        match ev.kind {
            CoherenceEventKind::RecallToShared | CoherenceEventKind::PromoteSingleWriter => {
                ev.target_mount_id == 0 || ev.target_mount_id == mount_id
            }
            CoherenceEventKind::FullResync => {
                ev.target_mount_id == 0 || ev.target_mount_id == mount_id
            }
            CoherenceEventKind::EntryChanged
            | CoherenceEventKind::InodeDataChanged
            | CoherenceEventKind::InodeAttrChanged => {
                mount_id == 0 || ev.origin_mount_id != mount_id
            }
        }
    }

    fn event_visible_to_locked(inner: &CoherenceInner, ev: &CoherenceEvent, mount_id: u64) -> bool {
        if !Self::event_visible_to(ev, mount_id) {
            return false;
        }
        if mount_id != 0
            && ev.origin_mount_id != 0
            && matches!(
                ev.kind,
                CoherenceEventKind::EntryChanged
                    | CoherenceEventKind::InodeDataChanged
                    | CoherenceEventKind::InodeAttrChanged
            )
        {
            if let (Some(_sub), Some(orig)) = (
                inner.sessions.get(&mount_id),
                inner.sessions.get(&ev.origin_mount_id),
            ) {
                if !orig.touched_foreign_subtree && !orig.overlapping_mounts.contains(&mount_id) {
                    return false;
                }
            }
        }
        true
    }

    /// Lock-free stream delivery filter: skips foreign-PVC mutation events
    /// before JSON serialization and TCP transmission. Always delivers control
    /// events, always delivers to anonymous/root observers, and fails closed
    /// (delivers) whenever `fs` is contended or an inode cannot be proven
    /// disjoint from the subscriber's mounted subtree.
    fn should_deliver_stream_event(
        &self,
        mount_id: u64,
        ev: &CoherenceEvent,
        fs_cell: &FsCell,
    ) -> bool {
        if !Self::event_visible_to(ev, mount_id) {
            return false;
        }
        if mount_id == 0
            || !matches!(
                ev.kind,
                CoherenceEventKind::EntryChanged
                    | CoherenceEventKind::InodeDataChanged
                    | CoherenceEventKind::InodeAttrChanged
            )
        {
            return true;
        }
        let snap = self.load_session_snapshot();
        let Some(sub) = snap.find_session(mount_id) else {
            return true;
        };
        if sub.root_ino == 1 {
            return true;
        }
        if ev.origin_mount_id != 0 {
            if let Some(orig) = snap.find_session(ev.origin_mount_id) {
                if !orig.touched_foreign_subtree
                    && (snap.all_sessions_disjoint
                        || orig.overlapping_mounts.binary_search(&mount_id).is_err())
                {
                    return false;
                }
            }
        }
        let Ok(fs) = fs_cell.try_read() else {
            return true;
        };
        let root_ino = sub.root_ino;
        let has_cold = fs.has_cold_pages();
        let proven_disjoint = if !has_cold {
            if ev.parent_ino != 0 {
                fs.inode(ev.parent_ino).is_ok()
                    && !Self::subtree_intersects(&*fs, root_ino, ev.parent_ino, true)
                    && (ev.ino == 0
                        || fs.inode(ev.ino).is_err()
                        || !Self::subtree_intersects(&*fs, root_ino, ev.ino, true))
                    && match ev.replaced_ino {
                        None | Some(0) => true,
                        Some(r) => {
                            fs.inode(r).is_err()
                                || !Self::subtree_intersects(&*fs, root_ino, r, true)
                        }
                    }
            } else if ev.ino != 0 {
                fs.inode(ev.ino).is_ok() && !Self::subtree_intersects(&*fs, root_ino, ev.ino, true)
            } else {
                false
            }
        } else if ev.parent_ino != 0 {
            fs.inode(ev.parent_ino).is_ok()
                && Self::subtree_intersects_hot_only(&*fs, root_ino, ev.parent_ino, true)
                    == Some(false)
                && (ev.ino == 0
                    || match fs.inode(ev.ino) {
                        Ok(_) => {
                            Self::subtree_intersects_hot_only(&*fs, root_ino, ev.ino, true)
                                == Some(false)
                        }
                        Err(err) if err.is_page_fault() => false,
                        Err(_) => true,
                    })
                && match ev.replaced_ino {
                    None | Some(0) => true,
                    Some(r) => match fs.inode(r) {
                        Ok(_) => {
                            Self::subtree_intersects_hot_only(&*fs, root_ino, r, true)
                                == Some(false)
                        }
                        Err(err) if err.is_page_fault() => false,
                        Err(_) => true,
                    },
                }
        } else if ev.ino != 0 {
            fs.inode(ev.ino).is_ok()
                && Self::subtree_intersects_hot_only(&*fs, root_ino, ev.ino, true) == Some(false)
        } else {
            false
        };
        !proven_disjoint
    }

    /// Atomically snapshot `(current_seq, needs_full_resync, pending_recall)`
    /// for a lagged NDJSON subscriber whose broadcast receiver dropped events
    /// in `(last_sent_seq, dropped_through_seq]`. When `mount_id` is a
    /// registered session and zero session-relevant events fell inside that
    /// dropped range (e.g. a foreign-PVC burst from `dtfs.ko` rolled the shared
    /// broadcast channel while `mount_id` held `SingleWriter`, even if a real
    /// `RecallToShared` just landed at the un-dropped tail!), `needs_full_resync`
    /// is `false` so the subscriber advances past the dropped prefix and
    /// receives the remaining live events without wiping its caches.
    fn lagged_resync_state(
        &self,
        mount_id: u64,
        last_sent_seq: u64,
        dropped_through_seq: u64,
    ) -> (u64, bool, Option<(u64, u64)>) {
        let Ok(inner) = self.inner.lock() else {
            return (self.current_seq(), true, None);
        };
        let cur = inner.seq;
        if mount_id != 0 {
            if let Some(s) = inner.sessions.get(&mount_id) {
                let pending = s
                    .recall
                    .as_ref()
                    .map(|r| (s.root_ino, r.target_epoch));
                let needs_full_resync = last_sent_seq > cur
                    || s.missed_relevant_in_range(last_sent_seq, dropped_through_seq);
                return (cur, needs_full_resync, pending);
            }
        }
        (cur, true, None)
    }

    /// Strictly non-blocking (`0 ms` wait) poll of coherence events since `since_seq`
    /// with per-`mount_id` `uid` ownership enforcement.
    ///
    /// - `mount_id == 0` is always allowed (stateless S3/HTTP observers).
    /// - When `mount_id != 0` has an active session and `caller_uid != 0 && session.uid != caller_uid`,
    ///   rejects with `EACCES`.
    /// - When `since_seq > current_seq` (e.g. client reconnecting after server restart),
    ///   returns `overflowed = true` with a `FullResync` event anchored at `current_seq`.
    pub fn poll_events_for_uid(
        &self,
        mount_id: u64,
        since_seq: u64,
        caller_uid: u32,
    ) -> Result<CoherenceEventsReply> {
        let now = Instant::now();
        let now_wall = now_ns();
        if mount_id == 0 {
            self.last_anonymous_poll_ns.store(now_wall, Ordering::Release);
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Error::new(libc::EIO, "coherence lock poisoned"))?;
        self.expire_sessions_locked(&mut inner, now);
        if mount_id != 0 {
            if let Some(session) = inner.sessions.get(&mount_id) {
                if caller_uid != 0 && session.uid != caller_uid {
                    return Err(Error::new(
                        libc::EACCES,
                        "coherence events mount owner mismatch",
                    ));
                }
            }
        }
        self.maybe_repromote_sole_locked(&mut inner, now_wall);
        if let Some(session) = inner.sessions.get_mut(&mount_id) {
            session.last_seen = now;
        }
        let (mode, lease_epoch, recall_pending, pending_recall, session_last_relevant_seq) = inner
            .sessions
            .get(&mount_id)
            .map(|s| {
                let epoch = s
                    .recall
                    .as_ref()
                    .map(|r| r.target_epoch)
                    .unwrap_or(s.lease_epoch);
                let pending = s.recall.as_ref().map(|r| (s.root_ino, r.target_epoch));
                (
                    s.mode,
                    epoch,
                    s.recall.is_some(),
                    pending,
                    Some(s.last_relevant_seq),
                )
            })
            .unwrap_or((CoherenceMode::SharedCoherent, 0, false, None, None));

        let current_seq = inner.seq;
        let no_relevant_events =
            since_seq <= current_seq && session_last_relevant_seq.is_some_and(|r| r <= since_seq);
        let overflowed = if since_seq > current_seq {
            true
        } else if since_seq < current_seq && !no_relevant_events {
            match inner.ring.front() {
                Some(oldest) if oldest.seq > since_seq.saturating_add(1) => {
                    let dropped_through = oldest.seq.saturating_sub(1);
                    if mount_id != 0 {
                        inner
                            .sessions
                            .get(&mount_id)
                            .map_or(true, |s| s.missed_relevant_in_range(since_seq, dropped_through))
                    } else {
                        true
                    }
                }
                Some(_) => false,
                None => true,
            }
        } else {
            false
        };

        let events = if overflowed {
            let mut evs = vec![CoherenceEvent {
                seq: current_seq,
                origin_mount_id: 0,
                kind: CoherenceEventKind::FullResync,
                parent_ino: 0,
                ino: 0,
                replaced_ino: None,
                name: None,
                new_gen: 0,
                dir_gen: 0,
                target_mount_id: mount_id,
                lease_epoch,
            }];
            if mount_id != 0 {
                if let Some((root_ino, target_epoch)) = pending_recall {
                    evs.push(CoherenceEvent {
                        seq: current_seq,
                        origin_mount_id: 0,
                        kind: CoherenceEventKind::RecallToShared,
                        parent_ino: 0,
                        ino: root_ino,
                        replaced_ino: None,
                        name: None,
                        new_gen: 0,
                        dir_gen: 0,
                        target_mount_id: mount_id,
                        lease_epoch: target_epoch,
                    });
                }
            }
            evs
        } else if no_relevant_events {
            Vec::new()
        } else {
            inner
                .ring
                .iter()
                .filter(|ev| {
                    ev.seq > since_seq && Self::event_visible_to_locked(&inner, ev, mount_id)
                })
                .take(MAX_POLL_BATCH)
                .cloned()
                .collect()
        };

        Ok(CoherenceEventsReply {
            current_seq,
            mode,
            lease_epoch,
            recall_pending,
            overflowed,
            events,
        })
    }

    /// Test convenience wrapper around [`Self::poll_events_for_uid`] (`caller_uid = 0`).
    #[cfg(test)]
    pub fn poll_events(&self, mount_id: u64, since_seq: u64) -> CoherenceEventsReply {
        self.poll_events_for_uid(mount_id, since_seq, 0)
            .unwrap_or_else(|_| CoherenceEventsReply {
                current_seq: self.current_seq(),
                mode: CoherenceMode::SharedCoherent,
                lease_epoch: 0,
                recall_pending: false,
                overflowed: true,
                events: Vec::new(),
            })
    }

    /// Subscribe to the live broadcast stream along with an atomic initial
    /// catch-up snapshot so no event between `since_seq` and live push is lost.
    ///
    /// Enforces per-`mount_id` `uid` ownership (`EACCES` when `mount_id != 0`,
    /// a session exists, and `caller_uid != 0 && session.uid != caller_uid`) and
    /// detects post-restart `since_seq > current_seq` regressions as `FullResync`.
    pub fn subscribe_stream(
        &self,
        mount_id: u64,
        since_seq: u64,
        caller_uid: u32,
    ) -> Result<(Vec<CoherenceEvent>, u64, broadcast::Receiver<CoherenceEvent>)> {
        let now = Instant::now();
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Error::new(libc::EIO, "coherence lock poisoned"))?;
        self.expire_sessions_locked(&mut inner, now);
        if mount_id != 0 {
            if let Some(session) = inner.sessions.get(&mount_id) {
                if caller_uid != 0 && session.uid != caller_uid {
                    return Err(Error::new(
                        libc::EACCES,
                        "coherence stream mount owner mismatch",
                    ));
                }
            }
        }
        let rx = self.tx.subscribe();
        let current_seq = inner.seq;
        let (pending_recall, session_last_relevant_seq) =
            if let Some(session) = inner.sessions.get_mut(&mount_id) {
                session.last_seen = now;
                (
                    session
                        .recall
                        .as_ref()
                        .map(|r| (session.root_ino, r.target_epoch)),
                    Some(session.last_relevant_seq),
                )
            } else {
                (None, None)
            };
        let no_relevant_events =
            since_seq <= current_seq && session_last_relevant_seq.is_some_and(|r| r <= since_seq);
        let overflowed = if since_seq > current_seq {
            true
        } else if since_seq < current_seq && !no_relevant_events {
            match inner.ring.front() {
                Some(oldest) if oldest.seq > since_seq.saturating_add(1) => {
                    let dropped_through = oldest.seq.saturating_sub(1);
                    if mount_id != 0 {
                        inner
                            .sessions
                            .get(&mount_id)
                            .map_or(true, |s| s.missed_relevant_in_range(since_seq, dropped_through))
                    } else {
                        true
                    }
                }
                Some(_) => false,
                None => true,
            }
        } else {
            false
        };
        let initial = if overflowed {
            let mut evs = vec![CoherenceEvent {
                seq: current_seq,
                origin_mount_id: 0,
                kind: CoherenceEventKind::FullResync,
                parent_ino: 0,
                ino: 0,
                replaced_ino: None,
                name: None,
                new_gen: 0,
                dir_gen: 0,
                target_mount_id: mount_id,
                lease_epoch: 0,
            }];
            if mount_id != 0 {
                if let Some((root_ino, target_epoch)) = pending_recall {
                    evs.push(CoherenceEvent {
                        seq: current_seq,
                        origin_mount_id: 0,
                        kind: CoherenceEventKind::RecallToShared,
                        parent_ino: 0,
                        ino: root_ino,
                        replaced_ino: None,
                        name: None,
                        new_gen: 0,
                        dir_gen: 0,
                        target_mount_id: mount_id,
                        lease_epoch: target_epoch,
                    });
                }
            }
            evs
        } else if no_relevant_events {
            Vec::new()
        } else {
            inner
                .ring
                .iter()
                .filter(|ev| {
                    ev.seq > since_seq && Self::event_visible_to_locked(&inner, ev, mount_id)
                })
                .cloned()
                .collect()
        };
        Ok((initial, current_seq, rx))
    }

    pub fn status(&self) -> CoherenceStatusReply {
        let now = Instant::now();
        let Ok(mut inner) = self.inner.lock() else {
            return CoherenceStatusReply {
                current_seq: self.current_seq(),
                active_single_writers: self.active_single_writers(),
                total_sessions: 0,
                recalls_total: self.recalls_total.load(Ordering::Relaxed),
                recall_timeouts_total: self.recall_timeouts_total.load(Ordering::Relaxed),
                repromotions_total: self.repromotions_total.load(Ordering::Relaxed),
                sessions: Vec::new(),
            };
        };
        self.expire_sessions_locked(&mut inner, now);
        let mut sessions: Vec<CoherenceSessionStatus> = inner
            .sessions
            .values()
            .map(|s| CoherenceSessionStatus {
                mount_id: s.mount_id,
                uid: s.uid,
                root_ino: s.root_ino,
                client_kind: s.client_kind,
                mode: s.mode,
                lease_epoch: s.lease_epoch,
                recall_pending: s.recall.is_some(),
                age_ms: now.saturating_duration_since(s.last_seen).as_millis() as u64,
            })
            .collect();
        sessions.sort_by_key(|s| s.mount_id);
        CoherenceStatusReply {
            current_seq: inner.seq,
            active_single_writers: self.active_single_writers.load(Ordering::Relaxed),
            total_sessions: sessions.len(),
            recalls_total: self.recalls_total.load(Ordering::Relaxed),
            recall_timeouts_total: self.recall_timeouts_total.load(Ordering::Relaxed),
            repromotions_total: self.repromotions_total.load(Ordering::Relaxed),
            sessions,
        }
    }

    /// Lock-free Prometheus metrics formatter: reads atomic counters/gauges
    /// with 0 acquisitions of `self.inner.lock()` and 0 heap allocations.
    pub fn metrics(&self, out: &mut String) {
        use std::fmt::Write as _;
        let _ = writeln!(
            out,
            concat!(
                "dtfs_coherence_current_seq {}\n",
                "dtfs_coherence_active_single_writers {}\n",
                "dtfs_coherence_sessions_active {}\n",
                "dtfs_coherence_recalls_total {}\n",
                "dtfs_coherence_recall_timeouts_total {}\n",
                "dtfs_coherence_repromotions_total {}\n",
                "dtfs_coherence_events_emitted_total {}\n",
                "dtfs_coherence_fenced_epochs {}\n",
                "dtfs_coherence_fenced_rejects_total {}"
            ),
            self.current_seq.load(Ordering::Relaxed),
            self.active_single_writers.load(Ordering::Relaxed),
            self.active_sessions.load(Ordering::Relaxed),
            self.recalls_total.load(Ordering::Relaxed),
            self.recall_timeouts_total.load(Ordering::Relaxed),
            self.repromotions_total.load(Ordering::Relaxed),
            self.events_emitted_total.load(Ordering::Relaxed),
            self.fenced_count.load(Ordering::Relaxed),
            self.fenced_rejects_total.load(Ordering::Relaxed),
        );
    }
}

/// Expire lapsed coherence sessions and reap any gRPC-plane file handles
/// leased to those expired mounts (preventing permanent `grpc_handles` leaks
/// and server `EMFILE` for non-exclusive and root mounts).
pub(crate) fn reclaim_expired_sessions(state: &State) -> usize {
    let expired = state.coherence.expire_sessions();
    let mounts: std::collections::BTreeSet<u64> = expired
        .iter()
        .copied()
        .filter(|&mount| mount != 0)
        .collect();
    if !mounts.is_empty() {
        match crate::reap_grpc_handles(state, &mounts) {
            Ok(closed) if closed > 0 => {
                eprintln!(
                    "dtfs coherence expiry gRPC handle reclaim: closed={closed} mounts={mounts:?}"
                );
            }
            Ok(_) => {}
            Err(error) => eprintln!(
                "dtfs coherence expiry gRPC handle reclaim failed errno={} detail={}",
                error.code, error.message
            ),
        }
    }
    expired.len()
}

// ============================================================================
// Shared Sync/Async Coherence Control HTTP Helpers
// ============================================================================

fn parse_query_u64(raw_query: &str, key: &str) -> u64 {
    for pair in raw_query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return v.parse::<u64>().unwrap_or(0);
            }
        }
    }
    0
}

/// Strictly non-blocking (`0 ms` wait) handler for `/api/v1/coherence/{lease,heartbeat,ack,events,status}`
/// shared by both the legacy sync `listen` port and the async `coherence_listen` port.
pub(crate) fn handle_coherence_control(
    state: &State,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    uid: u32,
) -> Result<Vec<u8>> {
    let (path, raw_query) = path_and_query
        .split_once('?')
        .unwrap_or((path_and_query, ""));
    match (method, path) {
        ("POST", COHERENCE_LEASE_PATH | COHERENCE_HEARTBEAT_PATH) => {
            let req: CoherenceLeaseRequest = serde_json::from_slice(body)
                .map_err(|_| Error::new(libc::EINVAL, "invalid coherence lease JSON"))?;
            let reply = state
                .coherence
                .register_or_renew_lease(&state.fs, &req, uid)?;
            serde_json::to_vec(&reply).map_err(Into::into)
        }
        ("POST", COHERENCE_ACK_PATH) => {
            let req: CoherenceAckRequest = serde_json::from_slice(body)
                .map_err(|_| Error::new(libc::EINVAL, "invalid coherence ack JSON"))?;
            let reply =
                state
                    .coherence
                    .ack_recall(req.mount_id, uid, req.lease_epoch, req.flushed)?;
            serde_json::to_vec(&reply).map_err(Into::into)
        }
        ("GET", COHERENCE_EVENTS_PATH) => {
            let mount_id = parse_query_u64(raw_query, "mount_id");
            let since_seq = parse_query_u64(raw_query, "since_seq");
            let reply = state
                .coherence
                .poll_events_for_uid(mount_id, since_seq, uid)?;
            serde_json::to_vec(&reply).map_err(Into::into)
        }
        ("GET", COHERENCE_STATUS_PATH) => {
            let reply = state.coherence.status();
            serde_json::to_vec(&reply).map_err(Into::into)
        }
        _ => Err(Error::new(libc::EINVAL, "unsupported coherence route")),
    }
}

// ============================================================================
// Dedicated Async Tokio + Hyper 0.14 Listener (`coherence_listen` — P0-1)
// ============================================================================

/// Blocking thread-pool ceiling for `coherence_listen`.
pub const COHERENCE_MAX_BLOCKING_THREADS: usize = 256;
/// Maximum blocking threads `/direct/*` and `/direct/s3/*` may consume
/// simultaneously, permanently reserving `64` blocking threads (plus all async
/// worker threads) for `/coherence/{ack,heartbeat,lease,events,stream,status}`.
pub const COHERENCE_DIRECT_BLOCKING_PERMITS: usize = 192;

/// Runtime stack budget accounted in `MemoryLedger::new` when `coherence_listen` is enabled:
/// up to 16 async worker threads + 256 blocking pool ceiling + 1 supervisor thread.
pub const COHERENCE_RUNTIME_THREADS: u64 = 16 + COHERENCE_MAX_BLOCKING_THREADS as u64 + 1;

pub(crate) fn runtime_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .clamp(4, 16)
}

/// Bind and spawn the dedicated async `coherence_listen` server thread.
pub(crate) fn start(addr: &str, state: Arc<State>, max_connections: usize) -> Result<()> {
    if max_connections == 0 || max_connections > crate::MAX_CONNECTIONS_CAP {
        return Err(Error::new(
            libc::EINVAL,
            format!(
                "coherence_listen max_connections outside 1..={}",
                crate::MAX_CONNECTIONS_CAP
            ),
        ));
    }
    let std_listener = crate::bind_listener(addr, max_connections)?;
    let bound_addr = std_listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| addr.to_owned());
    state.coherence.set_listen_addr(bound_addr.clone());
    std_listener.set_nonblocking(true)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(runtime_worker_threads())
        .max_blocking_threads(COHERENCE_MAX_BLOCKING_THREADS)
        .enable_all()
        .build()?;
    let addr_owned = bound_addr;
    std::thread::Builder::new()
        .name("dtfs-coherence".into())
        .stack_size(2 << 20)
        .spawn(move || {
            runtime.block_on(async move {
                let listener = match tokio::net::TcpListener::from_std(std_listener) {
                    Ok(l) => l,
                    Err(_) => return,
                };
                eprintln!("dtfs-coherence listening on {addr_owned} (HTTP/1.1 + HTTP/2 async)");
                serve_coherence_listener(listener, state, max_connections).await;
            });
        })?;
    Ok(())
}

/// Async accept loop serving HTTP/1.1 Keep-Alive AND HTTP/2 over `listener`.
pub(crate) async fn serve_coherence_listener(
    listener: tokio::net::TcpListener,
    state: Arc<State>,
    max_connections: usize,
) {
    let conn_sem = Arc::new(Semaphore::new(max_connections.max(1)));
    let direct_blocking_sem = Arc::new(Semaphore::new(COHERENCE_DIRECT_BLOCKING_PERMITS));
    loop {
        let Ok((stream, _peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(5)).await;
            continue;
        };
        let _ = stream.set_nodelay(true);
        crate::set_tcp_keepalive(&stream, 30, 10, 3);
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let st = Arc::clone(&state);
        let direct_sem = Arc::clone(&direct_blocking_sem);
        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(move |req: HyperRequest<Body>| {
                let st = Arc::clone(&st);
                let direct_sem = Arc::clone(&direct_sem);
                async move {
                    Ok::<_, Infallible>(dispatch_coherence_http(st, req, direct_sem).await)
                }
            });
            let mut http = Http::new();
            http.http1_keep_alive(true)
                .http1_header_read_timeout(Duration::from_secs(60))
                .http2_keep_alive_interval(Some(Duration::from_secs(30)))
                .http2_keep_alive_timeout(Duration::from_secs(20));
            let _ = http.serve_connection(stream, svc).await;
        });
    }
}

fn json_http_response(status: u16, payload: Vec<u8>, retry_after: Option<u64>) -> HyperResponse<Body> {
    let mut builder = HyperResponse::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff");
    if let Some(secs) = retry_after {
        builder = builder.header(header::RETRY_AFTER, secs.to_string());
    }
    builder
        .body(Body::from(payload))
        .unwrap_or_else(|_| HyperResponse::new(Body::empty()))
}

fn error_http_response(state: &State, error: Error) -> HyperResponse<Body> {
    state.errors.fetch_add(1, Ordering::Relaxed);
    let error = client_pressure_error(state, "coherence_http", error);
    let status = error_status(&error, state.peer.roles.data_only);
    let body = serde_json::to_vec(&json!({"ok": false, "error": error})).unwrap_or_default();
    let retry_after = (status == 503).then(|| state.admission.retry_after_secs());
    json_http_response(status, body, retry_after)
}

fn hyper_headers_map(headers: &http::HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in headers {
        if let Ok(s) = v.to_str() {
            map.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
        }
    }
    map
}

struct BodyBudgetGuard {
    _reservations: Vec<Reservation>,
}

async fn read_bounded_body(
    mut body: Body,
    max_bytes: usize,
    budget: &Arc<Budget>,
) -> Result<(Vec<u8>, BodyBudgetGuard)> {
    let mut reservations = Vec::new();
    let mut reserved_bytes: usize = 0;
    let mut out = if let Some(exact) = body.size_hint().exact() {
        if exact > max_bytes as u64 {
            return Err(Error::new(libc::EFBIG, "request body exceeds bound"));
        }
        if exact > 0 {
            reservations.push(budget.reserve(exact)?);
            reserved_bytes = exact as usize;
        }
        Vec::with_capacity(exact as usize)
    } else {
        Vec::new()
    };
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|_| Error::new(libc::EIO, "failed reading HTTP body"))?;
        let next_len = out
            .len()
            .checked_add(chunk.len())
            .filter(|&n| n <= max_bytes)
            .ok_or_else(|| Error::new(libc::EFBIG, "request body exceeds bound"))?;
        if next_len > reserved_bytes {
            let delta = (next_len - reserved_bytes) as u64;
            reservations.push(budget.reserve(delta)?);
            reserved_bytes = next_len;
        }
        out.extend_from_slice(&chunk);
    }
    Ok((
        out,
        BodyBudgetGuard {
            _reservations: reservations,
        },
    ))
}

enum DirectBatchStage<T> {
    Done(Vec<u8>),
    WaitRecall(T, Vec<PendingRecallWait>, BodyBudgetGuard),
}

async fn send_stream_chunk(
    sender: &mpsc::Sender<std::result::Result<Bytes, Infallible>>,
    chunk: Bytes,
) -> bool {
    matches!(
        tokio::time::timeout(STREAM_SEND_TIMEOUT, sender.send(Ok(chunk))).await,
        Ok(Ok(()))
    )
}

async fn handle_ndjson_stream(
    state: Arc<State>,
    mount_id: u64,
    since_seq: u64,
    caller_uid: u32,
) -> HyperResponse<Body> {
    // Acquire the RAII subscriber guard BEFORE `subscribe_stream` locks `inner`
    // and subscribes to `tx`, so concurrent sole-session `emit()` calls never
    // race past a newly-attaching stateless (`mount_id == 0`) observer.
    let stream_guard = state.coherence.track_stream_subscriber(mount_id);
    let (initial, mut last_sent_seq, mut rx) =
        match state.coherence.subscribe_stream(mount_id, since_seq, caller_uid) {
            Ok(sub) => sub,
            Err(err) => return error_http_response(&state, err),
        };
    let mut rx_cursor_seq = last_sent_seq;
    let (sender, stream_rx) =
        mpsc::channel::<std::result::Result<Bytes, Infallible>>(STREAM_CHANNEL_CAP);
    let body = Body::wrap_stream(ReceiverStream::new(stream_rx));

    tokio::spawn(async move {
        let _stream_guard = stream_guard;
        for ev in initial {
            let seq = ev.seq;
            if !state
                .coherence
                .should_deliver_stream_event(mount_id, &ev, &state.fs)
            {
                if seq > last_sent_seq {
                    last_sent_seq = seq;
                }
                continue;
            }
            let Ok(mut line) = serde_json::to_string(&ev) else {
                return;
            };
            line.push('\n');
            if !send_stream_chunk(&sender, Bytes::from(line)).await {
                return;
            }
            if seq > last_sent_seq {
                last_sent_seq = seq;
            }
        }

        let mut keepalive = tokio::time::interval(STREAM_KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the immediate first tick so idle keepalives fire every 15s.
        keepalive.tick().await;

        loop {
            tokio::select! {
                biased;
                _ = sender.closed() => return,
                _ = keepalive.tick() => {
                    if !send_stream_chunk(&sender, Bytes::from_static(b"\n")).await {
                        return;
                    }
                }
                recv_res = rx.recv() => {
                    match recv_res {
                        Ok(ev) => {
                            rx_cursor_seq = ev.seq;
                            if ev.seq <= last_sent_seq {
                                continue;
                            }
                            if !state.coherence.should_deliver_stream_event(mount_id, &ev, &state.fs) {
                                last_sent_seq = ev.seq;
                                continue;
                            }
                            last_sent_seq = ev.seq;
                            let Ok(mut line) = serde_json::to_string(&ev) else {
                                return;
                            };
                            line.push('\n');
                            if !send_stream_chunk(&sender, Bytes::from(line)).await {
                                return;
                            }
                            keepalive.reset();
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            let dropped_through = rx_cursor_seq.saturating_add(skipped);
                            rx_cursor_seq = dropped_through;
                            let (cur, needs_full_resync, pending_recall) = state
                                .coherence
                                .lagged_resync_state(mount_id, last_sent_seq, dropped_through);
                            if !needs_full_resync {
                                if dropped_through > last_sent_seq {
                                    last_sent_seq = dropped_through;
                                }
                                continue;
                            }
                            last_sent_seq = cur;
                            let resync = CoherenceEvent {
                                seq: cur,
                                origin_mount_id: 0,
                                kind: CoherenceEventKind::FullResync,
                                parent_ino: 0,
                                ino: 0,
                                replaced_ino: None,
                                name: None,
                                new_gen: 0,
                                dir_gen: 0,
                                target_mount_id: mount_id,
                                lease_epoch: 0,
                            };
                            let Ok(mut line) = serde_json::to_string(&resync) else {
                                return;
                            };
                            line.push('\n');
                            if !send_stream_chunk(&sender, Bytes::from(line)).await {
                                return;
                            }
                            // If this mount currently has a pending recall, emit RecallToShared
                            // right after FullResync so a lagged client NEVER misses a recall
                            // and gets unnecessarily fenced.
                            if let Some((root_ino, lease_epoch)) = pending_recall {
                                let recall_ev = CoherenceEvent {
                                    seq: cur,
                                    origin_mount_id: 0,
                                    kind: CoherenceEventKind::RecallToShared,
                                    parent_ino: 0,
                                    ino: root_ino,
                                    replaced_ino: None,
                                    name: None,
                                    new_gen: 0,
                                    dir_gen: 0,
                                    target_mount_id: mount_id,
                                    lease_epoch,
                                };
                                let Ok(mut recall_line) = serde_json::to_string(&recall_ev) else {
                                    return;
                                };
                                recall_line.push('\n');
                                if !send_stream_chunk(&sender, Bytes::from(recall_line)).await {
                                    return;
                                }
                            }
                            keepalive.reset();
                        }
                        Err(broadcast::error::RecvError::Closed) => return,
                    }
                }
            }
        }
    });

    HyperResponse::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(body)
        .unwrap_or_else(|_| HyperResponse::new(Body::empty()))
}

async fn dispatch_coherence_http(
    state: Arc<State>,
    req: HyperRequest<Body>,
    direct_blocking_sem: Arc<Semaphore>,
) -> HyperResponse<Body> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();

    if method == Method::GET && path == "/healthz" {
        return json_http_response(200, b"{\"alive\":true}".to_vec(), None);
    }

    let headers_map = hyper_headers_map(req.headers());
    let account = match account_headers(&state, &headers_map) {
        Ok(a) => a,
        Err(err) => return error_http_response(&state, err),
    };

    // NDJSON async push stream: GET /api/v1/coherence/stream?mount_id=M&since_seq=N
    if method == Method::GET && path == COHERENCE_STREAM_PATH {
        let mount_id = parse_query_u64(&query, "mount_id");
        let since_seq = parse_query_u64(&query, "since_seq");
        return handle_ndjson_stream(state, mount_id, since_seq, account.id.uid).await;
    }

    // Instant coherence control endpoints (0ms non-blocking!)
    if matches!(
        (method.as_str(), path.as_str()),
        ("POST", COHERENCE_LEASE_PATH | COHERENCE_HEARTBEAT_PATH | COHERENCE_ACK_PATH)
            | ("GET", COHERENCE_EVENTS_PATH | COHERENCE_STATUS_PATH)
    ) {
        let (body, budget_guard) =
            match read_bounded_body(req.into_body(), COHERENCE_CONTROL_MAX_BODY, &state.inflight)
                .await
            {
                Ok(b) => b,
                Err(err) => return error_http_response(&state, err),
            };
        let path_and_query = if query.is_empty() {
            path.clone()
        } else {
            format!("{path}?{query}")
        };
        let uid = account.id.uid;
        let st = Arc::clone(&state);
        let method_str = method.as_str().to_owned();
        let res = tokio::task::spawn_blocking(move || {
            let _budget_guard = budget_guard;
            handle_coherence_control(&st, &method_str, &path_and_query, &body, uid)
        })
        .await;
        return match res {
            Ok(Ok(bytes)) => json_http_response(200, bytes, None),
            Ok(Err(err)) => error_http_response(&state, err),
            Err(_) => error_http_response(&state, Error::new(libc::EIO, "coherence worker panicked")),
        };
    }

    // Direct-BOS pure-metadata endpoints (/api/v1/direct/*)
    if method == Method::GET && path == DIRECT_LAYOUT_PATH {
        return match state.direct.layout() {
            Ok(bytes) => json_http_response(200, bytes, None),
            Err(err) => error_http_response(&state, err),
        };
    }
    if method == Method::POST
        && matches!(
            path.as_str(),
            DIRECT_CHECK_DIGESTS_PATH
                | DIRECT_UPLOAD_LEASE_PATH
                | DIRECT_COMMIT_BATCH_PATH
                | DIRECT_READ_PLAN_BATCH_PATH
        )
    {
        let limit = if path == DIRECT_COMMIT_BATCH_PATH {
            direct_api::DIRECT_COMMIT_MAX_BODY
        } else {
            direct_api::DIRECT_CONTROL_MAX_BODY
        };
        let (body, budget_guard) =
            match read_bounded_body(req.into_body(), limit, &state.inflight).await {
                Ok(b) => b,
                Err(err) => return error_http_response(&state, err),
            };
        let caller_mount = headers_map
            .get("x-dtfs-mount")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let header_coherence_epoch = headers_map
            .get("x-dtfs-coherence-epoch")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        // Offload JSON parsing + batched `fs.read()` recall collection onto
        // `spawn_blocking` gated by `direct_blocking_sem` (192 permits), leaving
        // at least 64 blocking threads + all async workers permanently reserved
        // for `/coherence/{ack,heartbeat,lease,events,stream,status}`.
        //
        // Parse `commit-batch` / `read-plan-batch` JSON ONCE: when no recall
        // wait is needed (the 99.9% fast path), execute the metadata op inline
        // in the same blocking task; when recall waits exist, drop the blocking
        // thread + semaphore permit while awaiting `tokio::sync::Notify`, then
        // pass the already-parsed struct directly to `direct_api`.
        if path == DIRECT_COMMIT_BATCH_PATH {
            let permit = match Arc::clone(&direct_blocking_sem).acquire_owned().await {
                Ok(p) => p,
                Err(_) => {
                    return error_http_response(
                        &state,
                        Error::new(libc::EIO, "direct blocking gate closed"),
                    )
                }
            };
            let st = Arc::clone(&state);
            let id = account.id.clone();
            let stage = match tokio::task::spawn_blocking(
                move || -> Result<DirectBatchStage<dtfs_core::direct::DirectCommitBatchRequest>> {
                    let _permit = permit;
                    if !st.direct.enabled {
                        return Err(Error::new(
                            libc::EOPNOTSUPP,
                            "direct-bos API is disabled on this server",
                        ));
                    }
                    let parsed: dtfs_core::direct::DirectCommitBatchRequest =
                        match serde_json::from_slice(&body) {
                            Ok(req) => req,
                            Err(_) => {
                                st.direct
                                    .metrics
                                    .commit_batches
                                    .fetch_add(1, Ordering::Relaxed);
                                st.direct
                                    .metrics
                                    .commit_errors
                                    .fetch_add(1, Ordering::Relaxed);
                                return Err(Error::new(
                                    libc::EINVAL,
                                    "invalid direct commit-batch JSON",
                                ));
                            }
                        };
                    drop(body);
                    if header_coherence_epoch != 0 {
                        st.coherence
                            .check_fenced_epoch(parsed.mount_id, header_coherence_epoch)?;
                    }
                    let waits = if !st.coherence.needs_access_check() {
                        st.coherence.note_external_activity(parsed.mount_id);
                        Vec::new()
                    } else {
                        let mut targets: Vec<u64> =
                            parsed.writes.iter().map(|w| w.ino).collect();
                        targets.sort_unstable();
                        targets.dedup();
                        st.coherence.collect_recalls_for_access_batch(
                            &st.fs,
                            parsed.mount_id,
                            &targets,
                        )?
                    };
                    if waits.is_empty() {
                        let _budget_guard = budget_guard;
                        let bytes = st.direct.commit_batch_parsed(
                            &st,
                            &parsed,
                            header_coherence_epoch,
                            &id,
                        )?;
                        Ok(DirectBatchStage::Done(bytes))
                    } else {
                        Ok(DirectBatchStage::WaitRecall(parsed, waits, budget_guard))
                    }
                },
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => return error_http_response(&state, err),
                Err(_) => {
                    return error_http_response(
                        &state,
                        Error::new(libc::EIO, "direct commit-batch worker panicked"),
                    )
                }
            };
            return match stage {
                DirectBatchStage::Done(bytes) => json_http_response(200, bytes, None),
                DirectBatchStage::WaitRecall(parsed, waits, budget_guard) => {
                    state.coherence.await_recalls_async(waits).await;
                    let permit = match Arc::clone(&direct_blocking_sem).acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => {
                            return error_http_response(
                                &state,
                                Error::new(libc::EIO, "direct blocking gate closed"),
                            )
                        }
                    };
                    let st = Arc::clone(&state);
                    let id = account.id.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        let _budget_guard = budget_guard;
                        st.direct
                            .commit_batch_parsed(&st, &parsed, header_coherence_epoch, &id)
                    })
                    .await;
                    match res {
                        Ok(Ok(bytes)) => json_http_response(200, bytes, None),
                        Ok(Err(err)) => error_http_response(&state, err),
                        Err(_) => error_http_response(
                            &state,
                            Error::new(libc::EIO, "direct worker panicked"),
                        ),
                    }
                }
            };
        }

        if path == DIRECT_READ_PLAN_BATCH_PATH {
            let permit = match Arc::clone(&direct_blocking_sem).acquire_owned().await {
                Ok(p) => p,
                Err(_) => {
                    return error_http_response(
                        &state,
                        Error::new(libc::EIO, "direct blocking gate closed"),
                    )
                }
            };
            let st = Arc::clone(&state);
            let id = account.id.clone();
            let stage = match tokio::task::spawn_blocking(
                move || -> Result<DirectBatchStage<dtfs_core::direct::DirectReadPlanBatchRequest>> {
                    let _permit = permit;
                    if !st.direct.enabled {
                        return Err(Error::new(
                            libc::EOPNOTSUPP,
                            "direct-bos API is disabled on this server",
                        ));
                    }
                    let parsed: dtfs_core::direct::DirectReadPlanBatchRequest =
                        serde_json::from_slice(&body).map_err(|_| {
                            Error::new(libc::EINVAL, "invalid direct read-plan-batch JSON")
                        })?;
                    drop(body);
                    let waits = if !st.coherence.needs_access_check() {
                        st.coherence.note_external_activity(caller_mount);
                        Vec::new()
                    } else {
                        let mut targets: Vec<u64> =
                            parsed.reads.iter().map(|item| item.ino).collect();
                        targets.sort_unstable();
                        targets.dedup();
                        st.coherence.collect_recalls_for_access_batch(
                            &st.fs,
                            caller_mount,
                            &targets,
                        )?
                    };
                    if waits.is_empty() {
                        let _budget_guard = budget_guard;
                        let bytes = st.direct.read_plan_batch_parsed(&st, &parsed, &id)?;
                        Ok(DirectBatchStage::Done(bytes))
                    } else {
                        Ok(DirectBatchStage::WaitRecall(parsed, waits, budget_guard))
                    }
                },
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => return error_http_response(&state, err),
                Err(_) => {
                    return error_http_response(
                        &state,
                        Error::new(libc::EIO, "direct read-plan worker panicked"),
                    )
                }
            };
            return match stage {
                DirectBatchStage::Done(bytes) => json_http_response(200, bytes, None),
                DirectBatchStage::WaitRecall(parsed, waits, budget_guard) => {
                    state.coherence.await_recalls_async(waits).await;
                    let permit = match Arc::clone(&direct_blocking_sem).acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => {
                            return error_http_response(
                                &state,
                                Error::new(libc::EIO, "direct blocking gate closed"),
                            )
                        }
                    };
                    let st = Arc::clone(&state);
                    let id = account.id.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        let _budget_guard = budget_guard;
                        st.direct.read_plan_batch_parsed(&st, &parsed, &id)
                    })
                    .await;
                    match res {
                        Ok(Ok(bytes)) => json_http_response(200, bytes, None),
                        Ok(Err(err)) => error_http_response(&state, err),
                        Err(_) => error_http_response(
                            &state,
                            Error::new(libc::EIO, "direct worker panicked"),
                        ),
                    }
                }
            };
        }

        let permit = match Arc::clone(&direct_blocking_sem).acquire_owned().await {
            Ok(p) => p,
            Err(_) => {
                return error_http_response(
                    &state,
                    Error::new(libc::EIO, "direct blocking gate closed"),
                )
            }
        };
        let st = Arc::clone(&state);
        let id = account.id.clone();
        let path_owned = path.clone();
        let res = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _budget_guard = budget_guard;
            match path_owned.as_str() {
                DIRECT_CHECK_DIGESTS_PATH => st.direct.check_digests(&st.fs, &body),
                DIRECT_UPLOAD_LEASE_PATH => st.direct.upload_lease_for_uid(id.uid, &body),
                _ => unreachable!(),
            }
        })
        .await;
        return match res {
            Ok(Ok(bytes)) => json_http_response(200, bytes, None),
            Ok(Err(err)) => error_http_response(&state, err),
            Err(_) => error_http_response(&state, Error::new(libc::EIO, "direct worker panicked")),
        };
    }

    // All 14 pure-metadata Direct S3 endpoints (/api/v1/direct/s3/*)
    if method == Method::POST && direct_s3_api::is_direct_s3_path(&path) {
        let limit = direct_s3_api::max_body_for_path(&path);
        let (body, budget_guard) =
            match read_bounded_body(req.into_body(), limit, &state.inflight).await {
                Ok(b) => b,
                Err(err) => return error_http_response(&state, err),
            };
        // Async coherence recall outside `fs.lock()` (0 OS threads blocked during wait,
        // and JSON parsing + `fs.read()` gated by `direct_blocking_sem`).
        let body = match direct_s3_api::ensure_coherence_async(
            Arc::clone(&state),
            path.clone(),
            body,
            Arc::clone(&direct_blocking_sem),
        )
        .await
        {
            Ok(b) => b,
            Err(err) => return error_http_response(&state, err),
        };
        let permit = match Arc::clone(&direct_blocking_sem).acquire_owned().await {
            Ok(p) => p,
            Err(_) => {
                return error_http_response(
                    &state,
                    Error::new(libc::EIO, "direct s3 blocking gate closed"),
                )
            }
        };
        let st = Arc::clone(&state);
        let id = account.id.clone();
        let path_owned = path.clone();
        let res = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _budget_guard = budget_guard;
            direct_s3_api::dispatch_after_coherence(&st, &path_owned, &body, &id)
        })
        .await;
        return match res {
            Ok(Ok(bytes)) => json_http_response(200, bytes, None),
            Ok(Err(err)) => error_http_response(&state, err),
            Err(_) => {
                error_http_response(&state, Error::new(libc::EIO, "direct s3 worker panicked"))
            }
        };
    }

    // Check if path was recognized with wrong method
    if matches!(
        path.as_str(),
        COHERENCE_LEASE_PATH
            | COHERENCE_HEARTBEAT_PATH
            | COHERENCE_ACK_PATH
            | COHERENCE_EVENTS_PATH
            | COHERENCE_STREAM_PATH
            | COHERENCE_STATUS_PATH
            | DIRECT_LAYOUT_PATH
            | DIRECT_CHECK_DIGESTS_PATH
            | DIRECT_UPLOAD_LEASE_PATH
            | DIRECT_COMMIT_BATCH_PATH
            | DIRECT_READ_PLAN_BATCH_PATH
            | DIRECT_S3_LIST_BUCKETS_PATH
            | DIRECT_S3_CREATE_BUCKET_PATH
            | DIRECT_S3_DELETE_BUCKET_PATH
            | DIRECT_S3_STAT_PATH
            | DIRECT_S3_LIST_OBJECTS_PATH
            | DIRECT_S3_MAKE_DIR_PATH
            | DIRECT_S3_PUBLISH_OBJECT_PATH
            | DIRECT_S3_STAGE_BEGIN_PATH
            | DIRECT_S3_STAGE_APPEND_PATH
            | DIRECT_S3_STAGE_PUBLISH_PATH
            | DIRECT_S3_STAGE_ABORT_PATH
            | DIRECT_S3_COPY_OBJECT_PATH
            | DIRECT_S3_DELETE_OBJECT_PATH
            | DIRECT_S3_DELETE_OBJECTS_PATH
    ) {
        return error_http_response(&state, Error::new(libc::EINVAL, "method not allowed"));
    }

    error_http_response(&state, Error::new(libc::ENOENT, "coherence route missing"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support;
    use dtfs_core::{
        direct::DirectS3ActAs,
        fs::Fs,
        model::{Identity, Kind, Limits},
        storage::{Chunks, FileBackend},
    };

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "dtfs-coh-{tag}-{}-{}",
                std::process::id(),
                rand::random::<u64>()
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

    fn make_fs_cell(dir: &TempDir) -> (Arc<FsCell>, u64, u64) {
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.0.join("obj")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.0.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        let root = Identity::root();
        let d_ino = fs.create("/work", Kind::Dir, 0o755, &root, None).unwrap().ino;
        let f_ino = fs
            .create("/work/a.txt", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        (Arc::new(FsCell::new(fs)), d_ino, f_ino)
    }

    #[tokio::test]
    async fn single_writer_grant_recall_ack_fast_and_idle_repromote() {
        let dir = TempDir::new("grant-recall");
        let (fs_cell, d_ino, f_ino) = make_fs_cell(&dir);
        let hub = Arc::new(CoherenceHub::with_timeouts(
            Duration::from_millis(500),
            Duration::from_millis(80),
        ));

        // 1. Sole writer registers -> immediately granted SingleWriter
        let lease = hub
            .register_or_renew_lease(
                &fs_cell,
                &CoherenceLeaseRequest {
                    mount_id: 101,
                    root_ino: d_ino,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                1000,
            )
            .unwrap();
        assert_eq!(lease.mode, CoherenceMode::SingleWriter);
        assert_eq!(hub.active_single_writers(), 1);

        // 2. Second client (S3, mount_id=0) triggers async recall; holder ACKs in <50ms!
        let hub2 = Arc::clone(&hub);
        let fs2 = Arc::clone(&fs_cell);
        let start = Instant::now();
        let recall_task = tokio::spawn(async move {
            hub2.ensure_coherent_access_async(&fs2, 0, f_ino)
                .await
                .unwrap();
        });

        // Poll for RecallToShared and ACK immediately
        let mut recall_epoch = 0;
        for _ in 0..50 {
            let evs = hub.poll_events(101, 0);
            if let Some(r) = evs
                .events
                .iter()
                .find(|e| e.kind == CoherenceEventKind::RecallToShared)
            {
                recall_epoch = r.lease_epoch;
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_ne!(recall_epoch, 0, "holder must receive RecallToShared");
        let ack = hub.ack_recall(101, 1000, recall_epoch, true).unwrap();
        assert!(ack.accepted);
        assert_eq!(ack.mode, CoherenceMode::SharedCoherent);
        recall_task.await.unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(150),
            "recall + ACK should complete rapidly, took {:?}",
            start.elapsed()
        );
        assert_eq!(hub.active_single_writers(), 0);

        // 3. Before cooldown elapses, holder stays SharedCoherent
        let still_shared = hub
            .register_or_renew_lease(
                &fs_cell,
                &CoherenceLeaseRequest {
                    mount_id: 101,
                    root_ino: d_ino,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                1000,
            )
            .unwrap();
        assert_eq!(still_shared.mode, CoherenceMode::SharedCoherent);

        // 4. After idle cooldown, sole writer automatically re-promotes to SingleWriter!
        tokio::time::sleep(Duration::from_millis(100)).await;
        let repromoted = hub
            .register_or_renew_lease(
                &fs_cell,
                &CoherenceLeaseRequest {
                    mount_id: 101,
                    root_ino: d_ino,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                1000,
            )
            .unwrap();
        assert_eq!(repromoted.mode, CoherenceMode::SingleWriter);
        assert_eq!(hub.active_single_writers(), 1);
        assert!(hub.status().repromotions_total >= 1);
    }

    #[tokio::test]
    async fn unresponsive_holder_times_out_and_gets_fenced_with_estale() {
        let dir = TempDir::new("timeout-fence");
        let (fs_cell, d_ino, f_ino) = make_fs_cell(&dir);
        let hub = Arc::new(CoherenceHub::with_timeouts(
            Duration::from_millis(60),
            Duration::from_millis(5000),
        ));
        let lease = hub
            .register_or_renew_lease(
                &fs_cell,
                &CoherenceLeaseRequest {
                    mount_id: 202,
                    root_ino: d_ino,
                    client_kind: CoherenceClientKind::Kernel,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                0,
            )
            .unwrap();
        assert_eq!(lease.mode, CoherenceMode::SingleWriter);
        let old_epoch = lease.lease_epoch;

        // Holder never ACKs -> second client unblocks cleanly after bounded timeout
        let t0 = Instant::now();
        hub.ensure_coherent_access_async(&fs_cell, 0, f_ino)
            .await
            .unwrap();
        let elapsed = t0.elapsed();
        assert!(elapsed >= Duration::from_millis(50));
        assert!(elapsed < Duration::from_millis(300));
        assert_eq!(hub.active_single_writers(), 0);
        assert_eq!(hub.status().recall_timeouts_total, 1);

        // Late commit from fenced old epoch MUST fail with ESTALE
        let err = hub.check_fenced_epoch(202, old_epoch).unwrap_err();
        assert_eq!(err.code, libc::ESTALE);

        // Re-registering gets a fresh unfenced epoch in SharedCoherent
        let fresh = hub
            .register_or_renew_lease(
                &fs_cell,
                &CoherenceLeaseRequest {
                    mount_id: 202,
                    root_ino: d_ino,
                    client_kind: CoherenceClientKind::Kernel,
                    wants_single_writer: false,
                    lease_ttl_secs: 60,
                    release: false,
                },
                0,
            )
            .unwrap();
        assert!(fresh.lease_epoch > old_epoch);
        assert!(hub.check_fenced_epoch(202, fresh.lease_epoch).is_ok());
    }

    #[tokio::test]
    async fn thirty_two_concurrent_clients_recall_without_deadlock() {
        let dir = TempDir::new("32-parallel");
        let (fs_cell, d_ino, f_ino) = make_fs_cell(&dir);
        let hub = Arc::new(CoherenceHub::with_timeouts(
            Duration::from_millis(500),
            Duration::from_millis(5000),
        ));
        hub.register_or_renew_lease(
            &fs_cell,
            &CoherenceLeaseRequest {
                mount_id: 303,
                root_ino: d_ino,
                client_kind: CoherenceClientKind::Fuse,
                wants_single_writer: true,
                lease_ttl_secs: 60,
                release: false,
            },
            0,
        )
        .unwrap();

        let mut tasks = Vec::new();
        for i in 0..32u64 {
            let h = Arc::clone(&hub);
            let f = Arc::clone(&fs_cell);
            tasks.push(tokio::spawn(async move {
                h.ensure_coherent_access_async(&f, 1000 + i, f_ino)
                    .await
                    .unwrap();
            }));
        }

        // Wait for single RecallToShared and ACK once -> all 32 callers must wake!
        let mut target_epoch = 0;
        for _ in 0..100 {
            let evs = hub.poll_events(303, 0);
            if let Some(r) = evs
                .events
                .iter()
                .find(|e| e.kind == CoherenceEventKind::RecallToShared)
            {
                target_epoch = r.lease_epoch;
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_ne!(target_epoch, 0);
        hub.ack_recall(303, 0, target_epoch, true).unwrap();

        for t in tasks {
            tokio::time::timeout(Duration::from_millis(500), t)
                .await
                .expect("waiter must not deadlock")
                .unwrap();
        }
        assert_eq!(hub.status().recalls_total, 1);
        assert_eq!(hub.status().recall_timeouts_total, 0);
    }

    #[test]
    fn ring_overflow_emits_full_resync_and_act_as_fails_closed() {
        let hub = CoherenceHub::new();
        for i in 0..(COHERENCE_RING_CAP as u64 + 64) {
            hub.emit_data_changed(0, 10 + (i % 5), i + 1);
        }
        let reply = hub.poll_events(404, 1);
        assert!(reply.overflowed);
        assert_eq!(reply.events.len(), 1);
        assert_eq!(reply.events[0].kind, CoherenceEventKind::FullResync);

        // P0-4 security check: non-root Bearer MUST fail-closed on act_as!
        let non_root = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![],
        };
        let target = DirectS3ActAs {
            uid: 0,
            gid: 0,
            groups: vec![],
        };
        let err = direct_s3_api::resolve_s3_identity(&non_root, Some(&target)).unwrap_err();
        assert_eq!(err.code, libc::EACCES);

        // Root Bearer may delegate to non-root identity.
        let root = Identity::root();
        let delegated = direct_s3_api::resolve_s3_identity(
            &root,
            Some(&DirectS3ActAs {
                uid: 2000,
                gid: 2000,
                groups: vec![10],
            }),
        )
        .unwrap();
        assert_eq!(delegated.uid, 2000);
        assert_eq!(delegated.gid, 2000);
        assert_eq!(delegated.groups, vec![10]);

        // Sanity check metrics formatting
        let mut text = String::new();
        hub.metrics(&mut text);
        assert!(text.contains("dtfs_coherence_events_emitted_total"));
        let _ = test_support::state;
    }

    #[tokio::test]
    async fn coherence_listener_http_direct_s3_and_ndjson_stream_e2e() {
        use dtfs_core::{
            direct::{
                DirectS3BucketOpRequest, DirectS3ChunkRef, DirectS3Conditions,
                DirectS3CopyObjectRequest, DirectS3DeleteObjectsRequest,
                DirectS3ListObjectsReply, DirectS3ListObjectsRequest, DirectS3PublishObjectReply,
                DirectS3PublishObjectRequest, DirectS3StatPathReply, DirectS3StatPathRequest,
                DirectStorageLayout, DIRECT_MAX_PACK_BYTES, DIRECT_MIN_GC_GRACE_SECS,
            },
            model::CHUNK,
            storage::digest,
        };
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let dir = TempDir::new("listener-e2e");
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.0.join("obj")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.0.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let fs = Fs::new(chunks, limits.clone()).unwrap();
        let mut state = test_support::state(fs, &limits);
        state.coherence = Arc::new(CoherenceHub::with_timeouts(
            Duration::from_millis(800),
            Duration::from_millis(5000),
        ));
        state.direct = direct_api::DirectApi::new(
            true,
            true,
            DirectStorageLayout {
                layout_epoch: 1,
                chunk_bytes: CHUNK,
                max_pack_bytes: DIRECT_MAX_PACK_BYTES,
                gc_grace_seconds: DIRECT_MIN_GC_GRACE_SECS,
                metadata_only: true,
                targets: Vec::new(),
                local_backend: None,
            },
        );
        state.accounts.push(crate::Account {
            username: "root".into(),
            password: "pw".into(),
            token: Some("root-tok".into()),
            s3_secret: None,
            id: Identity::root(),
        });
        state.accounts.push(crate::Account {
            username: "alice".into(),
            password: "pw".into(),
            token: Some("alice-tok".into()),
            s3_secret: None,
            id: Identity {
                uid: 1000,
                gid: 1000,
                groups: vec![],
            },
        });
        let state = Arc::new(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_state = Arc::clone(&state);
        let server = tokio::spawn(async move {
            serve_coherence_listener(listener, server_state, 64).await;
        });

        async fn http_req(
            addr: std::net::SocketAddr,
            method: &str,
            path: &str,
            token: Option<&str>,
            body: &[u8],
        ) -> (u16, Vec<u8>) {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let auth = token
                .map(|t| format!("Authorization: Bearer {t}\r\n"))
                .unwrap_or_default();
            let head = format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await.unwrap();
            let split = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("HTTP response separator");
            let status_line = std::str::from_utf8(&raw[..split])
                .unwrap()
                .lines()
                .next()
                .unwrap();
            let status: u16 = status_line.split_whitespace().nth(1).unwrap().parse().unwrap();
            (status, raw[split + 4..].to_vec())
        }

        // 1. Unauthenticated request rejected with 401
        let (st, _) = http_req(addr, "GET", COHERENCE_STATUS_PATH, None, b"").await;
        assert_eq!(st, 401);

        // 2. Register mount 77 as SingleWriter on root (ino=1)
        let lease_body = serde_json::to_vec(&CoherenceLeaseRequest {
            mount_id: 77,
            root_ino: 1,
            client_kind: CoherenceClientKind::Fuse,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            release: false,
        })
        .unwrap();
        let (st, resp) = http_req(
            addr,
            "POST",
            COHERENCE_LEASE_PATH,
            Some("root-tok"),
            &lease_body,
        )
        .await;
        assert_eq!(st, 200);
        let lease_reply: CoherenceLeaseReply = serde_json::from_slice(&resp).unwrap();
        assert_eq!(lease_reply.mode, CoherenceMode::SingleWriter);

        // 3. Open live NDJSON stream for mount 77
        let mut ndjson_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let stream_req = format!(
            "GET {COHERENCE_STREAM_PATH}?mount_id=77&since_seq=0 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer root-tok\r\n\r\n"
        );
        ndjson_stream.write_all(stream_req.as_bytes()).await.unwrap();
        let mut reader = BufReader::new(ndjson_stream);
        let mut hdr = String::new();
        loop {
            hdr.clear();
            reader.read_line(&mut hdr).await.unwrap();
            if hdr == "\r\n" {
                break;
            }
        }

        // 4. S3 create-bucket arrives concurrently -> triggers RecallToShared on mount 77!
        let create_body = serde_json::to_vec(&DirectS3BucketOpRequest {
            path: "/mybucket".into(),
            mount_id: 0,
            act_as: None,
        })
        .unwrap();
        let create_task = tokio::spawn(async move {
            http_req(
                addr,
                "POST",
                DIRECT_S3_CREATE_BUCKET_PATH,
                Some("root-tok"),
                &create_body,
            )
            .await
        });

        // Read RecallToShared directly from the live NDJSON stream (handles HTTP chunked framing)
        let mut recall_ev: Option<CoherenceEvent> = None;
        for _ in 0..8 {
            let mut line = String::new();
            tokio::time::timeout(Duration::from_millis(500), reader.read_line(&mut line))
                .await
                .expect("expected NDJSON RecallToShared on stream")
                .unwrap();
            let trimmed = line.trim();
            if trimmed.starts_with('{') {
                let ev: CoherenceEvent = serde_json::from_str(trimmed).unwrap();
                if ev.kind == CoherenceEventKind::RecallToShared {
                    recall_ev = Some(ev);
                    break;
                }
            }
        }
        let recall_ev = recall_ev.expect("must receive RecallToShared over NDJSON stream");
        assert_eq!(recall_ev.target_mount_id, 77);

        // ACK recall concurrently over the SAME async coherence_listen listener!
        let ack_body = serde_json::to_vec(&CoherenceAckRequest {
            mount_id: 77,
            lease_epoch: recall_ev.lease_epoch,
            flushed: true,
        })
        .unwrap();
        let (ack_st, _) = http_req(addr, "POST", COHERENCE_ACK_PATH, Some("root-tok"), &ack_body).await;
        assert_eq!(ack_st, 200);

        let (create_st, _) = create_task.await.unwrap();
        assert_eq!(create_st, 200);

        // 5. Non-root Bearer attempting act_as MUST fail-closed (401/EACCES),
        //    and cross-uid access to root's mount 77 on events/stream MUST fail with 401/EACCES.
        let (ev_st, _) = http_req(
            addr,
            "GET",
            &format!("{COHERENCE_EVENTS_PATH}?mount_id=77&since_seq=0"),
            Some("alice-tok"),
            b"",
        )
        .await;
        assert_eq!(ev_st, 401);
        let (stream_st, _) = http_req(
            addr,
            "GET",
            &format!("{COHERENCE_STREAM_PATH}?mount_id=77&since_seq=0"),
            Some("alice-tok"),
            b"",
        )
        .await;
        assert_eq!(stream_st, 401);

        let bad_stat = serde_json::to_vec(&DirectS3StatPathRequest {
            path: "/mybucket".into(),
            need_xattrs: false,
            mount_id: 0,
            act_as: Some(DirectS3ActAs {
                uid: 0,
                gid: 0,
                groups: vec![],
            }),
        })
        .unwrap();
        let (st, _) = http_req(addr, "POST", DIRECT_S3_STAT_PATH, Some("alice-tok"), &bad_stat).await;
        assert_eq!(st, 401);

        // 6. Publish + Stat + List + Copy + DeleteObjects end-to-end over coherence_listen!
        let d0 = digest(b"hello-s3-coherence");
        let pub_body = serde_json::to_vec(&DirectS3PublishObjectRequest {
            path: "/mybucket/a/obj.txt".into(),
            total_size: 18,
            chunks: vec![DirectS3ChunkRef {
                chunk_index: 0,
                chunk_len: 18,
                digest: d0.clone(),
            }],
            packs: vec![],
            standalone_digests: vec![d0],
            lease_ids: vec![],
            xattrs: BTreeMap::from([("user.s3-content-type".into(), "text/plain".into())]),
            conditions: DirectS3Conditions {
                if_none_match: Some("*".into()),
                ..Default::default()
            },
            mount_id: 0,
            act_as: None,
        })
        .unwrap();
        let (st, resp) = http_req(
            addr,
            "POST",
            DIRECT_S3_PUBLISH_OBJECT_PATH,
            Some("root-tok"),
            &pub_body,
        )
        .await;
        assert_eq!(st, 200);
        let pub_reply: DirectS3PublishObjectReply = serde_json::from_slice(&resp).unwrap();
        assert_eq!(pub_reply.precondition_status, 0);
        assert!(pub_reply.etag.is_some());

        let stat_body = serde_json::to_vec(&DirectS3StatPathRequest {
            path: "/mybucket/a/obj.txt".into(),
            need_xattrs: true,
            mount_id: 0,
            act_as: None,
        })
        .unwrap();
        let (st, resp) = http_req(addr, "POST", DIRECT_S3_STAT_PATH, Some("root-tok"), &stat_body).await;
        assert_eq!(st, 200);
        let stat_reply: DirectS3StatPathReply = serde_json::from_slice(&resp).unwrap();
        assert!(stat_reply.exists);
        assert_eq!(
            stat_reply
                .xattrs
                .get("user.s3-content-type")
                .map(String::as_str),
            Some("text/plain")
        );

        let copy_body = serde_json::to_vec(&DirectS3CopyObjectRequest {
            source_path: "/mybucket/a/obj.txt".into(),
            target_path: "/mybucket/a/copy.txt".into(),
            metadata_directive: "COPY".into(),
            xattrs: BTreeMap::new(),
            source_conditions: DirectS3Conditions::default(),
            target_conditions: DirectS3Conditions::default(),
            mount_id: 0,
            act_as: None,
        })
        .unwrap();
        let (st, _) = http_req(
            addr,
            "POST",
            DIRECT_S3_COPY_OBJECT_PATH,
            Some("root-tok"),
            &copy_body,
        )
        .await;
        assert_eq!(st, 200);

        let list_body = serde_json::to_vec(&DirectS3ListObjectsRequest {
            root_path: "/mybucket".into(),
            prefix: "a/".into(),
            delimiter: "/".into(),
            after: String::new(),
            max_keys: 100,
            fetch_owner: false,
            mount_id: 0,
            act_as: None,
        })
        .unwrap();
        let (st, resp) = http_req(
            addr,
            "POST",
            DIRECT_S3_LIST_OBJECTS_PATH,
            Some("root-tok"),
            &list_body,
        )
        .await;
        assert_eq!(st, 200);
        let list_reply: DirectS3ListObjectsReply = serde_json::from_slice(&resp).unwrap();
        let listed_keys: Vec<&str> = list_reply.items.iter().map(|i| i.key.as_str()).collect();
        assert_eq!(listed_keys, vec!["a/copy.txt", "a/obj.txt"]);

        let del_body = serde_json::to_vec(&DirectS3DeleteObjectsRequest {
            root_path: "/mybucket".into(),
            keys: vec!["a/obj.txt".into(), "a/copy.txt".into()],
            mount_id: 0,
            act_as: None,
        })
        .unwrap();
        let (st, _) = http_req(
            addr,
            "POST",
            DIRECT_S3_DELETE_OBJECTS_PATH,
            Some("root-tok"),
            &del_body,
        )
        .await;
        assert_eq!(st, 200);

        server.abort();
    }

    #[test]
    fn pre_mount_provisioning_activity_does_not_poison_first_single_writer() {
        let dir = TempDir::new("pre-mount-provision");
        let (fs_cell, d_ino, _f_ino) = make_fs_cell(&dir);
        let hub = CoherenceHub::with_timeouts(
            Duration::from_millis(500),
            Duration::from_secs(30),
        );

        // Simulate pre-mount HTTP/CSI provisioning (`mkdir`/`chown`, mount_id=0) before any mount exists.
        hub.note_external_activity(0);
        hub.emit_attr_changed(0, 1, 2);

        // First mount registering 1ms later must immediately get SingleWriter (not wait 30s cooldown!).
        let lease = hub
            .register_or_renew_lease(
                &fs_cell,
                &CoherenceLeaseRequest {
                    mount_id: 501,
                    root_ino: d_ino,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                1000,
            )
            .unwrap();
        assert_eq!(lease.mode, CoherenceMode::SingleWriter);
        assert_eq!(hub.active_single_writers(), 1);
    }

    #[test]
    fn concurrent_register_or_renew_lease_grants_at_most_one_single_writer() {
        let dir = TempDir::new("concurrent-sw-race");
        let (fs_cell, _d_ino, _f_ino) = make_fs_cell(&dir);

        for round in 0..20u64 {
            let hub = Arc::new(CoherenceHub::with_timeouts(
                Duration::from_millis(500),
                Duration::from_millis(5000),
            ));
            let barrier = Arc::new(std::sync::Barrier::new(8));
            let mut handles = Vec::with_capacity(8);
            for i in 0..8u64 {
                let h = Arc::clone(&hub);
                let f = Arc::clone(&fs_cell);
                let b = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    b.wait();
                    h.register_or_renew_lease(
                        &f,
                        &CoherenceLeaseRequest {
                            mount_id: round * 100 + i + 1,
                            root_ino: 1,
                            client_kind: CoherenceClientKind::Fuse,
                            wants_single_writer: true,
                            lease_ttl_secs: 60,
                            release: false,
                        },
                        1000 + i as u32,
                    )
                    .unwrap()
                }));
            }
            let replies: Vec<CoherenceLeaseReply> =
                handles.into_iter().map(|h| h.join().unwrap()).collect();
            let sw_grants = replies
                .iter()
                .filter(|r| r.mode == CoherenceMode::SingleWriter)
                .count();
            assert!(
                sw_grants <= 1,
                "round {round}: overlapping concurrent mounts must grant SingleWriter to at most 1 mount, got {sw_grants}"
            );
            assert!(
                hub.active_single_writers() <= 1,
                "round {round}: active_single_writers must be <= 1, got {}",
                hub.active_single_writers()
            );
        }
    }

    #[test]
    fn expired_single_writer_and_recalling_sessions_are_fenced_with_estale() {
        let dir = TempDir::new("expired-sw-fence");
        let (fs_cell, d_ino, f_ino) = make_fs_cell(&dir);
        let hub = CoherenceHub::with_timeouts(
            Duration::from_millis(500),
            Duration::from_millis(5000),
        );

        // Case 1: Pure SingleWriter expires without releasing -> must be fenced with ESTALE.
        let lease1 = hub
            .register_or_renew_lease(
                &fs_cell,
                &CoherenceLeaseRequest {
                    mount_id: 701,
                    root_ino: d_ino,
                    client_kind: CoherenceClientKind::Kernel,
                    wants_single_writer: true,
                    lease_ttl_secs: 30,
                    release: false,
                },
                1000,
            )
            .unwrap();
        assert_eq!(lease1.mode, CoherenceMode::SingleWriter);
        {
            let mut inner = hub.inner.lock().unwrap();
            let s = inner.sessions.get_mut(&701).unwrap();
            s.last_seen = Instant::now() - Duration::from_secs(120);
        }
        hub.expire_sessions();
        assert_eq!(hub.active_single_writers(), 0);
        let err = hub
            .check_fenced_epoch(701, lease1.lease_epoch)
            .unwrap_err();
        assert_eq!(
            err.code,
            libc::ESTALE,
            "expired SingleWriter epoch must be fenced with ESTALE"
        );

        // Case 2: SingleWriter with an in-flight RecallToShared expires -> fenced with ESTALE
        // and pending recall waiter signal is marked done.
        let lease2 = hub
            .register_or_renew_lease(
                &fs_cell,
                &CoherenceLeaseRequest {
                    mount_id: 702,
                    root_ino: d_ino,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 30,
                    release: false,
                },
                1000,
            )
            .unwrap();
        assert_eq!(lease2.mode, CoherenceMode::SingleWriter);
        let waits = hub.collect_recalls_for_access(&fs_cell, 0, f_ino).unwrap();
        assert_eq!(waits.len(), 1);
        assert!(!waits[0].signal.done.load(Ordering::Acquire));
        {
            let mut inner = hub.inner.lock().unwrap();
            let s = inner.sessions.get_mut(&702).unwrap();
            s.last_seen = Instant::now() - Duration::from_secs(120);
        }
        hub.expire_sessions();
        assert!(
            waits[0].signal.done.load(Ordering::Acquire),
            "expired recalling session must wake pending recall waiters"
        );
        let err2 = hub
            .check_fenced_epoch(702, lease2.lease_epoch)
            .unwrap_err();
        assert_eq!(
            err2.code,
            libc::ESTALE,
            "expired Recalling SingleWriter epoch must be fenced with ESTALE"
        );
    }

    #[test]
    fn poll_events_and_subscribe_stream_enforce_uid_ownership() {
        let dir = TempDir::new("uid-isolation");
        let (fs_cell, d_ino, _f_ino) = make_fs_cell(&dir);
        let hub = CoherenceHub::new();

        // Mount 601 is owned by uid 1000.
        hub.register_or_renew_lease(
            &fs_cell,
            &CoherenceLeaseRequest {
                mount_id: 601,
                root_ino: d_ino,
                client_kind: CoherenceClientKind::Fuse,
                wants_single_writer: true,
                lease_ttl_secs: 60,
                release: false,
            },
            1000,
        )
        .unwrap();

        // Cross-uid caller (uid 2000) MUST be rejected with EACCES on both endpoints.
        let poll_err = hub.poll_events_for_uid(601, 0, 2000).unwrap_err();
        assert_eq!(poll_err.code, libc::EACCES);
        let stream_err = hub.subscribe_stream(601, 0, 2000).unwrap_err();
        assert_eq!(stream_err.code, libc::EACCES);

        // Owner uid 1000 is allowed.
        assert!(hub.poll_events_for_uid(601, 0, 1000).is_ok());
        assert!(hub.subscribe_stream(601, 0, 1000).is_ok());

        // Root (uid 0) is allowed.
        assert!(hub.poll_events_for_uid(601, 0, 0).is_ok());
        assert!(hub.subscribe_stream(601, 0, 0).is_ok());

        // Stateless observer (mount_id == 0) is allowed for any uid.
        assert!(hub.poll_events_for_uid(0, 0, 2000).is_ok());
        assert!(hub.subscribe_stream(0, 0, 2000).is_ok());

        // Unregistered mount_id (no session yet) is allowed for any uid.
        assert!(hub.poll_events_for_uid(9999, 0, 2000).is_ok());
        assert!(hub.subscribe_stream(9999, 0, 2000).is_ok());
    }

    #[test]
    fn since_seq_regression_after_server_restart_returns_full_resync() {
        let hub = CoherenceHub::new();

        // Server just restarted (`current_seq == 0`), client reconnects with old `since_seq == 500`.
        let r0 = hub.poll_events_for_uid(77, 500, 1000).unwrap();
        assert!(r0.overflowed);
        assert_eq!(r0.current_seq, 0);
        assert_eq!(r0.events.len(), 1);
        assert_eq!(r0.events[0].kind, CoherenceEventKind::FullResync);
        assert_eq!(r0.events[0].seq, 0);

        // Emit 3 post-restart events (`current_seq == 3`), client still reconnects with `since_seq == 500`.
        hub.emit_data_changed(0, 10, 1);
        hub.emit_data_changed(0, 11, 2);
        hub.emit_data_changed(0, 12, 3);
        let r3 = hub.poll_events(77, 500);
        assert!(r3.overflowed);
        assert_eq!(r3.current_seq, 3);
        assert_eq!(r3.events.len(), 1);
        assert_eq!(r3.events[0].kind, CoherenceEventKind::FullResync);
        assert_eq!(r3.events[0].seq, 3);

        // `subscribe_stream` with regressed `since_seq == 500` emits `FullResync` anchored at
        // `last_sent_seq == 3` so event `4` is delivered rather than skipped.
        let (initial, last_sent_seq, mut rx) = hub.subscribe_stream(77, 500, 1000).unwrap();
        assert_eq!(last_sent_seq, 3);
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].kind, CoherenceEventKind::FullResync);
        assert_eq!(initial[0].seq, 3);

        let seq4 = hub.emit_data_changed(0, 13, 4);
        assert_eq!(seq4, 4);
        let ev4 = rx.try_recv().unwrap();
        assert_eq!(ev4.seq, 4);
        assert!(ev4.seq > last_sent_seq);
    }

    #[tokio::test]
    async fn lagged_ndjson_stream_delivers_recall_alongside_full_resync_and_cleans_up_on_drop() {
        let dir = TempDir::new("lagged-stream-recall");
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.0.join("obj")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.0.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        let d_ino = fs.create("/work", Kind::Dir, 0o755, &root, None).unwrap().ino;
        let f_ino = fs
            .create("/work/a.txt", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        let mut state = test_support::state(fs, &limits);
        state.coherence = Arc::new(CoherenceHub::with_timeouts(
            Duration::from_millis(1500),
            Duration::from_millis(5000),
        ));
        let state = Arc::new(state);

        // Register mount 77 (uid 1000) as SingleWriter.
        let lease = state
            .coherence
            .register_or_renew_lease(
                &state.fs,
                &CoherenceLeaseRequest {
                    mount_id: 77,
                    root_ino: d_ino,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                1000,
            )
            .unwrap();
        assert_eq!(lease.mode, CoherenceMode::SingleWriter);

        // Open NDJSON stream for mount 77 (matching uid 1000).
        let resp = handle_ndjson_stream(Arc::clone(&state), 77, 0, 1000).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = resp.into_body();

        // Fill the bounded stream mpsc buffer so the stream task parks on `sender.send(...)`
        // BEFORE we trigger the recall.
        for i in 0..(STREAM_CHANNEL_CAP as u64 + 16) {
            state.coherence.emit_data_changed(0, 999, i + 1);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Trigger RecallToShared for mount 77 while stream task is parked on a full mpsc channel.
        let waits = state
            .coherence
            .collect_recalls_for_access(&state.fs, 0, f_ino)
            .unwrap();
        assert_eq!(waits.len(), 1);
        let expected_recall_epoch = waits[0].target_epoch;

        // Flood past `COHERENCE_BROADCAST_CAP` so the original RecallToShared broadcast event
        // is evicted from the broadcast ring -> guarantees `RecvError::Lagged`.
        for i in 0..(COHERENCE_BROADCAST_CAP as u64 + 256) {
            state.coherence.emit_data_changed(0, 999, 10_000 + i);
        }

        // Drain the NDJSON stream and verify we observe BOTH FullResync AND RecallToShared.
        let mut saw_full_resync = false;
        let mut saw_recall_after_resync = false;
        let mut buf = String::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !saw_recall_after_resync {
            let chunk = tokio::time::timeout(Duration::from_millis(500), body.data())
                .await
                .expect("stream chunk timeout")
                .expect("stream ended unexpectedly")
                .unwrap();
            buf.push_str(std::str::from_utf8(&chunk).unwrap());
            while let Some(pos) = buf.find('\n') {
                let line = buf[..pos].trim().to_owned();
                buf.drain(..=pos);
                if line.is_empty() {
                    continue;
                }
                let ev: CoherenceEvent = serde_json::from_str(&line).unwrap();
                if ev.kind == CoherenceEventKind::FullResync && ev.target_mount_id == 77 {
                    saw_full_resync = true;
                } else if saw_full_resync
                    && ev.kind == CoherenceEventKind::RecallToShared
                    && ev.target_mount_id == 77
                    && ev.lease_epoch == expected_recall_epoch
                {
                    saw_recall_after_resync = true;
                    break;
                }
            }
        }
        assert!(saw_full_resync, "lagged stream must emit FullResync");
        assert!(
            saw_recall_after_resync,
            "lagged stream must emit RecallToShared alongside FullResync for recalling mount"
        );

        // Verify disconnected stream task exits promptly without waiting for another broadcast.
        assert!(Arc::strong_count(&state) >= 2);
        drop(body);
        let mut cleaned_up = false;
        for _ in 0..40 {
            if Arc::strong_count(&state) == 1 {
                cleaned_up = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            cleaned_up,
            "dropped NDJSON stream must clean up its spawned task immediately via sender.closed()"
        );
    }

    #[tokio::test]
    async fn read_bounded_body_reserves_and_releases_inflight_budget() {
        let budget = Budget::new(1024);
        let payload = vec![b'x'; 600];
        let (bytes, guard) = read_bounded_body(Body::from(payload.clone()), 2048, &budget)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 600);
        assert_eq!(budget.used(), 600);

        // Second concurrent 600-byte body exceeds 1024-byte inflight ledger -> ENOMEM.
        let err = read_bounded_body(Body::from(payload), 2048, &budget)
            .await
            .err()
            .expect("second body must be rejected when inflight budget is exhausted");
        assert_eq!(err.code, libc::ENOMEM);

        // Dropping the first guard returns inflight usage back to 0.
        drop(guard);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn sole_single_writer_self_mutations_fast_path_and_anonymous_stream_delivery() {
        let dir = TempDir::new("sole-sw-fast-path");
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.0.join("obj")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.0.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        let d_ino = fs.create("/work", Kind::Dir, 0o755, &root, None).unwrap().ino;
        let f_ino = fs
            .create("/work/a.txt", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        let mut state = test_support::state(fs, &limits);
        state.coherence = Arc::new(CoherenceHub::with_timeouts(
            Duration::from_millis(500),
            Duration::from_millis(60),
        ));
        let state = Arc::new(state);

        // 1. Register sole SingleWriter session (mount 101).
        let lease = state
            .coherence
            .register_or_renew_lease(
                &state.fs,
                &CoherenceLeaseRequest {
                    mount_id: 101,
                    root_ino: d_ino,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                1000,
            )
            .unwrap();
        assert_eq!(lease.mode, CoherenceMode::SingleWriter);
        assert_eq!(state.coherence.active_single_writers(), 1);
        assert!(!state.coherence.should_emit_mutation(101));

        // 2. Self-mutations from mount 101 hit the lock-free fast-path (no seq bump, no emit count).
        let seq0 = state.coherence.current_seq();
        assert_eq!(
            state
                .coherence
                .emit_entry_changed(101, d_ino, f_ino, None, Some("a.txt".into()), 2, 3),
            seq0
        );
        assert_eq!(state.coherence.emit_data_changed(101, f_ino, 3), seq0);
        assert_eq!(state.coherence.emit_attr_changed(101, f_ino, 4), seq0);
        assert_eq!(
            state.coherence.emit(CoherenceEvent {
                seq: 0,
                origin_mount_id: 101,
                kind: CoherenceEventKind::InodeDataChanged,
                parent_ino: 0,
                ino: f_ino,
                replaced_ino: None,
                name: None,
                new_gen: 5,
                dir_gen: 0,
                target_mount_id: 0,
                lease_epoch: 0,
            }),
            seq0
        );
        assert_eq!(state.coherence.current_seq(), seq0);
        assert_eq!(state.coherence.events_emitted_total(), 0);

        // 3. Even when mount 101 opens its own NDJSON stream, self-mutations still use fast-path.
        let own_resp = handle_ndjson_stream(Arc::clone(&state), 101, seq0, 1000).await;
        assert_eq!(own_resp.status(), StatusCode::OK);
        let own_body = own_resp.into_body();
        assert_eq!(state.coherence.anonymous_stream_subscribers(), 0);
        assert_eq!(
            state.coherence.total_stream_subscribers.load(Ordering::Acquire),
            1
        );
        assert_eq!(state.coherence.emit_data_changed(101, f_ino, 6), seq0);
        assert_eq!(state.coherence.events_emitted_total(), 0);

        // 4. Connecting a stateless anonymous (`mount_id == 0`) stream disables the fast-path
        //    and delivers all three mutation kinds over the NDJSON stream.
        let anon_resp = handle_ndjson_stream(Arc::clone(&state), 0, seq0, 0).await;
        assert_eq!(anon_resp.status(), StatusCode::OK);
        let mut anon_body = anon_resp.into_body();
        assert_eq!(state.coherence.anonymous_stream_subscribers(), 1);
        assert!(state.coherence.should_emit_mutation(101));

        let s1 = state
            .coherence
            .emit_entry_changed(101, d_ino, f_ino, None, Some("b.txt".into()), 7, 8);
        let s2 = state.coherence.emit_data_changed(101, f_ino, 8);
        let s3 = state.coherence.emit_attr_changed(101, f_ino, 9);
        assert_eq!((s1, s2, s3), (seq0 + 1, seq0 + 2, seq0 + 3));
        assert_eq!(state.coherence.events_emitted_total(), 3);

        let mut received = Vec::new();
        let mut buf = String::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while received.len() < 3 && Instant::now() < deadline {
            let chunk = tokio::time::timeout(Duration::from_millis(500), anon_body.data())
                .await
                .expect("anonymous stream chunk timeout")
                .expect("anonymous stream ended unexpectedly")
                .unwrap();
            buf.push_str(std::str::from_utf8(&chunk).unwrap());
            while let Some(pos) = buf.find('\n') {
                let line = buf[..pos].trim().to_owned();
                buf.drain(..=pos);
                if line.is_empty() {
                    continue;
                }
                received.push(serde_json::from_str::<CoherenceEvent>(&line).unwrap());
            }
        }
        assert_eq!(received.len(), 3);
        assert_eq!(received[0].kind, CoherenceEventKind::EntryChanged);
        assert_eq!(received[0].origin_mount_id, 101);
        assert_eq!(received[0].name.as_deref(), Some("b.txt"));
        assert_eq!(received[1].kind, CoherenceEventKind::InodeDataChanged);
        assert_eq!(received[1].origin_mount_id, 101);
        assert_eq!(received[2].kind, CoherenceEventKind::InodeAttrChanged);
        assert_eq!(received[2].origin_mount_id, 101);

        // 5. Dropping the anonymous stream decrements the RAII guard and restores fast-path.
        drop(anon_body);
        for _ in 0..50 {
            if state.coherence.anonymous_stream_subscribers() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(state.coherence.anonymous_stream_subscribers(), 0);
        assert_eq!(state.coherence.emit_data_changed(101, f_ino, 10), s3);
        assert_eq!(state.coherence.current_seq(), s3);
        assert_eq!(state.coherence.events_emitted_total(), 3);

        // 6. Anonymous stream works even when mount 101 has no stream open (`total == 1, anon == 1`).
        drop(own_body);
        for _ in 0..50 {
            if state.coherence.total_stream_subscribers.load(Ordering::Acquire) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let anon_only = handle_ndjson_stream(Arc::clone(&state), 0, s3, 0).await;
        assert_eq!(anon_only.status(), StatusCode::OK);
        let mut anon_only_body = anon_only.into_body();
        assert_eq!(state.coherence.anonymous_stream_subscribers(), 1);
        let s4 = state.coherence.emit_data_changed(101, f_ino, 11);
        assert_eq!(s4, s3 + 1);
        assert_eq!(state.coherence.events_emitted_total(), 4);
        let chunk = tokio::time::timeout(Duration::from_millis(500), anon_only_body.data())
            .await
            .expect("anon-only stream timeout")
            .expect("anon-only stream ended")
            .unwrap();
        let ev4: CoherenceEvent =
            serde_json::from_str(std::str::from_utf8(&chunk).unwrap().trim()).unwrap();
        assert_eq!(ev4.seq, s4);
        assert_eq!(ev4.kind, CoherenceEventKind::InodeDataChanged);

        drop(anon_only_body);
        for _ in 0..50 {
            if state.coherence.anonymous_stream_subscribers() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(state.coherence.anonymous_stream_subscribers(), 0);

        // 7. Sole SharedCoherent session waiting on cooldown still skips self-mutation ring push,
        //    then opportunistically re-promotes to SingleWriter once cooldown elapses.
        let waits = state
            .coherence
            .collect_recalls_for_access(&state.fs, 0, f_ino)
            .unwrap();
        assert_eq!(waits.len(), 1);
        let ack = state
            .coherence
            .ack_recall(101, 1000, waits[0].target_epoch, true)
            .unwrap();
        assert!(ack.accepted);
        assert_eq!(state.coherence.active_single_writers(), 0);
        let emitted_after_recall = state.coherence.events_emitted_total();
        let seq_after_recall = state.coherence.current_seq();

        // Before cooldown elapses: self-mutation neither pushes to ring nor promotes early.
        assert_eq!(
            state.coherence.emit_data_changed(101, f_ino, 12),
            seq_after_recall
        );
        assert_eq!(state.coherence.events_emitted_total(), emitted_after_recall);
        assert_eq!(state.coherence.active_single_writers(), 0);

        // After cooldown elapses: self-mutation triggers PromoteSingleWriter without pushing self-mutation.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let seq_after_promote = state.coherence.emit_data_changed(101, f_ino, 13);
        assert_eq!(state.coherence.active_single_writers(), 1);
        assert_eq!(seq_after_promote, seq_after_recall + 1);
        assert_eq!(
            state.coherence.events_emitted_total(),
            emitted_after_recall + 1
        );

        // Subsequent self-mutation is back on pure lock-free fast-path.
        assert_eq!(
            state.coherence.emit_data_changed(101, f_ino, 14),
            seq_after_promote
        );
        assert_eq!(
            state.coherence.events_emitted_total(),
            emitted_after_recall + 1
        );
    }

    #[test]
    fn recall_timeout_defaults_to_1500ms_and_allows_up_to_10000ms() {
        assert_eq!(DEFAULT_RECALL_TIMEOUT_MS, 1_500);
        assert_eq!(MAX_RECALL_TIMEOUT_MS, 10_000);

        assert_eq!(parse_recall_timeout_ms(None), 1_500);
        assert_eq!(parse_recall_timeout_ms(Some("not-a-number")), 1_500);
        assert_eq!(parse_recall_timeout_ms(Some("1")), 10);
        assert_eq!(parse_recall_timeout_ms(Some("1500")), 1_500);
        assert_eq!(parse_recall_timeout_ms(Some("4000")), 4_000);
        assert_eq!(parse_recall_timeout_ms(Some("10000")), 10_000);
        assert_eq!(parse_recall_timeout_ms(Some("25000")), 10_000);

        let hub_3s = CoherenceHub::with_timeouts(
            Duration::from_millis(3_000),
            Duration::from_millis(DEFAULT_REPROMOTE_COOLDOWN_MS),
        );
        assert_eq!(hub_3s.recall_timeout, Duration::from_millis(3_000));

        let hub_10s = CoherenceHub::with_timeouts(
            Duration::from_millis(10_000),
            Duration::from_millis(DEFAULT_REPROMOTE_COOLDOWN_MS),
        );
        assert_eq!(hub_10s.recall_timeout, Duration::from_millis(10_000));

        let hub_capped = CoherenceHub::with_timeouts(
            Duration::from_millis(20_000),
            Duration::from_millis(DEFAULT_REPROMOTE_COOLDOWN_MS),
        );
        assert_eq!(hub_capped.recall_timeout, Duration::from_millis(10_000));

        let hub_min = CoherenceHub::with_timeouts(
            Duration::from_millis(1),
            Duration::from_millis(DEFAULT_REPROMOTE_COOLDOWN_MS),
        );
        assert_eq!(hub_min.recall_timeout, Duration::from_millis(10));
    }

    #[tokio::test]
    async fn disjoint_pvc_activity_does_not_block_single_writer_grant_or_repromote() {
        let dir = TempDir::new("disjoint-pvc-isolation");
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.0.join("obj")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.0.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        let root = Identity::root();
        let _csidata = fs.create("/.csidata", Kind::Dir, 0o755, &root, None).unwrap().ino;
        let pvc_a = fs
            .create("/.csidata/ptF4GEkb", Kind::Dir, 0o755, &root, None)
            .unwrap()
            .ino;
        let file_a = fs
            .create("/.csidata/ptF4GEkb/a.txt", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        let pvc_b = fs
            .create("/.csidata/JTHXrHKG", Kind::Dir, 0o755, &root, None)
            .unwrap()
            .ino;
        let file_b = fs
            .create("/.csidata/JTHXrHKG/b.txt", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        let fs_cell = Arc::new(FsCell::new(fs));

        let hub = Arc::new(CoherenceHub::with_timeouts(
            Duration::from_millis(500),
            Duration::from_millis(80),
        ));

        // 1. Runner #69 (mount 69) active on pvc-a; mount 81 registers on disjoint pvc-b
        //    and MUST immediately be granted SingleWriter even while pvc-a is busy.
        let lease_a = hub
            .register_or_renew_lease(
                &fs_cell,
                &CoherenceLeaseRequest {
                    mount_id: 69,
                    root_ino: pvc_a,
                    client_kind: CoherenceClientKind::Kernel,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                1000,
            )
            .unwrap();
        assert_eq!(lease_a.mode, CoherenceMode::SingleWriter);
        hub.note_external_activity(69);
        hub.note_external_activity(0);
        hub.emit_data_changed(69, file_a, 2);

        let lease_b = hub
            .register_or_renew_lease(
                &fs_cell,
                &CoherenceLeaseRequest {
                    mount_id: 81,
                    root_ino: pvc_b,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                1000,
            )
            .unwrap();
        assert_eq!(
            lease_b.mode,
            CoherenceMode::SingleWriter,
            "disjoint PVC-B must immediately obtain SingleWriter while PVC-A is active"
        );
        assert_eq!(hub.active_single_writers(), 2);

        // 2. Recall PVC-B via an external access INSIDE PVC-B, then ACK -> SharedCoherent.
        let waits = hub.collect_recalls_for_access(&fs_cell, 0, file_b).unwrap();
        assert_eq!(waits.len(), 1);
        assert_eq!(waits[0].mount_id, 81);
        let ack = hub.ack_recall(81, 1000, waits[0].target_epoch, true).unwrap();
        assert!(ack.accepted);
        assert_eq!(ack.mode, CoherenceMode::SharedCoherent);
        assert_eq!(hub.active_single_writers(), 1, "PVC-A must stay SingleWriter");

        // Continuously hammer PVC-A (from mount 69 and stateless mount 0) throughout
        // PVC-B's cooldown window: disjoint traffic MUST NOT block PVC-B re-promotion!
        for i in 0..8u64 {
            tokio::time::sleep(Duration::from_millis(15)).await;
            hub.ensure_coherent_access_async(&fs_cell, 69, file_a)
                .await
                .unwrap();
            hub.note_external_activity(69);
            hub.note_external_activity(0);
            hub.emit_data_changed(69, file_a, 10 + i);
        }
        hub.try_repromote_idle(&fs_cell);
        let st = hub.status();
        let sess_b = st.sessions.iter().find(|s| s.mount_id == 81).unwrap();
        assert_eq!(
            sess_b.mode,
            CoherenceMode::SingleWriter,
            "ongoing activity on disjoint PVC-A must not prevent PVC-B from re-promoting"
        );
        assert_eq!(hub.active_single_writers(), 2);

        // 3. Conversely, repeated external access INSIDE PVC-B during cooldown MUST
        //    refresh PVC-B's per-session `last_conflict_ns` and delay re-promotion.
        let waits = hub.collect_recalls_for_access(&fs_cell, 0, file_b).unwrap();
        assert_eq!(waits.len(), 1);
        hub.ack_recall(81, 1000, waits[0].target_epoch, true).unwrap();
        assert_eq!(hub.active_single_writers(), 1);

        tokio::time::sleep(Duration::from_millis(50)).await;
        // Second external access inside PVC-B refreshes mount 81's conflict timestamp.
        hub.ensure_coherent_access_async(&fs_cell, 0, file_b)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(45)).await;
        // 95ms since initial recall, but only 45ms since second PVC-B access (< 80ms cooldown).
        hub.try_repromote_idle(&fs_cell);
        let sess_b = hub
            .status()
            .sessions
            .into_iter()
            .find(|s| s.mount_id == 81)
            .unwrap();
        assert_eq!(
            sess_b.mode,
            CoherenceMode::SharedCoherent,
            "intersecting external access inside PVC-B must delay premature re-promotion"
        );

        // Once PVC-B itself is quiet for cooldown, re-promotion succeeds even if PVC-A stays busy.
        tokio::time::sleep(Duration::from_millis(50)).await;
        hub.emit_data_changed(69, file_a, 99);
        hub.try_repromote_idle(&fs_cell);
        let sess_b = hub
            .status()
            .sessions
            .into_iter()
            .find(|s| s.mount_id == 81)
            .unwrap();
        assert_eq!(sess_b.mode, CoherenceMode::SingleWriter);

        // 4. Root-mounted session (`root_ino == 1`) still honors global `note_external_activity(0)`.
        for (mid, rino) in [(69, pvc_a), (81, pvc_b)] {
            hub.register_or_renew_lease(
                &fs_cell,
                &CoherenceLeaseRequest {
                    mount_id: mid,
                    root_ino: rino,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: false,
                    lease_ttl_secs: 60,
                    release: true,
                },
                1000,
            )
            .unwrap();
        }
        let root_lease = hub
            .register_or_renew_lease(
                &fs_cell,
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
        assert_eq!(root_lease.mode, CoherenceMode::SingleWriter);
        let waits = hub.collect_recalls_for_access(&fs_cell, 0, file_a).unwrap();
        assert_eq!(waits.len(), 1);
        hub.ack_recall(101, 0, waits[0].target_epoch, true).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        hub.note_external_activity(0);
        tokio::time::sleep(Duration::from_millis(45)).await;
        hub.try_repromote_idle(&fs_cell);
        assert_eq!(
            hub.active_single_writers(),
            0,
            "root-mounted session must still delay re-promotion while global external activity is active"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        hub.try_repromote_idle(&fs_cell);
        assert_eq!(hub.active_single_writers(), 1);
    }

    #[tokio::test]
    async fn ancestor_point_ops_do_not_recall_child_pvc_but_tree_ops_do() {
        let dir = TempDir::new("ancestor-recall-scope");
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.0.join("obj")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.0.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        let root = Identity::root();
        let csidata = fs.create("/.csidata", Kind::Dir, 0o755, &root, None).unwrap().ino;
        let pvc_a = fs
            .create("/.csidata/pvc-a", Kind::Dir, 0o755, &root, None)
            .unwrap()
            .ino;
        let file_a = fs
            .create("/.csidata/pvc-a/other.txt", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        let pvc_b = fs
            .create("/.csidata/pvc-b", Kind::Dir, 0o755, &root, None)
            .unwrap()
            .ino;
        let file_b = fs
            .create("/.csidata/pvc-b/work.txt", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        let fs_cell = Arc::new(FsCell::new(fs));

        let hub = CoherenceHub::with_timeouts(
            Duration::from_millis(500),
            Duration::from_millis(20),
        );
        let sync_gate = SyncRecallGate::new(4);

        let lease = hub
            .register_or_renew_lease(
                &fs_cell,
                &CoherenceLeaseRequest {
                    mount_id: 81,
                    root_ino: pvc_b,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                1000,
            )
            .unwrap();
        assert_eq!(lease.mode, CoherenceMode::SingleWriter);

        // 1. Point/child ops on strict ancestors (`stat("/")`, `readdir("/.csidata")`)
        //    and disjoint sibling PVCs MUST NOT recall child PVC-B.
        for non_intersecting_ino in [1, csidata, pvc_a, file_a] {
            let waits = hub
                .collect_recalls_for_access(&fs_cell, 0, non_intersecting_ino)
                .unwrap();
            assert!(
                waits.is_empty(),
                "point op on ino={non_intersecting_ino} must not falsely recall child PVC-B"
            );
            hub.ensure_coherent_access_async(&fs_cell, 0, non_intersecting_ino)
                .await
                .unwrap();
            hub.ensure_coherent_access_blocking(&fs_cell, 0, non_intersecting_ino, &sync_gate)
                .unwrap();
        }
        // Tree-wide op on disjoint sibling `pvc-a` also MUST NOT recall `pvc-b`.
        let sibling_tree = hub
            .collect_recalls_for_tree_access(&fs_cell, 69, pvc_a)
            .unwrap();
        assert!(sibling_tree.is_empty());
        assert_eq!(hub.active_single_writers(), 1);
        assert_eq!(hub.status().recalls_total, 0);

        // 2. Point ops AT `pvc-b` itself or INSIDE `pvc-b` STILL recall mount 81.
        for inside_ino in [pvc_b, file_b] {
            let waits = hub
                .collect_recalls_for_access(&fs_cell, 0, inside_ino)
                .unwrap();
            assert_eq!(
                waits.len(),
                1,
                "point op on ino={inside_ino} inside PVC-B must recall mount 81"
            );
            assert_eq!(waits[0].mount_id, 81);
            hub.ack_recall(81, 1000, waits[0].target_epoch, true).unwrap();
            assert_eq!(hub.active_single_writers(), 0);
            tokio::time::sleep(Duration::from_millis(30)).await;
            hub.try_repromote_idle(&fs_cell);
            assert_eq!(hub.active_single_writers(), 1);
        }

        // 3. Tree-wide/destructive ops on ancestor (`/.csidata` or `/`, e.g. `remove_tree`,
        //    `rename`, `clone`, `snapshot`) MUST still recall child PVC-B!
        for ancestor_ino in [csidata, 1] {
            let waits = hub
                .collect_recalls_for_tree_access(&fs_cell, 0, ancestor_ino)
                .unwrap();
            assert_eq!(
                waits.len(),
                1,
                "tree-wide op on ancestor ino={ancestor_ino} must recall child PVC-B"
            );
            assert_eq!(waits[0].mount_id, 81);
            hub.ack_recall(81, 1000, waits[0].target_epoch, true).unwrap();
            assert_eq!(hub.active_single_writers(), 0);
            tokio::time::sleep(Duration::from_millis(30)).await;
            hub.try_repromote_idle(&fs_cell);
            assert_eq!(hub.active_single_writers(), 1);
        }
    }

    #[test]
    fn wave3_lock_free_disjoint_access_skips_phase3_and_avoids_block_in_place() {
        // Use a `current_thread` Tokio runtime: any call to `tokio::task::block_in_place`
        // would immediately panic, proving the async coherence gate never calls it!
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = TempDir::new("wave3-lock-free-disjoint");
            let limits = Limits::default();
            let backend = Arc::new(FileBackend::new(dir.0.join("obj")).unwrap());
            let chunks = Arc::new(
                Chunks::new(
                    dir.0.join("cache"),
                    backend,
                    limits.hot_bytes,
                    limits.disk_bytes,
                )
                .unwrap(),
            );
            let mut fs = Fs::new(chunks, limits).unwrap();
            let root = Identity::root();
            let _csidata = fs.create("/.csidata", Kind::Dir, 0o755, &root, None).unwrap().ino;
            let pvc_a = fs
                .create("/.csidata/ptF4GEkb", Kind::Dir, 0o755, &root, None)
                .unwrap()
                .ino;
            let file_a = fs
                .create("/.csidata/ptF4GEkb/a.bin", Kind::File, 0o644, &root, None)
                .unwrap()
                .ino;
            let pvc_b = fs
                .create("/.csidata/JTHXrHKG", Kind::Dir, 0o755, &root, None)
                .unwrap()
                .ino;
            let file_b = fs
                .create("/.csidata/JTHXrHKG/b.bin", Kind::File, 0o644, &root, None)
                .unwrap()
                .ino;
            let fs_cell = FsCell::new(fs);
            let hub = Arc::new(CoherenceHub::with_timeouts(
                Duration::from_millis(500),
                Duration::from_millis(50),
            ));

            // Register two disjoint PVCs -> both immediately SingleWriter, all_sessions_disjoint=true.
            for (mid, rino) in [(69, pvc_a), (81, pvc_b)] {
                let rep = hub
                    .register_or_renew_lease(
                        &fs_cell,
                        &CoherenceLeaseRequest {
                            mount_id: mid,
                            root_ino: rino,
                            client_kind: CoherenceClientKind::Fuse,
                            wants_single_writer: true,
                            lease_ttl_secs: 60,
                            release: false,
                        },
                        1000,
                    )
                    .unwrap();
                assert_eq!(rep.mode, CoherenceMode::SingleWriter);
            }
            assert!(hub.all_sessions_disjoint());
            assert_eq!(hub.active_single_writers(), 2);

            let p3_before = hub.phase3_locks_total();
            for _ in 0..64 {
                hub.ensure_coherent_access_async(&fs_cell, 81, file_b)
                    .await
                    .unwrap();
                hub.ensure_coherent_access_async(&fs_cell, 69, file_a)
                    .await
                    .unwrap();
                assert!(hub
                    .collect_recalls_for_access(&fs_cell, 81, file_b)
                    .unwrap()
                    .is_empty());
            }
            assert_eq!(
                hub.phase3_locks_total(),
                p3_before,
                "disjoint PVC access checks must never acquire Phase 3 inner.lock()"
            );

            // Verify `WouldBlock` fallback to `spawn_blocking` (still zero Phase 3 locks).
            let held_fs = fs_cell.clone();
            let (locked_tx, locked_rx) = std::sync::mpsc::channel();
            let blocker = std::thread::spawn(move || {
                let _guard = held_fs.lock().unwrap();
                let _ = locked_tx.send(());
                std::thread::sleep(Duration::from_millis(25));
            });
            locked_rx.recv().unwrap();
            hub.ensure_coherent_access_async(&fs_cell, 81, file_b)
                .await
                .unwrap();
            blocker.join().unwrap();
            assert_eq!(
                hub.phase3_locks_total(),
                p3_before,
                "WouldBlock fallback on disjoint PVC must still skip Phase 3 lock"
            );

            // Real intersecting access DOES enter Phase 3 and triggers RecallToShared.
            let waits = hub
                .collect_recalls_for_access(&fs_cell, 69, file_b)
                .unwrap();
            assert_eq!(waits.len(), 1);
            assert_eq!(waits[0].mount_id, 81);
            assert_eq!(hub.phase3_locks_total(), p3_before + 1);
        });
    }

    #[tokio::test]
    async fn wave3_zero_full_resync_under_high_rate_foreign_pvc_burst() {
        let dir = TempDir::new("wave3-zero-full-resync");
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.0.join("obj")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.0.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        let _csidata = fs.create("/.csidata", Kind::Dir, 0o755, &root, None).unwrap().ino;
        let pvc_a = fs
            .create("/.csidata/ptF4GEkb", Kind::Dir, 0o755, &root, None)
            .unwrap()
            .ino;
        let file_a = fs
            .create("/.csidata/ptF4GEkb/a.bin", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        let pvc_b = fs
            .create("/.csidata/JTHXrHKG", Kind::Dir, 0o755, &root, None)
            .unwrap()
            .ino;
        let file_b = fs
            .create("/.csidata/JTHXrHKG/b.bin", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        let mut state = test_support::state(fs, &limits);
        state.coherence = Arc::new(CoherenceHub::with_timeouts(
            Duration::from_millis(500),
            Duration::from_millis(50),
        ));
        let state = Arc::new(state);

        // Register mount 69 (pvc_a) and mount 81 (pvc_b) as disjoint SingleWriters.
        for (mid, rino) in [(69, pvc_a), (81, pvc_b)] {
            let rep = state
                .coherence
                .register_or_renew_lease(
                    &state.fs,
                    &CoherenceLeaseRequest {
                        mount_id: mid,
                        root_ino: rino,
                        client_kind: CoherenceClientKind::Fuse,
                        wants_single_writer: true,
                        lease_ttl_secs: 60,
                        release: false,
                    },
                    1000,
                )
                .unwrap();
            assert_eq!(rep.mode, CoherenceMode::SingleWriter);
        }

        // Part 1: Registered disjoint mount 69 bursts > COHERENCE_RING_CAP events:
        // elided lock-free without pushing to ring/broadcast -> 0 FullResync on mount 81!
        let seq0 = state.coherence.current_seq();
        let emitted0 = state.coherence.events_emitted_total();
        let burst = COHERENCE_RING_CAP as u64 + 4_096;
        for i in 0..burst {
            state.coherence.emit_data_changed(69, file_a, i + 1);
        }
        assert_eq!(
            state.coherence.events_emitted_total(),
            emitted0,
            "disjoint registered mount mutations must be elided without ring churn"
        );
        let poll1 = state.coherence.poll_events(81, seq0);
        assert!(!poll1.overflowed);
        assert!(poll1.events.is_empty());

        // Part 2: Even WITH an anonymous observer forcing all `burst` events from mount 69
        // into the shared ring (overflowing COHERENCE_RING_CAP), mount 81 STILL sees 0 FullResync!
        let anon_guard = state.coherence.track_stream_subscriber(0);
        for i in 0..burst {
            state.coherence.emit_data_changed(69, file_a, 1_000_000 + i);
        }
        let poll2 = state.coherence.poll_events(81, seq0);
        assert!(
            !poll2.overflowed,
            "foreign disjoint PVC ring overflow must not trigger FullResync on mount 81"
        );
        assert!(poll2.events.is_empty());
        drop(anon_guard);

        // Part 3: Unregistered `dtfs.ko`-style burst (`origin_mount_id = 0` & `6900`) on `pvc_a`
        // exceeding COHERENCE_BROADCAST_CAP while mount 81 holds SingleWriter with an active
        // NDJSON stream -> 0 FullResyncs and 0 leaked foreign `file_a` events on the stream,
        // yet a real recall on `file_b` inside `pvc_b` is still delivered immediately!
        let seq_stream = state.coherence.current_seq();
        let resp = handle_ndjson_stream(Arc::clone(&state), 81, seq_stream, 1000).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = resp.into_body();

        let ko_burst = COHERENCE_BROADCAST_CAP as u64 + 4_096;
        for i in 0..ko_burst {
            let origin = if i % 2 == 0 { 0 } else { 6900 };
            state.coherence.emit_data_changed(origin, file_a, 2_000_000 + i);
        }
        // Poll also stays overflow-free while mount 81 is unbroken SingleWriter.
        let poll3 = state.coherence.poll_events(81, seq_stream);
        assert!(
            !poll3.overflowed,
            "dtfs.ko foreign-PVC burst must not cause FullResync on unbroken SingleWriter mount 81"
        );
        assert!(poll3.events.is_empty());

        // Now trigger a REAL recall inside `pvc_b`: mount 81's stream MUST deliver
        // `RecallToShared` without ANY preceding `FullResync` or foreign `file_a` event!
        let waits = state
            .coherence
            .collect_recalls_for_access(&state.fs, 0, file_b)
            .unwrap();
        assert_eq!(waits.len(), 1);
        let expected_epoch = waits[0].target_epoch;

        let mut saw_recall = false;
        let mut buf = String::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !saw_recall {
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1));
            let chunk = tokio::time::timeout(remaining, body.data())
                .await
                .expect("stream chunk timeout waiting for RecallToShared")
                .expect("stream ended unexpectedly")
                .unwrap();
            buf.push_str(std::str::from_utf8(&chunk).unwrap());
            while let Some(pos) = buf.find('\n') {
                let line = buf[..pos].trim().to_owned();
                buf.drain(..=pos);
                if line.is_empty() {
                    continue;
                }
                let ev: CoherenceEvent = serde_json::from_str(&line).unwrap();
                assert_ne!(
                    ev.kind,
                    CoherenceEventKind::FullResync,
                    "mount 81 must receive ZERO FullResyncs under foreign-PVC burst"
                );
                assert_ne!(
                    ev.ino, file_a,
                    "foreign PVC file_a event must never leak onto mount 81's NDJSON stream"
                );
                if ev.kind == CoherenceEventKind::RecallToShared
                    && ev.target_mount_id == 81
                    && ev.lease_epoch == expected_epoch
                {
                    saw_recall = true;
                }
            }
        }
        assert!(saw_recall, "real RecallToShared for pvc_b must still be delivered");
    }

    #[test]
    fn expired_coherence_session_reaps_grpc_handles_without_leak() {
        let dir = TempDir::new("coherence-expiry-reap");
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.0.join("obj")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.0.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        let d_ino = fs.create("/work", Kind::Dir, 0o755, &root, None).unwrap().ino;
        let f1 = fs
            .create("/work/f1.bin", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        let f2 = fs
            .create("/work/f2.bin", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        let f3 = fs
            .create("/work/f3.bin", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        let base_live = fs.handles_live();
        let fh1 = fs.open(f1, libc::O_RDONLY, &root).unwrap();
        let fh2 = fs.open(f2, libc::O_RDONLY, &root).unwrap();
        let fh3 = fs.open(f3, libc::O_RDONLY, &root).unwrap();

        let state = Arc::new(test_support::state(fs, &limits));
        // Mount 9001: non-exclusive root mount (SharedCoherent, never held an exclusive claim!).
        state
            .coherence
            .register_or_renew_lease(
                &state.fs,
                &CoherenceLeaseRequest {
                    mount_id: 9001,
                    root_ino: 1,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: false,
                    lease_ttl_secs: 30,
                    release: false,
                },
                0,
            )
            .unwrap();
        // Mount 9002: subtree mount on `/work`.
        state
            .coherence
            .register_or_renew_lease(
                &state.fs,
                &CoherenceLeaseRequest {
                    mount_id: 9002,
                    root_ino: d_ino,
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 30,
                    release: false,
                },
                0,
            )
            .unwrap();
        {
            let mut handles = state.grpc_handles.lock().unwrap();
            handles.insert(fh1, (9001, root.clone()));
            handles.insert(fh2, (9001, root.clone()));
            handles.insert(fh3, (9002, root.clone()));
        }
        assert_eq!(state.fs.read().unwrap().handles_live(), base_live + 3);

        // Case A: Direct expiry of non-exclusive root mount 9001 reaps fh1 & fh2, leaving 9002 intact.
        {
            let mut inner = state.coherence.inner.lock().unwrap();
            inner.sessions.get_mut(&9001).unwrap().last_seen =
                Instant::now() - Duration::from_secs(120);
        }
        let expired_a = reclaim_expired_sessions(&state);
        assert_eq!(expired_a, 1);
        assert_eq!(state.fs.read().unwrap().handles_live(), base_live + 1);
        {
            let handles = state.grpc_handles.lock().unwrap();
            assert!(!handles.contains_key(&fh1));
            assert!(!handles.contains_key(&fh2));
            assert!(handles.contains_key(&fh3));
        }

        // Case B: Lazy expiry during `poll_events` queues 9002 in `pending_expired_mounts`
        // so the subsequent `reclaim_expired_sessions` still reaps fh3 with ZERO handle leaks!
        {
            let mut inner = state.coherence.inner.lock().unwrap();
            inner.sessions.get_mut(&9002).unwrap().last_seen =
                Instant::now() - Duration::from_secs(120);
        }
        let _ = state.coherence.poll_events(0, 0);
        assert_eq!(
            state.coherence.active_sessions.load(Ordering::Acquire),
            0,
            "mount 9002 already lazily expired by poll_events"
        );
        let expired_b = reclaim_expired_sessions(&state);
        assert_eq!(expired_b, 1);
        assert_eq!(state.fs.read().unwrap().handles_live(), base_live);
        assert_eq!(state.grpc_handles.lock().unwrap().len(), 0);

        // No-op `expire_sessions()` returns empty and performs ZERO snapshot rebuilds.
        let rebuilds_before = state.coherence.snapshot_rebuilds_total();
        assert!(state.coherence.expire_sessions().is_empty());
        assert_eq!(state.coherence.snapshot_rebuilds_total(), rebuilds_before);
    }

    #[test]
    fn massive_1000_mounts_heartbeat_fast_path_and_recall_isolation() {
        let dir = TempDir::new("massive-1000-mounts");
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.0.join("obj")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.0.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        let root = Identity::root();
        let _csidata = fs
            .create("/.csidata", Kind::Dir, 0o755, &root, None)
            .unwrap()
            .ino;

        const MOUNTS: usize = 1_000;
        let mut pvc_inos = Vec::with_capacity(MOUNTS);
        let mut sub_inos = Vec::with_capacity(MOUNTS);
        let mut file_inos = Vec::with_capacity(MOUNTS);
        for i in 0..MOUNTS {
            let pvc = fs
                .create(&format!("/.csidata/pvc-{i:04}"), Kind::Dir, 0o755, &root, None)
                .unwrap()
                .ino;
            let sub = fs
                .create(
                    &format!("/.csidata/pvc-{i:04}/sub"),
                    Kind::Dir,
                    0o755,
                    &root,
                    None,
                )
                .unwrap()
                .ino;
            let file = fs
                .create(
                    &format!("/.csidata/pvc-{i:04}/sub/a.txt"),
                    Kind::File,
                    0o644,
                    &root,
                    None,
                )
                .unwrap()
                .ino;
            pvc_inos.push(pvc);
            sub_inos.push(sub);
            file_inos.push(file);
        }
        let fs_cell = Arc::new(FsCell::new(fs));
        let hub = Arc::new(CoherenceHub::with_timeouts(
            Duration::from_millis(500),
            Duration::from_millis(5_000),
        ));

        // 1. Register 1,000 disjoint PVC mounts -> all 1,000 immediately get SingleWriter.
        for i in 0..MOUNTS {
            let mid = (i + 1) as u64;
            let lease = hub
                .register_or_renew_lease(
                    &fs_cell,
                    &CoherenceLeaseRequest {
                        mount_id: mid,
                        root_ino: pvc_inos[i],
                        client_kind: CoherenceClientKind::Fuse,
                        wants_single_writer: true,
                        lease_ttl_secs: 60,
                        release: false,
                    },
                    1000,
                )
                .unwrap();
            assert_eq!(lease.mode, CoherenceMode::SingleWriter);
        }
        assert_eq!(hub.active_single_writers(), MOUNTS as u64);
        assert!(hub.all_sessions_disjoint());

        // 2. Routine heartbeats take the O(1) fast path with ZERO `fs.read()` and
        //    ZERO `sync_gauges_locked()` / snapshot rebuilds!
        //    Holding exclusive `fs_cell.lock()` here proves no heartbeat ever touches `fs`!
        let rebuilds_before = hub.snapshot_rebuilds_total();
        let fast_before = hub.heartbeat_fast_paths_total();
        {
            let _exclusive_fs_guard = fs_cell.lock().unwrap();
            let t0 = Instant::now();
            for i in 0..MOUNTS {
                let mid = (i + 1) as u64;
                let hb = hub
                    .register_or_renew_lease(
                        &fs_cell,
                        &CoherenceLeaseRequest {
                            mount_id: mid,
                            root_ino: pvc_inos[i],
                            client_kind: CoherenceClientKind::Fuse,
                            wants_single_writer: true,
                            lease_ttl_secs: 60,
                            release: false,
                        },
                        1000,
                    )
                    .unwrap();
                assert_eq!(hb.mode, CoherenceMode::SingleWriter);
                assert!(!hb.recall_pending);
            }
            let elapsed = t0.elapsed();
            assert!(
                elapsed < Duration::from_millis(500),
                "1,000 routine heartbeats must be sub-millisecond each, total took {elapsed:?}"
            );
            // Periodic `try_repromote_idle()` with 1,000 SingleWriters ALSO never touches `fs`!
            hub.try_repromote_idle(&fs_cell);
            // No-op `expire_sessions()` performs ZERO snapshot rebuilds!
            assert!(hub.expire_sessions().is_empty());
        }
        assert_eq!(
            hub.heartbeat_fast_paths_total(),
            fast_before + MOUNTS as u64,
            "all 1,000 routine heartbeats must hit the O(1) fast path"
        );
        assert_eq!(
            hub.snapshot_rebuilds_total(),
            rebuilds_before,
            "routine heartbeats and no-op expire_sessions must do 0 snapshot rebuilds"
        );

        // 3. Lock-free `metrics()`: holding `hub.inner.lock()` proves 0 inner lock acquisitions!
        {
            let _inner_guard = hub.inner.lock().unwrap();
            let mut text = String::new();
            hub.metrics(&mut text);
            assert!(text.contains("dtfs_coherence_sessions_active 1000\n"));
            assert!(text.contains("dtfs_coherence_active_single_writers 1000\n"));
        }

        // 4. O(depth) recall isolation across 1,000 mounts:
        //    - Disjoint access on own PVC triggers 0 recalls and 0 Phase 3 locks.
        let p3_before = hub.phase3_locks_total();
        for i in [0, 42, 500, 999] {
            let waits = hub
                .collect_recalls_for_access(&fs_cell, (i + 1) as u64, file_inos[i])
                .unwrap();
            assert!(waits.is_empty());
        }
        assert_eq!(hub.phase3_locks_total(), p3_before);

        //    - Cross-PVC access on pvc-0042 recalls ONLY mount 43, never the other 999!
        let waits = hub
            .collect_recalls_for_access(&fs_cell, 1, file_inos[42])
            .unwrap();
        assert_eq!(waits.len(), 1);
        assert_eq!(waits[0].mount_id, 43);
        hub.ack_recall(43, 1000, waits[0].target_epoch, true)
            .unwrap();
        assert_eq!(hub.active_single_writers(), (MOUNTS - 1) as u64);

        //    - Overlapping nested mount on `pvc-0099/sub` recalls ONLY mount 100, and
        //      the 998 unrelated disjoint mounts STILL hit the O(1) heartbeat fast path!
        let nested = hub
            .register_or_renew_lease(
                &fs_cell,
                &CoherenceLeaseRequest {
                    mount_id: 2001,
                    root_ino: sub_inos[99],
                    client_kind: CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                1000,
            )
            .unwrap();
        assert_eq!(nested.mode, CoherenceMode::SharedCoherent);
        let evs_100 = hub.poll_events(100, 0);
        assert!(evs_100
            .events
            .iter()
            .any(|e| e.kind == CoherenceEventKind::RecallToShared && e.target_mount_id == 100));

        let fast_after_nested = hub.heartbeat_fast_paths_total();
        {
            let _exclusive_fs_guard = fs_cell.lock().unwrap();
            let hb_disjoint = hub
                .register_or_renew_lease(
                    &fs_cell,
                    &CoherenceLeaseRequest {
                        mount_id: 501,
                        root_ino: pvc_inos[500],
                        client_kind: CoherenceClientKind::Fuse,
                        wants_single_writer: true,
                        lease_ttl_secs: 60,
                        release: false,
                    },
                    1000,
                )
                .unwrap();
            assert_eq!(hb_disjoint.mode, CoherenceMode::SingleWriter);
        }
        assert_eq!(hub.heartbeat_fast_paths_total(), fast_after_nested + 1);
    }

    #[tokio::test]
    async fn commit_batch_single_parse_batched_recall_and_http_keepalive() {
        use dtfs_core::{
            direct::{
                DirectCommitBatchReply, DirectCommitBatchRequest, DirectMtimeMode,
                DirectStorageLayout, DirectWriteCommit, DIRECT_MAX_PACK_BYTES,
                DIRECT_MIN_GC_GRACE_SECS,
            },
            model::CHUNK,
            storage::digest,
        };
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let dir = TempDir::new("commit-batch-recall");
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.0.join("obj")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.0.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        let _csidata = fs
            .create("/.csidata", Kind::Dir, 0o755, &root, None)
            .unwrap()
            .ino;
        let pvc_a = fs
            .create("/.csidata/pvc-a", Kind::Dir, 0o755, &root, None)
            .unwrap()
            .ino;
        let pvc_b = fs
            .create("/.csidata/pvc-b", Kind::Dir, 0o755, &root, None)
            .unwrap()
            .ino;
        let mut files_a = Vec::with_capacity(32);
        for i in 0..32 {
            let ino = fs
                .create(
                    &format!("/.csidata/pvc-a/f{i:02}.bin"),
                    Kind::File,
                    0o644,
                    &root,
                    None,
                )
                .unwrap()
                .ino;
            files_a.push(ino);
        }
        let _file_b = fs
            .create("/.csidata/pvc-b/other.bin", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;

        let mut state = test_support::state(fs, &limits);
        state.coherence = Arc::new(CoherenceHub::with_timeouts(
            Duration::from_millis(800),
            Duration::from_millis(5_000),
        ));
        state.direct = direct_api::DirectApi::new(
            true,
            true,
            DirectStorageLayout {
                layout_epoch: 1,
                chunk_bytes: CHUNK,
                max_pack_bytes: DIRECT_MAX_PACK_BYTES,
                gc_grace_seconds: DIRECT_MIN_GC_GRACE_SECS,
                metadata_only: true,
                targets: Vec::new(),
                local_backend: None,
            },
        );
        state.accounts.push(crate::Account {
            username: "root".into(),
            password: "pw".into(),
            token: Some("root-tok".into()),
            s3_secret: None,
            id: Identity::root(),
        });
        let state = Arc::new(state);

        // Register mount 601 (pvc-a) and mount 602 (pvc-b) as disjoint SingleWriters.
        for (mid, rino) in [(601, pvc_a), (602, pvc_b)] {
            let rep = state
                .coherence
                .register_or_renew_lease(
                    &state.fs,
                    &CoherenceLeaseRequest {
                        mount_id: mid,
                        root_ino: rino,
                        client_kind: CoherenceClientKind::Fuse,
                        wants_single_writer: true,
                        lease_ttl_secs: 60,
                        release: false,
                    },
                    0,
                )
                .unwrap();
            assert_eq!(rep.mode, CoherenceMode::SingleWriter);
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_state = Arc::clone(&state);
        let server = tokio::spawn(async move {
            serve_coherence_listener(listener, server_state, 64).await;
        });

        // Build a commit-batch with 64 writes (2 chunks each across 32 files in pvc-a) from mount 0.
        let d = digest(b"batched-direct-write-payload");
        let mut writes = Vec::with_capacity(64);
        for &ino in &files_a {
            for ci in 0..2u64 {
                writes.push(DirectWriteCommit {
                    ino,
                    chunk_index: ci,
                    chunk_len: 28,
                    file_size: (ci + 1) * CHUNK as u64,
                    exact_size: false,
                    digest: d.clone(),
                    mtime_mode: DirectMtimeMode::Now,
                    mtime_ns: 0,
                });
            }
        }
        let commit_body = serde_json::to_vec(&DirectCommitBatchRequest {
            mount_id: 0,
            claim_epoch: 0,
            lease_id: None,
            packs: vec![],
            standalone_digests: vec![d.clone()],
            writes,
        })
        .unwrap();

        // Launch commit-batch concurrently -> must batch all 64 writes into ONE recall on mount 601!
        let commit_task = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let head = format!(
                "POST {DIRECT_COMMIT_BATCH_PATH} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer root-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                commit_body.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(&commit_body).await.unwrap();
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await.unwrap();
            let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let status: u16 = std::str::from_utf8(&raw[..split])
                .unwrap()
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            (status, raw[split + 4..].to_vec())
        });

        // Poll mount 601 for RecallToShared and ACK over the SAME coherence_listen port!
        let mut recall_epoch = 0;
        for _ in 0..100 {
            let evs = state.coherence.poll_events(601, 0);
            if let Some(r) = evs
                .events
                .iter()
                .find(|e| e.kind == CoherenceEventKind::RecallToShared)
            {
                recall_epoch = r.lease_epoch;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_ne!(recall_epoch, 0, "mount 601 must be recalled by commit-batch");
        assert_eq!(
            state.coherence.status().recalls_total,
            1,
            "64 writes across 32 files in pvc-a must trigger exactly 1 batched recall"
        );
        // Disjoint mount 602 on pvc-b must remain untouched SingleWriter!
        let st_mid = state.coherence.status();
        let sess_602 = st_mid.sessions.iter().find(|s| s.mount_id == 602).unwrap();
        assert_eq!(sess_602.mode, CoherenceMode::SingleWriter);
        assert!(!sess_602.recall_pending);

        let ack_body = serde_json::to_vec(&CoherenceAckRequest {
            mount_id: 601,
            lease_epoch: recall_epoch,
            flushed: true,
        })
        .unwrap();
        let mut ack_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let ack_head = format!(
            "POST {COHERENCE_ACK_PATH} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer root-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            ack_body.len()
        );
        ack_stream.write_all(ack_head.as_bytes()).await.unwrap();
        ack_stream.write_all(&ack_body).await.unwrap();
        let mut ack_raw = Vec::new();
        ack_stream.read_to_end(&mut ack_raw).await.unwrap();
        assert!(std::str::from_utf8(&ack_raw).unwrap().starts_with("HTTP/1.1 200"));

        let (commit_status, commit_resp) = commit_task.await.unwrap();
        assert_eq!(commit_status, 200);
        let commit_reply: DirectCommitBatchReply = serde_json::from_slice(&commit_resp).unwrap();
        assert_eq!(commit_reply.committed, 64);
        assert_eq!(commit_reply.failed, 0);

        // Verify HTTP/1.1 keep-alive connection reuse: send 3 requests on ONE TCP connection!
        let ka_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (ka_read, mut ka_write) = ka_stream.into_split();
        let mut ka_reader = BufReader::new(ka_read);
        let hb_body = serde_json::to_vec(&CoherenceLeaseRequest {
            mount_id: 602,
            root_ino: pvc_b,
            client_kind: CoherenceClientKind::Fuse,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            release: false,
        })
        .unwrap();
        let invalid_commit = b"{not-valid-json".to_vec();
        let batches_before = state.direct.metrics.commit_batches.load(Ordering::Relaxed);
        let errors_before = state.direct.metrics.commit_errors.load(Ordering::Relaxed);

        let ka_requests: [(&str, &str, &[u8], u16); 3] = [
            ("POST", COHERENCE_HEARTBEAT_PATH, &hb_body, 200),
            ("POST", DIRECT_COMMIT_BATCH_PATH, &invalid_commit, 400),
            ("GET", COHERENCE_STATUS_PATH, b"", 200),
        ];
        for (method, path, body, expected_status) in ka_requests {
            let head = format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer root-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                body.len()
            );
            ka_write.write_all(head.as_bytes()).await.unwrap();
            if !body.is_empty() {
                ka_write.write_all(body).await.unwrap();
            }
            let mut status_line = String::new();
            ka_reader.read_line(&mut status_line).await.unwrap();
            let status: u16 = status_line
                .split_whitespace()
                .nth(1)
                .expect("HTTP status")
                .parse()
                .unwrap();
            assert_eq!(status, expected_status, "keep-alive {method} {path}");
            let mut content_len: usize = 0;
            loop {
                let mut hdr = String::new();
                ka_reader.read_line(&mut hdr).await.unwrap();
                if hdr == "\r\n" {
                    break;
                }
                if let Some((k, v)) = hdr.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut resp_body = vec![0u8; content_len];
            ka_reader.read_exact(&mut resp_body).await.unwrap();
        }
        assert_eq!(
            state.direct.metrics.commit_batches.load(Ordering::Relaxed),
            batches_before + 1,
            "invalid commit-batch JSON must be parsed and counted exactly once"
        );
        assert_eq!(
            state.direct.metrics.commit_errors.load(Ordering::Relaxed),
            errors_before + 1
        );

        server.abort();
    }
}
