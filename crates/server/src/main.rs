mod admission;
mod claim;
mod coherence;
mod direct_api;
mod direct_s3_api;
mod dtf1_batch;
mod dtf1_meta;
mod flush;
mod fuse_grpc;
mod health;
mod http_idle;
mod meta_cache;
#[cfg(test)]
mod meta_scale_bench;
mod native;
mod page_pack;
mod page_store;
mod peer;
mod peer_write;
mod prefetch;
mod raw_extent_upload;
mod raw_io;
mod raw_wait;
mod read_batch;
mod read_cache;
mod rpc;
mod s3;
mod signature;
mod snap_registry;
mod staged_backend;
mod usage;
mod write_batch;
use base64::{engine::general_purpose::STANDARD, Engine};
use dtfs_core::{
    bos::layout::{StorageConfig, LAYOUT_KEY, READY_KEY},
    budget::Budget,
    fencing,
    fs::Fs,
    model::{Identity, Kind, Limits},
    storage::{Backend, Chunks, FileBackend, S3Backend},
    Error, Result,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Condvar, Mutex,
    },
    time::{Duration, Instant},
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct User {
    username: String,
    password_env: String,
    token_env: Option<String>,
    s3_secret_env: Option<String>,
    uid: u32,
    gid: u32,
    #[serde(default)]
    test_only: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: String,
    health_listen: Option<String>,
    native_listen: Option<String>,
    /// FUSE metadata/control plane over gRPC (frozen `proto/fuse/v1`).
    /// Empty/absent means the listener is disabled.
    #[serde(default)]
    fuse_listen: Option<String>,
    /// Dedicated async Tokio + hyper HTTP/1.1 & HTTP/2 listener for
    /// `/api/v1/coherence/*`, `/api/v1/direct/s3/*`, and `/api/v1/direct/*`.
    #[serde(default)]
    coherence_listen: Option<String>,
    #[serde(default = "workers")]
    native_workers: usize,
    cache_dir: PathBuf,
    local_backend: Option<PathBuf>,
    s3: Option<StorageConfig>,
    web_dir: Option<PathBuf>,
    #[serde(default)]
    production: bool,
    users: Vec<User>,
    #[serde(default)]
    limits: Limits,
    #[serde(default = "workers")]
    workers: usize,
    #[serde(default)]
    raw_write_wait_ms: u64,
    #[serde(default)]
    raw_batch_spill_window: bool,
    #[serde(default)]
    raw_extent_upload_workers: usize,
    #[serde(default = "checkpoint_interval_ms")]
    checkpoint_interval_ms: u64,
    #[serde(default)]
    checkpoint_disabled: bool,
    /// Metadata-object GC (CHK-GC lane). Absent = enabled in dry-run mode.
    #[serde(default)]
    gc: GcConfig,
    /// Segmented checkpoint format v2 (A lane). Restart-scoped; see
    /// prd/checkpoint-segmented-v2.md and config/README.md.
    #[serde(default)]
    checkpoint_segmented: bool,
    #[serde(default = "default_checkpoint_segment_inodes")]
    checkpoint_segment_inodes: u64,
    #[serde(default)]
    checkpoint_segment_parallel: u64,
    /// Write admission (dirty-age backpressure → EBUSY / 503 + Retry-After).
    #[serde(default)]
    admission: admission::Config,
    /// Durable-root publication fencing (A08): conditional pointer CAS where
    /// the backend verifies it, verified owner-epoch fallback otherwise.
    /// `require_conditional=true` refuses startup when the backend cannot
    /// verify conditional PUTs.
    #[serde(default)]
    fencing: fencing::Config,
    /// `fsync` barrier mode: "durable" (default) or the explicit "memory"
    /// downgrade. The default must never silently weaken (UC-031 C1).
    #[serde(default = "default_fsync")]
    fsync: String,
    /// Exclusive claim policy: "off", "advisory" (default) or "strict".
    #[serde(default = "default_exclusive_enforcement")]
    exclusive_enforcement: String,
    /// User ruling 2026-11-11: exclusive claims on the filesystem root are
    /// denied unless this is explicitly enabled. Subtree claims are unaffected.
    #[serde(default)]
    claim_root_allow: bool,
    /// Deployment profile: "compat" (default) or "performance". The
    /// performance profile raises the execution pools to the frozen C12
    /// values and enables the raw batch spill window + gRPC FUSE listener
    /// unless explicitly configured otherwise.
    #[serde(default)]
    profile: Option<String>,
    /// Pressure admission wait budget. Under memory pressure the server waits
    /// up to this long for reservation capacity, then answers EBUSY (native)
    /// or 503 + Retry-After (HTTP); clients must never receive ENOMEM for
    /// pressure. 0 disables waiting (immediate EBUSY). ENOMEM remains reserved
    /// for unrecoverable configuration errors at startup.
    #[serde(default = "default_pressure_wait_ms")]
    pressure_wait_ms: u64,
    /// Rename-over/unlink zombie grace (ms). A replaced/unlinked inode that
    /// loses its last handle stays openable by inode for this long so overlay
    /// copy-up and writeback can reopen it. 0 disables the grace.
    #[serde(default = "default_zombie_grace_ms")]
    zombie_grace_ms: u64,
    #[serde(default)]
    peer_read_plans: bool,
    #[serde(default)]
    peer_data_only: bool,
    peer_write: Option<peer_write::Config>,
    /// Bounded hot-file read counter for mount-time blob push (2026-11-16).
    #[serde(default)]
    hot: prefetch::HotConfig,
    /// Mount-prefetch streaming policy and hard budgets.
    #[serde(default)]
    prefetch: prefetch::PrefetchConfig,
    /// Server-side metadata cache (FUSE List/Lookup + prefetch listings).
    #[serde(default)]
    meta_cache: meta_cache::Config,
    /// Server-side local-disk read cache for chunks fetched from the durable
    /// backend. Absent disables the tier (existing deployments unchanged).
    #[serde(default)]
    read_cache: Option<read_cache::Config>,
    /// Maximum concurrent connections allowed per transport listener.
    #[serde(default = "default_max_connections")]
    max_connections: usize,
    /// Enable v0.2 Client-Direct BOS Bypass pure-metadata HTTP API
    /// (`/api/v1/direct/*`) and enforce the 900 s minimum data-GC grace floor.
    #[serde(default)]
    direct_bos: bool,
    /// Pure-metadata authority mode: implies `direct_bos = true`, caps
    /// `hot_bytes` to <= 32 MiB and `inflight_bytes` to <= 256 MiB, and rejects
    /// legacy data-carrying DTF1 opcodes (`READ`, `WRITE`, `READ_BATCH`, `WRITE_BATCH`)
    /// with `EOPNOTSUPP`.
    #[serde(default)]
    metadata_only: bool,
    /// Local NVMe LZ4 cache budget for evicted cold inode pages
    /// (`<cache_dir>/cold-pages/<xx>/<digest>.lz4`). Defaults to 4 GiB when
    /// `limits.cold_mode()` is enabled (or recovered `DTFSC003` has cold pages).
    #[serde(default)]
    cold_page_nvme_bytes: Option<u64>,
    /// Bounded in-memory LRU budget for content-addressed decompressed cold
    /// page bodies used by zero-lock single-inode point reads. Defaults to
    /// 64 MiB when `limits.cold_mode()` is enabled (or recovered `DTFSC003` has
    /// cold pages).
    #[serde(default)]
    cold_page_raw_cache_bytes: Option<usize>,
}
pub(crate) const DEFAULT_MAX_CONNECTIONS: usize = 16_384;
pub(crate) const MAX_CONNECTIONS_CAP: usize = 16_384;
fn default_max_connections() -> usize {
    DEFAULT_MAX_CONNECTIONS
}
fn checkpoint_interval_ms() -> u64 {
    1000
}
/// Metadata checkpoint GC (CHK-GC lane). The sweeper deletes unreachable
/// `metadata/` objects (the only class wired in this batch); `dry_run`
/// defaults to true so a deployment opts in to real deletion explicitly.
#[derive(Clone, Debug, serde::Deserialize)]
struct GcConfig {
    #[serde(default = "gc_interval_seconds")]
    interval_seconds: u64,
    #[serde(default = "default_true")]
    dry_run: bool,
    #[serde(default = "gc_batch")]
    batch: usize,
    #[serde(default = "gc_retain_roots")]
    retain_roots: usize,
    #[serde(default = "gc_grace_seconds")]
    grace_seconds: u64,
    #[serde(default)]
    shadow_first_cycle: bool,
    /// Opt-in Phase 2 backend data GC (`chunks/`, `group-packs/`) plus local
    /// cache orphan sweep, bounded by `data_batch` and protected by `grace_seconds`.
    #[serde(default)]
    sweep_data: bool,
    #[serde(default = "gc_data_batch")]
    data_batch: usize,
}
/// Segmented-checkpoint inode-range width. 65,536 (not the core/PRD fixture
/// default of 262,144) keeps one dense segment inside the smallest shipped
/// metadata budget: a single-directory million-entry shape serializes to
/// ~408 B/inode, so 65,536 inodes ≈ 25.5 MiB logical — a 4.4x margin under
/// the performance profile's 112 MiB `metadata_bytes`. The old 262,144 width
/// measures ~102 MiB for the same shape and reproducibly failed the segment
/// encode with ENOMEM at the 112 MiB budget (measured 2026-11-19, 1M-entry
/// single directory), which would leave checkpointing permanently unpublishable
/// and trip dirty-age write backpressure. Smaller segments also shorten each
/// re-encoded unit, giving the segment workers finer parallelism.
fn default_checkpoint_segment_inodes() -> u64 {
    65_536
}
fn gc_interval_seconds() -> u64 {
    3600
}
fn gc_batch() -> usize {
    512
}
fn gc_retain_roots() -> usize {
    dtfs_core::fs::DEFAULT_RETAIN_ROOTS
}
fn gc_grace_seconds() -> u64 {
    0
}
fn gc_data_batch() -> usize {
    4096
}
fn default_true() -> bool {
    true
}
impl Default for GcConfig {
    fn default() -> Self {
        Self {
            interval_seconds: gc_interval_seconds(),
            dry_run: true,
            batch: gc_batch(),
            retain_roots: gc_retain_roots(),
            grace_seconds: gc_grace_seconds(),
            shadow_first_cycle: false,
            sweep_data: false,
            data_batch: gc_data_batch(),
        }
    }
}
fn default_pressure_wait_ms() -> u64 {
    10_000
}
fn default_zombie_grace_ms() -> u64 {
    120_000
}
const MAX_PRESSURE_WAIT_MS: u64 = 60_000;
const MAX_ZOMBIE_GRACE_MS: u64 = 600_000;
/// Performance-profile memory floors (mixed-read ruling 2026-11-11): the v3
/// retest's 2 GiB working set must stay resident on the 64 GiB node so random
/// reads stop falling through to local disk. Floors never shrink an explicit
/// larger budget; `validate_memory_ledger` proves budgets plus runtime reserve
/// fit inside `memory_bytes` and refuses startup instead of risking OOM.
const PERF_MEMORY_BYTES: u64 = 8 << 30;
const PERF_HOT_BYTES: u64 = 4 << 30;
const PERF_INFLIGHT_BYTES: u64 = 1 << 30;
const PERF_METADATA_BYTES: u64 = 512 << 20;

/// Default stack of one runtime thread on Linux (std and tokio).
const RUNTIME_STACK_BYTES: u64 = 2 << 20;
/// Fixed S3 staging + thread stack ceiling allowance already used by
/// `native::start`.
const S3_STAGING_BYTES: u64 = 32 << 20;
/// Worst-case checkpoint scratch drawn from the post-budget headroom: delta
/// 16 MiB + delta index 2 MiB + 8 chunk upload lanes x 3 MiB + 48 group lanes
/// x 512 KiB + 1 MiB pack buffer + 8 x 512 KiB upload stacks (bounds live in
/// `dtfs_core::fs`).
const CHECKPOINT_SCRATCH_BYTES: u64 = 80 << 20;
/// Allocator fragmentation and OS overhead stay outside every configured
/// budget; the ledger keeps this much unspent.
const MEMORY_SAFETY_MARGIN_BYTES: u64 = 512 << 20;

/// Budget ledger for the "never OOM" rule: configured limits plus the runtime
/// reserves that `Limits::validate` does not see. Only the performance profile
/// enforces it; compat keeps its historical budgets and startup output.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct MemoryLedger {
    memory: u64,
    hot: u64,
    inflight: u64,
    metadata: u64,
    /// Auxiliary caches outside the core budgets: bounded hot-count table,
    /// server metadata cache, and one worst-case prefetch blob + listing.
    aux: u64,
    runtime: u64,
    safety_margin: u64,
}

impl MemoryLedger {
    fn new(cfg: &Config) -> Self {
        let mut runtime = cfg.workers as u64 * RUNTIME_STACK_BYTES;
        // Claim sweeper + checkpoint thread.
        runtime += 2 * RUNTIME_STACK_BYTES;
        // Local-disk stage worker (explicit 256 KiB stack in dtfs-core).
        runtime += 256 << 10;
        if cfg.native_listen.is_some() {
            // Two async workers, native_workers execution threads, fsync lanes.
            runtime += (cfg.native_workers as u64 + 2 + FSYNC_LANES as u64) * RUNTIME_STACK_BYTES;
            runtime += (cfg.max_connections as u64).saturating_mul(native::CONN_BUDGET_BYTES);
        }
        if cfg
            .fuse_listen
            .as_deref()
            .is_some_and(|addr| !addr.is_empty())
        {
            // Scaled 4..=16 async workers + 256-thread blocking ceiling + supervisor.
            runtime += (fuse_grpc::runtime_worker_threads() as u64 + 256 + 1) * RUNTIME_STACK_BYTES;
        }
        if cfg
            .coherence_listen
            .as_deref()
            .is_some_and(|addr| !addr.is_empty())
        {
            runtime += coherence::COHERENCE_RUNTIME_THREADS * RUNTIME_STACK_BYTES;
        }
        runtime += S3_STAGING_BYTES + CHECKPOINT_SCRATCH_BYTES;
        let hot_table = if cfg.hot.enabled {
            cfg.hot.entries.min(1 << 24) as u64 * dtfs_core::hot::SLOT_BYTES
        } else {
            0
        };
        let prefetch_scratch = if cfg.prefetch.enabled {
            cfg.prefetch.max_file_bytes + cfg.prefetch.max_meta_bytes.min(8 << 20)
        } else {
            0
        };
        // Cold-page NVMe cache payloads live on disk; account only for its
        // small in-memory LRU index (~256 B per 256 KiB page, capped at 64 MiB).
        let cold_page_index = if cfg.limits.cold_mode() || cfg.cold_page_nvme_bytes.is_some() {
            let nvme_budget = cfg
                .cold_page_nvme_bytes
                .unwrap_or(page_store::DEFAULT_COLD_PAGE_NVME_BYTES);
            (nvme_budget / (256 << 10))
                .saturating_mul(256)
                .min(64 << 20)
        } else {
            0
        };
        Self {
            memory: cfg.limits.memory_bytes,
            hot: cfg.limits.hot_bytes,
            inflight: cfg.limits.inflight_bytes,
            metadata: cfg.limits.metadata_bytes,
            aux: hot_table
                .saturating_add(cfg.meta_cache.bytes as u64)
                .saturating_add(prefetch_scratch)
                .saturating_add(cold_page_index),
            runtime,
            safety_margin: MEMORY_SAFETY_MARGIN_BYTES,
        }
    }

    fn required(&self) -> u64 {
        self.hot
            .saturating_add(self.inflight)
            .saturating_add(self.metadata)
            .saturating_add(self.aux)
            .saturating_add(self.runtime)
            .saturating_add(self.safety_margin)
    }

    fn fits(&self) -> bool {
        self.required() <= self.memory
    }

    fn render(&self, profile: &str) -> String {
        let mib = |bytes: u64| bytes >> 20;
        format!(
            concat!(
                "dtfs memory ledger profile={} memory_mib={} hot_mib={}",
                " inflight_mib={} metadata_mib={} aux_mib={} runtime_mib={}",
                " safety_margin_mib={} required_mib={} headroom_mib={}"
            ),
            profile,
            mib(self.memory),
            mib(self.hot),
            mib(self.inflight),
            mib(self.metadata),
            mib(self.aux),
            mib(self.runtime),
            mib(self.safety_margin),
            mib(self.required()),
            mib(self.memory.saturating_sub(self.required())),
        )
    }
}

fn validate_memory_ledger(cfg: &Config) -> Result<()> {
    if cfg.profile.as_deref() != Some("performance") {
        return Ok(());
    }
    let ledger = MemoryLedger::new(cfg);
    eprintln!("{}", ledger.render("performance"));
    if !ledger.fits() {
        return Err(Error::new(
            libc::ENOMEM,
            format!(
                "performance memory ledger requires {} MiB but memory_bytes is {} MiB",
                ledger.required() >> 20,
                ledger.memory >> 20,
            ),
        ));
    }
    Ok(())
}

/// C12 performance profile defaults: 32 execution lanes per transport, raw
/// batch spill windows when page overwrites are on, and the FUSE gRPC plane on
/// the client-lane default endpoint unless the operator configured otherwise.
/// Memory floors are part of the profile (mixed-read ruling 2026-11-11).
fn apply_profile(cfg: &mut Config) -> Result<()> {
    match cfg.profile.as_deref() {
        None | Some("compat") => Ok(()),
        Some("performance") => {
            cfg.workers = cfg.workers.max(32);
            cfg.native_workers = cfg.native_workers.max(32);
            // A4 hard condition (arbitrator 2026-11-11): the performance
            // profile must run the packed/grouped/page write paths. A profile
            // that disables them stalls apt/dpkg on cold builds (>500 s at
            // ca-certificates observed). Keep the valid combination: page
            // requires grouped, grouped requires packed, page deltas require
            // page, and group compaction conflicts with page overwrites.
            cfg.limits.packed_overwrites = true;
            cfg.limits.grouped_overwrites = true;
            cfg.limits.page_overwrites = true;
            cfg.limits.compact_group_overwrites = false;
            cfg.limits.checkpoint_group_packs = true;
            cfg.limits.checkpoint_compression = true;
            cfg.limits.checkpoint_page_deltas = true;
            cfg.limits.volatile_packed_writes = true;
            cfg.limits.volatile_raw_extents = true;
            if cfg.limits.page_overwrites {
                cfg.raw_batch_spill_window = true;
            }
            // Performance profile: reads of already-materialized local objects
            // skip the per-read full-chunk SHA-256; remote materialization
            // keeps its one verification.
            cfg.limits.verify_reads = false;
            // Keep the measured working set in RAM: random reads must not
            // fall through to local disk under the mixed-read workload.
            cfg.limits.memory_bytes = cfg.limits.memory_bytes.max(PERF_MEMORY_BYTES);
            cfg.limits.hot_bytes = cfg.limits.hot_bytes.max(PERF_HOT_BYTES);
            cfg.limits.inflight_bytes = cfg.limits.inflight_bytes.max(PERF_INFLIGHT_BYTES);
            cfg.limits.metadata_bytes = cfg.limits.metadata_bytes.max(PERF_METADATA_BYTES);
            cfg.limits.max_handles = cfg.limits.max_handles.max(65_536);
            if cfg.fuse_listen.as_deref().unwrap_or("").is_empty() {
                cfg.fuse_listen = Some("127.0.0.1:7921".to_string());
            }
            Ok(())
        }
        Some(other) => Err(Error::new(
            libc::EINVAL,
            format!("unknown profile {other}; expected compat or performance"),
        )),
    }
}

fn default_fsync() -> String {
    "durable".into()
}
fn default_exclusive_enforcement() -> String {
    "advisory".into()
}
fn validate_checkpoint_interval(value: u64) -> Result<()> {
    if !(1000..=10000).contains(&value) {
        return Err(Error::new(
            libc::EINVAL,
            "checkpoint_interval_ms must be 1000..10000",
        ));
    }
    Ok(())
}
fn workers() -> usize {
    8
}
/// Fixed per-op scratch beyond the request payload and reply payload bound.
/// Covers frame headers, small allocations and scheduler bookkeeping.
const NATIVE_RESERVATION_OVERHEAD: u64 = 64 * 1024;
/// Reply payload upper bound for one DTF1 opcode (client-visible bytes).
fn native_reply_bound(op: u16, size: u64) -> u64 {
    let max = native::MAX_PAYLOAD as u64;
    match op {
        1 => 64,                              // AUTH: stat64
        2 => 72,                              // GETATTR (+blocks)
        3 => 64,                              // LOOKUP: stat64
        4 => size.min(max).saturating_mul(2), // READDIR: entries + wire copy
        39 => size.min(max).saturating_mul(2), // READDIR_COOKIE: entries + wire copy
        5 | 6 | 11 | 15 | 16 | 26 => 64,      // stat64 replies
        7 => 8,                               // OPEN: fh
        8 | 12 | 13 | 14 | 18 | 21 | 23 | 24 | 27 | 28 | 38 => 0,
        9 => size.min(max),                                             // READ
        10 => 8,                                                        // WRITE: written u64
        17 | 20 | 22 => max, // READLINK / GETXATTR / LISTXATTR (protocol cap)
        19 => 56,            // STATFS
        25 => 8,             // LSEEK
        29 => 72,            // TMPFILE: stat64 + fh
        30 => 76,            // CREATE_OPEN: stat64 + fh + created
        31 => max,           // READ_BATCH: per-item data rides in the reply
        32 => (dtf1_batch::MAX_ITEMS * dtf1_batch::REPLY_BYTES) as u64, // WRITE_BATCH: errno/written records only
        35 => {
            (dtf1_meta::REPLY_OVERHEAD + dtf1_meta::MAX_ITEMS * (8 + dtf1_meta::REPLY_ITEM_MAX))
                as u64
        }
        34 => 4096, // CAPS: bounded capability blob
        41 => 16,   // INO_LEASE: {be64 base, be32 count, be32 0}
        42 => (4 + 128 * 4) as u64, // JOURNAL: count + per-record errnos
        _ => max,
    }
}
/// Per-request memory reservation: request payload + reply upper bound + op scratch.
/// Replaces the former fixed 2 MiB + 64 KiB per native op.
/// JSON RPC ingress reservation sized from the actual body (2x covers the
/// in-memory base64 decode of the same request plus framing). The former
/// formula reserved 3x the configured 8 MiB maximum per request, capping the
/// performance profile at ~10 concurrent JSON RPCs; read replies reserve their
/// own decoded payload at dispatch time.
fn json_rpc_reservation(body_len: usize) -> Result<u64> {
    (body_len as u64)
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add(65536))
        .ok_or_else(|| Error::new(libc::E2BIG, "request reservation overflow"))
}

pub(crate) fn native_reservation_bytes(op: u16, payload: u64, size: u64) -> u64 {
    let max = native::MAX_PAYLOAD as u64;
    let scratch = match op {
        // Partial-chunk writes and batched writes read-modify-write one 1 MiB
        // extent per item; items execute sequentially so one extent covers the
        // peak scratch (T4 formula, review 2026-11-11 item 6).
        10 | 32 | 35 => dtfs_core::model::CHUNK as u64,
        _ => 0,
    };
    payload
        .min(max)
        .saturating_add(native_reply_bound(op, size))
        .saturating_add(scratch)
        .saturating_add(NATIVE_RESERVATION_OVERHEAD)
}
/// Scalars copied out of `Fs` under its lock; `/metrics` formats after release.
struct FsMetrics {
    hot_bytes: u64,
    volatile_bytes: u64,
    local_bytes: u64,
    metadata_generation: u64,
    durable_generation: u64,
    group_references: u64,
    group_limit: u64,
    group_budget_misses: u64,
    group_full_fallbacks: u64,
    group_compacted_extents: u64,
    group_reclaimed_references: u64,
    group_compaction_failures: u64,
    dedup_bytes: u64,
    cache_written_bytes: u64,
    backend_put_bytes: u64,
    backend_puts: u64,
    pack_put_bytes: u64,
    pack_puts: u64,
    pack_range_requests: u64,
    pack_range_requested_bytes: u64,
    peer_pack_range_joins: u64,
    metadata_put_bytes: u64,
    metadata_puts: u64,
    pressure_reclaims: u64,
    pressure_reclaimed_bytes: u64,
    physical_scan_count: u64,
    physical_scan_ns: u64,
    chunk_reads: u64,
    chunk_hits: u64,
    pack_dedup_skips: u64,
    pack_dedup_saved_bytes: u64,
    /// A05 local-disk staging lane: foreground wait statistics.
    stage_slow_waits: u64,
    stage_timeouts: u64,
    stage_wait_ns: u64,
    zombie_active: u64,
    zombie_created: u64,
    zombie_graced_opens: u64,
    zombie_reaped: u64,
    handles_live: u64,
    inodes_live: u64,
    inodes_limit: u64,
    logical_bytes: u64,
    /// D11-B admission v2 gauges and counters.
    pending_bytes: u64,
    dirty_age_ms: u64,
    dirty_warn_ms: u64,
    dirty_reject_ms: u64,
    dirty_warn_total: u64,
    dirty_reject_total: u64,
    pending_reject_total: u64,
    /// A08 durable-root publication fencing counters.
    publish_conflicts: u64,
    publish_fenced: u64,
    publish_fallback_unconditional: u64,
    publish_fencing_violations: u64,
    /// Two-tier hot/cold paged metadata (`DTFSC003`) live counters.
    cold_meta: dtfs_core::paged_inodes::ColdMetaStats,
    durable_dedup_len: u64,
    physical: Option<(u64, u64)>,
}
#[derive(Clone)]
struct Account {
    username: String,
    password: String,
    token: Option<String>,
    s3_secret: Option<String>,
    id: Identity,
}
struct Session {
    account: Account,
    expires: Instant,
}
struct Upload {
    owner: u32,
    path: String,
    ino: u64,
    fh: u64,
    size: u64,
    received: u64,
    target_generation: Option<u64>,
    expires: Instant,
    completed: Option<Value>,
}
struct Download {
    owner: Identity,
    fh: u64,
    view: Arc<dtfs_core::model::Inode>,
    expires: Instant,
}
/// Latency histogram bounds (nanoseconds). The final `u64::MAX` bucket keeps
/// overflow; p50/p90/p99 are derived at scrape time from cumulative counts.
const TIMING_BUCKET_BOUNDS_NS: [u64; 16] = [
    1_000,
    2_000,
    5_000,
    10_000,
    20_000,
    50_000,
    100_000,
    200_000,
    500_000,
    1_000_000,
    2_000_000,
    5_000_000,
    10_000_000,
    50_000_000,
    200_000_000,
    u64::MAX,
];

// Fixed memory, allocation-free hot-path attribution; additions saturate.
struct Timing {
    count: AtomicU64,
    nanoseconds: AtomicU64,
    maximum: AtomicU64,
    buckets: [AtomicU64; TIMING_BUCKET_BOUNDS_NS.len()],
}
impl Default for Timing {
    fn default() -> Self {
        Self {
            count: AtomicU64::new(0),
            nanoseconds: AtomicU64::new(0),
            maximum: AtomicU64::new(0),
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}
impl Timing {
    fn record(&self, elapsed: Duration) {
        let ns = elapsed.as_nanos().min(u64::MAX as u128) as u64;
        let _ = self
            .count
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_add(1))
            });
        let _ = self
            .nanoseconds
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_add(ns))
            });
        self.maximum.fetch_max(ns, Ordering::Relaxed);
        let bucket = TIMING_BUCKET_BOUNDS_NS
            .iter()
            .position(|bound| ns <= *bound)
            .unwrap_or(TIMING_BUCKET_BOUNDS_NS.len() - 1);
        self.buckets[bucket].fetch_add(1, Ordering::Relaxed);
    }

    /// Bucket-estimated percentile (upper bound of the containing bucket).
    fn percentile(&self, percentile: u64) -> u64 {
        let count = self.count.load(Ordering::Relaxed);
        if count == 0 {
            return 0;
        }
        let target = (count.saturating_mul(percentile) + 99) / 100;
        let mut cumulative = 0u64;
        for (index, bound) in TIMING_BUCKET_BOUNDS_NS.iter().enumerate() {
            cumulative += self.buckets[index].load(Ordering::Relaxed);
            if cumulative >= target {
                return if *bound == u64::MAX {
                    self.maximum.load(Ordering::Relaxed)
                } else {
                    *bound
                };
            }
        }
        self.maximum.load(Ordering::Relaxed)
    }
    fn timer(&self) -> TimingGuard<'_> {
        TimingGuard {
            timing: self,
            started: Instant::now(),
        }
    }
    fn append(&self, output: &mut String, stem: &str) {
        use std::fmt::Write as _;
        let _ = writeln!(
            output,
            concat!(
                "{stem}_count_total {}\n{stem}_nanoseconds_total {}\n",
                "{stem}_max_nanoseconds {}\n{stem}_p50_nanoseconds {}\n",
                "{stem}_p90_nanoseconds {}\n{stem}_p99_nanoseconds {}"
            ),
            self.count.load(Ordering::Relaxed),
            self.nanoseconds.load(Ordering::Relaxed),
            self.maximum.load(Ordering::Relaxed),
            self.percentile(50),
            self.percentile(90),
            self.percentile(99),
            stem = stem
        );
    }
}
struct TimingGuard<'a> {
    timing: &'a Timing,
    started: Instant,
}
impl Drop for TimingGuard<'_> {
    fn drop(&mut self) {
        self.timing.record(self.started.elapsed());
    }
}
#[derive(Default)]
struct Timings {
    http_parse: Timing,
    json_service: Timing,
    http_fsync_wait: Timing,
    raw_queue: Timing,
    raw_admission: Timing,
    raw_delayed_admission: Timing,
    raw_write: Timing,
    raw_batch_hot_windows: AtomicU64,
    raw_batch_hot_window_items: AtomicU64,
    raw_group_prepare: Timing,
    raw_group_compaction_load: Timing,
    raw_group_fallback_load: Timing,
    raw_page_spill: Timing,
    raw_extent_hash: Timing,
    raw_extent_stage: Timing,
    raw_extent_volatile_stages: AtomicU64,
    raw_response: Timing,
    grpc_stat: Timing,
    grpc_lookup: Timing,
    grpc_create_open: Timing,
    grpc_unlink: Timing,
    /// gRPC time-between-transmission: handler entry to reply completion.
    grpc_tbt: Timing,
    /// Time spent acquiring the metadata authority lock inside gRPC handlers.
    grpc_lock_wait: Timing,
    /// Raw READ: authority lock wait + prepare_read (metadata only).
    raw_read_lock: Timing,
    /// Raw READ: lease payload read (chunk cache/disk/backend) outside locks.
    raw_read_data: Timing,
    /// Raw READ end-to-end server handler time.
    raw_read_total: Timing,
    /// READ_BATCH: lease preparation window under the authority lock.
    raw_read_batch_prepare: Timing,
    /// READ_BATCH: payload reads outside the lock.
    raw_read_batch_data: Timing,
    raw_read_batches: AtomicU64,
    raw_read_batch_items: AtomicU64,
    /// META_BATCH(35): per-item execution time (lock window + op work).
    meta_batch_item: Timing,
    /// gRPC MetadataBatch: whole-RPC and per-item service time.
    grpc_meta_batch: Timing,
    grpc_meta_batch_item: Timing,
    capability_gets: AtomicU64,
    capability_absent: AtomicU64,
}
impl Timings {
    fn append(&self, output: &mut String) {
        self.http_parse.append(output, "dtfs_http_parse");
        self.json_service.append(output, "dtfs_json_service");
        self.http_fsync_wait.append(output, "dtfs_http_fsync_wait");
        self.raw_queue.append(output, "dtfs_raw_queue");
        self.raw_admission.append(output, "dtfs_raw_admission");
        self.raw_delayed_admission
            .append(output, "dtfs_raw_delayed_admission");
        self.raw_write.append(output, "dtfs_raw_write");
        self.raw_group_prepare
            .append(output, "dtfs_raw_group_prepare");
        self.raw_group_compaction_load
            .append(output, "dtfs_raw_group_compaction_load");
        self.raw_group_fallback_load
            .append(output, "dtfs_raw_group_fallback_load");
        self.raw_page_spill.append(output, "dtfs_raw_page_spill");
        self.raw_extent_hash.append(output, "dtfs_raw_extent_hash");
        self.raw_extent_stage
            .append(output, "dtfs_raw_extent_stage");
        self.raw_response.append(output, "dtfs_raw_response");
        self.grpc_stat.append(output, "dtfs_grpc_stat");
        self.grpc_lookup.append(output, "dtfs_grpc_lookup");
        self.grpc_create_open
            .append(output, "dtfs_grpc_create_open");
        self.grpc_unlink.append(output, "dtfs_grpc_unlink");
        self.grpc_tbt.append(output, "dtfs_grpc_tbt");
        self.grpc_lock_wait.append(output, "dtfs_grpc_lock_wait");
        self.raw_read_lock.append(output, "dtfs_raw_read_lock");
        self.raw_read_data.append(output, "dtfs_raw_read_data");
        self.raw_read_total.append(output, "dtfs_raw_read_total");
        self.raw_read_batch_prepare
            .append(output, "dtfs_raw_read_batch_prepare");
        self.raw_read_batch_data
            .append(output, "dtfs_raw_read_batch_data");
        self.meta_batch_item.append(output, "dtfs_meta_batch_item");
        self.grpc_meta_batch.append(output, "dtfs_grpc_meta_batch");
        self.grpc_meta_batch_item
            .append(output, "dtfs_grpc_meta_batch_item");
        use std::fmt::Write as _;
        let _ = writeln!(
            output,
            "dtfs_raw_batch_hot_windows_total {}\ndtfs_raw_batch_hot_window_items_total {}",
            self.raw_batch_hot_windows.load(Ordering::Relaxed),
            self.raw_batch_hot_window_items.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "dtfs_raw_extent_volatile_stages_total {}",
            self.raw_extent_volatile_stages.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "dtfs_rpc_capability_gets_total {}\ndtfs_rpc_capability_absent_total {}",
            self.capability_gets.load(Ordering::Relaxed),
            self.capability_absent.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            output,
            "dtfs_raw_read_batches_total {}\ndtfs_raw_read_batch_items_total {}",
            self.raw_read_batches.load(Ordering::Relaxed),
            self.raw_read_batch_items.load(Ordering::Relaxed)
        );
    }
}
/// Concurrent fsync lanes (kernel native, FUSE gRPC and HTTP all share this
/// channel). Publication itself stays single-flight inside `flush_through`
/// (publish gate + durable-generation coalescing), so extra lanes only
/// remove head-of-line waiting, not duplicate publishes.
pub(crate) const FSYNC_LANES: usize = 4;
/// MountPrefetch producer lanes (A3-27): the shared gRPC blocking pool
/// must never be pinned by unread prefetch streams.
const PREFETCH_LANES: usize = 4;

/// Admission gate for the shared fsync channel. Waiting is event-driven
/// (Condvar), not try_lock+sleep; a storm beyond the lane count gets EBUSY.
pub(crate) struct FsyncGate {
    slots: Mutex<usize>,
    available: Condvar,
    limit: usize,
}

pub(crate) struct FsyncPermit<'a>(&'a FsyncGate);

impl FsyncGate {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            slots: Mutex::new(0),
            available: Condvar::new(),
            limit,
        }
    }

    pub(crate) fn acquire(&self, deadline: Instant) -> Result<FsyncPermit<'_>> {
        let mut slots = lock(&self.slots)?;
        loop {
            if *slots < self.limit {
                *slots += 1;
                return Ok(FsyncPermit(self));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::new(libc::EBUSY, "fsync lane busy"));
            }
            slots = self
                .available
                .wait_timeout(slots, remaining)
                .map_err(|_| Error::new(libc::EIO, "fsync lane poisoned"))?
                .0;
        }
    }
}

impl Drop for FsyncPermit<'_> {
    fn drop(&mut self) {
        if let Ok(mut slots) = self.0.slots.lock() {
            *slots = slots.saturating_sub(1);
            self.0.available.notify_one();
        }
    }
}

/// Metadata authority cell. `RwLock` splits the former single `Mutex<Fs>`:
/// pure metadata reads (stat/list/readdir/readlink/xattr/lseek/claim ancestry)
/// take shared read guards and run in parallel across all four listeners,
/// while every mutation still takes the exclusive write guard, preserving the
/// single-authority correctness model. Lock order stays `fs -> claims`.
#[derive(Clone)]
pub(crate) struct FsCell(Arc<std::sync::RwLock<Fs>>);
pub(crate) type FsWriteGuard<'a> = std::sync::RwLockWriteGuard<'a, Fs>;
pub(crate) type FsReadGuard<'a> = std::sync::RwLockReadGuard<'a, Fs>;

impl FsCell {
    pub(crate) fn new(fs: Fs) -> Self {
        Self(Arc::new(std::sync::RwLock::new(fs)))
    }

    pub(crate) fn lock(&self) -> Result<FsWriteGuard<'_>> {
        self.0
            .write()
            .map_err(|_| Error::new(libc::EIO, "metadata lock poisoned"))
    }

    pub(crate) fn read(&self) -> Result<FsReadGuard<'_>> {
        self.0
            .read()
            .map_err(|_| Error::new(libc::EIO, "metadata lock poisoned"))
    }

    pub(crate) fn try_lock(&self) -> std::sync::TryLockResult<FsWriteGuard<'_>> {
        self.0.try_write()
    }

    pub(crate) fn try_read(&self) -> std::sync::TryLockResult<FsReadGuard<'_>> {
        self.0.try_read()
    }
}

/// Per-client (uid, mount) dedup accounting for A21: bytes that arrived on a
/// client write versus bytes whose content already existed (server-side
/// fallback single copy). Bounded so metric cardinality cannot grow without
/// limit; the first `DEDUP_CLIENTS` mounts are tracked.
pub(crate) const DEDUP_CLIENTS: usize = 256;
#[derive(Default, Clone, Copy)]
pub(crate) struct DedupBytes {
    pub(crate) inbound: u64,
    pub(crate) hit: u64,
}
pub(crate) fn account_client_dedup(state: &State, uid: u32, mount: u64, inbound: u64, hit: u64) {
    if inbound == 0 && hit == 0 {
        return;
    }
    let mut clients = state
        .dedup_clients
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if clients.len() >= DEDUP_CLIENTS && !clients.contains_key(&(uid, mount)) {
        return;
    }
    let entry = clients.entry((uid, mount)).or_default();
    entry.inbound = entry.inbound.saturating_add(inbound);
    entry.hit = entry.hit.saturating_add(hit);
}
/// Brackets one client write: resets the thread-level dedup-hit counter at
/// creation and attributes the hits plus inbound bytes to (uid, mount) on
/// drop, including error paths.
pub(crate) struct DedupGuard<'a> {
    state: &'a State,
    uid: u32,
    mount: u64,
    inbound: u64,
}
impl<'a> DedupGuard<'a> {
    pub(crate) fn new(state: &'a State, uid: u32, mount: u64, inbound: u64) -> Self {
        let _ = dtfs_core::storage::take_dedup_hit_bytes();
        Self {
            state,
            uid,
            mount,
            inbound,
        }
    }
}
impl Drop for DedupGuard<'_> {
    fn drop(&mut self) {
        let hit = dtfs_core::storage::take_dedup_hit_bytes();
        account_client_dedup(self.state, self.uid, self.mount, self.inbound, hit);
    }
}
pub(crate) fn dedup_snapshot_json(state: &State) -> Result<Value> {
    let clients = state
        .dedup_clients
        .lock()
        .map_err(|_| Error::new(libc::EIO, "dedup accounting poisoned"))?;
    let mut rows = Vec::with_capacity(clients.len());
    let mut inbound_total = 0u64;
    let mut hit_total = 0u64;
    for ((uid, mount), bytes) in clients.iter() {
        inbound_total = inbound_total.saturating_add(bytes.inbound);
        hit_total = hit_total.saturating_add(bytes.hit);
        rows.push(json!({
            "uid": uid,
            "mount": mount,
            "inbound_bytes": bytes.inbound,
            "hit_bytes": bytes.hit,
        }));
    }
    Ok(json!({
        "clients": rows,
        "inbound_bytes_total": inbound_total,
        "hit_bytes_total": hit_total,
    }))
}

/// Pressure telemetry: wait/reject counters plus a >=5 s throttled log line so
/// a saturated server reports the site, wait duration and budget state without
/// flooding stderr.
pub(crate) struct PressureLog {
    last: Mutex<Instant>,
    waits: AtomicU64,
    rejects: AtomicU64,
    waited_ns: AtomicU64,
}
impl PressureLog {
    pub(crate) fn new() -> Self {
        Self {
            last: Mutex::new(
                Instant::now()
                    .checked_sub(Duration::from_secs(6))
                    .unwrap_or_else(Instant::now),
            ),
            waits: AtomicU64::new(0),
            rejects: AtomicU64::new(0),
            waited_ns: AtomicU64::new(0),
        }
    }
    pub(crate) fn note(
        &self,
        site: &str,
        waited: Duration,
        rejected: bool,
        used: u64,
        cap: u64,
        queue: u64,
    ) {
        self.waits.fetch_add(1, Ordering::Relaxed);
        self.waited_ns.fetch_add(
            waited.as_nanos().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
        if rejected {
            self.rejects.fetch_add(1, Ordering::Relaxed);
        }
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.elapsed() < Duration::from_secs(5) {
            return;
        }
        *last = Instant::now();
        eprintln!(
            "dtfs pressure site={site} waited_ms={} rejected={} used={} cap={} queue={}",
            waited.as_millis(),
            rejected as u8,
            used,
            cap,
            queue,
        );
    }
    pub(crate) fn append(&self, output: &mut String) {
        use std::fmt::Write as _;
        let _ = writeln!(
            output,
            concat!(
                "dtfs_pressure_waits_total {}\n",
                "dtfs_pressure_rejects_total {}\n",
                "dtfs_pressure_wait_milliseconds_total {}"
            ),
            self.waits.load(Ordering::Relaxed),
            self.rejects.load(Ordering::Relaxed),
            self.waited_ns.load(Ordering::Relaxed) / 1_000_000,
        );
    }
}
/// Never leak ENOMEM to a client: execution-time allocation pressure becomes a
/// retryable EBUSY (with the HTTP 503 + Retry-After mapping) and is counted.
pub(crate) fn client_pressure_error(state: &State, site: &str, error: Error) -> Error {
    if error.code == libc::ENOMEM {
        state.pressure.note(
            site,
            Duration::ZERO,
            true,
            state.inflight.used(),
            state.inflight.limit(),
            state.raw_write_queue_depth.load(Ordering::Relaxed),
        );
        Error::new(
            libc::EBUSY,
            format!("memory pressure; retry: {}", error.message),
        )
    } else {
        error
    }
}

/// Bounded per-connection metadata latency for A4 batching evidence. Each
/// native connection gets its own counters; connections beyond the bound run
/// untracked rather than growing metric cardinality without limit.
pub(crate) const META_CONNECTIONS: usize = 4096;
pub(crate) struct MetaConn {
    pub(crate) ops: AtomicU64,
    pub(crate) timing: Timing,
}
impl Default for MetaConn {
    fn default() -> Self {
        Self {
            ops: AtomicU64::new(0),
            timing: Timing::default(),
        }
    }
}
struct State {
    direct: direct_api::DirectApi,
    coherence: Arc<coherence::CoherenceHub>,
    sync_recall_gate: Arc<coherence::SyncRecallGate>,
    peer: peer::Peer,
    peer_write: Option<Arc<peer_write::Writes>>,
    raw_extent_uploads: Option<raw_extent_upload::RawExtentUploads>,
    timings: Timings,
    native_mounts: Mutex<native::MountLeases>,
    s3: Mutex<s3::S3>,
    /// Single-flight checkpoint publication gate: a publisher advertises
    /// in-flight before writing metadata objects, so the metadata GC refuses
    /// to sweep a listing taken while a root may still be unreferenced, and
    /// concurrent flushes coalesce on the Condvar instead of holding a mutex
    /// across the whole persist.
    /// Cycle single-flight across capture->encode->publish; legacy durable
    /// ops coalesce here. The publish gate below covers only the
    /// root/manifest PUT..pointer PUT..finish window.
    cycle: Mutex<bool>,
    cycle_done: Condvar,
    publish: Mutex<bool>,
    publish_done: Condvar,
    /// Segmented v2 checkpoint writes are enabled (restart-scoped config).
    checkpoint_write_v2: bool,
    /// Non-production flag: background checkpoints are disabled, so dirty-age admission must not wedge.
    checkpoint_disabled: bool,
    /// Segmented v2 accounting reported by the last completed persist.
    checkpoint_segments_put: AtomicU64,
    checkpoint_segments_dedup: AtomicU64,
    /// D11-A: segments carried over from the previous publish unchanged.
    checkpoint_segments_reused: AtomicU64,
    /// H9: metadata keys a publish is referencing before the pointer moves;
    /// the metadata GC treats them as live while they are registered.
    gc_inflight: Arc<Mutex<std::collections::BTreeSet<String>>>,
    checkpoint_progress: Condvar,
    /// Serializes legacy durable snapshot ops across dispatch+flush so their
    /// rollback context cannot be clobbered by a concurrent op.
    snapshot_op: Mutex<()>,
    snapshot_op_rollback: Mutex<Option<snap_registry::SnapshotRollback>>,
    /// A05 P1: legacy snapshot creates degradation-acked as LOCAL_ONLY after a
    /// transport-class flush failure (never rolled back).
    snapshot_local_only_total: AtomicU64,
    raw_write_budget: Option<Arc<Budget>>,
    raw_write_batch_enabled: bool,
    raw_batch_spill_window: bool,
    admission: admission::Controller,
    claims: Mutex<claim::Registry>,
    /// Local-first snapshot registry (pending LOCAL_ONLY/UPLOADING records).
    /// Kept out of `Fs`/checkpoints by design; see `snap_registry`.
    snap_registry: Mutex<snap_registry::Registry>,
    /// Async waiter limiter so a native/gRPC fsync storm never occupies more
    /// than `FSYNC_LANES` blocking threads.
    fsync_waiters: Arc<tokio::sync::Semaphore>,
    /// Shared blocking-channel gate used by native, gRPC and HTTP fsync.
    fsync_gate: Arc<FsyncGate>,
    fsync_mode: flush::FsyncMode,
    fs: FsCell,
    /// Off-lock single-flight cold-page loader (`DTFSC003`) + local NVMe LZ4 LRU cache.
    page_store: Arc<page_store::PageStore>,
    accounts: Vec<Account>,
    sessions: Mutex<BTreeMap<String, Session>>,
    uploads: Mutex<BTreeMap<String, Upload>>,
    downloads: Mutex<BTreeMap<String, Download>>,
    inflight: Arc<Budget>,
    max_body: usize,
    web_dir: Option<PathBuf>,
    requests: AtomicU64,
    errors: AtomicU64,
    rpc_read_bytes: AtomicU64,
    rpc_write_bytes: AtomicU64,
    rpc_dirty_rejections: AtomicU64,
    /// Last `dirty_warn_total` logged (D11-B warn stage is log-once-per-episode).
    dirty_warn_logged: AtomicU64,
    rpc_stat: AtomicU64,
    rpc_writes: AtomicU64,
    grpc_inflight: AtomicU64,
    grpc_inflight_peak: AtomicU64,
    raw_write_queue_depth: AtomicU64,
    raw_write_queue_peak: AtomicU64,
    raw_read_inflight: AtomicU64,
    raw_read_inflight_peak: AtomicU64,
    native_read_requests: AtomicU64,
    native_write_requests: AtomicU64,
    native_fsync_requests: AtomicU64,
    native_read_bytes: AtomicU64,
    native_write_bytes: AtomicU64,
    /// A11-C3 wire-plane counters (DTF1 native data plane): frame header +
    /// payload bytes counted at the socket read/write boundary, the same
    /// family as the kernel server's /proc/dtfs-srv/stats wire_rx_bytes /
    /// wire_tx_bytes (the transport the kernel client uses). Exported to
    /// Prometheus under the historical dtfs_native_socket_{rx,tx}_bytes_total
    /// names and to the /stats proc-style block as wire_{rx,tx}_bytes.
    wire_rx_bytes: AtomicU64,
    wire_tx_bytes: AtomicU64,
    native_reject_eagain: AtomicU64,
    native_reject_ebusy: AtomicU64,
    raw_io_requests: AtomicU64,
    raw_io_errors: AtomicU64,
    raw_write_batches: AtomicU64,
    raw_write_batch_items: AtomicU64,
    raw_batch_spill_windows: AtomicU64,
    raw_batch_spill_window_items: AtomicU64,
    raw_write_wait_timeouts: AtomicU64,
    raw_write_queue_rejections: AtomicU64,
    http_admission_rejections: AtomicU64,
    /// Single-RPC metadata ops (batch hit-ratio denominator).
    meta_single_ops: AtomicU64,
    meta_batch_requests: AtomicU64,
    meta_batch_items: AtomicU64,
    meta_batch_meta_items: AtomicU64,
    meta_batch_item_errors: AtomicU64,
    /// META_BATCH close items and their failures (fh lifetime diagnostics).
    meta_batch_close_items: AtomicU64,
    meta_batch_close_errors: AtomicU64,
    /// Per-connection metadata request latency (bounded, see META_CONNECTIONS).
    native_meta_conn: Mutex<BTreeMap<u64, Arc<MetaConn>>>,
    native_meta_conn_next: AtomicU64,
    external_close_seq: Arc<AtomicU64>,
    native_prune_seq: AtomicU64,
    /// Per-client dedup accounting (bounded, see DEDUP_CLIENTS).
    dedup_clients: Mutex<BTreeMap<(u32, u64), DedupBytes>>,
    /// Admission wait budget and throttled pressure telemetry.
    pressure_wait: Duration,
    pressure: PressureLog,
    /// Throttled zombie-grace log.
    zombie_log: Mutex<Instant>,
    /// OPEN(ino) failures with ENOENT (client writeback reopen diagnostics).
    open_ino_enoent: AtomicU64,
    /// Longest observed capture (fs-write-lock hold) for a checkpoint, ms.
    checkpoint_capture_ms_max: AtomicU64,
    /// Bounded-retry observability for the periodic checkpoint loop: a
    /// persist that cannot succeed (e.g. a segment whose logical payload
    /// exceeds `metadata_bytes`) must not retry at the base interval forever
    /// and burn a core with no client traffic (B10 window 8). The loop backs
    /// off exponentially on consecutive failures and records why it is
    /// waiting so the status surface names the stuck round.
    checkpoint_attempts: AtomicU64,
    checkpoint_failures: AtomicU64,
    checkpoint_consecutive: AtomicU64,
    /// Last failed round's errno (0 when the previous round succeeded).
    checkpoint_last_error: AtomicU64,
    /// Delay before the next attempt after the most recent failure.
    checkpoint_backoff_ms: AtomicU64,
    /// The configured checkpoint interval (base of the retry backoff).
    checkpoint_interval: Duration,
    /// Bounded-retry gate: while armed, every flush caller (periodic loop,
    /// fsync, durable snapshot ops) receives the recorded failure without
    /// re-running an O(tree) capture. This bounds idle CPU no matter which
    /// transport retries a failing checkpoint.
    checkpoint_retry_gate: Mutex<Option<(Instant, Error)>>,
    /// Tree generation of the last *deterministic* checkpoint failure
    /// (`ENOMEM`/`EFBIG`: a segment cannot fit the logical metadata budget).
    /// Re-encoding an unchanged tree reproduces the same failure, so the gate
    /// only retries after the namespace changes; 0 means no memo.
    checkpoint_failed_generation: AtomicU64,
    /// Flush calls turned away by the retry gate/memo without running a
    /// capture+encode. One count per suppressed repeated walk.
    checkpoint_gated_total: AtomicU64,
    /// Longest span the publish gate was held (root/manifest PUT + pointer
    /// PUT + finish) since start; status evidence for the out-of-lock split.
    checkpoint_publish_window_ms_max: AtomicU64,
    /// Metadata checkpoint GC (CHK-GC lane) accounting.
    gc_runs: AtomicU64,
    gc_skipped_inflight: AtomicU64,
    gc_last_run_ns: AtomicU64,
    gc_candidates_last: AtomicU64,
    gc_live_last: AtomicU64,
    gc_deleted_total: AtomicU64,
    gc_dry_run: AtomicBool,
    gc_shadow_done: AtomicBool,
    metadata_objects_last: AtomicU64,
    metadata_bytes_last: AtomicU64,
    /// Bounded hot-file read counter (mount-time blob push). `None` when the
    /// `hot` config disables counting; installed into `Fs` at startup.
    hot: Option<Arc<dtfs_core::hot::HotCounts>>,
    /// Server-side FUSE metadata cache (List/Lookup/prefetch listings).
    meta_cache: Arc<meta_cache::MetaCache>,
    /// Effective mount-prefetch policy (hard budgets).
    prefetch: prefetch::PrefetchConfig,
    prefetch_requests: AtomicU64,
    prefetch_errors: AtomicU64,
    prefetch_dirs: AtomicU64,
    prefetch_entries: AtomicU64,
    prefetch_blob_files: AtomicU64,
    prefetch_blob_bytes: AtomicU64,
    prefetch_skipped_files: AtomicU64,
    prefetch_truncated: AtomicU64,
    /// DTF1 session-cursor prefetch requests (PF-4), distinct from the gRPC
    /// `MountPrefetch` stream counter.
    prefetch_native_requests: AtomicU64,
    /// Bounded registry of in-flight native prefetch walks (cap + idle TTL).
    prefetch_cursors: Mutex<prefetch::Cursors>,
    /// A3-27: concurrent MountPrefetch producers and the ledger-backed
    /// scratch they reserve (the same allowance the memory ledger counts).
    prefetch_permits: Arc<tokio::sync::Semaphore>,
    prefetch_budget: Arc<Budget>,
    /// A3-26: gRPC-plane open handles leased to their claim/coherence mount id;
    /// the claim and coherence sweepers close them when the mount's lease lapses
    /// (the native plane reclaims handles at mount-lease expiry).
    grpc_handles: Mutex<GrpcHandleTable>,
    /// DTF1 SNAPSHOT(45) volatile registry (kernel-snapshot parity,
    /// prd/kernel-snapshot.md): captured trees live only in server memory and
    /// vanish on restart; distinct from the durable `Fs::snapshots` table and
    /// from the local-first pending-capture registry.
    kernel_snaps: Mutex<native::KernelSnapshots>,
}
/// Indexed gRPC open-handle lease table: O(1) per-mount count and O(expired)
/// handle reaping on claim or coherence session expiry.
pub(crate) struct GrpcHandleTable {
    by_fh: BTreeMap<u64, (u64, Identity)>,
    by_mount: std::collections::HashMap<u64, std::collections::HashSet<u64>>,
}

impl GrpcHandleTable {
    pub(crate) fn new() -> Self {
        Self {
            by_fh: BTreeMap::new(),
            by_mount: std::collections::HashMap::new(),
        }
    }

    pub(crate) fn insert(&mut self, fh: u64, value: (u64, Identity)) -> Option<(u64, Identity)> {
        let mount = value.0;
        let prev = self.by_fh.insert(fh, value);
        if let Some((old_mount, _)) = &prev {
            if *old_mount != mount {
                if let Some(set) = self.by_mount.get_mut(old_mount) {
                    set.remove(&fh);
                    if set.is_empty() {
                        self.by_mount.remove(old_mount);
                    }
                }
            }
        }
        self.by_mount.entry(mount).or_default().insert(fh);
        prev
    }

    pub(crate) fn remove(&mut self, fh: &u64) -> Option<(u64, Identity)> {
        let prev = self.by_fh.remove(fh)?;
        if let Some(set) = self.by_mount.get_mut(&prev.0) {
            set.remove(fh);
            if set.is_empty() {
                self.by_mount.remove(&prev.0);
            }
        }
        Some(prev)
    }

    pub(crate) fn get(&self, fh: &u64) -> Option<&(u64, Identity)> {
        self.by_fh.get(fh)
    }

    #[cfg(test)]
    pub(crate) fn contains_key(&self, fh: &u64) -> bool {
        self.by_fh.contains_key(fh)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.by_fh.len()
    }

    pub(crate) fn mount_len(&self, mount: u64) -> usize {
        self.by_mount.get(&mount).map_or(0, |s| s.len())
    }

    pub(crate) fn reap_mounts(
        &mut self,
        mounts: &std::collections::BTreeSet<u64>,
    ) -> Vec<(u64, (u64, Identity))> {
        let mut stale = Vec::new();
        for mount in mounts {
            if let Some(fhs) = self.by_mount.remove(mount) {
                for fh in fhs {
                    if let Some(owner) = self.by_fh.remove(&fh) {
                        stale.push((fh, owner));
                    }
                }
            }
        }
        stale
    }
}
/// Facts only `State` knows, injected into the authenticated `status` op
/// (A01 S2/S3): the write policy that decides whether a durable client really
/// gets durability, and the supported-interface set advertised to mount
/// owners. Both are static for the life of the process.
fn status_extras(state: &State) -> rpc::StatusExtras {
    rpc::StatusExtras {
        fsync_policy: state.fsync_mode.as_str(),
        capabilities: &[
            "snapshot",         // volatile DTF1 SNAPSHOT(45) registry (kernel parity)
            "snapshot_durable", // control-plane checkpoint snapshots (HTTP/gRPC)
            "snapshot_local",   // local-first capture/clone (isolated-writeback)
            "claim",            // DTFS_CLAIM(33) exclusive roots
            "native_dtf1",      // native kernel transport
            "raw_http_io",      // raw HTTP data path
        ],
    }
}
#[derive(Serialize)]
struct RpcSuccess<T> {
    ok: bool,
    result: T,
}

#[derive(Serialize)]
struct RpcFailure {
    ok: bool,
    error: Error,
}

fn send_rpc_result<T: Serialize>(
    state: &State,
    stream: &mut TcpStream,
    result: Result<T>,
    keep_alive: bool,
) -> Result<()> {
    let payload = match result {
        Ok(result) => serde_json::to_vec(&RpcSuccess { ok: true, result }),
        Err(error) => {
            state.errors.fetch_add(1, Ordering::Relaxed);
            let error = client_pressure_error(state, "json_rpc", error);
            serde_json::to_vec(&RpcFailure { ok: false, error })
        }
    }?;
    send_response(stream, 200, "application/json", &payload, keep_alive)
        .map_err(|error| Error::new(libc::EPIPE, format!("HTTP response write failed: {error}")))
}

struct Request {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    raw_io: Option<raw_io::DataRequest>,
}
impl Request {
    fn is_write_batch(&self) -> bool {
        is_write_batch(&self.method, &self.path, &self.headers)
    }
}
fn is_write_batch(method: &str, path: &str, headers: &BTreeMap<String, String>) -> bool {
    method == "POST"
        && path == write_batch::PATH
        && !headers
            .get("authorization")
            .is_some_and(|value| value.starts_with("AWS4-HMAC-SHA256 "))
}
fn token() -> String {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}
pub(crate) fn lock<T>(m: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>> {
    m.lock()
        .map_err(|_| Error::new(libc::EIO, "component lock poisoned"))
}
fn parse(
    stream: &mut TcpStream,
    state: &State,
) -> Result<(Request, dtfs_core::budget::Reservation, bool)> {
    let _parse_timing = state.timings.http_parse.timer();
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    r.by_ref().take(8193).read_line(&mut line)?;
    if line.len() > 8192 {
        return Err(Error::new(libc::E2BIG, "request line"));
    }
    let parts: Vec<_> = line.split_whitespace().collect();
    if parts.len() != 3 || parts[2] != "HTTP/1.1" {
        return Err(Error::new(libc::EINVAL, "HTTP/1.1 required"));
    }
    let (method, path) = (parts[0].to_owned(), parts[1].to_owned());
    let peer_plan_batch = path == peer::PLAN_BATCH_PATH;
    let mut headers = BTreeMap::new();
    let mut used = line.len();
    loop {
        line.clear();
        r.by_ref().take(8193).read_line(&mut line)?;
        used += line.len();
        if used > 16384 {
            return Err(Error::new(libc::E2BIG, "headers too large"));
        }
        if line == "\r\n" {
            break;
        }
        if line.is_empty() {
            return Err(Error::new(libc::EINVAL, "truncated headers"));
        }
        if peer_plan_batch && headers.len() == peer::PLAN_BATCH_MAX_HEADERS {
            return Err(Error::new(libc::E2BIG, "too many peer plan batch headers"));
        }
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| Error::new(libc::EINVAL, "malformed header"))?;
        let k = k.trim().to_ascii_lowercase();
        if headers.insert(k, v.trim().to_owned()).is_some() {
            return Err(Error::new(libc::EINVAL, "duplicate header"));
        }
    }
    if headers.contains_key("transfer-encoding") {
        return Err(Error::new(libc::EOPNOTSUPP, "content-length required"));
    }
    let size = headers
        .get("content-length")
        .map(|v| v.parse::<usize>())
        .transpose()
        .map_err(|_| Error::new(libc::EINVAL, "content-length"))?
        .unwrap_or(0);
    let metadata_only_rejected =
        state.direct.metadata_only && is_metadata_only_rejected_http_route(&method, &path);
    let peer_stage = method == "POST" && path == peer_write::STAGE && state.peer_write.is_some();
    let page_stage = method == "POST" && path == peer_write::PAGE_STAGE;
    let page_commit = method == "POST" && path == peer_write::PAGE_COMMIT;
    if !metadata_only_rejected && (page_stage || page_commit) {
        let writes = state
            .peer_write
            .as_ref()
            .filter(|writes| writes.settings.page_bundles())
            .ok_or_else(|| Error::new(libc::EOPNOTSUPP, "peer page bundles disabled"))?;
        if writes.settings.authority() != page_commit {
            return Err(Error::new(libc::EROFS, "peer page route role mismatch"));
        }
        if account_headers(state, &headers)?.id.uid != 0 {
            return Err(Error::new(
                libc::EACCES,
                "peer page route requires root bearer",
            ));
        }
        let limit = if page_stage {
            peer_write::PAGE_STAGE_MAX
        } else {
            peer_write::PAGE_COMMIT_MAX
        };
        if size == 0 || size > limit || (page_stage && size % peer_write::PAGE_BYTES != 0) {
            return Err(Error::new(libc::EINVAL, "peer page body size"));
        }
    }
    let peer_batch = method == "POST" && path == peer::BATCH_PATH;
    let peer_control_limit = if metadata_only_rejected {
        None
    } else if peer_batch || peer_plan_batch {
        Some(peer::BATCH_CONTROL_BYTES)
    } else if (method == "POST" && path == peer::PATH)
        || (state.peer.roles.data_only && !peer_stage && !page_stage)
    {
        Some(peer::CONTROL_BYTES)
    } else {
        None
    };
    if peer_control_limit.is_some_and(|limit| size > limit) {
        return Err(Error::new(libc::EFBIG, "peer control body exceeds bound"));
    }
    if !metadata_only_rejected && peer_stage && size != dtfs_core::model::CHUNK {
        return Err(Error::new(libc::EINVAL, "peer-stage must be exactly 1MiB"));
    }
    let read_batch = !metadata_only_rejected && method == "POST" && path == read_batch::PATH;
    if read_batch && size > read_batch::MAX_BODY_BYTES {
        return Err(Error::new(libc::EFBIG, "read batch body exceeds bound"));
    }
    let write_batch = !metadata_only_rejected && is_write_batch(&method, &path, &headers);
    if write_batch {
        // Authenticate before a slow body can consume the dedicated write lane.
        state.peer.roles.route(&method, &path)?;
        account_headers(state, &headers)?;
        if !state.raw_write_batch_enabled {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "raw write batch budget unavailable",
            ));
        }
        if size > write_batch::MAX_BODY_BYTES {
            return Err(Error::new(libc::EFBIG, "write batch body exceeds bound"));
        }
    }
    let route_path = path.split('?').next().unwrap_or(path.as_str());
    let direct_large_body = method == "POST"
        && matches!(
            route_path,
            dtfs_core::direct::DIRECT_COMMIT_BATCH_PATH
                | dtfs_core::direct::DIRECT_S3_PUBLISH_OBJECT_PATH
                | dtfs_core::direct::DIRECT_S3_STAGE_APPEND_PATH
        );
    let direct_api_route = matches!(
        (method.as_str(), route_path),
        ("GET", dtfs_core::direct::DIRECT_LAYOUT_PATH)
            | (
                "POST",
                dtfs_core::direct::DIRECT_CHECK_DIGESTS_PATH
                    | dtfs_core::direct::DIRECT_UPLOAD_LEASE_PATH
                    | dtfs_core::direct::DIRECT_COMMIT_BATCH_PATH
                    | dtfs_core::direct::DIRECT_READ_PLAN_BATCH_PATH
            )
    ) || (method == "POST" && direct_s3_api::is_direct_s3_path(route_path));
    let coherence_route = matches!(
        (method.as_str(), route_path),
        (
            "POST",
            dtfs_core::direct::COHERENCE_LEASE_PATH
                | dtfs_core::direct::COHERENCE_HEARTBEAT_PATH
                | dtfs_core::direct::COHERENCE_ACK_PATH
        ) | (
            "GET",
            dtfs_core::direct::COHERENCE_EVENTS_PATH | dtfs_core::direct::COHERENCE_STATUS_PATH
        )
    );
    if metadata_only_rejected {
        if size > write_batch::MAX_BODY_BYTES.max(state.max_body) {
            return Err(Error::new(libc::EFBIG, "request body bound"));
        }
    } else if direct_large_body {
        if size > direct_api::DIRECT_COMMIT_MAX_BODY {
            return Err(Error::new(
                libc::EFBIG,
                "direct commit batch body exceeds 8MiB bound",
            ));
        }
    } else if direct_api_route {
        let limit = if method == "GET" {
            4096
        } else {
            direct_api::DIRECT_CONTROL_MAX_BODY
        };
        if size > limit {
            return Err(Error::new(
                libc::EFBIG,
                "direct API control body exceeds bound",
            ));
        }
    } else if coherence_route {
        let limit = if method == "GET" {
            4096
        } else {
            coherence::COHERENCE_CONTROL_MAX_BODY
        };
        if size > limit {
            return Err(Error::new(
                libc::EFBIG,
                "coherence control body exceeds bound",
            ));
        }
    } else if !write_batch && !page_stage && !page_commit && size > state.max_body {
        return Err(Error::new(libc::EFBIG, "request body bound"));
    }
    let raw_io = (!metadata_only_rejected
        && method == "POST"
        && path == raw_io::PATH
        && headers
            .get("authorization")
            .is_some_and(|v| v.starts_with("Bearer ")))
    .then(|| raw_io::DataRequest::parse(&headers, size, state.max_body).ok())
    .flatten();
    let raw_write =
        write_batch || raw_io.is_some_and(|io| io.operation == raw_io::Operation::Write);
    // Invalid raw framing takes the regular budget and is reported after auth.
    // A valid binary request has no JSON, base64 or simultaneous reply-body copy.
    let reserved = if metadata_only_rejected {
        (size as u64).saturating_add(65536)
    } else if peer_plan_batch {
        peer::PLAN_BATCH_RESERVATION_BYTES
    } else if peer_batch || (method == "POST" && path == peer::PATH) {
        peer::DATA_CONTROL_RESERVATION_BYTES
    } else if page_stage || page_commit {
        size as u64 * 4 + peer::DATA_CONTROL_RESERVATION_BYTES
    } else if method == "POST"
        && matches!(
            path.as_str(),
            peer_write::STAGE | peer_write::OBJECT | peer_write::FLUSH
        )
    {
        peer::RESERVATION_BYTES
    } else if state.peer.roles.data_only {
        (size as u64) * 4 + 65536
    } else if read_batch {
        // The aggregate output and data scratch are admitted after the frame
        // has been decoded. Reserve only bounded ingress and control here.
        size as u64 + 65536
    } else if write_batch || raw_io.is_some() {
        raw_io::reservation_bytes(raw_io.map_or(size, |request| request.size))?
    } else {
        json_rpc_reservation(size)?
    };
    let budget = if raw_write {
        state.raw_write_budget.as_ref().unwrap_or(&state.inflight)
    } else {
        &state.inflight
    };
    // Wait for capacity first; only a timeout becomes EBUSY (503 + Retry-After).
    let wait_started = Instant::now();
    let reservation = match budget.reserve_wait(reserved, state.pressure_wait) {
        Ok(reservation) => {
            let waited = wait_started.elapsed();
            if waited >= Duration::from_millis(1) {
                state.pressure.note(
                    "http_admission",
                    waited,
                    false,
                    budget.used(),
                    budget.limit(),
                    state.raw_write_queue_depth.load(Ordering::Relaxed),
                );
            }
            reservation
        }
        Err(error) => {
            state.pressure.note(
                "http_admission",
                wait_started.elapsed(),
                true,
                budget.used(),
                budget.limit(),
                state.raw_write_queue_depth.load(Ordering::Relaxed),
            );
            if (write_batch || raw_io.is_some()) && account_headers(state, &headers).is_ok() {
                state.raw_io_errors.fetch_add(1, Ordering::Relaxed);
                if state.raw_write_budget.is_some() && raw_write {
                    state
                        .raw_write_queue_rejections
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            if state.raw_write_budget.is_some() && raw_write {
                return Err(Error::new(
                    libc::EBUSY,
                    "raw write lane byte budget exhausted before execution",
                ));
            }
            return Err(error);
        }
    };
    if let Some(expect) = headers.get("expect") {
        if expect.eq_ignore_ascii_case("100-continue") {
            r.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        } else {
            return Err(Error::new(libc::EINVAL, "unsupported Expect header"));
        }
    }
    let mut body = Vec::new();
    body.try_reserve_exact(size).map_err(|_| {
        state.pressure.note(
            "http_body_alloc",
            Duration::ZERO,
            true,
            state.inflight.used(),
            state.inflight.limit(),
            0,
        );
        Error::new(libc::EBUSY, "request body allocation under memory pressure")
    })?;
    body.resize(size, 0);
    r.read_exact(&mut body)?;
    if size > 4096 && !dtfs_core::bw::HostBwLimiter::is_exempt_http_path(&path) {
        let is_lo = r
            .get_ref()
            .peer_addr()
            .map(|a| a.ip().is_loopback())
            .unwrap_or(true);
        dtfs_core::bw::HostBwLimiter::global().pace_rx(size, is_lo);
    }
    Ok((
        Request {
            method,
            path,
            headers,
            body,
            raw_io,
        },
        reservation,
        r.buffer().is_empty(),
    ))
}
fn response(stream: &mut TcpStream, status: u16, mime: &str, data: &[u8]) -> std::io::Result<()> {
    send_response(stream, status, mime, data, false)
}
/// 503 responses carry `Retry-After`: capacity backpressure is transient and
/// clients retry (UC-031 C11), unlike a data error.
fn response_unavailable(
    stream: &mut TcpStream,
    retry_after_secs: u64,
    data: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nRetry-After: {retry_after_secs}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        data.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(data)
}
fn send_response(
    stream: &mut TcpStream,
    status: u16,
    mime: &str,
    data: &[u8],
    keep_alive: bool,
) -> std::io::Result<()> {
    if data.len() > 4096 && mime == "application/octet-stream" {
        let is_lo = stream
            .peer_addr()
            .map(|a| a.ip().is_loopback())
            .unwrap_or(true);
        dtfs_core::bw::HostBwLimiter::global().pace_tx(data.len(), is_lo);
    }
    let reason = match status {
        200 => "OK",
        401 => "Unauthorized",
        404 => "Not Found",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: {connection}\r\n\r\n",
        data.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(data)
}
fn can_keep_alive(request: &Request, buffer_drained: bool) -> bool {
    if !buffer_drained
        || !request
            .headers
            .get("authorization")
            .is_some_and(|value| value.starts_with("Bearer "))
        || !request
            .headers
            .get("connection")
            .is_none_or(|value| value.eq_ignore_ascii_case("keep-alive"))
    {
        return false;
    }
    if request.method == "GET" {
        let route_base = request
            .path
            .split('?')
            .next()
            .unwrap_or(request.path.as_str());
        let no_body = request
            .headers
            .get("content-length")
            .is_none_or(|value| value.trim() == "0");
        return no_body
            && matches!(
                route_base,
                dtfs_core::direct::COHERENCE_EVENTS_PATH
                    | dtfs_core::direct::COHERENCE_STATUS_PATH
                    | dtfs_core::direct::DIRECT_LAYOUT_PATH
            );
    }
    request.method == "POST"
        && matches!(
            request.path.as_str(),
            "/api/v1/rpc"
                | raw_io::PATH
                | read_batch::PATH
                | write_batch::PATH
                | peer::PATH
                | peer::BATCH_PATH
                | peer::PLAN_BATCH_PATH
                | peer_write::STAGE
                | peer_write::OBJECT
                | peer_write::FLUSH
                | peer_write::PAGE_STAGE
                | peer_write::PAGE_COMMIT
                | dtfs_core::direct::DIRECT_CHECK_DIGESTS_PATH
                | dtfs_core::direct::DIRECT_UPLOAD_LEASE_PATH
                | dtfs_core::direct::DIRECT_COMMIT_BATCH_PATH
                | dtfs_core::direct::DIRECT_READ_PLAN_BATCH_PATH
                | dtfs_core::direct::COHERENCE_LEASE_PATH
                | dtfs_core::direct::COHERENCE_HEARTBEAT_PATH
                | dtfs_core::direct::COHERENCE_ACK_PATH
                | dtfs_core::direct::DIRECT_S3_LIST_BUCKETS_PATH
                | dtfs_core::direct::DIRECT_S3_CREATE_BUCKET_PATH
                | dtfs_core::direct::DIRECT_S3_DELETE_BUCKET_PATH
                | dtfs_core::direct::DIRECT_S3_STAT_PATH
                | dtfs_core::direct::DIRECT_S3_LIST_OBJECTS_PATH
                | dtfs_core::direct::DIRECT_S3_MAKE_DIR_PATH
                | dtfs_core::direct::DIRECT_S3_PUBLISH_OBJECT_PATH
                | dtfs_core::direct::DIRECT_S3_STAGE_BEGIN_PATH
                | dtfs_core::direct::DIRECT_S3_STAGE_APPEND_PATH
                | dtfs_core::direct::DIRECT_S3_STAGE_PUBLISH_PATH
                | dtfs_core::direct::DIRECT_S3_STAGE_ABORT_PATH
                | dtfs_core::direct::DIRECT_S3_COPY_OBJECT_PATH
                | dtfs_core::direct::DIRECT_S3_DELETE_OBJECT_PATH
                | dtfs_core::direct::DIRECT_S3_DELETE_OBJECTS_PATH
        )
        && request.headers.contains_key("content-length")
}

fn account(state: &State, request: &Request) -> Result<Account> {
    account_headers(state, &request.headers)
}
pub(crate) fn authenticate_bearer(state: &State, token: &str) -> Result<Account> {
    if let Some(a) = state
        .accounts
        .iter()
        .find(|a| a.token.as_deref() == Some(token))
    {
        return Ok(a.clone());
    }
    let mut sessions = lock(&state.sessions)?;
    sessions.retain(|_, s| s.expires > Instant::now());
    sessions
        .get(token)
        .map(|s| s.account.clone())
        .ok_or_else(|| Error::new(libc::EACCES, "session expired or invalid"))
}
/// Zero-allocation Bearer auth returning only the caller's `Identity` (avoids
/// cloning `username`/`password`/`token`/`s3_secret` on every gRPC RPC).
pub(crate) fn authenticate_bearer_id(state: &State, token: &str) -> Result<Identity> {
    if let Some(a) = state
        .accounts
        .iter()
        .find(|a| a.token.as_deref() == Some(token))
    {
        return Ok(a.id.clone());
    }
    let mut sessions = lock(&state.sessions)?;
    sessions.retain(|_, s| s.expires > Instant::now());
    sessions
        .get(token)
        .map(|s| s.account.id.clone())
        .ok_or_else(|| Error::new(libc::EACCES, "session expired or invalid"))
}
/// Zero-allocation Bearer auth verification for RPCs that do not use caller identity.
pub(crate) fn authenticate_bearer_check(state: &State, token: &str) -> Result<()> {
    if state
        .accounts
        .iter()
        .any(|a| a.token.as_deref() == Some(token))
    {
        return Ok(());
    }
    let mut sessions = lock(&state.sessions)?;
    sessions.retain(|_, s| s.expires > Instant::now());
    if sessions.contains_key(token) {
        Ok(())
    } else {
        Err(Error::new(libc::EACCES, "session expired or invalid"))
    }
}
fn account_headers(state: &State, headers: &BTreeMap<String, String>) -> Result<Account> {
    let token = headers
        .get("authorization")
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(|| Error::new(libc::EACCES, "authentication required"))?;
    authenticate_bearer(state, token)
}
fn user_json(a: &Account) -> Value {
    json!({"username":a.username,"uid":a.id.uid,"gid":a.id.gid})
}
fn upload(state: &State, op: &str, args: &Value, id: &Identity) -> Result<Value> {
    for _ in 0..page_store::MAX_PAGE_FAULT_RETRIES {
        match upload_once(state, op, args, id) {
            Err(err) if err.is_page_fault() => {
                state.resolve_cold_page_faults(err.fault_pages())?;
            }
            other => return other,
        }
    }
    upload_once(state, op, args, id)
}

fn upload_once(state: &State, op: &str, args: &Value, id: &Identity) -> Result<Value> {
    let mut uploads = lock(&state.uploads)?;
    let mut fs = state.fs.lock()?;
    let expired: Vec<_> = uploads
        .iter()
        .filter(|(_, u)| u.expires <= Instant::now())
        .map(|(k, u)| (k.clone(), u.fh, u.completed.is_none()))
        .collect();
    for (k, fh, pending) in expired {
        if pending {
            let _ = fs.close(fh, &Identity::root());
        }
        uploads.remove(&k);
    }
    if op == "upload_begin" {
        if uploads.len() >= 128 {
            return Err(Error::new(libc::ENOSPC, "upload slots full"));
        }
        let path = rpc::string(args, "path")?.to_owned();
        let size = rpc::number(args, "size")?;
        if size > fs.limits.logical_bytes {
            return Err(Error::new(libc::EDQUOT, "upload exceeds quota"));
        }
        let generation = match fs.resolve(&path, id) {
            Ok(i) => {
                fs.inode(i)?.acl.check(id, 2)?;
                Some(fs.inode(i)?.generation)
            }
            Err(e) if e.code == libc::ENOENT => None,
            Err(e) => return Err(e),
        };
        let key = token();
        let (ino, fh) = fs.create_stage(&path, id)?;
        uploads.insert(
            key.clone(),
            Upload {
                owner: id.uid,
                path,
                ino,
                fh,
                size,
                received: 0,
                target_generation: generation,
                expires: Instant::now() + Duration::from_secs(3600),
                completed: None,
            },
        );
        return Ok(json!({"id":key}));
    }
    let key = rpc::string(args, "id")?;
    let u = uploads
        .get_mut(key)
        .ok_or_else(|| Error::new(libc::ENOENT, "upload expired or missing"))?;
    if u.owner != id.uid {
        return Err(Error::new(libc::EACCES, "upload owner"));
    }
    u.expires = Instant::now() + Duration::from_secs(3600);
    match op {
        "upload_query" => Ok(
            json!({"path":u.path,"size":u.size,"received":u.received,"completed":u.completed.is_some()}),
        ),
        "upload_part" => {
            if u.completed.is_some() {
                return Err(Error::new(libc::ESTALE, "upload already committed"));
            }
            let offset = rpc::number(args, "offset")?;
            let data = STANDARD
                .decode(rpc::string(args, "data")?)
                .map_err(|_| Error::new(libc::EINVAL, "base64"))?;
            let end = offset
                .checked_add(data.len() as u64)
                .ok_or_else(|| Error::new(libc::EFBIG, "offset overflow"))?;
            if end > u.size || offset > u.received {
                return Err(Error::new(libc::EINVAL, "noncontiguous upload part"));
            }
            let ino = u.ino;
            if offset < u.received {
                if end > u.received || fs.read(ino, offset, data.len(), id, false)? != data {
                    return Err(Error::new(libc::ESTALE, "replayed part differs"));
                }
            } else {
                fs.write(ino, offset, &data, id, None)?;
                u.received = end;
            }
            Ok(json!({"offset":u.received,"written":data.len()}))
        }
        "upload_commit" => {
            if let Some(v) = &u.completed {
                return Ok(v.clone());
            }
            if u.received != u.size {
                return Err(Error::new(libc::EINVAL, "upload incomplete"));
            }
            let ino = u.ino;
            if let Some(expected) = args.get("expected_digest").and_then(Value::as_str) {
                let mut h = Sha256::new();
                let mut offset = 0;
                while offset < u.size {
                    let data = fs.read(
                        ino,
                        offset,
                        (u.size - offset).min(1 << 20) as usize,
                        id,
                        false,
                    )?;
                    h.update(&data);
                    offset += data.len() as u64;
                }
                if hex::encode(h.finalize()) != expected {
                    return Err(Error::new(libc::EIO, "uploaded content digest differs"));
                }
            }
            let current = match fs.resolve(&u.path, id) {
                Ok(i) => Some(fs.inode(i)?.generation),
                Err(e) if e.code == libc::ENOENT => None,
                Err(e) => return Err(e),
            };
            if current != u.target_generation {
                return Err(Error::new(libc::ESTALE, "target changed during upload"));
            }
            let result = json!(fs.publish_stage(ino, &u.path, id)?);
            fs.close(u.fh, id)?;
            u.completed = Some(result.clone());
            Ok(result)
        }
        "upload_abort" => {
            if u.completed.is_some() {
                return Err(Error::new(libc::ESTALE, "cannot abort committed upload"));
            }
            fs.close(u.fh, id)?;
            uploads.remove(key);
            Ok(json!({}))
        }
        _ => Err(Error::new(libc::ENOSYS, "unknown upload operation")),
    }
}
fn percent_decode(s: &str) -> Result<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return Err(Error::new(libc::EINVAL, "percent encoding"));
            }
            let hex = std::str::from_utf8(&b[i + 1..i + 3])
                .map_err(|_| Error::new(libc::EINVAL, "percent encoding"))?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| Error::new(libc::EINVAL, "percent encoding"))?,
            );
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| Error::new(libc::EINVAL, "non UTF-8 URI"))
}
fn download(state: &State, r: &Request, stream: &mut TcpStream) -> Result<()> {
    let query = r.path.split_once('?').map(|(_, q)| q).unwrap_or("");
    let params: BTreeMap<_, _> = query.split('&').filter_map(|v| v.split_once('=')).collect();
    let (id, fh, view) = if let Some(t) = params.get("ticket") {
        let mut tickets = lock(&state.downloads)?;
        let d = tickets
            .remove(*t)
            .ok_or_else(|| Error::new(libc::EACCES, "download ticket expired"))?;
        if d.expires <= Instant::now() {
            let _ = state.fs.lock()?.close(d.fh, &d.owner);
            return Err(Error::new(libc::EACCES, "download ticket expired"));
        }
        (d.owner, d.fh, d.view)
    } else {
        let id = account(state, r)?.id;
        let path = percent_decode(params.get("path").copied().unwrap_or("/"))?;
        let (fh, view) = state.fs_write_faultable(|fs| {
            let ino = fs.resolve(&path, &id)?;
            fs.pin_read(ino, &id)
        })?;
        (id, fh, view)
    };
    let size = view.stat.size;
    let etag = format!("\"{}-{}-{}\"", view.stat.ino, view.generation, size);
    let operation = (|| {
        let (mut start, mut end) = (0, size);
        let mut status = 200;
        if let Some(range) = r
            .headers
            .get("range")
            .filter(|_| r.headers.get("if-range").is_none_or(|v| v == &etag))
        {
            let raw = range
                .strip_prefix("bytes=")
                .ok_or_else(|| Error::new(libc::EINVAL, "range"))?;
            let (a, b) = raw
                .split_once('-')
                .ok_or_else(|| Error::new(libc::EINVAL, "range"))?;
            if a.is_empty() {
                let suffix = b
                    .parse::<u64>()
                    .map_err(|_| Error::new(libc::EINVAL, "range"))?;
                start = size.saturating_sub(suffix);
            } else {
                start = a.parse().map_err(|_| Error::new(libc::EINVAL, "range"))?;
                if !b.is_empty() {
                    end = b
                        .parse::<u64>()
                        .map_err(|_| Error::new(libc::EINVAL, "range"))?
                        .saturating_add(1)
                        .min(size);
                }
            }
            if start >= end {
                return Err(Error::new(libc::EINVAL, "unsatisfiable range"));
            }
            status = 206;
        }
        write!(stream,"HTTP/1.1 {status} OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nCache-Control: no-store\r\nConnection: close\r\n",end-start)?;
        if status == 206 {
            write!(
                stream,
                "Content-Range: bytes {}-{}/{}\r\n",
                start,
                end - 1,
                size
            )?;
        }
        write!(stream, "ETag: {etag}\r\n\r\n")?;
        let mut pos = start;
        while pos < end {
            let len = (end - pos).min(1 << 20) as usize;
            let lease = state.fs_write_faultable(|fs| {
                fs.prepare_read(view.stat.ino, pos, len, &id, Some(fh))
            })?;
            let data = lease.read()?;
            if data.is_empty() {
                return Err(Error::new(libc::EIO, "file changed during download"));
            }
            stream.write_all(&data)?;
            pos += data.len() as u64;
        }
        Ok(())
    })();
    let _ = state.fs_write_faultable(|fs| fs.close(fh, &id));
    operation
}
pub(crate) fn flush_state(state: &State) -> Result<()> {
    flush_through(state, None)
}

/// Keep the GC log quiet while there is nothing to report (every tick would
/// otherwise spam an idle server).
fn dry_run_quiet(planned: usize, deleted: usize) -> bool {
    planned == 0 && deleted == 0
}

/// RAII guard for the single-flight `state.publish` gate so early `?` returns
/// or panics never strand checkpoint publication.
struct PublishGateGuard<'a> {
    state: &'a State,
}

impl<'a> PublishGateGuard<'a> {
    fn acquire(state: &'a State, count_gc_skip: bool) -> Result<Self> {
        let mut inflight = lock(&state.publish)?;
        while *inflight {
            if count_gc_skip {
                state.gc_skipped_inflight.fetch_add(1, Ordering::Relaxed);
            }
            inflight = state
                .publish_done
                .wait(inflight)
                .map_err(|_| Error::new(libc::EIO, "publish gate poisoned"))?;
        }
        *inflight = true;
        Ok(Self { state })
    }
}

impl Drop for PublishGateGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut inflight) = self.state.publish.lock() {
            *inflight = false;
            self.state.publish_done.notify_all();
        }
    }
}

/// Single-flight checkpoint publication. A caller either publishes (advertised
/// through `state.publish` before the first metadata object is written) or
/// coalesces on the publish Condvar and re-checks its target; the mutex is
/// never held across capture or persist, so legacy durable snapshot ops and
/// the metadata GC no longer queue behind a multi-second checkpoint pass.
///
/// One GC cycle:
/// 1. Metadata GC (H9): holds `state.publish` across `metadata/` list -> live
///    -> sweep so no publication can move `metadata/current` between listing
///    and deletion; in-flight segment uploads outside the gate are protected
///    by `state.gc_inflight`.
/// 2. Data GC (`chunks/` + `group-packs/`): runs completely OUTSIDE
///    `state.publish` in two phases — lock-free listing + pre-filter, followed
///    by a brief `state.fs.read()` live-set re-check + per-key
///    `Chunks::reserve_data_gc_deletes` reservation + lock-free batch delete —
///    so multi-million-object BOS scans never stall checkpoint publication.
pub(crate) fn metadata_gc_once(
    state: &State,
    backend: &dyn Backend,
    gc: &GcConfig,
) -> Result<()> {
    let (effective_dry_run, live_for_local_prune, chunks_for_local_prune) = {
        let _publish_gate = PublishGateGuard::acquire(state, true)?;
        let listed = dtfs_core::gc::list_metadata_meta(backend)?;
        // Snapshot AFTER the listing: a segment that appears in the listing
        // was registered by its publisher before the PUT.
        let protected: std::collections::BTreeSet<String> = state
            .gc_inflight
            .lock()
            .map_err(|_| Error::new(libc::EIO, "inflight set poisoned"))?
            .clone();
        let (retained_roots, in_mem_keys, chunks) = {
            let fs = state.fs.read()?;
            (
                fs.retained_roots(),
                fs.in_memory_metadata_keys(),
                fs.chunks.clone(),
            )
        };
        let keep_n = retained_roots.len().min(gc.retain_roots.max(1));
        let keep_slice = &retained_roots[retained_roots.len() - keep_n..];
        let mut live = dtfs_core::gc::metadata_live_keys_with_roots(
            backend,
            keep_slice,
            1 << 30,
        )?;
        live.extend(protected);
        live.extend(in_mem_keys);
        let shadow_now =
            gc.shadow_first_cycle && !state.gc_shadow_done.swap(true, Ordering::Relaxed);
        let effective_dry_run = gc.dry_run || shadow_now;
        let grace_ns = gc.grace_seconds.saturating_mul(1_000_000_000);
        let now_ns = dtfs_core::now_ns();
        let report = dtfs_core::gc::sweep_metadata_meta_listing(
            backend,
            listed,
            &live,
            now_ns,
            grace_ns,
            gc.batch.max(1),
            effective_dry_run,
        )?;
        state.gc_runs.fetch_add(1, Ordering::Relaxed);
        state.gc_last_run_ns.store(now_ns, Ordering::Relaxed);
        state
            .gc_candidates_last
            .store(report.planned as u64, Ordering::Relaxed);
        state
            .gc_live_last
            .store(report.live as u64, Ordering::Relaxed);
        state
            .gc_deleted_total
            .fetch_add(report.deleted as u64, Ordering::Relaxed);
        let remaining_objects = report.listed.saturating_sub(report.deleted) as u64;
        state
            .metadata_objects_last
            .store(remaining_objects, Ordering::Relaxed);
        state
            .metadata_bytes_last
            .store(report.listed_bytes, Ordering::Relaxed);
        if !dry_run_quiet(report.planned, report.deleted) {
            eprintln!(
                "dtfs metadata-gc dry_run={} live={} listed={} listed_bytes={} planned={} deleted={} deferred={}",
                report.dry_run,
                report.live,
                report.listed,
                report.listed_bytes,
                report.planned,
                report.deleted,
                report.deferred
            );
        }
        (effective_dry_run, live, chunks)
    };
    if !effective_dry_run {
        let meta_cache_reclaimed =
            chunks_for_local_prune.prune_staged_metadata(&live_for_local_prune, gc.grace_seconds);
        if meta_cache_reclaimed > 0 {
            eprintln!("dtfs metadata-cache-gc reclaimed_bytes={meta_cache_reclaimed}");
        }
    }
    if gc.sweep_data {
        data_gc_once(state, backend, gc, effective_dry_run)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) static DATA_GC_OFF_LOCK_DERIVES: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
static DATA_GC_RECHECK_HOOK: Mutex<Option<Box<dyn FnOnce() + Send>>> = Mutex::new(None);

/// Two-phase off-lock data-object GC (`chunks/` and `group-packs/`).
///
/// Never acquires `state.publish`, and holds `state.fs.read()` ONLY for O(pages)
/// COW liveness snapshots (~50–100 µs at 17M inodes) so scanning millions of
/// inodes and BOS objects never blocks metadata writers or checkpoint
/// publication. Safety against concurrent writes, dedup skips, and in-flight
/// uploads is enforced by:
/// 1. Capturing `sweep_now_ns` BEFORE listing (objects created during the scan
///    fall inside `grace_seconds`).
/// 2. Registering candidate delete keys via `Chunks::begin_data_gc_deletes`
///    BEFORE the brief `state.fs.read()` generation/lease recheck (which skips
///    a 2nd tree walk completely when `tree_generation` is unchanged, or runs a
///    2nd off-lock walk from a fresh COW snapshot when mutated).
/// 3. Executing `backend.delete_batch` and `Fs::gc_local_from_snapshot`
///    completely outside all `state.fs` locks.
pub(crate) fn data_gc_once(
    state: &State,
    backend: &dyn Backend,
    gc: &GcConfig,
    effective_dry_run: bool,
) -> Result<()> {
    let grace_ns = gc.grace_seconds.saturating_mul(1_000_000_000);
    let batch = gc.data_batch.max(1);
    let list_started = Instant::now();
    let sweep_now_ns = dtfs_core::now_ns();
    let mut data_listed = Vec::new();
    for prefix in ["chunks/", "group-packs/"] {
        let mut items = backend.list_prefix_meta(prefix)?;
        items.retain(|item| item.key.starts_with(prefix));
        data_listed.extend(items);
    }
    data_listed.sort_by(|a, b| a.key.cmp(&b.key));
    data_listed.dedup_by(|a, b| a.key == b.key);
    let list_ms = list_started.elapsed().as_millis();

    // Phase 1: hold `state.fs.read()` only long enough (~50-100 us) to capture
    // the COW `LiveDataSnapshot` + volatile kernel snapshot digests/shards, then drop
    // the read guard and derive live backend keys completely off-lock.
    let (snap, snap_digests, snap_pack_keys, snap_pack_shards, mut has_stages) = {
        let fs = state.fs.read()?;
        let snap = fs.snapshot_live_data_inputs();
        // S-P0-4: Also protect chunks & inline/cold packs referenced by volatile
        // kernel snapshots (lock order `fs -> kernel_snaps` matches `native::snap_clone`).
        let mut snap_digests = std::collections::BTreeSet::new();
        let mut snap_pack_keys = std::collections::BTreeSet::new();
        let mut snap_pack_shards = std::collections::BTreeSet::new();
        lock(&state.kernel_snaps)?.extend_live_digests_and_packs(
            &mut snap_digests,
            &mut snap_pack_keys,
            &mut snap_pack_shards,
        );
        let has_stages = fs.has_staging_handles();
        (
            snap,
            snap_digests,
            snap_pack_keys,
            snap_pack_shards,
            has_stages,
        )
    };
    let chunks = Arc::clone(snap.chunks());
    #[cfg(test)]
    DATA_GC_OFF_LOCK_DERIVES.fetch_add(1, Ordering::Relaxed);
    let mut live_data = Fs::derive_live_backend_data_keys_off_lock(&snap)?;
    if !snap_digests.is_empty() {
        live_data.extend(dtfs_core::fs::backend_data_keys_for_digests_off_lock(
            &chunks,
            &snap_digests,
        ));
    }
    if !snap_pack_shards.is_empty() {
        let mut shard_digests = std::collections::HashSet::new();
        dtfs_core::fs::collect_pack_shard_digests_off_lock(
            &chunks,
            &snap_pack_shards,
            8,
            &mut shard_digests,
        )?;
        for d in shard_digests {
            if d.starts_with("group-packs/") || d.starts_with("chunks/") {
                live_data.insert(d);
            } else {
                live_data.insert(format!("group-packs/{d}"));
                live_data.insert(format!("chunks/{d}"));
            }
        }
    }
    live_data.extend(snap_pack_keys);
    live_data.extend(state.direct.leases.active_keys());
    let plan =
        dtfs_core::gc::plan_meta_sweep(&data_listed, &live_data, sweep_now_ns, grace_ns, batch)?;

    let mut latest_snap = snap;
    let (deleted, deferred) = if effective_dry_run || plan.to_delete.is_empty() {
        (0usize, plan.planned + plan.grace_deferred)
    } else {
        let candidate_count = plan.to_delete.len();
        // S-P0-1: Register ALL candidate delete keys in `inflight_deletes`
        // BEFORE the final live-set + lease recheck. Concurrent `upload_lease`
        // inserts keys into `leases` FIRST and then blocks on `inflight_deletes`,
        // eliminating the GC-vs-Direct-BOS PUT data-loss race.
        let mut delete_guard = chunks.begin_data_gc_deletes(plan.to_delete)?;
        #[cfg(test)]
        if let Ok(mut slot) = DATA_GC_RECHECK_HOOK.lock() {
            if let Some(hook) = slot.take() {
                drop(slot);
                hook();
            }
        }
        let (
            recheck_snap,
            recheck_snap_digests,
            recheck_snap_pack_keys,
            recheck_snap_pack_shards,
            active_leases,
        ) = {
            let fs = state.fs.read()?;
            let mutated = fs.tree_generation() != latest_snap.tree_generation();
            let snap2 = mutated.then(|| fs.snapshot_live_data_inputs());
            let mut snap_digests2 = std::collections::BTreeSet::new();
            let mut snap_pack_keys2 = std::collections::BTreeSet::new();
            let mut snap_pack_shards2 = std::collections::BTreeSet::new();
            if mutated {
                lock(&state.kernel_snaps)?.extend_live_digests_and_packs(
                    &mut snap_digests2,
                    &mut snap_pack_keys2,
                    &mut snap_pack_shards2,
                );
                has_stages = fs.has_staging_handles();
            }
            // Lock order `fs -> direct.leases`: guarantees a concurrent
            // `commit_batch` (which updates `fs` under `fs.lock()` and releases
            // its upload lease afterward) is always observed in at least one set.
            let active_leases = state.direct.leases.active_keys();
            (
                snap2,
                snap_digests2,
                snap_pack_keys2,
                snap_pack_shards2,
                active_leases,
            )
        };
        if let Some(snap2) = recheck_snap {
            #[cfg(test)]
            DATA_GC_OFF_LOCK_DERIVES.fetch_add(1, Ordering::Relaxed);
            let mut live_recheck = Fs::derive_live_backend_data_keys_off_lock(&snap2)?;
            if !recheck_snap_digests.is_empty() {
                live_recheck.extend(dtfs_core::fs::backend_data_keys_for_digests_off_lock(
                    &chunks,
                    &recheck_snap_digests,
                ));
            }
            if !recheck_snap_pack_shards.is_empty() {
                let mut shard_digests = std::collections::HashSet::new();
                dtfs_core::fs::collect_pack_shard_digests_off_lock(
                    &chunks,
                    &recheck_snap_pack_shards,
                    8,
                    &mut shard_digests,
                )?;
                for d in shard_digests {
                    if d.starts_with("group-packs/") || d.starts_with("chunks/") {
                        live_recheck.insert(d);
                    } else {
                        live_recheck.insert(format!("group-packs/{d}"));
                        live_recheck.insert(format!("chunks/{d}"));
                    }
                }
            }
            live_recheck.extend(recheck_snap_pack_keys);
            live_recheck.extend(active_leases);
            delete_guard.retain_and_invalidate(|key| !live_recheck.contains(key))?;
            latest_snap = snap2;
        } else {
            // `tree_generation` did not advance since Phase 1 -> skip the 2nd
            // full tree walk while still honoring newly acquired upload leases.
            delete_guard.retain_and_invalidate(|key| {
                !live_data.contains(key) && !active_leases.contains(key)
            })?;
        }
        let revived_deferred = candidate_count.saturating_sub(delete_guard.keys().len());
        let mut deleted = 0usize;
        let mut err_deferred = 0usize;
        const DELETE_SUB_BATCH: usize = 1024;
        for chunk in delete_guard.keys().chunks(DELETE_SUB_BATCH.min(batch)) {
            match backend.delete_batch(chunk) {
                Ok(()) => deleted += chunk.len(),
                Err(_) => err_deferred += chunk.len(),
            }
        }
        drop(delete_guard);
        (
            deleted,
            plan.grace_deferred + plan.batch_deferred + revived_deferred + err_deferred,
        )
    };

    // Local disk/volatile cache GC runs 100% off-lock from a COW snapshot.
    // On `metadata_only` servers `has_local_or_volatile_data()` is `false`,
    // making this a zero-lock, zero-syscall O(1) no-op.
    let local_reclaimed = if !effective_dry_run && chunks.has_local_or_volatile_data() {
        let fresh_snap = {
            let fs = state.fs.read()?;
            has_stages = fs.has_staging_handles();
            if fs.tree_generation() != latest_snap.tree_generation() {
                Some(fs.snapshot_live_data_inputs())
            } else {
                None
            }
        };
        let local_snap = fresh_snap.as_ref().unwrap_or(&latest_snap);
        Fs::gc_local_from_snapshot(&chunks, local_snap).unwrap_or(0)
    } else {
        0
    };
    if !effective_dry_run && has_stages {
        if let Ok(mut fs) = state.fs.lock() {
            fs.reap_expired_stages(Duration::from_secs(24 * 3600));
        }
    }
    if !dry_run_quiet(plan.planned, deleted) || local_reclaimed > 0 {
        eprintln!(
            "dtfs data-gc dry_run={} live={} listed={} listed_bytes={} planned={} deleted={} deferred={} cache_reclaimed={} list_ms={}",
            effective_dry_run,
            plan.live,
            plan.listed,
            plan.listed_bytes,
            plan.planned,
            deleted,
            deferred,
            local_reclaimed,
            list_ms
        );
    }
    Ok(())
}

/// A failed checkpoint publication has already paid an O(tree) capture plus a
/// partial encode/upload; re-running it at caller cadence (the 1 s periodic
/// loop, or an fsync storm from a wedged client) must not burn a core while no
/// useful work can land (B10 window 8: two runtime threads spun 20+ CPU-min
/// with the client stopped). While the gate is armed, every flush caller gets
/// the recorded failure unchanged — so the bound holds no matter which
/// transport retries.
fn checkpoint_retry_gate_error(state: &State) -> Option<Error> {
    let (until, error) = {
        let gate = lock(&state.checkpoint_retry_gate).ok()?;
        let (until, error) = gate.as_ref()?;
        (*until, error.clone())
    };
    // S-P0-7: If a deterministic budget failure (ENOMEM/EFBIG) armed the gate
    // and the tree has since changed (e.g. a space-freeing delete or shrink),
    // clear the gate immediately instead of keeping checkpoints wedged until
    // the backoff timer expires.
    if matches!(error.code, libc::ENOMEM | libc::EFBIG) {
        let generation = state.fs.read().ok()?.tree().generation;
        if state.checkpoint_failed_generation.load(Ordering::Relaxed) != generation {
            *lock(&state.checkpoint_retry_gate).ok()? = None;
            return None;
        }
    }
    if Instant::now() < until {
        state
            .checkpoint_gated_total
            .fetch_add(1, Ordering::Relaxed);
        return Some(error);
    }
    // The backoff elapsed. A deterministic budget failure (the segment cannot
    // fit `metadata_bytes`) is reproduced by re-encoding the same frozen
    // tree, so an unchanged tree must not pay another full encode; a tree
    // change cleared the memo above.
    if !matches!(error.code, libc::ENOMEM | libc::EFBIG) {
        *lock(&state.checkpoint_retry_gate).ok()? = None;
        return None;
    }
    let delay_ms = state
        .checkpoint_backoff_ms
        .load(Ordering::Relaxed)
        .max(state.checkpoint_interval.as_millis().min(u64::MAX as u128) as u64);
    let mut gate = lock(&state.checkpoint_retry_gate).ok()?;
    *gate = Some((Instant::now() + Duration::from_millis(delay_ms), error.clone()));
    state
        .checkpoint_gated_total
        .fetch_add(1, Ordering::Relaxed);
    Some(error)
}

/// Longest a durable barrier (fsync) may wait out a transport-class retry
/// gate before surfacing the recorded typed error. Must exceed the maximum
/// checkpoint backoff (60 s) by at least one S3 attempt budget (30 s) so a
/// recovered backend can publish on the caller's own barrier.
const BARRIER_TRANSPORT_GATE_BUDGET: Duration = Duration::from_secs(120);

fn is_transient_checkpoint_error(error: &Error) -> bool {
    error.is_transport()
        || (error.code == libc::EIO
            && (error.message.starts_with("S3 returned 5")
                || error.message == "S3 returned 429"))
}

/// Apply the checkpoint retry gate, optionally waiting out a transport-class
/// or transient S3 HTTP 5xx/429 gate first (`wait_transport` barriers). The
/// gate stops repeated O(tree) captures while nothing can land; it is not
/// evidence that a transient backend failure predates this caller, and a BOS
/// thaw or cleared 503 fault must let an fsync converge instead of failing on
/// the last failed round's cached error. Deterministic errors (ENOMEM/EFBIG)
/// keep the fast-fail + memo semantics; the wait is bounded by `deadline`.
fn checkpoint_gate(state: &State, wait_transport: bool, deadline: Instant) -> Option<Error> {
    let mut waited = false;
    loop {
        let armed = match lock(&state.checkpoint_retry_gate) {
            Ok(gate) => gate.as_ref().map(|(until, error)| (*until, error.clone())),
            Err(error) => return Some(error),
        };
        let Some((until, error)) = armed else {
            return None;
        };
        if !(wait_transport && is_transient_checkpoint_error(&error)) {
            return checkpoint_retry_gate_error(state);
        }
        let now = Instant::now();
        if now >= until {
            // Expired transport gate: clear it if it is still the entry we
            // peeked (a concurrent failure may have re-armed a fresh one, in
            // which case the loop waits for that one too).
            let mut gate = match lock(&state.checkpoint_retry_gate) {
                Ok(gate) => gate,
                Err(error) => return Some(error),
            };
            match gate.as_ref() {
                Some((current_until, current))
                    if *current_until == until && current.code == error.code =>
                {
                    *gate = None;
                    return None;
                }
                _ => continue,
            }
        }
        if now >= deadline {
            // Bound the barrier: report the recorded typed error rather than
            // waiting through an outage forever.
            return checkpoint_retry_gate_error(state);
        }
        if !waited {
            state.checkpoint_gated_total.fetch_add(1, Ordering::Relaxed);
            waited = true;
        }
        std::thread::sleep((until - now).min(deadline - now));
    }
}

/// Finish a legacy durable snapshot op (A3-25): dispatch already mutated
/// memory, so the coalescing flush makes the change durable before the reply
/// and a failed flush rolls the mutation back. A05 P1 exception: a
/// transport-class flush failure (BOS/network freeze) keeps a **created**
/// snapshot visible as LOCAL_ONLY instead of rolling it back. The snapshot
/// stays in the live table, the periodic checkpoint retries, and the first
/// successful publish makes it durable. The reply reports
/// `state=LOCAL_ONLY, durable=false, upload_pending=true` plus the degraded
/// reason. Deletes keep the strict rollback: acknowledging a delete that a
/// restart could resurrect would be worse than a bounded typed error.
fn finish_legacy_snapshot_op(state: &State, op: &str, result: Result<Value>) -> Result<Value> {
    let result = match result {
        Ok(value) => value,
        Err(error) => {
            // A failed dispatch never reached the flush; drop any
            // pre-recorded rollback context so it cannot leak into the next
            // legacy op.
            lock(&state.snapshot_op_rollback)?.take();
            return Err(error);
        }
    };
    match flush_through(state, None) {
        Ok(()) => {
            lock(&state.snapshot_op_rollback)?.take();
            Ok(result)
        }
        Err(error) if op == "snapshot" && is_transient_checkpoint_error(&error) => {
            // Keep the captured snapshot: it is valid local state and the
            // transport failure says nothing about it. Clearing the rollback
            // slot guarantees no later op can undo it.
            lock(&state.snapshot_op_rollback)?.take();
            let name = result
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let reason = format!(
                "object-store transport failure ({error}); snapshot kept LOCAL_ONLY until the next successful checkpoint"
            );
            let marked = {
                let mut fs = state.fs.lock()?;
                fs.mark_snapshot_local_only(&name, reason.clone())
            };
            if !marked {
                // The snapshot vanished between dispatch and the failed
                // flush (concurrent delete); surface the transport failure.
                return Err(error);
            }
            state
                .snapshot_local_only_total
                .fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "dtfs snapshot {name} LOCAL_ONLY errno={} (transport failure; kept until the next successful checkpoint)",
                error.code
            );
            let mut value = result;
            value["durable"] = json!(false);
            value["state"] = json!("LOCAL_ONLY");
            value["upload_pending"] = json!(true);
            value["degraded"] = json!(true);
            value["reason"] = json!(reason);
            Ok(value)
        }
        Err(error) => {
            let rollback = lock(&state.snapshot_op_rollback)?.take();
            if let Some(rollback) = rollback {
                let mut fs = state.fs.lock()?;
                match rollback {
                    snap_registry::SnapshotRollback::Created(name) => {
                        fs.remove_snapshot_rollback(&name)
                    }
                    snap_registry::SnapshotRollback::Deleted(snapshot) => {
                        fs.restore_snapshot(snapshot)
                    }
                }
            }
            Err(error)
        }
    }
}

fn flush_through(state: &State, target: Option<u64>) -> Result<()> {
    flush_through_bounded(state, target, false)
}

/// Durable barrier variant (fsync): waits out a transport-class retry gate
/// (bounded by `BARRIER_TRANSPORT_GATE_BUDGET`) so a backend that recovered
/// after the failed attempt still publishes on the caller's barrier.
pub(crate) fn flush_barrier(state: &State, target: Option<u64>) -> Result<()> {
    flush_through_bounded(state, target, true)
}

fn flush_through_bounded(state: &State, target: Option<u64>, wait_transport: bool) -> Result<()> {
    let deadline = Instant::now() + BARRIER_TRANSPORT_GATE_BUDGET;
    if let Some(generation) = target {
        if state.fs.read()?.durable_generation() >= generation {
            return Ok(());
        }
    }
    if let Some(error) = checkpoint_gate(state, wait_transport, deadline) {
        return Err(error);
    }
    {
        let mut inflight = lock(&state.cycle)?;
        while *inflight {
            inflight = state
                .cycle_done
                .wait(inflight)
                .map_err(|_| Error::new(libc::EIO, "cycle gate poisoned"))?;
        }
        *inflight = true;
    }
    // Another caller may have recorded a failure while this one waited for
    // the single-flight slot; honour the gate instead of re-running capture.
    if let Some(error) = checkpoint_gate(state, wait_transport, deadline) {
        *lock(&state.cycle)? = false;
        state.cycle_done.notify_all();
        return Err(error);
    }
    state.checkpoint_attempts.fetch_add(1, Ordering::Relaxed);
    let result = publish_cycle(state, target);
    *lock(&state.cycle)? = false;
    state.cycle_done.notify_all();
    match &result {
        Ok(()) => {
            let consecutive = state.checkpoint_consecutive.swap(0, Ordering::Relaxed);
            state.checkpoint_last_error.store(0, Ordering::Relaxed);
            state.checkpoint_backoff_ms.store(0, Ordering::Relaxed);
            state
                .checkpoint_failed_generation
                .store(0, Ordering::Relaxed);
            *lock(&state.checkpoint_retry_gate)? = None;
            if consecutive != 0 {
                eprintln!(
                    "dtfs checkpoint recovered after {consecutive} consecutive failed round(s)"
                );
            }
        }
        Err(error) => {
            let consecutive = state
                .checkpoint_consecutive
                .fetch_add(1, Ordering::Relaxed)
                + 1;
            state.errors.fetch_add(1, Ordering::Relaxed);
            state
                .checkpoint_failures
                .fetch_add(1, Ordering::Relaxed);
            state
                .checkpoint_last_error
                .store(error.code.max(0) as u64, Ordering::Relaxed);
            let delay = checkpoint_retry_delay(
                state.checkpoint_interval,
                consecutive.min(1_000_000) as u32,
            );
            state.checkpoint_backoff_ms.store(
                delay.as_millis().min(u64::MAX as u128) as u64,
                Ordering::Relaxed,
            );
            let deterministic = matches!(error.code, libc::ENOMEM | libc::EFBIG);
            let generation = if deterministic {
                match state.fs.read() {
                    Ok(fs) => fs.tree().generation,
                    Err(_) => 0,
                }
            } else {
                0
            };
            state
                .checkpoint_failed_generation
                .store(generation, Ordering::Relaxed);
            *lock(&state.checkpoint_retry_gate)? =
                Some((Instant::now() + delay, error.clone()));
            // Rate-limited naming of the stuck round; the status surface
            // carries live counters for every round.
            if consecutive == 1 || consecutive % 8 == 0 {
                let (durable, generation) = match state.fs.read() {
                    Ok(fs) => (fs.durable_generation(), fs.tree().generation),
                    Err(_) => (0, 0),
                };
                eprintln!(
                    "dtfs checkpoint NOT publishing errno={} consecutive={consecutive} durable_generation={durable} tree_generation={generation} retry_in_ms={} (writes backpressure after dirty-age)",
                    error.code,
                    delay.as_millis()
                );
            }
        }
    }
    result
}

/// Balances the checkpoint window opened by `prepare_checkpoint` (admission
/// v2 tier-1 accounting plus the single-flight `checkpoint_dirty_since_ns`
/// marker). Every exit between prepare and finish — `?` poison errors, panics
/// in encode/publish, early returns — must call `finish_checkpoint`: the
/// in-flight bytes would otherwise stay counted (new writes backpressured)
/// and every later prepare would return "checkpoint already in progress",
/// wedging the checkpoint loop and the write path together. The normal path
/// calls `finish` and disarms the guard; `Drop` is the balancing fallback.
struct CheckpointWindowGuard<'a> {
    state: &'a State,
    generation: u64,
    armed: bool,
}

impl<'a> CheckpointWindowGuard<'a> {
    fn new(state: &'a State, generation: u64) -> Self {
        Self {
            state,
            generation,
            armed: true,
        }
    }

    /// Normal close under the caller's fs lock; disarms the fallback and
    /// returns any large replaced durable-chunk set to drop outside the lock.
    fn finish(mut self, fs: &mut Fs, success: bool) -> Option<Box<dyn std::any::Any + Send>> {
        let deferred = fs.finish_checkpoint_defer_drop(self.generation, success);
        self.armed = false;
        deferred
    }
}

impl Drop for CheckpointWindowGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // A poisoned fs lock already fails every request with EIO (the
        // process needs a restart); for every other exit path the guard
        // closes the window as a failed checkpoint and drops heavy frozen
        // trees/sets strictly outside `fs.lock()`.
        let _deferred = if let Ok(mut fs) = self.state.fs.lock() {
            fs.finish_checkpoint_defer_drop(self.generation, false)
        } else {
            None
        };
        drop(_deferred);
        if let Ok(mut set) = self.state.gc_inflight.lock() {
            set.clear();
        }
        self.state.checkpoint_progress.notify_all();
    }
}

fn publish_cycle(state: &State, target: Option<u64>) -> Result<()> {
    let started = Instant::now();
    let capture_started = Instant::now();
    let task = {
        let mut fs = state.fs.lock()?;
        // The coalesced publish may have covered this barrier already.
        if target.is_some_and(|generation| fs.durable_generation() >= generation) {
            return Ok(());
        }
        fs.prepare_checkpoint()?
    };
    let capture_ms = capture_started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    state
        .checkpoint_capture_ms_max
        .fetch_max(capture_ms, Ordering::Relaxed);
    let Some(mut task) = task else {
        return Ok(());
    };
    // H9: protect segment objects uploaded below (outside the publish gate)
    // from a concurrent metadata GC until this task finishes.
    task.attach_inflight_metadata(state.gc_inflight.clone());
    let window = CheckpointWindowGuard::new(state, task.generation());
    let started_persist = Instant::now();
    let mut timings = dtfs_core::fs::CheckpointTimings::default();
    // Lock-free phases: data, pack map, segment encode/PUT, metadata encode.
    let pending = match task.encode_timed(&mut timings) {
        Ok(pending) => pending,
        Err(error) => {
            // Dropping `window` finishes the checkpoint (success=false) and
            // clears the in-flight GC protection set.
            eprintln!(
                "dtfs checkpoint generation={} capture_ms={} encode_failed errno={} msg={:?} data_ms={} pack_map_ms={} encode_ms={} seg_put_ms={} live_ms={}",
                task.generation(),
                capture_ms,
                error.code,
                error.message,
                timings.data.as_millis(),
                timings.pack_map.as_millis(),
                timings.encode.as_millis(),
                timings.segment_put.as_millis(),
                timings.live.as_millis(),
            );
            return Err(error);
        }
    };
    state
        .checkpoint_segments_put
        .fetch_add(timings.segments_put, Ordering::Relaxed);
    state
        .checkpoint_segments_dedup
        .fetch_add(timings.segments_dedup, Ordering::Relaxed);
    state
        .checkpoint_segments_reused
        .fetch_add(timings.segments_reused, Ordering::Relaxed);
    // Serialized publication window: root/manifest PUT, pointer PUT, finish.
    let publish_started = Instant::now();
    let publish_gate = PublishGateGuard::acquire(state, false)?;
    let result = match pending {
        Some(pending) => task.publish(pending, &mut timings),
        None => Ok(()),
    };
    let generation = task.generation();
    let (deferred_drop, checkpoint_evicted) = {
        let mut fs = state.fs.lock()?;
        let evictions_before = fs.cold_evictions_total();
        let deferred = window.finish(&mut fs, result.is_ok());
        let evictions_after = fs.cold_evictions_total();
        (
            deferred,
            evictions_after.saturating_sub(evictions_before) as usize,
        )
    };
    drop(deferred_drop);
    page_store::maybe_trim_heap_after_eviction(checkpoint_evicted);
    let publish_window_ms = publish_started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    state
        .checkpoint_publish_window_ms_max
        .fetch_max(publish_window_ms, Ordering::Relaxed);
    drop(publish_gate);
    if let Ok(mut set) = state.gc_inflight.lock() {
        set.clear();
    }
    state.checkpoint_progress.notify_all();
    if result.is_err() || started.elapsed() > Duration::from_secs(1) {
        eprintln!(
            concat!(
                "dtfs checkpoint generation={} queue_ms={} capture_ms={} persist_ms={} errno={}",
                " data_ms={} pack_map_ms={} encode_ms={} root_put_ms={} pointer_put_ms={}",
                " seg_encode_ms={} seg_put_ms={} segments={} segment_dedup={} segment_reused={}",
                " live_ms={} publish_window_ms={}"
            ),
            generation,
            started_persist.duration_since(started).as_millis(),
            capture_ms,
            started_persist.elapsed().as_millis(),
            result.as_ref().err().map_or(0, |error| error.code),
            timings.data.as_millis(),
            timings.pack_map.as_millis(),
            timings.encode.as_millis(),
            timings.root_put.as_millis(),
            timings.pointer_put.as_millis(),
            timings.segment_encode.as_millis(),
            timings.segment_put.as_millis(),
            timings.segments_put,
            timings.segments_dedup,
            timings.segments_reused,
            timings.live.as_millis(),
            publish_window_ms,
        );
    }
    result
}

/// Single HTTP status mapping for request failures. Capacity backpressure
/// (EAGAIN/EBUSY/ENOMEM) is 503 + Retry-After; ENOSPC stays a hard failure.
fn error_status(error: &Error, data_only: bool) -> u16 {
    match error.code {
        libc::EROFS if data_only => 403,
        libc::EACCES | libc::EPERM => 401,
        libc::ENOENT => 404,
        libc::ENOMEM | libc::EAGAIN | libc::EBUSY => 503,
        _ => 400,
    }
}

fn finish_http(
    state: &State,
    mut stream: TcpStream,
    idle: Option<http_idle::IdlePermit>,
    outcome: Result<()>,
) {
    if let Err(error) = outcome {
        state.errors.fetch_add(1, Ordering::Relaxed);
        if error.code == libc::EPIPE {
            return;
        }
        let error = client_pressure_error(state, "http_reply", error);
        let status = error_status(&error, state.peer.roles.data_only);
        if state.raw_write_budget.is_some() {
            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
        }
        let body = serde_json::to_vec(&json!({"ok":false,"error":error})).unwrap_or_default();
        let _ = if status == 503 {
            response_unavailable(&mut stream, state.admission.retry_after_secs(), &body)
        } else {
            response(&mut stream, status, "application/json", &body)
        };
    } else if let Some(permit) = idle {
        permit.park(stream);
    }
}

fn mutating(op: &str) -> bool {
    matches!(
        op,
        "write"
            | "create"
            | "create_open"
            | "mkdir"
            | "symlink"
            | "mknod"
            | "truncate"
            | "setattr"
            | "rename"
            | "link"
            | "unlink"
            | "rmdir"
            | "remove_tree"
            | "clone"
            | "acl_set"
            | "xattr_set"
            | "xattr_remove"
            | "fallocate"
            | "upload_begin"
            | "upload_part"
            | "upload_commit"
    ) || snap_registry::mutating(op)
}

fn is_always_exempt_space_freeing_op(op: &str) -> bool {
    matches!(
        op,
        "remove_tree"
            | "delete_s3_object"
            | "delete_objects"
            | "delete_bucket"
            | "direct_s3_delete_object"
            | "direct_s3_delete_objects"
            | "direct_s3_delete_bucket"
            | "stage_abort_direct"
            | "truncate_shrink"
    )
}

fn writeback_mtime_flush(op: &str, args: &Value) -> bool {
    op == "setattr"
        && args.get("ino").and_then(Value::as_u64).is_some()
        && args.get("mtime_ns").and_then(Value::as_u64).is_some()
        && args.as_object().is_some_and(|fields| {
            fields.keys().all(|key| match key.as_str() {
                "ino" | "mtime_ns" => true,
                "fh" => fields[key].as_u64().is_some(),
                _ => false,
            })
        })
}

fn admit_write(state: &State, fs: &Fs, op: &str, target: u64) -> Result<()> {
    if state.checkpoint_disabled || is_always_exempt_space_freeing_op(op) {
        return Ok(());
    }
    // S-P0-7: Never permanently deadlock space-freeing deletes (`unlink`/`rmdir`)
    // when checkpointing has failed (`EFBIG`/`ENOMEM`/retry gate armed), when
    // Fs durability lag / pending-bytes saturation is breached, or when space /
    // inode limits are full.
    if matches!(op, "unlink" | "rmdir") {
        let retry_gate_armed = lock(&state.checkpoint_retry_gate)
            .ok()
            .is_some_and(|g| g.is_some());
        if retry_gate_armed
            || state.checkpoint_last_error.load(Ordering::Relaxed) != 0
            || fs.admit_write().is_err()
            || fs.logical_used() >= fs.limits.logical_bytes
            || fs.tree().inodes.len() >= fs.limits.max_inodes
        {
            return Ok(());
        }
    }
    if state.admission.check(fs) == admission::Admission::Busy {
        let rejected = state.rpc_dirty_rejections.fetch_add(1, Ordering::Relaxed) + 1;
        if rejected.is_power_of_two() {
            // D10b: the throttle line names the operation and its inode target
            // so a dump can be attributed without correlating timestamps.
            // D11-B: the tier that rejected is named as well.
            eprintln!(
                "dtfs RPC write backpressured by {}, op={op} target={target} rejected_total={rejected} pending_bytes={} pending_limit={} dirty_age_ms={} dirty_reject_ms={}",
                fs.admission_reject_reason(),
                fs.pending_bytes(),
                fs.pending_bytes_limit(),
                fs.dirty_age_ms().unwrap_or(0),
                fs.dirty_reject_ms(),
            );
        }
        return Err(state.admission.busy_error());
    }
    // D11-B warn stage: once per dirty period, log the age band without
    // rejecting. The core gate counts the episode; the server only reports it.
    let warnings = fs.dirty_warn_total();
    let logged = state.dirty_warn_logged.load(Ordering::Relaxed);
    if warnings != logged
        && state
            .dirty_warn_logged
            .compare_exchange(logged, warnings, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        eprintln!(
            "dtfs RPC write dirty-age warn (admission not blocked), op={op} target={target} dirty_age_ms={} dirty_warn_ms={} dirty_reject_ms={} warn_total={warnings}",
            fs.dirty_age_ms().unwrap_or(0),
            fs.dirty_warn_ms(),
            fs.dirty_reject_ms(),
        );
    }
    Ok(())
}

/// HTTP JSON RPC `claim`: the same registry as native opcode 33, keyed by
/// `(uid, mount)`. Lock order is `fs -> claims`, matching the native path.
/// The reply `epoch` is the cross-restart monotonic claim epoch
/// (`unix_ms << 10` plus same-millisecond grants), never a per-process counter.
pub(crate) fn claim_rpc(state: &State, args: &Value, id: &Identity) -> Result<Value> {
    let ino = rpc::number(args, "ino")?;
    let mount = rpc::number(args, "mount")?;
    let exclusive = args
        .get("exclusive")
        .and_then(Value::as_bool)
        .ok_or_else(|| Error::new(libc::EINVAL, "missing exclusive"))?;
    if ino == 0 || mount == 0 {
        return Err(Error::new(
            libc::EINVAL,
            "claim ino and mount must be nonzero",
        ));
    }
    if !exclusive {
        return Err(Error::new(libc::EINVAL, "exclusive claim required"));
    }
    let grant = state.fs_read_faultable(|fs| {
        match fs.inode(ino) {
            Ok(node) if node.stat.kind == Kind::Dir => {
                // Review 2026-11-11: claiming a subtree requires read+execute on
                // that directory, consistent with the native opcode path.
                node.acl.check(id, 5)?;
            }
            Ok(_) => return Err(Error::new(libc::EINVAL, "claim root must be a directory")),
            Err(error) => return Err(error),
        }
        if fs.has_cold_pages() {
            let mut roots = lock(&state.claims)?.active_roots();
            roots.push(ino);
            page_store::ensure_ancestors_hot_locked(fs, &roots)?;
        }
        lock(&state.claims)?.grant(fs, id.uid, mount, ino, claim::EXCLUSIVE, Instant::now())
    })?;
    Ok(json!({
        "epoch": grant.epoch,
        "lease_seconds": grant.lease_secs,
        "granted_flags": grant.granted_flags,
    }))
}

/// HTTP JSON RPC `claim_release`: idempotent; a held claim must match `ino`.
pub(crate) fn claim_release_rpc(state: &State, args: &Value, id: &Identity) -> Result<Value> {
    let ino = rpc::number(args, "ino")?;
    let mount = rpc::number(args, "mount")?;
    if ino == 0 || mount == 0 {
        return Err(Error::new(
            libc::EINVAL,
            "claim release ino and mount must be nonzero",
        ));
    }
    lock(&state.claims)?.release_root(id.uid, mount, ino)?;
    Ok(json!({}))
}

/// HTTP durable barrier: same shared fsync channel as native/gRPC; EBUSY on
/// lane exhaustion is retryable backpressure (503 + Retry-After).
#[cfg(not(test))]
const HTTP_FSYNC_WAIT: Duration = Duration::from_secs(30);
#[cfg(test)]
const HTTP_FSYNC_WAIT: Duration = Duration::from_millis(100);

fn http_fsync(state: &State, args: &Value, id: &Identity) -> Result<Value> {
    let _permit = state.fsync_gate.acquire(Instant::now() + HTTP_FSYNC_WAIT)?;
    let generation = state.fs_write_faultable(|fs| {
        rpc::dispatch(fs, "flush", args, id).map(|_| fs.tree().generation)
    })?;
    let _fsync_timing = state.timings.http_fsync_wait.timer();
    flush::fsync(state, Some(generation), state.fsync_mode)?;
    Ok(match state.fsync_mode {
        flush::FsyncMode::Durable => json!({"durable":true}),
        flush::FsyncMode::Memory => {
            json!({"durable":false,"memory":true,"generation":generation})
        }
    })
}

/// Read-only claim registry view: active holders (with lease age) and
/// tombstone/lease parameters for acceptance diagnostics.
/// Status-response enrichment. Lock-order invariant (A3-1): `fs` before
/// `snap_registry`. Snapshot dispatch holds the `fs` write guard and then
/// takes the registry, so acquiring `fs` while the registry guard is live
/// is an ABBA deadlock against any concurrent snapshot op.
fn annotate_status(state: &State, result: &mut Value) -> Result<()> {
    result["direct_bos"] = json!(state.direct.enabled);
    result["metadata_only"] = json!(state.direct.metadata_only);
    if let Some(addr) = state.coherence.listen_addr() {
        result["coherence_listen"] = json!(addr);
    }
    result["claims"] = claim_snapshot_json(state)?;
    result["prefetch"] = prefetch::stats_json(state);
    // A3-1: acquire fs BEFORE the registry — the global order is
    // fs -> snap_registry; holding the registry across an fs acquisition
    // ABBA-deadlocks against snapshot dispatch (fs write held, then the
    // registry).
    let read_format = {
        let fs = state.fs.read()?;
        // D11-B admission v2 observability: tier-1 in-flight persist bytes,
        // the effective bounds, and the warn/reject counters. Existing keys
        // keep their meaning (`rpc_dirty_rejections` still counts every
        // server-visible rejection).
        result["pending_bytes"] = json!(fs.pending_bytes());
        result["pending_bytes_limit"] = json!(fs.pending_bytes_limit());
        result["dirty_age_ms"] = json!(fs.dirty_age_ms().unwrap_or(0));
        result["dirty_warn_ms"] = json!(fs.dirty_warn_ms());
        result["dirty_reject_ms"] = json!(fs.dirty_reject_ms());
        result["dirty_warn_total"] = json!(fs.dirty_warn_total());
        result["dirty_reject_total"] = json!(fs.dirty_reject_total());
        result["pending_reject_total"] = json!(fs.pending_reject_total());
        fs.checkpoint_read_format()
    };
    // A05 P1 gauge: snapshots currently served as LOCAL_ONLY (no published
    // generation covers their adoption yet).
    let local_only_now = state
        .fs
        .read()
        .map(|fs| fs.snapshot_local_only_len())
        .unwrap_or(0);
    {
        let registry = lock(&state.snap_registry)?;
        result["checkpoint_capture_ms_max"] =
        json!(state.checkpoint_capture_ms_max.load(Ordering::Relaxed));
    result["checkpoint_attempts_total"] =
        json!(state.checkpoint_attempts.load(Ordering::Relaxed));
    result["checkpoint_failures_total"] =
        json!(state.checkpoint_failures.load(Ordering::Relaxed));
    result["checkpoint_consecutive_failures"] =
        json!(state.checkpoint_consecutive.load(Ordering::Relaxed));
    result["checkpoint_last_error"] =
        json!(state.checkpoint_last_error.load(Ordering::Relaxed));
    result["checkpoint_last_error_message"] = json!(state
        .checkpoint_retry_gate
        .lock()
        .ok()
        .and_then(|gate| gate.as_ref().map(|(_, error)| error.message.clone()))
        .unwrap_or_default());
    result["checkpoint_backoff_ms"] =
        json!(state.checkpoint_backoff_ms.load(Ordering::Relaxed));
    result["checkpoint_failed_generation"] =
        json!(state.checkpoint_failed_generation.load(Ordering::Relaxed));
    result["checkpoint_gated_total"] =
        json!(state.checkpoint_gated_total.load(Ordering::Relaxed));
    result["gc_runs"] = json!(state.gc_runs.load(Ordering::Relaxed));
    let last_gc_ns = state.gc_last_run_ns.load(Ordering::Relaxed);
    result["gc_last_run_ns"] = json!(last_gc_ns);
    result["last_gc_at"] = json!(last_gc_ns / 1_000_000_000);
    result["metadata_objects"] = json!(state.metadata_objects_last.load(Ordering::Relaxed));
    result["metadata_bytes"] = json!(state.metadata_bytes_last.load(Ordering::Relaxed));
    result["gc_candidates_last"] =
        json!(state.gc_candidates_last.load(Ordering::Relaxed));
    result["gc_live_last"] = json!(state.gc_live_last.load(Ordering::Relaxed));
    result["gc_deleted_total"] =
        json!(state.gc_deleted_total.load(Ordering::Relaxed));
    result["gc_skipped_inflight"] =
        json!(state.gc_skipped_inflight.load(Ordering::Relaxed));
    result["rpc_dirty_rejections"] =
        json!(state.rpc_dirty_rejections.load(Ordering::Relaxed));
    result["checkpoint_write_format"] = json!(if state.checkpoint_write_v2 {
        "v2"
    } else {
        "v1"
    });
    result["checkpoint_publish_window_ms_max"] =
        json!(state.checkpoint_publish_window_ms_max.load(Ordering::Relaxed));
    result["checkpoint_read_format_last"] = json!(match read_format {
        1 => "v1",
        2 => "v2",
        _ => "unknown",
    });
    result["checkpoint_segments_put_total"] =
        json!(state.checkpoint_segments_put.load(Ordering::Relaxed));
    result["checkpoint_segments_dedup_total"] =
        json!(state.checkpoint_segments_dedup.load(Ordering::Relaxed));
    result["checkpoint_segments_reused_total"] =
        json!(state.checkpoint_segments_reused.load(Ordering::Relaxed));
    result["gc_dry_run"] = json!(state.gc_dry_run.load(Ordering::Relaxed));
    {
        let bw = dtfs_core::bw::HostBwLimiter::global().snapshot();
        result["host_bw_max_percent"] = json!(bw.max_bw_percent);
        result["host_bw_link_mbps"] = json!(bw.link_mbps);
        result["host_bw_effective_bps"] = json!(bw.effective_link_bps);
        result["host_bw_rx_bytes"] = json!(bw.rx_bytes);
        result["host_bw_tx_bytes"] = json!(bw.tx_bytes);
        result["host_bw_disk_bytes"] = json!(bw.disk_bytes);
        result["host_bw_throttle_waits"] = json!(bw.throttle_waits);
        result["host_bw_throttle_ns"] = json!(bw.throttle_ns);
    }
    result["snapshot_pending"] = json!(registry.len());
        result["snapshot_local_only"] = json!(local_only_now);
        result["snapshot_local_only_total"] =
            json!(state.snapshot_local_only_total.load(Ordering::Relaxed));
        result["snapshot_ready_total"] = json!(registry.ready_total);
        result["snapshot_reports_accepted"] = json!(registry.accepted_total);
        result["snapshot_reports_rejected_interval"] =
            json!(registry.rejected_interval_total);
        result["snapshot_reports_rejected_budget"] =
            json!(registry.rejected_budget_total);
    }
    Ok(())
}
/// A3-26: close every gRPC-plane handle leased to one of `mounts` (their
/// claim lapsed). The native plane reclaims handles at mount-lease expiry;
/// this is the gRPC counterpart, keyed by the claim mount id the daemon
/// attaches to Open/CreateOpen.
fn reap_grpc_handles(state: &State, mounts: &std::collections::BTreeSet<u64>) -> Result<usize> {
    if mounts.is_empty() {
        return Ok(0);
    }
    let stale: Vec<(u64, (u64, Identity))> = {
        let mut handles = lock(&state.grpc_handles)?;
        handles.reap_mounts(mounts)
    };
    if stale.is_empty() {
        return Ok(0);
    }
    let mut closed = 0;
    for (fh, (mount, id)) in &stale {
        match state.fs_write_faultable(|fs| fs.close(*fh, id)) {
            Ok(()) => closed += 1,
            Err(error) => eprintln!(
                "dtfs gRPC handle reclaim: mount={mount} fh={fh} errno={} detail={}",
                error.code, error.message
            ),
        }
    }
    Ok(closed)
}

fn claim_snapshot_json(state: &State) -> Result<Value> {
    let now = Instant::now();
    let registry = lock(&state.claims)?;
    let claims: Vec<Value> = registry
        .snapshot(now)
        .into_iter()
        .map(|claim| {
            json!({
                "uid": claim.uid,
                "mount": claim.mount,
                "root": claim.root,
                "epoch": claim.epoch,
                "granted_flags": claim.granted_flags,
                "age_ms": claim.age_ms,
            })
        })
        .collect();
    Ok(json!({
        "lease_seconds": registry.lease_seconds(),
        "tombstone_ttl_seconds": claim::TOMBSTONE_TTL_SECONDS,
        "tombstones": registry.tombstone_count(),
        "claims": claims,
    }))
}

/// HTTP JSON RPC `claim_status`: root-only, read-only holder list.
fn claim_status(state: &State, id: &Identity) -> Result<Value> {
    if id.uid != 0 {
        return Err(Error::new(libc::EPERM, "claim status requires root"));
    }
    claim_snapshot_json(state)
}

/// True when strict exclusive-claim enforcement is active (and worth the extra
/// gate on compat transports).
pub(crate) fn strict_claims_active(state: &State) -> Result<bool> {
    let claims = lock(&state.claims)?;
    Ok(claims.enforcement() == claim::Enforcement::Strict && !claims.is_empty())
}

/// Strict claim gate for transports that carry no mount claim of their own
/// (HTTP JSON, raw, write batches, S3 ingress). `mount = 0` never matches a
/// registry key, so the caller is always treated as an unclaimed legacy
/// client. The caller may hold the `Fs` lock; lock order stays `fs -> claims`.
pub(crate) fn transport_claim_gate(
    state: &State,
    fs: &Fs,
    id: &Identity,
    targets: &[u64],
) -> Result<()> {
    transport_claim_gate_for(state, fs, id, 0, targets)
}

/// Strict claim gate with an explicit caller `mount` id (e.g. gRPC `x-dtfs-mount`).
pub(crate) fn transport_claim_gate_for(
    state: &State,
    fs: &Fs,
    id: &Identity,
    mount: u64,
    targets: &[u64],
) -> Result<()> {
    if targets.is_empty() {
        return Ok(());
    }
    if fs.has_cold_pages() && strict_claims_active(state)? {
        page_store::ensure_ancestors_hot_locked(fs, targets)?;
    }
    lock(&state.claims)?.enforce_strict(fs, id.uid, mount, targets)
}

/// Resolve `path` to the nearest existing ancestor (a create target may not
/// exist yet); returns `None` when even the root cannot be resolved.
pub(crate) fn path_target(fs: &Fs, path: &str, id: &Identity) -> Option<u64> {
    path_target_checked(fs, path, id).ok().flatten()
}

/// Cold-page fault-propagating variant of [`path_target`]: propagates
/// `Error::is_page_fault()` instead of silently climbing past a cold directory.
pub(crate) fn path_target_checked(fs: &Fs, path: &str, id: &Identity) -> Result<Option<u64>> {
    let mut at = path.trim_end_matches('/');
    if at.is_empty() {
        at = "/";
    }
    loop {
        match fs.resolve(at, id) {
            Ok(ino) => return Ok(Some(ino)),
            Err(err) if err.is_page_fault() => return Err(err),
            Err(_) => {}
        }
        let Some((parent, _)) = at.rsplit_once('/') else {
            return Ok(None);
        };
        at = if parent.is_empty() { "/" } else { parent };
    }
}

fn parent_target_checked(fs: &Fs, path: &str, id: &Identity) -> Result<Option<u64>> {
    let at = path.trim_end_matches('/');
    let parent = at.rsplit_once('/').map_or("/", |(parent, _)| parent);
    path_target_checked(fs, if parent.is_empty() { "/" } else { parent }, id)
}

fn inode_target_checked(fs: &Fs, args: &Value, id: &Identity) -> Result<Option<u64>> {
    if let Some(fh) = args.get("fh").and_then(Value::as_u64).filter(|fh| *fh != 0) {
        if let Ok(ino) = fs.handle_inode(fh, id, true) {
            return Ok(Some(ino));
        }
        if let Ok(ino) = fs.handle_inode(fh, id, false) {
            return Ok(Some(ino));
        }
    }
    if let Some(ino) = args
        .get("ino")
        .and_then(Value::as_u64)
        .filter(|ino| *ino != 0)
    {
        return Ok(Some(ino));
    }
    match args.get("path").and_then(Value::as_str) {
        Some(path) => path_target_checked(fs, path, id),
        None => Ok(None),
    }
}

/// Mutation targets for a JSON RPC op, mirroring the native target list.
fn rpc_mutation_targets_checked(fs: &Fs, op: &str, args: &Value, id: &Identity) -> Result<Vec<u64>> {
    fn push(targets: &mut Vec<u64>, target: Option<u64>) {
        if let Some(ino) = target {
            targets.push(ino);
        }
    }
    let mut targets = Vec::new();
    match op {
        "write" | "truncate" | "setattr" | "fallocate" | "acl_set" | "xattr_set"
        | "xattr_remove" => push(&mut targets, inode_target_checked(fs, args, id)?),
        "create" | "mkdir" | "symlink" | "mknod" | "create_open" | "upload_begin" => {
            if let Some(path) = args.get("path").and_then(Value::as_str) {
                push(&mut targets, parent_target_checked(fs, path, id)?);
            }
        }
        "unlink" | "rmdir" | "remove_tree" => {
            if let Some(path) = args.get("path").and_then(Value::as_str) {
                push(&mut targets, parent_target_checked(fs, path, id)?);
                push(&mut targets, path_target_checked(fs, path, id)?);
            }
        }
        "rename" => {
            for key in ["source", "target"] {
                if let Some(path) = args.get(key).and_then(Value::as_str) {
                    push(&mut targets, parent_target_checked(fs, path, id)?);
                    push(&mut targets, path_target_checked(fs, path, id)?);
                }
            }
        }
        "link" => {
            if let Some(ino) = args.get("ino").and_then(Value::as_u64) {
                targets.push(ino);
            } else if let Some(path) = args.get("source").and_then(Value::as_str) {
                push(&mut targets, path_target_checked(fs, path, id)?);
            }
            if let Some(path) = args.get("target").and_then(Value::as_str) {
                push(&mut targets, parent_target_checked(fs, path, id)?);
            }
        }
        "clone" => {
            for key in ["source", "target"] {
                if let Some(path) = args.get(key).and_then(Value::as_str) {
                    push(&mut targets, path_target_checked(fs, path, id)?);
                }
            }
        }
        _ => {}
    }
    targets.sort_unstable();
    targets.dedup();
    Ok(targets)
}

pub(crate) fn rpc_claim_gate(
    state: &State,
    fs: &Fs,
    id: &Identity,
    op: &str,
    args: &Value,
) -> Result<()> {
    rpc_claim_gate_for(state, fs, id, 0, op, args)
}

pub(crate) fn rpc_claim_gate_for(
    state: &State,
    fs: &Fs,
    id: &Identity,
    mount: u64,
    op: &str,
    args: &Value,
) -> Result<()> {
    let targets = rpc_mutation_targets_checked(fs, op, args, id)?;
    transport_claim_gate_for(state, fs, id, mount, &targets)
}

fn data_reply(state: &State, request: &mut Request, user: &Identity) -> Result<Vec<u8>> {
    let io = match request.raw_io {
        Some(io) => io,
        None => raw_io::DataRequest::parse(&request.headers, request.body.len(), state.max_body)?,
    };
    let output = match io.operation {
        raw_io::Operation::Read => {
            let started = Instant::now();
            let depth = state.raw_read_inflight.fetch_add(1, Ordering::Relaxed) + 1;
            state
                .raw_read_inflight_peak
                .fetch_max(depth, Ordering::Relaxed);
            let result = (|| -> Result<Vec<u8>> {
                let lock_started = Instant::now();
                let prepared = state.fs_write_faultable(|fs| {
                    fs.prepare_read(io.inode, io.offset, io.size, user, io.handle)
                });
                state.timings.raw_read_lock.record(lock_started.elapsed());
                let lease = prepared?;
                let data_started = Instant::now();
                let data = lease.read()?;
                state.timings.raw_read_data.record(data_started.elapsed());
                Ok(data)
            })();
            state.timings.raw_read_total.record(started.elapsed());
            state.raw_read_inflight.fetch_sub(1, Ordering::Relaxed);
            let data = result?;
            state
                .rpc_read_bytes
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            data
        }
        raw_io::Operation::Write => {
            // HTTP/FUSE raw plane has no mount id on the wire; attribute to
            // mount 0. Kernel writes carry their mount through DTF1.
            let _dedup = DedupGuard::new(state, user.uid, 0, request.body.len() as u64);
            if strict_claims_active(state)? {
                state.fs_read_faultable(|fs| transport_claim_gate(state, fs, user, &[io.inode]))?;
            }
            state.prefetch_inodes_faultable(&[io.inode])?;
            let written = raw_io::write(
                io,
                std::mem::take(&mut request.body),
                user,
                &state.timings,
                state.raw_extent_uploads.as_ref(),
                || {
                    let fs = state.fs.lock()?;
                    admit_write(state, &fs, "raw_write", 0)?;
                    Ok(fs)
                },
            )? as u64;
            state.rpc_write_bytes.fetch_add(written, Ordering::Relaxed);
            state.rpc_writes.fetch_add(1, Ordering::Relaxed);
            if written > 0 {
                let new_gen = state
                    .fs
                    .read()
                    .ok()
                    .and_then(|fs| fs.inode(io.inode).ok().map(|n| n.generation))
                    .unwrap_or(0);
                state.coherence.emit_data_changed(0, io.inode, new_gen);
            }
            written.to_le_bytes().to_vec()
        }
    };
    state.raw_io_requests.fetch_add(1, Ordering::Relaxed);
    Ok(output)
}

/// A11-C3 server counter snapshot: proc-style `name value` lines, the
/// contract `tests/performance/a11_meta.py` consumes through
/// `--server-stats-cmd` / `DTFS_A11_SERVER_STATS_CMD`
/// (`counter_snapshot` -> `parse_kv_text`).
///
/// Names follow the kernel server's `/proc/dtfs-srv/stats` family wherever
/// the semantics match, so the same gate code reconciles both venues:
///
/// * `wire_rx_bytes` / `wire_tx_bytes` — DTF1 native data-plane frame bytes
///   (frame header + payload) counted at the socket read/write boundary,
///   the transport the kernel client uses. This is the family the C3
///   reconciliation names as `server:wire_rx_bytes` / `server:wire_tx_bytes`.
/// * `rpc_rx_payload` / `rpc_tx_payload` — user data payload bytes written
///   by clients / read into replies across all transports (`rpc_write_bytes`
///   / `rpc_read_bytes`). Deliberately named without a `bytes` token so the
///   a11 network counter family does not sum payload bytes on top of the
///   whole-frame wire bytes.
/// * `memcopy_bytes_recv` / `memcopy_bytes_reply` — the payload copies the
///   Rust server actually performs on those two paths (request-body receive
///   copy, reply-payload construction). The kernel server additionally
///   counts its RMW and chunk-staging copies; the Rust server does not
///   instrument those, so no `memcopy_bytes` grand total is claimed here and
///   this family is a lower bound, not a cross-venue comparable total.
fn stats_text(state: &State) -> String {
    let read_payload = state.rpc_read_bytes.load(Ordering::Relaxed);
    let write_payload = state.rpc_write_bytes.load(Ordering::Relaxed);
    format!(
        concat!(
            "wire_rx_bytes {}\n",
            "wire_tx_bytes {}\n",
            "rpc_rx_payload {}\n",
            "rpc_tx_payload {}\n",
            "memcopy_bytes_recv {}\n",
            "memcopy_bytes_reply {}\n",
            "requests {}\n",
            "errors {}\n",
        ),
        state.wire_rx_bytes.load(Ordering::Relaxed),
        state.wire_tx_bytes.load(Ordering::Relaxed),
        write_payload,
        read_payload,
        write_payload,
        read_payload,
        state.requests.load(Ordering::Relaxed),
        state.errors.load(Ordering::Relaxed),
    )
}

const METADATA_ONLY_HTTP_BODY: &[u8] =
    br#"{"error":"dtfs-server is in metadata_only mode; use Direct-BOS data plane","errno":95}"#;

fn is_metadata_only_rejected_http_route(method: &str, path: &str) -> bool {
    if method == "POST"
        && (matches!(
            path,
            raw_io::PATH
                | read_batch::PATH
                | write_batch::PATH
                | "/api/v1/data/read-batch"
                | "/api/v1/data/write-batch"
                | peer::PATH
                | peer::BATCH_PATH
                | peer_write::STAGE
                | peer_write::PAGE_STAGE
                | peer_write::OBJECT
                | peer_write::PAGE_COMMIT
        ) || path.starts_with("/api/v1/peer-read"))
    {
        return true;
    }
    if path.starts_with("/api/v1/download?") {
        return true;
    }
    false
}

fn is_metadata_only_rejected_rpc_op(op: &str) -> bool {
    matches!(
        op,
        "read"
            | "write"
            | "upload_begin"
            | "upload_part"
            | "upload_commit"
            | "upload_abort"
            | "upload_query"
            | "upload_chunk"
            | "upload_finish"
            | "download_ticket"
            | "probe_content"
    )
}

fn send_metadata_only_rejected(
    state: &State,
    stream: &mut TcpStream,
    keep_alive: bool,
) -> Result<()> {
    state
        .direct
        .metrics
        .rejected_data_ops
        .fetch_add(1, Ordering::Relaxed);
    state.errors.fetch_add(1, Ordering::Relaxed);
    send_response(
        stream,
        501,
        "application/json",
        METADATA_ONLY_HTTP_BODY,
        keep_alive,
    )
    .map_err(|error| Error::new(libc::EPIPE, format!("HTTP response write failed: {error}")))
}

fn handle(state: &State, r: &mut Request, stream: &mut TcpStream, keep_alive: bool) -> Result<()> {
    if state.direct.metadata_only && is_metadata_only_rejected_http_route(&r.method, &r.path) {
        if !r.path.starts_with("/api/v1/download?ticket=") {
            let _user = account(state, r)?;
        }
        return send_metadata_only_rejected(state, stream, keep_alive);
    }
    // Role gate precedes S3/raw/NAS dispatch, including authenticated S3 requests.
    let peer_write_route = r.method == "POST"
        && state.peer_write.is_some()
        && matches!(
            r.path.as_str(),
            peer_write::STAGE
                | peer_write::OBJECT
                | peer_write::FLUSH
                | peer_write::PAGE_STAGE
                | peer_write::PAGE_COMMIT
        );
    if !peer_write_route {
        state.peer.roles.route(&r.method, &r.path)?;
    }
    if peer_write_route {
        let outcome = (|| -> Result<()> {
            let account = account(state, r)?;
            if !r
                .headers
                .get("authorization")
                .is_some_and(|v| v.starts_with("Bearer "))
            {
                return Err(Error::new(libc::EACCES, "peer-write requires root bearer"));
            }
            let writes = state.peer_write.as_ref().expect("configured peer writes");
            let page_stage = r.path == peer_write::PAGE_STAGE;
            let stage = r.path == peer_write::STAGE || page_stage;
            let kind = if stage {
                "application/octet-stream"
            } else {
                "application/json"
            };
            if r.headers.get("content-type").map(String::as_str) != Some(kind)
                || !r.headers.contains_key("content-length")
            {
                return Err(Error::new(libc::EINVAL, "peer-write framing"));
            }
            if r.path == peer_write::PAGE_COMMIT {
                return write_batch::respond_peer_pack(
                    state,
                    writes,
                    &r.body,
                    &account.id,
                    stream,
                    keep_alive,
                );
            }
            let (kind, body) = if stage {
                let hash = r
                    .headers
                    .get("x-dtfs-hash")
                    .ok_or_else(|| Error::new(libc::EINVAL, "missing chunk hash"))?;
                let size = r.body.len();
                let data = std::mem::take(&mut r.body);
                let receipt = if page_stage {
                    let shared = match r.headers.get("x-dtfs-page-pack-layout").map(String::as_str)
                    {
                        None => false,
                        Some("2") => true,
                        Some(_) => {
                            return Err(Error::new(libc::EINVAL, "invalid peer page pack layout"))
                        }
                    };
                    serde_json::to_value(writes.stage_page_pack(
                        data,
                        hash,
                        &account.id,
                        shared,
                    )?)?
                } else {
                    serde_json::to_value(writes.stage(data, hash, &account.id)?)?
                };
                state
                    .rpc_write_bytes
                    .fetch_add(size as u64, Ordering::Relaxed);
                (
                    "application/json",
                    serde_json::to_vec(&RpcSuccess {
                        ok: true,
                        result: receipt,
                    })?,
                )
            } else if r.path == peer_write::OBJECT {
                (
                    "application/octet-stream",
                    writes.object(&r.body, &account.id)?,
                )
            } else {
                writes.flush(&r.body, &account.id)?;
                (
                    "application/json",
                    serde_json::to_vec(&RpcSuccess {
                        ok: true,
                        result: json!({"durable":true}),
                    })?,
                )
            };
            send_response(stream, 200, kind, &body, keep_alive)
                .map_err(|e| Error::new(libc::EPIPE, format!("peer write response failed: {e}")))?;
            state.raw_io_requests.fetch_add(1, Ordering::Relaxed);
            if r.path == peer_write::OBJECT {
                state
                    .rpc_read_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
            }
            Ok(())
        })();
        if outcome.is_err() {
            state.raw_io_errors.fetch_add(1, Ordering::Relaxed);
        }
        return outcome;
    }
    if r.path == peer::PLAN_BATCH_PATH {
        let _service_timing = state.timings.json_service.timer();
        let user = account(state, r)?;
        peer_plan_batch_framing(r)?;
        let payload = match state.peer.plan_batch_body(&state.fs, &r.body, &user.id) {
            Ok(result) => serde_json::to_vec(&RpcSuccess { ok: true, result }),
            Err(error) => {
                state.errors.fetch_add(1, Ordering::Relaxed);
                serde_json::to_vec(&RpcFailure { ok: false, error })
            }
        }?;
        return send_response(stream, 200, "application/json", &payload, keep_alive).map_err(
            |error| {
                Error::new(
                    libc::EPIPE,
                    format!("peer plan batch response write failed: {error}"),
                )
            },
        );
    }
    if matches!(r.path.as_str(), peer::PATH | peer::BATCH_PATH) {
        if r.method != "POST" {
            return Err(Error::new(libc::EINVAL, "peer-read requires POST"));
        }
        let account = account(state, r)?;
        if r.headers.get("content-type").map(String::as_str) != Some("application/json")
            || !r.headers.contains_key("content-length")
        {
            return Err(Error::new(
                libc::EINVAL,
                "peer-read requires framed JSON control",
            ));
        }
        if r.path == peer::BATCH_PATH {
            let deadline = Instant::now() + read_batch::BATCH_EXECUTION_WINDOW;
            let reply = state
                .peer
                .read_batch(&r.body, &account.id, &state.inflight, deadline)
                .inspect_err(|_| {
                    state.raw_io_errors.fetch_add(1, Ordering::Relaxed);
                })?;
            state.errors.fetch_add(reply.failures, Ordering::Relaxed);
            send_response(
                stream,
                200,
                "application/octet-stream",
                &reply.body,
                keep_alive,
            )
            .map_err(|error| {
                state.raw_io_errors.fetch_add(1, Ordering::Relaxed);
                Error::new(
                    libc::EPIPE,
                    format!("peer batch response write failed: {error}"),
                )
            })?;
            state.peer.served(reply.payload_bytes);
            state
                .rpc_read_bytes
                .fetch_add(reply.payload_bytes as u64, Ordering::Relaxed);
            state.raw_io_requests.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let reply = state
            .peer
            .read(&r.body, &account.id, &state.inflight)
            .inspect_err(|_| {
                state.raw_io_errors.fetch_add(1, Ordering::Relaxed);
            })?;
        let body = reply.as_ref();
        send_response(stream, 200, "application/octet-stream", body, keep_alive).map_err(|e| {
            state.peer.response_failed();
            state.raw_io_errors.fetch_add(1, Ordering::Relaxed);
            Error::new(libc::EPIPE, format!("peer response write failed: {e}"))
        })?;
        state.peer.served(body.len());
        state
            .rpc_read_bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);
        state.raw_io_requests.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    if state.peer.roles.data_only && r.path == "/api/v1/rpc" {
        let account = account(state, r)?;
        let request: Value = serde_json::from_slice(&r.body)?;
        let mut result = state
            .peer
            .handshake(rpc::string(&request, "op")?, &account.id)?;
        if rpc::string(&request, "op")? == "status" {
            if let Some(writes) = &state.peer_write {
                writes.status(&mut result);
            }
        }
        send_response(
            stream,
            200,
            "application/json",
            &serde_json::to_vec(&RpcSuccess { ok: true, result })?,
            keep_alive,
        )
        .map_err(|e| Error::new(libc::EPIPE, format!("peer handshake response failed: {e}")))?;
        return Ok(());
    }
    if r.is_write_batch() {
        let user = account(state, r)?;
        return write_batch::respond(state, r, &user.id, stream, keep_alive, None);
    }
    if !state.peer.roles.data_only
        && r.headers
            .get("authorization")
            .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 "))
    {
        let output = (|| -> Result<s3::Response> {
            let access = signature::access_key(&r.headers)?;
            let account = state
                .accounts
                .iter()
                .find(|a| a.username == access)
                .ok_or_else(|| Error::new(libc::EACCES, "S3 access key unknown"))?;
            let secret = account
                .s3_secret
                .as_deref()
                .ok_or_else(|| Error::new(libc::EACCES, "S3 access disabled"))?;
            signature::verify(&r.method, &r.path, &r.headers, &r.body, secret)?;
            let (path, raw_query) = r.path.split_once('?').unwrap_or((&r.path, ""));
            let path = path.to_owned();
            let mut query = BTreeMap::new();
            if !raw_query.is_empty() {
                for pair in raw_query.split('&') {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    if query
                        .insert(percent_decode(k)?, percent_decode(v)?)
                        .is_some()
                    {
                        return Err(Error::new(libc::EINVAL, "duplicate S3 query"));
                    }
                }
            }
            let trimmed = path.trim_start_matches('/');
            let has_object_key = trimmed
                .split_once('/')
                .is_some_and(|(bucket, key)| !bucket.is_empty() && !key.is_empty());
            if state.direct.metadata_only {
                let is_s3_data_op = has_object_key
                    && (r.method == "PUT"
                        || (r.method == "GET" && !query.contains_key("uploadId"))
                        || (r.method == "POST" && query.contains_key("uploadId")));
                if is_s3_data_op {
                    state
                        .direct
                        .metrics
                        .rejected_data_ops
                        .fetch_add(1, Ordering::Relaxed);
                    let xml = "<Error><Code>NotImplemented</Code><Message>Direct-BOS metadata_only server: route S3 traffic to dtfs-s3 gateway</Message></Error>";
                    return Ok(s3::Response {
                        status: 501,
                        headers: BTreeMap::from([
                            ("content-type".into(), "application/xml".into()),
                            ("content-length".into(), xml.len().to_string()),
                        ]),
                        body: xml.as_bytes().to_vec(),
                    });
                }
            }
            if state.coherence.needs_access_check() {
                let target_ino = state
                    .coherence
                    .resolve_nearest_existing_ino_faultable(&state.fs, &path);
                let tree_wide = (r.method == "POST" && query.contains_key("delete"))
                    || (r.method == "DELETE" && !has_object_key);
                if tree_wide {
                    state.coherence.ensure_coherent_access_tree_blocking(
                        &state.fs,
                        0,
                        target_ino,
                        &state.sync_recall_gate,
                    )?;
                } else {
                    state.coherence.ensure_coherent_access_blocking(
                        &state.fs,
                        0,
                        target_ino,
                        &state.sync_recall_gate,
                    )?;
                }
            } else {
                state.coherence.note_external_activity(0);
            }
            enum S3Step {
                Done(s3::Response, Option<(u64, u64, u64, u64)>),
                GetPlan(s3::GetPlan),
            }
            let step = {
                let mut res = Err(Error::new(libc::EAGAIN, "s3 cold-page fault retries exceeded"));
                for _ in 0..=page_store::MAX_PAGE_FAULT_RETRIES {
                    let attempt: Result<S3Step> = (|| {
                        let mut s3 = lock(&state.s3)?;
                        let mut fs = state.fs.lock()?;
                        if matches!(r.method.as_str(), "PUT" | "POST") {
                            admit_write(state, &fs, "s3_put", 0)?;
                        }
                        if matches!(r.method.as_str(), "PUT" | "POST" | "DELETE") {
                            // Review 2026-11-11 item 4: S3 ingress mutations honor strict
                            // exclusive claims (nearest existing ancestor is the target).
                            let targets: Vec<u64> = path_target_checked(&fs, &path, &account.id)?
                                .into_iter()
                                .collect();
                            transport_claim_gate(state, &fs, &account.id, &targets)?;
                            if r.method == "POST" && query.contains_key("delete") {
                                // Bucket-wide multi-delete names its keys in the body; if
                                // any claim sits below the bucket target it is a conflict.
                                if fs.has_cold_pages() && strict_claims_active(state)? {
                                    let roots = lock(&state.claims)?.active_roots();
                                    page_store::ensure_ancestors_hot_locked(&fs, &roots)?;
                                }
                                let conflict = targets.first().is_some_and(|bucket| {
                                    lock(&state.claims)
                                        .map(|claims| {
                                            claims.strict_conflict_under(
                                                &*fs,
                                                account.id.uid,
                                                0,
                                                *bucket,
                                            )
                                        })
                                        .unwrap_or(true)
                                });
                                if conflict {
                                    return Err(Error::new(
                                        libc::EACCES,
                                        "exclusive claim covers mutation target",
                                    ));
                                }
                            }
                        }
                        if matches!(r.method.as_str(), "GET" | "HEAD")
                            && has_object_key
                            && query.is_empty()
                        {
                            // Metadata plan under the lock; payload copied via leases with
                            // no authority lock held (audit 2026-11-11 FATAL-1).
                            return match s3.plan_get(
                                &fs,
                                &r.method,
                                &path,
                                &r.headers,
                                &account.id,
                            )? {
                                s3::GetOutcome::Response(response) => {
                                    Ok(S3Step::Done(response, None))
                                }
                                s3::GetOutcome::Plan(plan) => Ok(S3Step::GetPlan(plan)),
                            };
                        }
                        let resp = s3.handle(
                            &mut fs,
                            &r.method,
                            &path,
                            &query,
                            &r.headers,
                            &r.body,
                            &account.id,
                        )?;
                        let mutated_target =
                            if matches!(r.method.as_str(), "PUT" | "POST" | "DELETE")
                                && resp.status < 400
                            {
                                let ino = fs.resolve(&path, &account.id).unwrap_or(0);
                                let parent_ino = path_target(&fs, &path, &account.id).unwrap_or(1);
                                let new_gen = fs.inode(ino).map(|n| n.generation).unwrap_or(0);
                                let dir_gen =
                                    fs.inode(parent_ino).map(|n| n.generation).unwrap_or(0);
                                Some((parent_ino, ino, new_gen, dir_gen))
                            } else {
                                None
                            };
                        Ok(S3Step::Done(resp, mutated_target))
                    })();
                    match attempt {
                        Err(err) if err.is_page_fault() => {
                            state.resolve_cold_page_faults(err.fault_pages())?;
                        }
                        other => {
                            res = other;
                            break;
                        }
                    }
                }
                res?
            };
            match step {
                S3Step::GetPlan(plan) => {
                    let mut response = s3::Response {
                        status: plan.status,
                        headers: plan.headers,
                        body: Vec::new(),
                    };
                    if r.method != "HEAD" {
                        let mut pos = plan.offset;
                        let end = plan.offset + plan.length;
                        response
                            .body
                            .try_reserve_exact(plan.length as usize)
                            .map_err(|_| Error::new(libc::ENOMEM, "S3 response allocation"))?;
                        while pos < end {
                            let len = (end - pos).min(state.max_body as u64) as usize;
                            let lease = state.fs_write_faultable(|fs| {
                                fs.prepare_read(plan.ino, pos, len, &account.id, None)
                            })?;
                            let part = lease.read()?;
                            if part.is_empty() {
                                return Err(Error::new(libc::EIO, "short object"));
                            }
                            pos += part.len() as u64;
                            response.body.extend_from_slice(&part);
                        }
                    }
                    Ok(response)
                }
                S3Step::Done(resp, mutated_target) => {
                    if let Some((parent_ino, ino, new_gen, dir_gen)) = mutated_target {
                        state.coherence.emit_entry_changed(
                            0,
                            parent_ino,
                            ino,
                            None,
                            None,
                            new_gen,
                            dir_gen,
                        );
                    }
                    Ok(resp)
                }
            }
        })();
        let output = output.unwrap_or_else(|e| s3::error_response(&e));
        write!(
            stream,
            "HTTP/1.1 {} Response\r\nConnection: close\r\n",
            output.status
        )?;
        for (k, v) in output.headers {
            if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
                return Err(Error::new(libc::EINVAL, "invalid S3 response header"));
            }
            write!(stream, "{k}: {v}\r\n")?;
        }
        write!(stream, "\r\n")?;
        if r.method != "HEAD" {
            stream.write_all(&output.body)?;
        }
        return Ok(());
    }

    if r.path == raw_io::PATH && r.method == "POST" {
        let user = account(state, r)?;
        let body = data_reply(state, r, &user.id).inspect_err(|_| {
            if r.raw_io.is_some() {
                state.raw_io_errors.fetch_add(1, Ordering::Relaxed);
            }
        })?;
        send_response(stream, 200, raw_io::MIME, &body, keep_alive).map_err(|error| {
            state.raw_io_errors.fetch_add(1, Ordering::Relaxed);
            Error::new(libc::EPIPE, format!("HTTP response write failed: {error}"))
        })?;
        return Ok(());
    }
    if r.path == read_batch::PATH && r.method == "POST" {
        return read_batch::handle(state, r, stream, keep_alive);
    }
    let route_base = r.path.split('?').next().unwrap_or(r.path.as_str());
    if matches!(
        route_base,
        dtfs_core::direct::COHERENCE_LEASE_PATH
            | dtfs_core::direct::COHERENCE_HEARTBEAT_PATH
            | dtfs_core::direct::COHERENCE_ACK_PATH
            | dtfs_core::direct::COHERENCE_EVENTS_PATH
            | dtfs_core::direct::COHERENCE_STATUS_PATH
    ) {
        let user = account(state, r)?;
        let payload =
            coherence::handle_coherence_control(state, &r.method, &r.path, &r.body, user.id.uid)?;
        send_response(stream, 200, "application/json", &payload, keep_alive).map_err(|error| {
            Error::new(
                libc::EPIPE,
                format!("coherence response write failed: {error}"),
            )
        })?;
        return Ok(());
    }
    if direct_s3_api::is_direct_s3_path(route_base) {
        if r.method != "POST" {
            return Err(Error::new(
                libc::EINVAL,
                "direct S3 API endpoint requires POST",
            ));
        }
        let user = account(state, r)?;
        let payload = direct_s3_api::handle_sync(state, route_base, &r.body, &user.id)?;
        send_response(stream, 200, "application/json", &payload, keep_alive).map_err(|error| {
            Error::new(
                libc::EPIPE,
                format!("direct S3 API response write failed: {error}"),
            )
        })?;
        return Ok(());
    }
    if r.path == dtfs_core::direct::DIRECT_LAYOUT_PATH {
        if r.method != "GET" {
            return Err(Error::new(libc::EINVAL, "direct layout requires GET"));
        }
        let _user = account(state, r)?;
        let payload = state.direct.layout()?;
        send_response(stream, 200, "application/json", &payload, keep_alive).map_err(|error| {
            Error::new(
                libc::EPIPE,
                format!("direct layout response write failed: {error}"),
            )
        })?;
        return Ok(());
    }
    if matches!(
        r.path.as_str(),
        dtfs_core::direct::DIRECT_CHECK_DIGESTS_PATH
            | dtfs_core::direct::DIRECT_UPLOAD_LEASE_PATH
            | dtfs_core::direct::DIRECT_COMMIT_BATCH_PATH
            | dtfs_core::direct::DIRECT_READ_PLAN_BATCH_PATH
    ) {
        if r.method != "POST" {
            return Err(Error::new(
                libc::EINVAL,
                "direct API endpoint requires POST",
            ));
        }
        let user = account(state, r)?;
        let caller_mount = r
            .headers
            .get("x-dtfs-mount")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let header_coherence_epoch = r
            .headers
            .get("x-dtfs-coherence-epoch")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        // S-P1-3: Parse direct batch JSON ONCE and keep `X-DTFS-Coherence-Epoch`
        // strictly separate from `req.claim_epoch`.
        let payload = match r.path.as_str() {
            dtfs_core::direct::DIRECT_CHECK_DIGESTS_PATH => {
                state.direct.check_digests(&state.fs, &r.body)?
            }
            dtfs_core::direct::DIRECT_UPLOAD_LEASE_PATH => {
                state.direct.upload_lease_for_uid(user.id.uid, &r.body)?
            }
            dtfs_core::direct::DIRECT_READ_PLAN_BATCH_PATH => {
                if !state.direct.enabled {
                    return Err(Error::new(
                        libc::EOPNOTSUPP,
                        "direct-bos API is disabled on this server",
                    ));
                }
                let parsed: dtfs_core::direct::DirectReadPlanBatchRequest =
                    serde_json::from_slice(&r.body).map_err(|_| {
                        Error::new(libc::EINVAL, "invalid direct read-plan-batch JSON")
                    })?;
                if !state.coherence.needs_access_check() {
                    state.coherence.note_external_activity(caller_mount);
                } else {
                    let mut targets: Vec<u64> = parsed.reads.iter().map(|item| item.ino).collect();
                    targets.sort_unstable();
                    targets.dedup();
                    state.coherence.ensure_coherent_access_batch_blocking(
                        &state.fs,
                        caller_mount,
                        &targets,
                        &state.sync_recall_gate,
                    )?;
                }
                state
                    .direct
                    .read_plan_batch_parsed(state, &parsed, &user.id)?
            }
            dtfs_core::direct::DIRECT_COMMIT_BATCH_PATH => {
                if !state.direct.enabled {
                    return Err(Error::new(
                        libc::EOPNOTSUPP,
                        "direct-bos API is disabled on this server",
                    ));
                }
                let parsed: dtfs_core::direct::DirectCommitBatchRequest =
                    match serde_json::from_slice(&r.body) {
                        Ok(req) => req,
                        Err(_) => {
                            state
                                .direct
                                .metrics
                                .commit_batches
                                .fetch_add(1, Ordering::Relaxed);
                            state
                                .direct
                                .metrics
                                .commit_errors
                                .fetch_add(1, Ordering::Relaxed);
                            return Err(Error::new(
                                libc::EINVAL,
                                "invalid direct commit-batch JSON",
                            ));
                        }
                    };
                if header_coherence_epoch != 0 {
                    state
                        .coherence
                        .check_fenced_epoch(parsed.mount_id, header_coherence_epoch)?;
                }
                if !state.coherence.needs_access_check() {
                    state.coherence.note_external_activity(parsed.mount_id);
                } else {
                    let mut targets: Vec<u64> = parsed.writes.iter().map(|w| w.ino).collect();
                    targets.sort_unstable();
                    targets.dedup();
                    state.coherence.ensure_coherent_access_batch_blocking(
                        &state.fs,
                        parsed.mount_id,
                        &targets,
                        &state.sync_recall_gate,
                    )?;
                }
                state.direct.commit_batch_parsed(
                    state,
                    &parsed,
                    header_coherence_epoch,
                    &user.id,
                )?
            }
            _ => unreachable!(),
        };
        send_response(stream, 200, "application/json", &payload, keep_alive).map_err(|error| {
            Error::new(
                libc::EPIPE,
                format!("direct API response write failed: {error}"),
            )
        })?;
        return Ok(());
    }

    if r.path == "/healthz" {
        response(stream, 200, "application/json", b"{\"alive\":true}")?;
        return Ok(());
    }
    if r.path == "/stats" {
        // A11-C3 counter snapshot (see `stats_text`); unauthenticated like
        // /healthz and /metrics so the gate hook needs no credential file.
        response(stream, 200, "text/plain", stats_text(state).as_bytes())?;
        return Ok(());
    }
    if r.path == "/metrics" {
        // Snapshot the metadata authority under its lock, then format after
        // releasing it: /metrics must never hold Fs while building the body.
        let snapshot = {
            let fs = state.fs.read()?;
            let groups = fs.group_overwrite_stats();
            let physical = fs
                .limits
                .disk_physical_bytes
                .and_then(|limit| fs.chunks.disk_physical_used().map(|used| (used, limit)));
            FsMetrics {
                hot_bytes: fs.chunks.hot_used(),
                volatile_bytes: fs.chunks.volatile_used()?,
                local_bytes: fs.chunks.disk_used(),
                metadata_generation: fs.tree().generation,
                durable_generation: fs.durable_generation(),
                group_references: groups.references as u64,
                group_limit: groups.limit,
                group_budget_misses: groups.budget_misses,
                group_full_fallbacks: groups.full_fallbacks,
                group_compacted_extents: groups.compacted_extents,
                group_reclaimed_references: groups.reclaimed_references,
                group_compaction_failures: groups.compaction_failures,
                dedup_bytes: fs.chunks.dedup.load(Ordering::Relaxed),
                cache_written_bytes: fs.chunks.written.load(Ordering::Relaxed),
                backend_put_bytes: fs.chunks.persisted_bytes.load(Ordering::Relaxed),
                backend_puts: fs.chunks.persisted_chunks.load(Ordering::Relaxed),
                pack_put_bytes: fs.chunks.pack_persisted_bytes.load(Ordering::Relaxed),
                pack_puts: fs.chunks.pack_persisted_puts.load(Ordering::Relaxed),
                pack_range_requests: fs.chunks.pack_read_requests.load(Ordering::Relaxed),
                pack_range_requested_bytes: fs
                    .chunks
                    .pack_read_requested_bytes
                    .load(Ordering::Relaxed),
                peer_pack_range_joins: fs.chunks.peer_pack_range_joins.load(Ordering::Relaxed),
                metadata_put_bytes: fs.chunks.metadata_persisted_bytes.load(Ordering::Relaxed),
                metadata_puts: fs.chunks.metadata_persisted_puts.load(Ordering::Relaxed),
                pressure_reclaims: fs.chunks.disk_pressure_reclaims.load(Ordering::Relaxed),
                pressure_reclaimed_bytes: fs
                    .chunks
                    .disk_pressure_reclaimed_bytes
                    .load(Ordering::Relaxed),
                physical_scan_count: fs.chunks.disk_physical_scan_count(),
                physical_scan_ns: fs.chunks.disk_physical_scan_ns(),
                chunk_reads: fs.chunks.reads.load(Ordering::Relaxed),
                chunk_hits: fs.chunks.hits.load(Ordering::Relaxed),
                pack_dedup_skips: fs.chunks.pack_dedup_skips.load(Ordering::Relaxed),
                pack_dedup_saved_bytes: fs.chunks.pack_dedup_saved_bytes.load(Ordering::Relaxed),
                stage_slow_waits: fs.chunks.stage_slow_waits.load(Ordering::Relaxed),
                stage_timeouts: fs.chunks.stage_timeouts.load(Ordering::Relaxed),
                stage_wait_ns: fs.chunks.stage_wait_ns.load(Ordering::Relaxed),
                zombie_active: fs.zombie_active() as u64,
                zombie_created: fs.zombie_created(),
                zombie_graced_opens: fs.zombie_graced_opens(),
                zombie_reaped: fs.zombie_reaped(),
                handles_live: fs.handles_live(),
                inodes_live: fs.tree().inodes.len() as u64,
                inodes_limit: fs.limits.max_inodes as u64,
                logical_bytes: fs.logical_used(),
                pending_bytes: fs.pending_bytes(),
                dirty_age_ms: fs.dirty_age_ms().unwrap_or(0),
                dirty_warn_ms: fs.dirty_warn_ms(),
                dirty_reject_ms: fs.dirty_reject_ms(),
                dirty_warn_total: fs.dirty_warn_total(),
                dirty_reject_total: fs.dirty_reject_total(),
                pending_reject_total: fs.pending_reject_total(),
                publish_conflicts: fs.fencing().counters().conflicts.load(Ordering::Relaxed),
                publish_fenced: fs.fencing().counters().fenced.load(Ordering::Relaxed),
                publish_fallback_unconditional: fs
                    .fencing()
                    .counters()
                    .fallback_unconditional
                    .load(Ordering::Relaxed),
                publish_fencing_violations: fs
                    .fencing()
                    .counters()
                    .violations
                    .load(Ordering::Relaxed),
                cold_meta: fs.cold_meta_stats(),
                durable_dedup_len: fs.durable_chunks_len() as u64,
                physical,
            }
        };
        let mut text = format!(
            concat!(
                "dtfs_requests_total {}\n",
                "dtfs_errors_total {}\n",
                "dtfs_hot_bytes {}\n",
                "dtfs_volatile_bytes {}\n",
                "dtfs_local_bytes {}\n",
                "dtfs_inflight_bytes {}\n",
                "dtfs_metadata_generation {}\n",
                "dtfs_durable_generation {}\n",
                "dtfs_group_overwrite_references {}\n",
                "dtfs_group_overwrite_reference_limit {}\n",
                "dtfs_group_overwrite_budget_misses_total {}\n",
                "dtfs_group_overwrite_full_fallbacks_total {}\n",
                "dtfs_group_compaction_extents_total {}\n",
                "dtfs_group_compaction_reclaimed_references_total {}\n",
                "dtfs_group_compaction_failures_total {}\n",
                "dtfs_dedup_saved_bytes_total {}\n",
                "dtfs_rpc_read_bytes_total {}\n",
                "dtfs_rpc_write_bytes_total {}\n",
                "dtfs_rpc_dirty_rejections_total {}\n",
                "dtfs_rpc_stat_total {}\n",
                "dtfs_chunk_cache_written_bytes_total {}\n",
                "dtfs_rpc_writes_total {}\n",
                "dtfs_native_read_requests_total {}\n",
                "dtfs_native_write_requests_total {}\n",
                "dtfs_native_fsync_requests_total {}\n",
                "dtfs_native_read_bytes_total {}\n",
                "dtfs_native_write_bytes_total {}\n",
                "dtfs_native_socket_rx_bytes_total {}\n",
                "dtfs_native_socket_tx_bytes_total {}\n",
                "dtfs_native_reject_eagain_total {}\n",
                "dtfs_native_reject_ebusy_total {}\n",
                "dtfs_raw_io_requests_total {}\n",
                "dtfs_raw_io_errors_total {}\n",
                "dtfs_raw_write_batches_total {}\n",
                "dtfs_raw_write_batch_items_total {}\n",
                "dtfs_raw_batch_spill_windows_total {}\n",
                "dtfs_raw_batch_spill_window_items_total {}\n",
                "dtfs_raw_write_wait_timeouts_total {}\n",
                "dtfs_raw_write_queue_rejections_total {}\n",
                "dtfs_chunk_backend_put_bytes_total {}\n",
                "dtfs_chunk_backend_puts_total {}\n",
                "dtfs_chunk_reads_total {}\n",
                "dtfs_chunk_hits_total {}\n",
                "dtfs_pack_dedup_skips_total {}\n",
                "dtfs_pack_dedup_saved_bytes_total {}\n",
                "dtfs_pack_backend_put_bytes_total {}\n",
                "dtfs_pack_backend_puts_total {}\n",
                "dtfs_pack_range_requests_total {}\n",
                "dtfs_pack_range_requested_bytes_total {}\n",
                "dtfs_peer_pack_range_joined_total {}\n",
                "dtfs_metadata_backend_put_bytes_total {}\n",
                "dtfs_metadata_backend_puts_total {}\n",
                "dtfs_http_admission_rejections_total {}\n",
                "dtfs_zombie_active {}\n",
                "dtfs_grace_created_total {}\n",
                "dtfs_grace_open_hits_total {}\n",
                "dtfs_grace_reaps_total {}\n",
                "dtfs_open_ino_enoent_total {}\n",
                "dtfs_handles_live {}\n",
            ),
            state.requests.load(Ordering::Relaxed),
            state.errors.load(Ordering::Relaxed),
            snapshot.hot_bytes,
            snapshot.volatile_bytes,
            snapshot.local_bytes,
            state.inflight.used()
                + state
                    .raw_write_budget
                    .as_ref()
                    .map_or(0, |budget| budget.used()),
            snapshot.metadata_generation,
            snapshot.durable_generation,
            snapshot.group_references,
            snapshot.group_limit,
            snapshot.group_budget_misses,
            snapshot.group_full_fallbacks,
            snapshot.group_compacted_extents,
            snapshot.group_reclaimed_references,
            snapshot.group_compaction_failures,
            snapshot.dedup_bytes,
            state.rpc_read_bytes.load(Ordering::Relaxed),
            state.rpc_write_bytes.load(Ordering::Relaxed),
            state.rpc_dirty_rejections.load(Ordering::Relaxed),
            state.rpc_stat.load(Ordering::Relaxed),
            snapshot.cache_written_bytes,
            state.rpc_writes.load(Ordering::Relaxed),
            state.native_read_requests.load(Ordering::Relaxed),
            state.native_write_requests.load(Ordering::Relaxed),
            state.native_fsync_requests.load(Ordering::Relaxed),
            state.native_read_bytes.load(Ordering::Relaxed),
            state.native_write_bytes.load(Ordering::Relaxed),
            state.wire_rx_bytes.load(Ordering::Relaxed),
            state.wire_tx_bytes.load(Ordering::Relaxed),
            state.native_reject_eagain.load(Ordering::Relaxed),
            state.native_reject_ebusy.load(Ordering::Relaxed),
            state.raw_io_requests.load(Ordering::Relaxed),
            state.raw_io_errors.load(Ordering::Relaxed),
            state.raw_write_batches.load(Ordering::Relaxed),
            state.raw_write_batch_items.load(Ordering::Relaxed),
            state.raw_batch_spill_windows.load(Ordering::Relaxed),
            state.raw_batch_spill_window_items.load(Ordering::Relaxed),
            state.raw_write_wait_timeouts.load(Ordering::Relaxed),
            state.raw_write_queue_rejections.load(Ordering::Relaxed),
            snapshot.backend_put_bytes,
            snapshot.backend_puts,
            snapshot.chunk_reads,
            snapshot.chunk_hits,
            snapshot.pack_dedup_skips,
            snapshot.pack_dedup_saved_bytes,
            snapshot.pack_put_bytes,
            snapshot.pack_puts,
            snapshot.pack_range_requests,
            snapshot.pack_range_requested_bytes,
            snapshot.peer_pack_range_joins,
            snapshot.metadata_put_bytes,
            snapshot.metadata_puts,
            state.http_admission_rejections.load(Ordering::Relaxed),
            snapshot.zombie_active,
            snapshot.zombie_created,
            snapshot.zombie_graced_opens,
            snapshot.zombie_reaped,
            state.open_ino_enoent.load(Ordering::Relaxed),
            snapshot.handles_live,
        );
        {
            use std::fmt::Write as _;
            // A01 S2: the operator-visible write policy. One unlabelled gauge
            // per mode keeps the plain-text exporter valid and matches the A01
            // probe's `^[a-z_]*(fsync_mode|fsync_policy|durability_mode)[a-z_]*\s`
            // reader; the status RPC carries the same fact as `fsync_policy`
            // for operators that never scrape metrics.
            let _ = writeln!(
                text,
                "dtfs_fsync_policy_durable {}",
                u8::from(state.fsync_mode == flush::FsyncMode::Durable)
            );
            let _ = writeln!(
                text,
                "dtfs_fsync_policy_memory {}",
                u8::from(state.fsync_mode == flush::FsyncMode::Memory)
            );
            // A01 S3: the Rust server grants the volatile DTF1 SNAPSHOT(45)
            // interface (kernel-snapshot parity); advertise it next to the
            // policy.
            let _ = writeln!(text, "dtfs_capability_snapshot 1");
            // A05 P1: legacy snapshot creates acknowledged as LOCAL_ONLY after
            // a transport-class flush failure (kept until the next publish).
            let _ = writeln!(
                text,
                "dtfs_snapshot_local_only_total {}",
                state.snapshot_local_only_total.load(Ordering::Relaxed)
            );
            let _ = writeln!(text, "dtfs_inodes_live {}", snapshot.inodes_live);
            let _ = writeln!(text, "dtfs_inodes_limit {}", snapshot.inodes_limit);
            let _ = writeln!(text, "dtfs_logical_bytes {}", snapshot.logical_bytes);
            if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
                if let Some(rss_pages) = statm
                    .split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
                    let _ = writeln!(text, "dtfs_process_rss_bytes {}", rss_pages.saturating_mul(page_size));
                }
            }
            let bw = dtfs_core::bw::HostBwLimiter::global().snapshot();
            let _ = writeln!(text, "dtfs_host_bw_max_percent {}", bw.max_bw_percent);
            let _ = writeln!(text, "dtfs_host_bw_link_mbps {}", bw.link_mbps);
            let _ = writeln!(text, "dtfs_host_bw_limit_bps {}", bw.effective_link_bps);
            let _ = writeln!(text, "dtfs_host_bw_rx_bytes_total {}", bw.rx_bytes);
            let _ = writeln!(text, "dtfs_host_bw_tx_bytes_total {}", bw.tx_bytes);
            let _ = writeln!(text, "dtfs_host_bw_disk_bytes_total {}", bw.disk_bytes);
            let _ = writeln!(
                text,
                "dtfs_host_bw_throttle_waits_total {}",
                bw.throttle_waits
            );
            let _ = writeln!(
                text,
                "dtfs_host_bw_throttle_ns_total {}",
                bw.throttle_ns
            );
        }
        state.timings.append(&mut text);
        state.pressure.append(&mut text);
        {
            use std::fmt::Write as _;
            // D11-B admission v2: gauges first, then monotonic counters.
            let _ = writeln!(
                text,
                "dtfs_checkpoint_pending_bytes {}",
                snapshot.pending_bytes
            );
            // Bounded-retry evidence: attempts/failures, the current
            // consecutive-failure streak, the last failing errno and the
            // backoff currently in force. A non-zero consecutive count names
            // a checkpoint pipeline that is NOT publishing.
            let _ = writeln!(
                text,
                "dtfs_checkpoint_attempts_total {}",
                state.checkpoint_attempts.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                text,
                "dtfs_checkpoint_failures_total {}",
                state.checkpoint_failures.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                text,
                "dtfs_checkpoint_consecutive_failures {}",
                state.checkpoint_consecutive.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                text,
                "dtfs_checkpoint_last_error {}",
                state.checkpoint_last_error.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                text,
                "dtfs_checkpoint_backoff_ms {}",
                state.checkpoint_backoff_ms.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                text,
                "dtfs_checkpoint_failed_generation {}",
                state.checkpoint_failed_generation.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                text,
                "dtfs_checkpoint_gated_total {}",
                state.checkpoint_gated_total.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                text,
                "dtfs_admission_dirty_age_ms {}",
                snapshot.dirty_age_ms
            );
            let _ = writeln!(
                text,
                "dtfs_admission_dirty_warn_ms {}",
                snapshot.dirty_warn_ms
            );
            let _ = writeln!(
                text,
                "dtfs_admission_dirty_reject_ms {}",
                snapshot.dirty_reject_ms
            );
            let _ = writeln!(
                text,
                "dtfs_admission_dirty_warn_total {}",
                snapshot.dirty_warn_total
            );
            let _ = writeln!(
                text,
                "dtfs_admission_dirty_reject_total {}",
                snapshot.dirty_reject_total
            );
            let _ = writeln!(
                text,
                "dtfs_admission_pending_reject_total {}",
                snapshot.pending_reject_total
            );
        }
        {
            use std::fmt::Write as _;
            // A05 server dual path: local-disk staging runs on a bounded lane;
            // these count foreground waits that were slow, and waits that
            // expired into a retryable EAGAIN, plus the total wait time.
            let _ = writeln!(
                text,
                "dtfs_disk_stage_slow_waits_total {}",
                snapshot.stage_slow_waits
            );
            let _ = writeln!(
                text,
                "dtfs_disk_stage_timeouts_total {}",
                snapshot.stage_timeouts
            );
            let _ = writeln!(
                text,
                "dtfs_disk_stage_wait_ns_total {}",
                snapshot.stage_wait_ns
            );
        }
        {
            use std::fmt::Write as _;
            // A08 durable-root publication fencing (capability is reported at
            // startup and in the status RPC).
            let _ = writeln!(
                text,
                "dtfs_publish_conflicts_total {}",
                snapshot.publish_conflicts
            );
            let _ = writeln!(text, "dtfs_publish_fenced_total {}", snapshot.publish_fenced);
            let _ = writeln!(
                text,
                "dtfs_publish_fallback_unconditional_total {}",
                snapshot.publish_fallback_unconditional
            );
            let _ = writeln!(
                text,
                "dtfs_publish_fencing_violations_total {}",
                snapshot.publish_fencing_violations
            );
        }
        {
            use std::fmt::Write as _;
            let single = state.meta_single_ops.load(Ordering::Relaxed);
            let batched = state.meta_batch_meta_items.load(Ordering::Relaxed);
            let total = single.saturating_add(batched);
            // Integer parts-per-million keeps the text format u64-only; the
            // integration metrics parser rejects floating point values.
            let ratio_ppm = if total == 0 {
                0
            } else {
                batched.saturating_mul(1_000_000) / total
            };
            let _ = writeln!(
                text,
                concat!(
                    "dtfs_meta_single_ops_total {}\n",
                    "dtfs_meta_batched_ops_total {}\n",
                    "dtfs_meta_batch_requests_total {}\n",
                    "dtfs_meta_batch_items_total {}\n",
                    "dtfs_meta_batch_item_errors_total {}\n",
                    "dtfs_meta_batch_close_items_total {}\n",
                    "dtfs_meta_batch_close_errors_total {}\n",
                    "dtfs_meta_batch_hit_ratio_ppm {}\n"
                ),
                single,
                batched,
                state.meta_batch_requests.load(Ordering::Relaxed),
                state.meta_batch_items.load(Ordering::Relaxed),
                state.meta_batch_item_errors.load(Ordering::Relaxed),
                state.meta_batch_close_items.load(Ordering::Relaxed),
                state.meta_batch_close_errors.load(Ordering::Relaxed),
                ratio_ppm,
            );
        }
        if let Ok(conns) = state.native_meta_conn.lock() {
            use std::fmt::Write as _;
            for (conn, meta) in conns.iter() {
                let _ = writeln!(
                    text,
                    concat!(
                        "dtfs_native_meta_conn_ops_total{{conn=\"{}\"}} {}\n",
                        "dtfs_native_meta_conn_p50_microseconds{{conn=\"{}\"}} {}\n",
                        "dtfs_native_meta_conn_p99_microseconds{{conn=\"{}\"}} {}"
                    ),
                    conn,
                    meta.ops.load(Ordering::Relaxed),
                    conn,
                    meta.timing.percentile(50) / 1000,
                    conn,
                    meta.timing.percentile(99) / 1000,
                );
            }
        }
        if let Ok(clients) = state.dedup_clients.lock() {
            use std::fmt::Write as _;
            let mut inbound_total = 0u64;
            let mut hit_total = 0u64;
            for ((uid, mount), bytes) in clients.iter() {
                inbound_total = inbound_total.saturating_add(bytes.inbound);
                hit_total = hit_total.saturating_add(bytes.hit);
                let _ = writeln!(
                    text,
                    concat!(
                        "dtfs_dedup_client_inbound_bytes{{uid=\"{}\",mount=\"{}\"}} {}\n",
                        "dtfs_dedup_client_hit_bytes{{uid=\"{}\",mount=\"{}\"}} {}"
                    ),
                    uid, mount, bytes.inbound, uid, mount, bytes.hit,
                );
            }
            let _ = writeln!(
                text,
                concat!(
                    "dtfs_dedup_client_inbound_bytes_total {}\n",
                    "dtfs_dedup_client_hit_bytes_total {}"
                ),
                inbound_total, hit_total,
            );
        }
        {
            use std::fmt::Write as _;
            let _ = writeln!(
                text,
                concat!(
                    "dtfs_grpc_inflight {}\ndtfs_grpc_inflight_peak {}\n",
                    "dtfs_raw_write_queue_depth {}\ndtfs_raw_write_queue_peak {}\n",
                    "dtfs_raw_read_inflight {}\ndtfs_raw_read_inflight_peak {}"
                ),
                state.grpc_inflight.load(Ordering::Relaxed),
                state.grpc_inflight_peak.load(Ordering::Relaxed),
                state.raw_write_queue_depth.load(Ordering::Relaxed),
                state.raw_write_queue_peak.load(Ordering::Relaxed),
                state.raw_read_inflight.load(Ordering::Relaxed),
                state.raw_read_inflight_peak.load(Ordering::Relaxed),
            );
        }
        if let Some(uploads) = &state.raw_extent_uploads {
            uploads.append_metrics(&mut text);
        }
        state.peer.metrics(&mut text);
        state.direct.metrics(&mut text);
        state.coherence.metrics(&mut text);
        {
            use std::fmt::Write as _;
            let _ = writeln!(
                text,
                concat!(
                    "dtfs_cold_meta_hot_pages {}\n",
                    "dtfs_cold_meta_cold_pages {}\n",
                    "dtfs_cold_meta_dirty_pages {}\n",
                    "dtfs_cold_meta_l1_dir_blocks {}\n",
                    "dtfs_cold_meta_evictions_total {}\n",
                    "dtfs_cold_meta_faults_installed_total {}\n",
                    "dtfs_cold_meta_durable_dedup_len {}"
                ),
                snapshot.cold_meta.hot_pages,
                snapshot.cold_meta.cold_pages,
                snapshot.cold_meta.dirty_pages,
                snapshot.cold_meta.l1_dir_blocks,
                snapshot.cold_meta.evictions_total,
                snapshot.cold_meta.faults_installed_total,
                snapshot.durable_dedup_len,
            );
            state.page_store.append_metrics(&mut text);
        }
        if let Some(writes) = &state.peer_write {
            writes.metrics(&mut text);
        } else {
            text.push_str("dtfs_peer_write_staged_bytes_total 0\ndtfs_peer_write_commit_total 0\ndtfs_peer_write_commit_bytes_total 0\n");
        }
        if let Some((used, limit)) = snapshot.physical {
            text.push_str(&format!(
                concat!(
                    "dtfs_local_physical_charged_bytes {}\n",
                    "dtfs_local_physical_limit_bytes {}\n",
                    "dtfs_local_pressure_reclaims_total {}\n",
                    "dtfs_local_pressure_reclaimed_bytes_total {}\n",
                    "dtfs_local_physical_scans_total {}\n",
                    "dtfs_local_physical_scan_nanoseconds_total {}\n",
                ),
                used,
                limit,
                snapshot.pressure_reclaims,
                snapshot.pressure_reclaimed_bytes,
                snapshot.physical_scan_count,
                snapshot.physical_scan_ns,
            ));
        }
        // Mount-prefetch observability (2026-11-16): hot counter, metadata
        // cache and prefetch totals share the same scrape.
        let backend = state.fs.read()?.chunks.backend().clone();
        backend.append_metrics(&mut text);
        prefetch::metrics(&state, &mut text);
        response(stream, 200, "text/plain; version=0.0.4", text.as_bytes())?;
        return Ok(());
    }
    if r.path == "/api/v1/session" {
        let v = match r.method.as_str() {
            "POST" => {
                let v: Value = serde_json::from_slice(&r.body)?;
                let name = rpc::string(&v, "username")?;
                let pass = rpc::string(&v, "password")?;
                let a = state
                    .accounts
                    .iter()
                    .find(|a| a.username == name && a.password == pass)
                    .cloned()
                    .ok_or_else(|| Error::new(libc::EACCES, "invalid credentials"))?;
                let mut sessions = lock(&state.sessions)?;
                sessions.retain(|_, s| s.expires > Instant::now());
                if sessions.len() >= 8192 {
                    return Err(Error::new(libc::EMFILE, "session capacity"));
                }
                let key = token();
                let v = json!({"token":key,"user":user_json(&a)});
                sessions.insert(
                    key,
                    Session {
                        account: a,
                        expires: Instant::now() + Duration::from_secs(86400),
                    },
                );
                v
            }
            "GET" => json!({"user":user_json(&account(state,r)?)}),
            "DELETE" => {
                account(state, r)?;
                if let Some(t) = r
                    .headers
                    .get("authorization")
                    .and_then(|s| s.strip_prefix("Bearer "))
                {
                    lock(&state.sessions)?.remove(t);
                }
                json!({})
            }
            _ => return Err(Error::new(libc::EINVAL, "method")),
        };
        response(stream, 200, "application/json", &serde_json::to_vec(&v)?)?;
        return Ok(());
    }
    if r.path.starts_with("/api/v1/download?") {
        return download(state, r, stream);
    }
    if r.path == "/api/v1/rpc" && r.method == "POST" {
        let _service_timing = state.timings.json_service.timer();
        let user = account(state, r)?;
        let mut req: Value = serde_json::from_slice(&r.body)?;
        let args = req
            .get_mut("args")
            .map(Value::take)
            .unwrap_or_else(|| json!({}));
        let op = rpc::string(&req, "op")?;
        if state.direct.metadata_only && is_metadata_only_rejected_rpc_op(op) {
            return send_metadata_only_rejected(state, stream, keep_alive);
        }
        let capability_get = op == "xattr_get"
            && args.get("name").and_then(Value::as_str) == Some("security.capability");
        if capability_get {
            state
                .timings
                .capability_gets
                .fetch_add(1, Ordering::Relaxed);
        }
        if mutating(op) || matches!(op, "stat" | "read" | "list" | "lookup" | "read_plan") {
            if !state.coherence.needs_access_check() {
                state.coherence.note_external_activity(0);
            } else {
                let target_ino = args
                    .get("ino")
                    .and_then(Value::as_u64)
                    .filter(|v| *v != 0)
                    .or_else(|| {
                        args.get("path")
                            .or_else(|| args.get("target"))
                            .or_else(|| args.get("source"))
                            .and_then(Value::as_str)
                            .map(|p| {
                                state
                                    .coherence
                                    .resolve_nearest_existing_ino_faultable(&state.fs, p)
                            })
                    })
                    .unwrap_or(1);
                let tree_wide = matches!(
                    op,
                    "rename"
                        | "remove_tree"
                        | "clone"
                        | "snapshot"
                        | "snapshot_begin"
                        | "snapshot_progress"
                        | "snapshot_chunk_put"
                        | "snapshot_commit"
                        | "snapshot_abort"
                        | "snapshot_status"
                        | "snapshot_list"
                        | "snapshot_delete"
                );
                if tree_wide {
                    state.coherence.ensure_coherent_access_tree_blocking(
                        &state.fs,
                        0,
                        target_ino,
                        &state.sync_recall_gate,
                    )?;
                } else {
                    state.coherence.ensure_coherent_access_blocking(
                        &state.fs,
                        0,
                        target_ino,
                        &state.sync_recall_gate,
                    )?;
                }
                if matches!(op, "rename" | "clone") {
                    if let Some(src) = args.get("source").and_then(Value::as_str) {
                        let src_ino = state
                            .coherence
                            .resolve_nearest_existing_ino_faultable(&state.fs, src);
                        if src_ino != target_ino {
                            state.coherence.ensure_coherent_access_tree_blocking(
                                &state.fs,
                                0,
                                src_ino,
                                &state.sync_recall_gate,
                            )?;
                        }
                    }
                }
            }
        }
        if op == "stat" {
            state.rpc_stat.fetch_add(1, Ordering::Relaxed);
            let result = state.fs_read_faultable(|fs| rpc::stat(fs, &args, &user.id));
            return send_rpc_result(state, stream, result, keep_alive);
        }
        if op == "xattr_get" && state.direct.metadata_only {
            let result = state.fs_read_faultable(|fs| rpc::stored_xattr_get(fs, &args, &user.id));
            if capability_get
                && result
                    .as_ref()
                    .is_err_and(|error| error.code == libc::ENODATA)
            {
                state
                    .timings
                    .capability_absent
                    .fetch_add(1, Ordering::Relaxed);
            }
            return send_rpc_result(state, stream, result, keep_alive);
        }
        // The 5.15 FUSE fsync path flushes mtime before its durable barrier.
        // This fixed-size inode update does not add dirty content. Let it
        // proceed during data backpressure while retaining setattr validation.
        let timestamp_drain = state.raw_write_budget.is_some() && writeback_mtime_flush(op, &args);
        if mutating(op) {
            state.fs_read_faultable(|fs| {
                let space_freeing = if matches!(op, "unlink" | "rmdir" | "remove_tree") {
                    true
                } else if matches!(op, "truncate" | "setattr") {
                    if let Some(new_size) = args.get("size").and_then(Value::as_u64) {
                        if let Some(ino) = inode_target_checked(fs, &args, &user.id)? {
                            match fs.inode(ino) {
                                Ok(n) => new_size < n.stat.size,
                                Err(err) if err.is_page_fault() => return Err(err),
                                Err(_) => false,
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !timestamp_drain && !space_freeing {
                    let target = args.get("ino").and_then(Value::as_u64).unwrap_or(0);
                    admit_write(state, fs, op, target)?;
                }
                // Review 2026-11-11 item 4: strict exclusive claims gate HTTP
                // mutations too (unclaimed legacy transports use mount 0).
                rpc_claim_gate(state, fs, &user.id, op, &args)
            })?;
        }
        // Legacy durable snapshot ops hold their own gate across dispatch and
        // the coalescing flush so concurrent ops cannot clobber the rollback
        // slot; the checkpoint publish gate below is never held across the
        // dispatch (it would serialize behind a multi-second persist).
        let legacy_snapshot_op = matches!(op, "snapshot" | "snapshot_delete");
        let _snapshot_op = if legacy_snapshot_op {
            let guard = lock(&state.snapshot_op)?;
            if op == "snapshot" {
                let name = args.get("name").and_then(Value::as_str).unwrap_or_default();
                *lock(&state.snapshot_op_rollback)? =
                    Some(snap_registry::SnapshotRollback::Created(name.into()));
            }
            Some(guard)
        } else {
            None
        };
        let result = if op == "write_commit" {
            (|| -> Result<Value> {
                let writes = state
                    .peer_write
                    .as_ref()
                    .ok_or_else(|| Error::new(libc::EOPNOTSUPP, "peer write commits disabled"))?;
                let commit: peer_write::Commit = serde::Deserialize::deserialize(&args)?;
                writes.verify_commit(&commit.receipt, &user.id)?;
                let written = state.fs_write_faultable(|fs| {
                    admit_write(state, fs, "write_commit", commit.ino)?;
                    fs.commit_peer_extent(
                        commit.ino,
                        commit.offset,
                        &commit.receipt.hash,
                        &user.id,
                        commit.fh,
                    )
                })?;
                writes.committed(written);
                Ok(json!({"written":written}))
            })()
        } else if op == "read_plan" {
            state.fs_read_faultable(|fs| state.peer.plan(fs, &args, &user.id))
        } else if op == "snapshot_commit" {
            // H10: verify chunk presence in a bounded, lock-free phase before
            // adopting; never hold the fs write lock across backend probes.
            snap_registry::commit_verified(state, &args, &user.id)
        } else if op == "fsync" {
            http_fsync(state, &args, &user.id)
        } else if op == "remove_tree" {
            rpc::remove_tree_chunked(state, &args, &user.id)
        } else if op == "claim" {
            claim_rpc(state, &args, &user.id)
        } else if op == "claim_release" {
            claim_release_rpc(state, &args, &user.id)
        } else if op == "claim_status" {
            claim_status(state, &user.id)
        } else if op == "read" {
            // Metadata-only prepare under the authority lock; the chunk read
            // (local disk / S3) runs on the lease with no lock held.
            let read_size = args
                .get("size")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(state.max_body as u64);
            let _reply_reservation = state
                .inflight
                .reserve(read_size.saturating_mul(2).saturating_add(65536))?;
            let lease = state.fs_write_faultable(|fs| rpc::prepare_read(fs, &args, &user.id));
            lease.and_then(|lease| lease.read()).map(rpc::encode_read)
        } else if op.starts_with("upload_") {
            upload(state, op, &args, &user.id)
        } else if op == "download_ticket" {
            let path = rpc::string(&args, "path")?.to_owned();
            let mut res = Err(Error::new(
                libc::EAGAIN,
                "download_ticket cold-page fault retries exceeded",
            ));
            for _ in 0..=page_store::MAX_PAGE_FAULT_RETRIES {
                let attempt: Result<Value> = (|| {
                    let mut tickets = lock(&state.downloads)?;
                    let mut fs = state.fs.lock()?;
                    let expired: Vec<_> = tickets
                        .iter()
                        .filter(|(_, d)| d.expires <= Instant::now())
                        .map(|(k, d)| (k.clone(), d.fh, d.owner.clone()))
                        .collect();
                    for (k, fh, id) in expired {
                        let _ = fs.close(fh, &id);
                        tickets.remove(&k);
                    }
                    let ino = fs.resolve(&path, &user.id)?;
                    if fs.stat(ino)?.kind != Kind::File {
                        return Err(Error::new(libc::EISDIR, "download requires file"));
                    }
                    if tickets.len() >= 1024 {
                        return Err(Error::new(libc::EAGAIN, "download ticket capacity"));
                    }
                    let (fh, view) = fs.pin_read(ino, &user.id)?;
                    let key = token();
                    tickets.insert(
                        key.clone(),
                        Download {
                            owner: user.id.clone(),
                            fh,
                            view,
                            expires: Instant::now() + Duration::from_secs(60),
                        },
                    );
                    Ok(json!({"url":format!("/api/v1/download?ticket={key}")}))
                })();
                match attempt {
                    Err(err) if err.is_page_fault() => {
                        state.resolve_cold_page_faults(err.fault_pages())?;
                    }
                    other => {
                        res = other;
                        break;
                    }
                }
            }
            res
        } else {
            state.fs_write_faultable(|fs| {
                match snap_registry::dispatch_if_snapshot_op(state, fs, op, &args, &user.id) {
                    Some(result) => result,
                    None => rpc::dispatch_with(
                        fs,
                        op,
                        &args,
                        &user.id,
                        Some(&status_extras(state)),
                    ),
                }
            })
        };
        let result = if legacy_snapshot_op {
            finish_legacy_snapshot_op(state, op, result)
        } else {
            result
        };
        if op == "open"
            && result
                .as_ref()
                .is_err_and(|error| error.code == libc::ENOENT)
        {
            note_open_ino_enoent(state, args.get("ino").and_then(Value::as_u64).unwrap_or(0));
        }
        let result = match result {
            Ok(mut result) => {
                if op == "status" {
                    annotate_status(state, &mut result)?;
                    result["peer_read_plans"] = json!(state.peer.roles.plans);
                    result["peer_read_batch"] = json!(state.peer.roles.plans);
                    result["peer_page_reads"] = json!(state.peer.roles.plans);
                    result["raw_read_batch"] = json!(true);
                    result["raw_write_batch"] = json!(state.raw_write_batch_enabled);
                    result["raw_batch_spill_window"] = json!(state.raw_batch_spill_window);
                    if let Some(writes) = &state.peer_write {
                        writes.status(&mut result);
                    }
                    result["peer_data_only"] = json!(state.peer.roles.data_only);
                }
                if op == "read" {
                    if let Some(encoded) = result["data"].as_str() {
                        // This is our own padded base64 output, not client input.
                        let bytes = encoded.len() / 4 * 3
                            - (encoded.len() - encoded.trim_end_matches('=').len());
                        state
                            .rpc_read_bytes
                            .fetch_add(bytes as u64, Ordering::Relaxed);
                    }
                } else if op == "write" {
                    if let Some(bytes) = result["written"].as_u64() {
                        state.rpc_write_bytes.fetch_add(bytes, Ordering::Relaxed);
                        state.rpc_writes.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if mutating(op) || matches!(op, "upload_complete" | "write_commit" | "clone") {
                    let ino = result
                        .get("ino")
                        .and_then(Value::as_u64)
                        .or_else(|| {
                            result
                                .get("stat")
                                .and_then(|s| s.get("ino"))
                                .and_then(Value::as_u64)
                        })
                        .or_else(|| args.get("ino").and_then(Value::as_u64))
                        .unwrap_or(0);
                    let new_gen = if ino != 0 {
                        state
                            .fs
                            .read()
                            .ok()
                            .and_then(|fs| fs.inode(ino).ok().map(|n| n.generation))
                            .unwrap_or(0)
                    } else {
                        0
                    };
                    match op {
                        "write" | "truncate" | "fallocate" | "write_commit" => {
                            state.coherence.emit_data_changed(0, ino, new_gen);
                        }
                        "setattr" if args.get("size").is_some() => {
                            state.coherence.emit_data_changed(0, ino, new_gen);
                        }
                        "setattr" | "acl_set" | "xattr_set" | "xattr_remove" => {
                            state.coherence.emit_attr_changed(0, ino, new_gen);
                        }
                        _ => {
                            let resolve_parent_and_name = |raw_path: &str| {
                                let trimmed = raw_path.trim_end_matches('/');
                                let parent = trimmed
                                    .rsplit_once('/')
                                    .map(|(a, _)| if a.is_empty() { "/" } else { a })
                                    .unwrap_or("/");
                                let parent_ino = state
                                    .coherence
                                    .resolve_nearest_existing_ino_faultable(&state.fs, parent);
                                let name = trimmed
                                    .rsplit('/')
                                    .next()
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned);
                                let dir_gen = state
                                    .fs
                                    .read()
                                    .ok()
                                    .and_then(|fs| fs.inode(parent_ino).ok().map(|n| n.generation))
                                    .unwrap_or(0);
                                (parent_ino, name, dir_gen)
                            };
                            if op == "rename" {
                                if let Some(src_path) = args.get("source").and_then(Value::as_str) {
                                    let (old_parent, old_name, old_dir_gen) =
                                        resolve_parent_and_name(src_path);
                                    state.coherence.emit_entry_changed(
                                        0,
                                        old_parent,
                                        ino,
                                        None,
                                        old_name,
                                        new_gen,
                                        old_dir_gen,
                                    );
                                }
                            }
                            let (parent_ino, name, dir_gen) = args
                                .get("path")
                                .or_else(|| args.get("target"))
                                .and_then(Value::as_str)
                                .map(resolve_parent_and_name)
                                .unwrap_or((1, None, 0));
                            state.coherence.emit_entry_changed(
                                0, parent_ino, ino, None, name, new_gen, dir_gen,
                            );
                        }
                    }
                }
                Ok(result)
            }
            Err(error) => {
                if capability_get && error.code == libc::ENODATA {
                    state
                        .timings
                        .capability_absent
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(error)
            }
        };
        return send_rpc_result(state, stream, result, keep_alive);
    }
    if r.path == "/usage.md" {
        response(
            stream,
            200,
            "text/markdown; charset=utf-8",
            include_bytes!("../../../usage.md"),
        )?;
        return Ok(());
    }
    if r.path == "/openapi.json" {
        response(
            stream,
            200,
            "application/json",
            include_bytes!("../../../doc/openapi.json"),
        )?;
        return Ok(());
    }
    if r.path.starts_with("/api/") {
        return Err(Error::new(libc::ENOENT, "API route missing"));
    }
    if r.method != "GET" {
        return Err(Error::new(libc::EINVAL, "method not supported"));
    }
    if let Some(root) = &state.web_dir {
        let path = percent_decode(r.path.split('?').next().unwrap_or("/"))?;
        if path.split('/').any(|p| p == "..") || path.as_bytes().contains(&0) {
            return Err(Error::new(libc::EACCES, "invalid asset path"));
        }
        let root = root.canonicalize()?;
        let requested = root.join(path.trim_start_matches('/'));
        let file = if requested.is_file() {
            requested
        } else {
            root.join("index.html")
        };
        let file = file.canonicalize()?;
        if !file.starts_with(&root) {
            return Err(Error::new(libc::EACCES, "asset escape"));
        }
        let size = fs::metadata(&file)?.len();
        if size > 16 << 20 {
            return Err(Error::new(libc::EFBIG, "asset size"));
        }
        let mime = match file.extension().and_then(|v| v.to_str()) {
            Some("js") => "text/javascript",
            Some("css") => "text/css",
            Some("svg") => "image/svg+xml",
            Some("ico") => "image/x-icon",
            _ => "text/html; charset=utf-8",
        };
        response(stream, 200, mime, &fs::read(file)?)?;
        return Ok(());
    }
    Err(Error::new(libc::ENOENT, "route missing"))
}

fn peer_plan_batch_framing(request: &Request) -> Result<()> {
    if request.method != "POST"
        || request.headers.get("content-type").map(String::as_str) != Some("application/json")
        || !request.headers.contains_key("content-length")
    {
        return Err(Error::new(
            libc::EINVAL,
            "peer plan batch requires a framed JSON POST",
        ));
    }
    Ok(())
}
fn admit_connection(
    tx: &mpsc::SyncSender<TcpStream>,
    mut stream: TcpStream,
) -> std::result::Result<(), mpsc::TrySendError<TcpStream>> {
    // Keep at most one new socket in hand while the bounded worker queue drains.
    // This delays admission without parsing or replaying any request.
    let deadline = Instant::now() + Duration::from_millis(250);
    loop {
        match tx.try_send(stream) {
            Err(mpsc::TrySendError::Full(waiting)) if Instant::now() < deadline => {
                stream = waiting;
                std::thread::sleep(Duration::from_millis(2));
            }
            result => return result,
        }
    }
}

/// Count and (>=5 s throttled) log an OPEN(ino) that failed with ENOENT.
/// The line carries the ino so the client's open_enoent/pin counters line up.
/// Callers that already hold the Fs write guard must use the `_locked` form:
/// std RwLock is not reentrant, so re-acquiring the read lock deadlocks.
pub(crate) fn note_open_ino_enoent(state: &State, ino: u64) {
    let (active, hits) = state
        .fs
        .read()
        .map(|fs| (fs.zombie_active(), fs.zombie_graced_opens()))
        .unwrap_or((0, 0));
    note_open_ino_enoent_with(state, ino, active, hits);
}

pub(crate) fn note_open_ino_enoent_locked(state: &State, fs: &Fs, ino: u64) {
    note_open_ino_enoent_with(state, ino, fs.zombie_active(), fs.zombie_graced_opens());
}

fn note_open_ino_enoent_with(state: &State, ino: u64, active: usize, hits: u64) {
    state.open_ino_enoent.fetch_add(1, Ordering::Relaxed);
    let mut last = state
        .zombie_log
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if last.elapsed() < Duration::from_secs(5) {
        return;
    }
    *last = Instant::now();
    eprintln!("dtfs open(ino={ino}) -> ENOENT grace_active={active} grace_open_hits={hits}");
}

/// Maximum expired zombies reaped per `state.fs.lock()` acquisition in
/// [`expire_zombies`]. Matches `REMOVE_TREE_CHUNK_OPS` (512) so a 100k+
/// zombie expiration wave after a Bazel execroot unlink storm releases the
/// exclusive metadata lock every few milliseconds and drops removed
/// `Arc<Inode>` allocations off-lock.
const ZOMBIE_REAP_CHUNK_LIMIT: usize = 512;
/// Upper bound on bounded chunks drained per 1 s sweep tick (~131k zombies/tick)
/// so the claim-sweeper thread also stays responsive to claim/session expiry.
const ZOMBIE_REAP_MAX_CHUNKS_PER_TICK: usize = 256;

/// Background cold-page evictor: when `hot_inode_pages_max > 0` and clean hot
/// pages exceed the RAM budget (e.g. after a read-only cold fault storm), detach
/// oldest clean hot pages back to the cold directory under a brief `fs.lock()`
/// and drop their 4096-inode maps strictly **off-lock**, followed by throttled
/// `malloc_trim(0)`.
pub(crate) fn maybe_evict_cold_pages(state: &State) -> usize {
    let over_budget = state.fs.read().is_ok_and(|fs| {
        let cap = fs.limits.hot_inode_pages_max;
        cap > 0 && fs.hot_page_count() > cap
    });
    if !over_budget {
        return 0;
    }
    let dropped = {
        let Ok(mut fs) = state.fs.lock() else {
            return 0;
        };
        fs.evict_cold_pages_deferred()
    };
    let evicted = dropped.len();
    drop(dropped);
    page_store::maybe_trim_heap_after_eviction(evicted);
    evicted
}

/// Periodic zombie sweep: drop inodes whose rename-over/unlink grace expired
/// and which have no open handles, releasing `state.fs.lock()` between bounded
/// chunks so concurrent gRPC metadata RPCs never stall behind a large unlink
/// expiry burst. The log line is throttled to >=5 s.
fn expire_zombies(state: &State) {
    expire_zombies_at(state, Instant::now());
}

fn expire_zombies_at(state: &State, now: Instant) -> usize {
    // O(1) read-lock pre-check: skip exclusive `state.fs.lock()` entirely when
    // there are no active zombies or when the oldest queued zombie has not yet
    // reached `zombie_grace`.
    let (mut active, mut created, mut graced, mut grace_ms, has_expired) = {
        let Ok(fs) = state.fs.read() else {
            return 0;
        };
        let active = fs.zombie_active();
        if active == 0 {
            return 0;
        }
        (
            active,
            fs.zombie_created(),
            fs.zombie_graced_opens(),
            fs.zombie_grace().as_millis() as u64,
            fs.has_expired_zombies(now),
        )
    };
    let mut reaped = 0usize;
    if has_expired {
        for _ in 0..ZOMBIE_REAP_MAX_CHUNKS_PER_TICK {
            let (chunk_reaped, has_more, dropped) = {
                let Ok(mut fs) = state.fs.lock() else {
                    return reaped;
                };
                let (r, more, dropped) =
                    fs.reap_expired_zombies_bounded(now, ZOMBIE_REAP_CHUNK_LIMIT);
                active = fs.zombie_active();
                created = fs.zombie_created();
                graced = fs.zombie_graced_opens();
                grace_ms = fs.zombie_grace().as_millis() as u64;
                (r, more, dropped)
            };
            // Free removed `Arc<Inode>` allocations outside `state.fs.lock()`.
            drop(dropped);
            reaped += chunk_reaped;
            if !has_more {
                break;
            }
            std::thread::yield_now();
        }
    }
    if reaped == 0 && active == 0 {
        return 0;
    }
    let mut last = state
        .zombie_log
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if last.elapsed() < Duration::from_secs(5) {
        return reaped;
    }
    *last = Instant::now();
    eprintln!(
        "dtfs zombie active={active} created={created} graced_opens={graced} reaped={reaped} grace_ms={grace_ms}"
    );
    reaped
}
/// Delay before the next periodic checkpoint attempt after `consecutive`
/// back-to-back failures: exponential from the configured interval, capped at
/// [`CHECKPOINT_RETRY_MAX`]. A failed round may have burned an O(tree) capture
/// plus a partial segment encode; retrying it at the base interval with no
/// client traffic is exactly the unbounded idle-CPU loop B10 window 8 exposed.
fn checkpoint_retry_delay(interval: Duration, consecutive: u32) -> Duration {
    const CHECKPOINT_RETRY_MAX: Duration = Duration::from_secs(60);
    let factor = 1u32 << consecutive.min(6);
    interval.saturating_mul(factor).min(CHECKPOINT_RETRY_MAX)
}

fn validate_max_connections(max_connections: usize) -> Result<()> {
    if max_connections == 0 || max_connections > MAX_CONNECTIONS_CAP {
        return Err(Error::new(
            libc::EINVAL,
            format!("max_connections outside 1..={MAX_CONNECTIONS_CAP}"),
        ));
    }
    Ok(())
}

fn clamp_max_connections_for_nofile(configured: usize, rlim_cur: Option<u64>) -> usize {
    let Some(limit) = rlim_cur else {
        return configured.clamp(1, MAX_CONNECTIONS_CAP);
    };
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let usable = if limit > 512 {
        limit - 256
    } else {
        (limit / 2).max(32)
    };
    configured.min(usable).clamp(1, MAX_CONNECTIONS_CAP)
}

fn clamp_max_connections_to_nofile(configured: usize) -> usize {
    #[cfg(unix)]
    {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0
            && rlim.rlim_cur != libc::RLIM_INFINITY
        {
            return clamp_max_connections_for_nofile(configured, Some(rlim.rlim_cur as u64));
        }
    }
    configured.clamp(1, MAX_CONNECTIONS_CAP)
}

/// Enable OS-level TCP keepalive probes on an accepted async socket so
/// dead/partitioned pods release connection permits cleanly.
pub(crate) fn set_tcp_keepalive(
    stream: &tokio::net::TcpStream,
    idle_secs: i32,
    interval_secs: i32,
    count: i32,
) {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let enable: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                &enable as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            #[cfg(target_os = "linux")]
            {
                let idle: libc::c_int = idle_secs;
                let intvl: libc::c_int = interval_secs;
                let cnt: libc::c_int = count;
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_KEEPIDLE,
                    &idle as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_KEEPINTVL,
                    &intvl as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_KEEPCNT,
                    &cnt as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (idle_secs, interval_secs, count);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (stream, idle_secs, interval_secs, count);
    }
}

/// Bind a TCP listener and raise its accept backlog to match `backlog`
/// (clamped to `[128, 16384]`), avoiding SYN/accept drops under multi-client fanout.
pub(crate) fn bind_listener(addr: &str, backlog: usize) -> std::io::Result<std::net::TcpListener> {
    let listener = std::net::TcpListener::bind(addr)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let clamped = backlog.clamp(128, MAX_CONNECTIONS_CAP) as libc::c_int;
        if unsafe { libc::listen(listener.as_raw_fd(), clamped) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(listener)
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (initialize, path) = match args.as_slice() {
        [path] => (false, path),
        [flag, path] if flag == "--init-bos-layout" => (true, path),
        _ => return Err(Error::new(libc::EINVAL, "usage: dtfs-server [--init-bos-layout] CONFIG.json")),
    };
    let bytes = fs::read(path)?;
    if bytes.len() > 1 << 20 {
        return Err(Error::new(libc::EFBIG, "config too large"));
    }
    let cfg: Config = serde_json::from_slice(&bytes)?;
    validate_checkpoint_interval(cfg.checkpoint_interval_ms)?;
    if cfg.pressure_wait_ms > MAX_PRESSURE_WAIT_MS {
        return Err(Error::new(
            libc::EINVAL,
            format!("pressure_wait_ms must be 0..={MAX_PRESSURE_WAIT_MS}"),
        ));
    }
    if cfg.zombie_grace_ms > MAX_ZOMBIE_GRACE_MS {
        return Err(Error::new(
            libc::EINVAL,
            format!("zombie_grace_ms must be 0..={MAX_ZOMBIE_GRACE_MS}"),
        ));
    }
    validate_max_connections(cfg.max_connections)?;
    let mut cfg = cfg;
    let clamped_conns = clamp_max_connections_to_nofile(cfg.max_connections);
    if clamped_conns < cfg.max_connections {
        eprintln!(
            "dtfs max_connections clamped by RLIMIT_NOFILE: requested={} effective={}",
            cfg.max_connections, clamped_conns
        );
        cfg.max_connections = clamped_conns;
    }
    cfg.limits.zombie_grace_ms = cfg.zombie_grace_ms;
    apply_profile(&mut cfg)?;
    if cfg.metadata_only {
        cfg.direct_bos = true;
        cfg.limits.hot_bytes = cfg.limits.hot_bytes.min(32 * 1024 * 1024);
        // S-P1-3: Raise metadata_only inflight cap from 32 MiB to 256 MiB so
        // high-concurrency Direct-BOS commit batches and 20 GiB uploads are
        // not artificially throttled.
        cfg.limits.inflight_bytes = cfg.limits.inflight_bytes.min(256 * 1024 * 1024);
        cfg.limits.max_request_bytes = cfg
            .limits
            .max_request_bytes
            .min(cfg.limits.inflight_bytes as usize);
        cfg.raw_write_wait_ms = 0;
        cfg.raw_extent_upload_workers = 0;
        cfg.limits.volatile_packed_writes = false;
        cfg.limits.volatile_raw_extents = false;
    }
    if cfg.direct_bos {
        if cfg.gc.sweep_data {
            cfg.gc.grace_seconds = cfg
                .gc
                .grace_seconds
                .max(dtfs_core::direct::DIRECT_MIN_GC_GRACE_SECS);
        }
        eprintln!(
            "dtfs direct-bos: enabled=true metadata_only={} gc_grace_secs={}",
            cfg.metadata_only, cfg.gc.grace_seconds
        );
    }
    let direct_layout = direct_api::build_storage_layout(
        &bytes,
        cfg.local_backend.as_deref(),
        cfg.gc.grace_seconds,
        cfg.metadata_only,
    )?;
    let mut direct = direct_api::DirectApi::new(cfg.direct_bos, cfg.metadata_only, direct_layout);
    // Profile floors mutate Limits, so validate the final budgets and enforce
    // the runtime ledger before any allocation starts.
    cfg.limits.validate()?;
    validate_memory_ledger(&cfg)?;
    let admission = admission::Controller::new(&cfg.admission, cfg.limits.memory_bytes)?;
    let fsync_mode = flush::FsyncMode::parse(&cfg.fsync)?;
    let exclusive_enforcement = claim::Enforcement::parse(&cfg.exclusive_enforcement)?;
    let mut claims = claim::Registry::new(exclusive_enforcement);
    claims.set_allow_root(cfg.claim_root_allow);
    eprintln!(
        "dtfs write policy: fsync={} exclusive_enforcement={} claim_root_allow={} dirty_warn_ms={} dirty_reject_ms={} pending_bytes={} retry_after_secs={} pressure_wait_ms={}",
        fsync_mode.as_str(),
        exclusive_enforcement.as_str(),
        cfg.claim_root_allow,
        admission.resolved().dirty_warn_ms,
        admission.resolved().dirty_reject_ms,
        admission.resolved().pending_bytes,
        cfg.admission.retry_after_secs,
        cfg.pressure_wait_ms,
    );
    let roles = peer::Roles {
        plans: cfg.peer_read_plans,
        data_only: cfg.peer_data_only,
    };
    roles.validate(
        cfg.native_listen.is_some(),
        cfg.web_dir.is_some(),
        cfg.raw_write_wait_ms,
        cfg.s3.is_some() != cfg.local_backend.is_some(),
    )?;
    if cfg.raw_extent_upload_workers > raw_extent_upload::MAX_WORKERS
        || (cfg.raw_extent_upload_workers != 0
            && (!cfg.limits.volatile_raw_extents || roles.data_only))
    {
        return Err(Error::new(
            libc::EINVAL,
            "raw_extent_upload_workers must be 0..32 and requires authority volatile raw extents",
        ));
    }
    if roles.data_only && cfg.limits.inflight_bytes < peer::RESERVATION_BYTES {
        return Err(Error::new(
            libc::EINVAL,
            "peer inflight budget cannot admit one bounded extent read",
        ));
    }
    if cfg.workers == 0 || cfg.workers > 64 {
        return Err(Error::new(libc::EINVAL, "workers must be 1..64"));
    }
    if cfg.production && cfg.checkpoint_disabled {
        return Err(Error::new(
            libc::EINVAL,
            "checkpoint_disabled cannot be set in production",
        ));
    }
    let write_settings = cfg
        .peer_write
        .as_ref()
        .map(|config| peer_write::Settings::load(config, roles))
        .transpose()?;
    if write_settings
        .as_ref()
        .is_some_and(|settings| settings.authority() && settings.page_bundles())
        && (!cfg.limits.page_overwrites || !cfg.limits.checkpoint_group_packs)
    {
        return Err(Error::new(
            libc::EINVAL,
            "peer page commits require page overwrites and group packs",
        ));
    }
    let sharded = matches!(cfg.s3, Some(StorageConfig::Sharded(_)));
    if initialize && (!sharded || roles.data_only) {
        return Err(Error::new(libc::EINVAL, "BOS initialization requires a sharded metadata authority"));
    }
    let backend: Arc<dyn Backend> = match (cfg.s3, cfg.local_backend) {
        (Some(StorageConfig::Single(s)), None) => {
            let shard_namespace = s.prefix.starts_with("dtfs/") || s.prefix.starts_with("dtfs-ci-prod/");
            let backend = S3Backend::new(s)?;
            if shard_namespace && backend.exists(LAYOUT_KEY)? {
                return Err(Error::new(libc::EINVAL, "single bucket configuration points at a sharded layout"));
            }
            Arc::new(backend)
        }
        (Some(StorageConfig::Sharded(layout)), None) => Arc::new(layout.open(initialize)?),
        (None, Some(p)) => Arc::new(FileBackend::new(p)?),
        _ => return Err(Error::new(libc::EINVAL, "configure exactly one backend")),
    };
    let backend: Arc<dyn Backend> = match cfg.read_cache.as_ref() {
        Some(settings) => {
            settings.validate()?;
            if read_cache::overlaps(&settings.path, &cfg.cache_dir) {
                return Err(Error::new(
                    libc::EINVAL,
                    "read_cache.path must not overlap cache_dir",
                ));
            }
            read_cache::wrap(backend, settings)?
        }
        None => backend,
    };
    let chunk_backend = if let Some(settings) = write_settings.as_ref().filter(|s| s.authority()) {
        staged_backend::wrap(
            backend.clone(),
            settings.endpoints().to_vec(),
            settings.token().expect("authority token").to_owned(),
        )?
    } else {
        backend.clone()
    };
    let cold_cache_dir = cfg.cache_dir.clone();
    let chunks = Arc::new(Chunks::new_with_physical_limit(
        cfg.cache_dir,
        chunk_backend,
        cfg.limits.hot_bytes,
        cfg.limits.disk_bytes,
        cfg.limits.disk_physical_bytes,
    )?);
    chunks.set_verify_reads(cfg.limits.verify_reads);
    direct.set_chunks(chunks.clone());
    let peer = peer::Peer::new(roles, chunks.clone()).with_socket_pin_budget(cfg.limits.hot_bytes);
    // Admission v2: one resolution drives both gates — the controller's
    // reject stage and the core durability backstop that would otherwise
    // shadow it — plus the warn stage and the tier-1 pending-bytes bound.
    let mut limits = cfg.limits.clone();
    let resolved = admission.resolved();
    limits.admission_dirty_age_ms = resolved.dirty_reject_ms;
    limits.admission_dirty_warn_ms = resolved.dirty_warn_ms;
    limits.admission_pending_bytes = resolved.pending_bytes;
    limits.checkpoint_segmented = cfg.checkpoint_segmented;
    limits.checkpoint_segment_inodes = cfg.checkpoint_segment_inodes;
    limits.checkpoint_segment_parallel = cfg.checkpoint_segment_parallel;
    let mut filesystem = Fs::new(chunks.clone(), limits)?;
    filesystem.set_metadata_only(cfg.metadata_only);
    // A08 durable-root publication fencing: install the configured policy
    // before the capability probe and before any checkpoint can publish.
    cfg.fencing.validate()?;
    filesystem.configure_fencing(cfg.fencing.clone())?;
    // Mount-prefetch machinery (2026-11-16): bounded hot-file counting inside
    // Fs plus the server-side metadata cache used by List/Lookup/prefetch.
    cfg.hot.validate()?;
    cfg.prefetch.validate()?;
    cfg.meta_cache.validate()?;
    let hot_counts = if cfg.hot.enabled && cfg.hot.entries > 0 {
        Some(Arc::new(dtfs_core::hot::HotCounts::new(
            cfg.hot.entries,
            cfg.hot.epoch(),
        )))
    } else {
        None
    };
    if let Some(hot) = &hot_counts {
        filesystem.set_hot_counts(hot.clone());
    }
    let meta_cache = Arc::new(meta_cache::MetaCache::new(cfg.meta_cache)?);
    eprintln!(
        "dtfs prefetch: hot_entries={} hot_memory_mib={} epoch_ms={} meta_cache_entries={} meta_cache_mib={} prefetch={}",
        hot_counts.as_ref().map(|hot| hot.entries_limit()).unwrap_or(0),
        hot_counts.as_ref().map(|hot| hot.memory_bytes() >> 20).unwrap_or(0),
        cfg.hot.epoch_ms,
        cfg.meta_cache.entries,
        cfg.meta_cache.bytes >> 20,
        cfg.prefetch.enabled as u8,
    );
    // A08: probe the backend's conditional-write capability once at startup
    // (cached for the process), so `fencing.require_conditional=true` refuses
    // to start instead of failing the first checkpoint. The probe runs after
    // BOS layout initialization has verified an empty prefix.
    if !roles.data_only && !cfg.checkpoint_disabled {
        let capability = filesystem.probe_fencing()?;
        eprintln!("dtfs fencing: capability={capability}");
    }
    if sharded {
        let initialized = match backend.get(READY_KEY, 64) {
            Ok(marker) if marker == b"dtfs-initialized-v1" => true,
            Ok(_) => return Err(Error::new(libc::EIO, "invalid BOS initialization marker")),
            Err(err) if initialize && err.code == libc::ENOENT => false,
            Err(err) => return Err(err),
        };
        if !roles.data_only && !filesystem.recover()? {
            if initialized {
                return Err(Error::new(libc::EIO, "initialized BOS layout has lost metadata/current"));
            }
            // The initializer's genesis pointer move is fenced (A08): a
            // conditional conflict is a race lost to another initializer
            // (EEXIST), and the epoch fallback reports the same loss as
            // ESTALE. Both mean "concurrent initialization won".
            match filesystem.sync() {
                Ok(()) => {}
                Err(err) if matches!(err.code, libc::EEXIST | libc::ESTALE) => {}
                Err(err) => return Err(err),
            }
            if !filesystem.recover()? {
                return Err(Error::new(libc::EIO, "BOS genesis checkpoint unreadable"));
            }
        }
        if initialize {
            if !initialized {
                match backend.put(READY_KEY, b"dtfs-initialized-v1") {
                    Ok(()) => {}
                    Err(err) if err.code == libc::EEXIST => {}
                    Err(err) => return Err(err),
                }
                if backend.get(READY_KEY, 64)? != b"dtfs-initialized-v1" {
                    return Err(Error::new(libc::EIO, "BOS initialization marker readback mismatch"));
                }
            }
            println!("BOS layout and durable root verified");
            return Ok(());
        }
    } else if !roles.data_only {
        filesystem.recover()?;
    }
    let mut accounts = vec![];
    for user in cfg.users {
        if cfg.production && user.test_only {
            continue;
        }
        let password = std::env::var(&user.password_env).map_err(|_| {
            Error::new(
                libc::EACCES,
                "configured account password environment missing",
            )
        })?;
        if password.is_empty() {
            return Err(Error::new(libc::EINVAL, "empty password"));
        }
        let token = user
            .token_env
            .map(|e| {
                std::env::var(e)
                    .map_err(|_| Error::new(libc::EACCES, "configured token environment missing"))
            })
            .transpose()?;
        if token.as_deref() == Some("") {
            return Err(Error::new(libc::EINVAL, "empty token"));
        }
        let s3_secret = user
            .s3_secret_env
            .map(|e| {
                std::env::var(e).map_err(|_| Error::new(libc::EACCES, "S3 user secret missing"))
            })
            .transpose()?;
        accounts.push(Account {
            s3_secret,
            username: user.username,
            password,
            token,
            id: Identity {
                uid: user.uid,
                gid: user.gid,
                groups: vec![],
            },
        });
    }
    if accounts.is_empty() {
        return Err(Error::new(libc::EINVAL, "no active users configured"));
    }
    if roles.data_only
        && !accounts
            .iter()
            .any(|account| account.id.uid == 0 && account.token.is_some())
    {
        return Err(Error::new(
            libc::EINVAL,
            "peer-only requires an existing configured root bearer account",
        ));
    }
    if cfg.raw_write_wait_ms > 20000 {
        return Err(Error::new(
            libc::EINVAL,
            "raw_write_wait_ms must be 0..20000",
        ));
    }
    let raw_budget = if cfg.raw_write_wait_ms == 0 {
        0
    } else {
        cfg.limits.inflight_bytes / 2
    };
    let write_worker_stacks = cfg.workers.min(4) as u64 * 256 * 1024;
    if raw_budget != 0 {
        let minimum_raw = cfg.limits.max_request_bytes as u64
            + 4 * dtfs_core::model::CHUNK as u64
            + 65536
            + write_worker_stacks;
        let minimum_regular = cfg.limits.max_request_bytes as u64 * 7 + 65536;
        if raw_budget < minimum_raw || cfg.limits.inflight_bytes - raw_budget < minimum_regular {
            return Err(Error::new(
                libc::EINVAL,
                "inflight budget too small for separate raw write lane",
            ));
        }
    }
    let write_budget = if raw_budget == 0 {
        cfg.limits.inflight_bytes
    } else {
        raw_budget - write_worker_stacks
    };
    let raw_write_batch_enabled =
        !roles.data_only && write_budget >= raw_io::reservation_bytes(write_batch::MAX_BODY_BYTES)?;
    if cfg.raw_batch_spill_window && (!raw_write_batch_enabled || !cfg.limits.page_overwrites) {
        return Err(Error::new(
            libc::EINVAL,
            "raw batch spill windows require page overwrites and batch admission",
        ));
    }
    let inflight = Budget::new(cfg.limits.inflight_bytes - raw_budget);
    let raw_extent_uploads = if cfg.raw_extent_upload_workers == 0 {
        None
    } else {
        let uploads = raw_extent_upload::RawExtentUploads::new(
            chunks.clone(),
            cfg.raw_extent_upload_workers,
            inflight.clone(),
        )?;
        chunks.enable_volatile_extent_preupload();
        Some(uploads)
    };
    let peer_write = write_settings
        .map(|settings| {
            settings.validate_accounts(&accounts)?;
            peer_write::Writes::new(
                settings,
                backend,
                chunks,
                cfg.limits.hot_bytes,
                inflight.clone(),
            )
        })
        .transpose()?;
    let external_close_seq = filesystem.external_close_seq();
    let cold_nvme_bytes = cfg.cold_page_nvme_bytes.unwrap_or_else(|| {
        if cfg.limits.cold_mode() || filesystem.has_cold_pages() {
            page_store::DEFAULT_COLD_PAGE_NVME_BYTES
        } else {
            0
        }
    });
    let cold_raw_cache_bytes = cfg.cold_page_raw_cache_bytes.unwrap_or_else(|| {
        if cfg.limits.cold_mode() || filesystem.has_cold_pages() {
            page_store::DEFAULT_COLD_PAGE_RAW_CACHE_BYTES
        } else {
            0
        }
    });
    let page_store = Arc::new(page_store::PageStore::new_with_raw_cache(
        Some(cold_cache_dir),
        filesystem.chunks.backend().clone(),
        cold_nvme_bytes,
        cold_raw_cache_bytes,
    )?);
    let coherence = Arc::new(coherence::CoherenceHub::new());
    coherence.set_page_store(Arc::clone(&page_store));
    let state = Arc::new(State {
        direct,
        coherence,
        sync_recall_gate: Arc::new(coherence::SyncRecallGate::new(cfg.workers)),
        peer,
        peer_write,
        raw_extent_uploads,
        timings: Timings::default(),
        native_mounts: Mutex::new(BTreeMap::new()),
        cycle: Mutex::new(false),
        cycle_done: Condvar::new(),
        publish: Mutex::new(false),
        publish_done: Condvar::new(),
        checkpoint_write_v2: cfg.checkpoint_segmented,
        checkpoint_disabled: cfg.checkpoint_disabled,
        checkpoint_segments_put: AtomicU64::new(0),
        checkpoint_segments_dedup: AtomicU64::new(0),
        checkpoint_segments_reused: AtomicU64::new(0),
        checkpoint_attempts: AtomicU64::new(0),
        checkpoint_failures: AtomicU64::new(0),
        checkpoint_consecutive: AtomicU64::new(0),
        checkpoint_last_error: AtomicU64::new(0),
        checkpoint_backoff_ms: AtomicU64::new(0),
        checkpoint_interval: Duration::from_millis(cfg.checkpoint_interval_ms),
        checkpoint_retry_gate: Mutex::new(None),
        checkpoint_failed_generation: AtomicU64::new(0),
        checkpoint_gated_total: AtomicU64::new(0),
        gc_inflight: Arc::new(Mutex::new(std::collections::BTreeSet::new())),
        checkpoint_publish_window_ms_max: AtomicU64::new(0),
        checkpoint_progress: Condvar::new(),
        snapshot_op: Mutex::new(()),
        snapshot_op_rollback: Mutex::new(None),
        snapshot_local_only_total: AtomicU64::new(0),
        raw_write_budget: (raw_budget != 0).then(|| Budget::new(raw_budget)),
        raw_write_batch_enabled,
        raw_batch_spill_window: cfg.raw_batch_spill_window,
        admission,
        claims: Mutex::new(claims),
        snap_registry: Mutex::new(snap_registry::Registry::default()),
        kernel_snaps: Mutex::new(native::KernelSnapshots::default()),
        fsync_waiters: Arc::new(tokio::sync::Semaphore::new(FSYNC_LANES)),
        fsync_gate: Arc::new(FsyncGate::new(FSYNC_LANES)),
        fsync_mode,
        s3: Mutex::new(s3::S3::new(32 << 20, 64, cfg.limits.max_request_bytes)?),
        fs: FsCell::new(filesystem),
        page_store,
        accounts,
        sessions: Mutex::new(BTreeMap::new()),
        uploads: Mutex::new(BTreeMap::new()),
        downloads: Mutex::new(BTreeMap::new()),
        inflight,
        max_body: cfg.limits.max_request_bytes,
        web_dir: cfg.web_dir,
        requests: AtomicU64::new(0),
        errors: AtomicU64::new(0),
        rpc_read_bytes: AtomicU64::new(0),
        rpc_write_bytes: AtomicU64::new(0),
        rpc_dirty_rejections: AtomicU64::new(0),
        dirty_warn_logged: AtomicU64::new(0),
        rpc_stat: AtomicU64::new(0),
        rpc_writes: AtomicU64::new(0),
        grpc_inflight: AtomicU64::new(0),
        grpc_inflight_peak: AtomicU64::new(0),
        raw_write_queue_depth: AtomicU64::new(0),
        raw_write_queue_peak: AtomicU64::new(0),
        raw_read_inflight: AtomicU64::new(0),
        raw_read_inflight_peak: AtomicU64::new(0),
        native_read_requests: AtomicU64::new(0),
        native_write_requests: AtomicU64::new(0),
        native_fsync_requests: AtomicU64::new(0),
        native_read_bytes: AtomicU64::new(0),
        native_write_bytes: AtomicU64::new(0),
        wire_rx_bytes: AtomicU64::new(0),
        wire_tx_bytes: AtomicU64::new(0),
        native_reject_eagain: AtomicU64::new(0),
        native_reject_ebusy: AtomicU64::new(0),
        raw_io_requests: AtomicU64::new(0),
        raw_io_errors: AtomicU64::new(0),
        raw_write_batches: AtomicU64::new(0),
        raw_write_batch_items: AtomicU64::new(0),
        raw_batch_spill_windows: AtomicU64::new(0),
        raw_batch_spill_window_items: AtomicU64::new(0),
        raw_write_wait_timeouts: AtomicU64::new(0),
        raw_write_queue_rejections: AtomicU64::new(0),
        http_admission_rejections: AtomicU64::new(0),
        meta_single_ops: AtomicU64::new(0),
        meta_batch_requests: AtomicU64::new(0),
        meta_batch_items: AtomicU64::new(0),
        meta_batch_meta_items: AtomicU64::new(0),
        meta_batch_item_errors: AtomicU64::new(0),
        meta_batch_close_items: AtomicU64::new(0),
        meta_batch_close_errors: AtomicU64::new(0),
        native_meta_conn: Mutex::new(BTreeMap::new()),
        native_meta_conn_next: AtomicU64::new(1),
        external_close_seq,
        native_prune_seq: AtomicU64::new(0),
        dedup_clients: Mutex::new(BTreeMap::new()),
        pressure_wait: Duration::from_millis(cfg.pressure_wait_ms),
        pressure: PressureLog::new(),
        zombie_log: Mutex::new(
            Instant::now()
                .checked_sub(Duration::from_secs(6))
                .unwrap_or_else(Instant::now),
        ),
        open_ino_enoent: AtomicU64::new(0),
        checkpoint_capture_ms_max: AtomicU64::new(0),
        gc_runs: AtomicU64::new(0),
        gc_skipped_inflight: AtomicU64::new(0),
        gc_last_run_ns: AtomicU64::new(0),
        gc_candidates_last: AtomicU64::new(0),
        gc_live_last: AtomicU64::new(0),
        gc_deleted_total: AtomicU64::new(0),
        gc_dry_run: AtomicBool::new(cfg.gc.dry_run),
        gc_shadow_done: AtomicBool::new(false),
        metadata_objects_last: AtomicU64::new(0),
        metadata_bytes_last: AtomicU64::new(0),
        hot: hot_counts,
        meta_cache,
        prefetch: cfg.prefetch.clone(),
        prefetch_cursors: Mutex::new(prefetch::Cursors::new(
            cfg.prefetch.cursor_sessions as usize,
            cfg.prefetch.cursor_idle_ms,
        )),
        prefetch_permits: Arc::new(tokio::sync::Semaphore::new(PREFETCH_LANES)),
        prefetch_budget: Budget::new(if cfg.prefetch.enabled {
            cfg.prefetch.max_file_bytes + cfg.prefetch.max_meta_bytes.min(8 << 20)
        } else {
            0
        }),
        grpc_handles: Mutex::new(GrpcHandleTable::new()),
        prefetch_native_requests: AtomicU64::new(0),
        prefetch_requests: AtomicU64::new(0),
        prefetch_errors: AtomicU64::new(0),
        prefetch_dirs: AtomicU64::new(0),
        prefetch_entries: AtomicU64::new(0),
        prefetch_blob_files: AtomicU64::new(0),
        prefetch_blob_bytes: AtomicU64::new(0),
        prefetch_skipped_files: AtomicU64::new(0),
        prefetch_truncated: AtomicU64::new(0),
    });
    let listener = bind_listener(&cfg.listen, cfg.max_connections)?;
    if let Some(addr) = &cfg.native_listen {
        native::start(
            addr,
            state.clone(),
            cfg.native_workers,
            cfg.workers,
            cfg.max_connections,
        )?;
    }
    if let Some(addr) = cfg.fuse_listen.as_deref().filter(|addr| !addr.is_empty()) {
        fuse_grpc::start(addr, state.clone(), cfg.max_connections)?;
    }
    if let Some(addr) = cfg
        .coherence_listen
        .as_deref()
        .filter(|addr| !addr.is_empty())
    {
        coherence::start(addr, state.clone(), cfg.max_connections)?;
    }
    let (tx, rx) = mpsc::sync_channel::<TcpStream>((cfg.workers * 4).max(256));
    let rx = Arc::new(Mutex::new(rx));
    let idle = Arc::new(http_idle::IdleConnections::new(
        tx.clone(),
        cfg.max_connections,
    )?);
    let raw_lane = (cfg.raw_write_wait_ms != 0)
        .then(|| raw_wait::start(state.clone(), cfg.workers))
        .transpose()?;
    for _ in 0..cfg.workers {
        let raw_lane = raw_lane.clone();
        let wait_ms = cfg.raw_write_wait_ms;
        let state = state.clone();
        let rx = rx.clone();
        let idle = idle.clone();
        std::thread::spawn(move || loop {
            let stream = match rx.lock() {
                Ok(r) => r.recv(),
                Err(_) => return,
            };
            let Ok(mut stream) = stream else {
                return;
            };
            state.requests.fetch_add(1, Ordering::Relaxed);
            let parsed = parse(&mut stream, &state);
            let (mut request, reservation, buffer_drained) = match parsed {
                Ok(value) => value,
                Err(error) => {
                    finish_http(&state, stream, None, Err(error));
                    continue;
                }
            };
            let idle_permit = if can_keep_alive(&request, buffer_drained) {
                idle.try_reserve()
            } else {
                None
            };
            if let Some(lane) = raw_lane.as_ref().filter(|_| {
                !state.direct.metadata_only
                    && (request.is_write_batch()
                        || request
                            .raw_io
                            .is_some_and(|io| io.operation == raw_io::Operation::Write))
            }) {
                let user = match account(&state, &request) {
                    Ok(account) => account.id,
                    Err(error) => {
                        finish_http(&state, stream, None, Err(error));
                        continue;
                    }
                };
                let enqueued = Instant::now();
                let job = raw_wait::Job {
                    enqueued,
                    stream,
                    request,
                    reservation,
                    user,
                    idle: idle_permit,
                    deadline: Instant::now() + Duration::from_millis(wait_ms),
                };
                let queued = lane.try_send(job);
                if queued.is_ok() {
                    let depth = state.raw_write_queue_depth.fetch_add(1, Ordering::Relaxed) + 1;
                    state
                        .raw_write_queue_peak
                        .fetch_max(depth, Ordering::Relaxed);
                }
                if let Err(error) = queued {
                    state.raw_io_errors.fetch_add(1, Ordering::Relaxed);
                    state
                        .raw_write_queue_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    let job = match error {
                        mpsc::TrySendError::Full(job) | mpsc::TrySendError::Disconnected(job) => {
                            job
                        }
                    };
                    state
                        .http_admission_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    finish_http(
                        &state,
                        job.stream,
                        None,
                        Err(Error::new(
                            libc::EAGAIN,
                            "raw write queue unavailable before execution",
                        )),
                    );
                }
                continue;
            }
            let outcome = handle(&state, &mut request, &mut stream, idle_permit.is_some());
            drop(request);
            drop(reservation);
            finish_http(&state, stream, idle_permit, outcome);
        });
    }
    {
        // Dedicated lease sweeper: claims expire on their own TTL even if the
        // checkpoint thread is stalled or the server is data-only. Also
        // periodically trims excess clean hot inode pages in `DTFSC003` cold
        // mode (every 5 s) so read-only cold fault storms stay bounded in RAM.
        let state = state.clone();
        std::thread::Builder::new()
            .name("dtfs-claim-sweep".into())
            .spawn(move || {
                let mut sweep_ticks: u64 = 0;
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                    sweep_ticks = sweep_ticks.wrapping_add(1);
                    let _ = claim::reclaim_expired_claims(&state);
                    expire_zombies(&state);
                    coherence::reclaim_expired_sessions(&state);
                    state.coherence.try_repromote_idle(&state.fs);
                    if sweep_ticks % 5 == 0 {
                        maybe_evict_cold_pages(&state);
                    }
                }
            })?;
    }
    if !roles.data_only && cfg.gc.interval_seconds != 0 {
        let state = state.clone();
        let gc = cfg.gc.clone();
        let backend = state.fs.read()?.chunks.backend().clone();
        std::thread::Builder::new()
            .name("dtfs-metadata-gc".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(gc.interval_seconds.min(86_400)));
                if let Err(error) = metadata_gc_once(&state, backend.as_ref(), &gc) {
                    eprintln!("dtfs metadata-gc failed errno={}", error.code);
                    state.errors.fetch_add(1, Ordering::Relaxed);
                }
            })?;
    }
    if !roles.data_only && !cfg.checkpoint_disabled {
        let state = state.clone();
        let interval = Duration::from_millis(cfg.checkpoint_interval_ms);
        std::thread::Builder::new()
            .name("dtfs-checkpoint".into())
            .spawn(move || {
                let mut checkpoint_at = Instant::now() + interval;
                let mut clone_defer_since: Option<Instant> = None;
                loop {
                    // Keep mount-lease expiry responsive even with a longer
                    // checkpoint interval or a backoff wait.
                    std::thread::sleep(
                        checkpoint_at
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_secs(1)),
                    );
                    let _ = native::expire_mounts(&state);
                    if Instant::now() < checkpoint_at {
                        continue;
                    }
                    if clone_defer_since
                        .is_none_or(|t| t.elapsed() < Duration::from_secs(15))
                        && state
                            .fs
                            .read()
                            .is_ok_and(|fs| fs.clone_active_within(Duration::from_millis(2500)))
                    {
                        clone_defer_since.get_or_insert_with(Instant::now);
                        continue;
                    }
                    clone_defer_since = None;
                    // Attempt accounting, failure backoff and the shared
                    // retry gate live in `flush_through`, so the periodic
                    // loop, fsync and durable snapshot callers all obey one
                    // bound. The loop only schedules: base interval after a
                    // success, the recorded backoff after a failure.
                    match flush_state(&state) {
                        Ok(()) => {
                            checkpoint_at = Instant::now() + interval;
                        }
                        Err(_) => {
                            let delay = Duration::from_millis(
                                state.checkpoint_backoff_ms.load(Ordering::Relaxed),
                            )
                            .max(interval);
                            checkpoint_at = Instant::now() + delay;
                        }
                    }
                }
            })?;
    }
    if let Some(address) = &cfg.health_listen {
        health::start(address)?;
    }
    eprintln!(
        "dtfs-server listening on {} (single metadata authority)",
        cfg.listen
    );
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                if stream.set_nodelay(true).is_err() {
                    continue;
                }
                let admission = match idle.admit_fresh(stream) {
                    Ok(http_idle::FreshAdmission::Ready(stream)) => admit_connection(&tx, stream),
                    Ok(http_idle::FreshAdmission::Parked) => continue,
                    Ok(http_idle::FreshAdmission::Full(stream)) => {
                        Err(mpsc::TrySendError::Full(stream))
                    }
                    Err(_) => continue, // Peer/reset/socket setup failed before parsing.
                };
                if let Err(e) = admission {
                    match e {
                        mpsc::TrySendError::Full(mut s) => {
                            state
                                .http_admission_rejections
                                .fetch_add(1, Ordering::Relaxed);
                            let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
                            let payload = RpcFailure {
                                ok: false,
                                error: Error::new(libc::EBUSY, "connection admission full"),
                            };
                            if let Ok(body) = serde_json::to_vec(&payload) {
                                let _ = response_unavailable(
                                    &mut s,
                                    state.admission.retry_after_secs(),
                                    &body,
                                );
                            }
                        }
                        mpsc::TrySendError::Disconnected(_) => {
                            return Err(Error::new(libc::EIO, "workers unavailable"))
                        }
                    }
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("dtfs-server: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Minimal `State` for native/batch unit tests: real `Fs`, no accounts.
    pub(crate) fn state(fs: Fs, limits: &Limits) -> State {
        fs.chunks.set_verify_reads(limits.verify_reads);
        let peer = peer::Peer::new(peer::Roles::default(), fs.chunks.clone());
        let external_close_seq = fs.external_close_seq();
        let page_store = Arc::new(page_store::PageStore::new_ephemeral(
            fs.chunks.backend().clone(),
            if limits.cold_mode() || fs.has_cold_pages() {
                64 << 20
            } else {
                0
            },
        ));
        let coherence = Arc::new(coherence::CoherenceHub::new());
        coherence.set_page_store(Arc::clone(&page_store));
        State {
            direct: direct_api::DirectApi::disabled(),
            coherence,
            sync_recall_gate: Arc::new(coherence::SyncRecallGate::new(8)),
            peer,
            peer_write: None,
            raw_extent_uploads: None,
            timings: Timings::default(),
            native_mounts: Mutex::new(BTreeMap::new()),
            s3: Mutex::new(s3::S3::new(1 << 20, 8, 1 << 20).unwrap()),
            cycle: Mutex::new(false),
            cycle_done: Condvar::new(),
            publish: Mutex::new(false),
            publish_done: Condvar::new(),
            checkpoint_write_v2: false,
            checkpoint_disabled: false,
            checkpoint_segments_put: AtomicU64::new(0),
            checkpoint_segments_dedup: AtomicU64::new(0),
            checkpoint_segments_reused: AtomicU64::new(0),
            checkpoint_attempts: AtomicU64::new(0),
            checkpoint_failures: AtomicU64::new(0),
            checkpoint_consecutive: AtomicU64::new(0),
            checkpoint_last_error: AtomicU64::new(0),
            checkpoint_backoff_ms: AtomicU64::new(0),
            checkpoint_interval: Duration::from_millis(1000),
            checkpoint_retry_gate: Mutex::new(None),
            checkpoint_failed_generation: AtomicU64::new(0),
            checkpoint_gated_total: AtomicU64::new(0),
            gc_inflight: Arc::new(Mutex::new(std::collections::BTreeSet::new())),
            checkpoint_publish_window_ms_max: AtomicU64::new(0),
            checkpoint_progress: Condvar::new(),
            snapshot_op: Mutex::new(()),
            snapshot_op_rollback: Mutex::new(None),
            snapshot_local_only_total: AtomicU64::new(0),
            raw_write_budget: None,
            raw_write_batch_enabled: false,
            raw_batch_spill_window: false,
            admission: admission::Controller::new(
                &admission::Config::default(),
                limits.memory_bytes,
            )
            .unwrap(),
            claims: Mutex::new(claim::Registry::new(claim::Enforcement::Advisory)),
            snap_registry: Mutex::new(snap_registry::Registry::default()),
            kernel_snaps: Mutex::new(native::KernelSnapshots::default()),
            fsync_waiters: Arc::new(tokio::sync::Semaphore::new(FSYNC_LANES)),
            fsync_gate: Arc::new(FsyncGate::new(FSYNC_LANES)),
            fsync_mode: flush::FsyncMode::Durable,
            fs: FsCell::new(fs),
            page_store,
            accounts: vec![],
            sessions: Mutex::new(BTreeMap::new()),
            uploads: Mutex::new(BTreeMap::new()),
            downloads: Mutex::new(BTreeMap::new()),
            inflight: Budget::new(limits.inflight_bytes),
            max_body: limits.max_request_bytes,
            web_dir: None,
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            rpc_read_bytes: AtomicU64::new(0),
            rpc_write_bytes: AtomicU64::new(0),
            rpc_dirty_rejections: AtomicU64::new(0),
            dirty_warn_logged: AtomicU64::new(0),
            rpc_stat: AtomicU64::new(0),
            rpc_writes: AtomicU64::new(0),
            grpc_inflight: AtomicU64::new(0),
            grpc_inflight_peak: AtomicU64::new(0),
            raw_write_queue_depth: AtomicU64::new(0),
            raw_write_queue_peak: AtomicU64::new(0),
            raw_read_inflight: AtomicU64::new(0),
            raw_read_inflight_peak: AtomicU64::new(0),
            native_read_requests: AtomicU64::new(0),
            native_write_requests: AtomicU64::new(0),
            native_fsync_requests: AtomicU64::new(0),
            native_read_bytes: AtomicU64::new(0),
            native_write_bytes: AtomicU64::new(0),
            wire_rx_bytes: AtomicU64::new(0),
            wire_tx_bytes: AtomicU64::new(0),
            native_reject_eagain: AtomicU64::new(0),
            native_reject_ebusy: AtomicU64::new(0),
            raw_io_requests: AtomicU64::new(0),
            raw_io_errors: AtomicU64::new(0),
            raw_write_batches: AtomicU64::new(0),
            raw_write_batch_items: AtomicU64::new(0),
            raw_batch_spill_windows: AtomicU64::new(0),
            raw_batch_spill_window_items: AtomicU64::new(0),
            raw_write_wait_timeouts: AtomicU64::new(0),
            raw_write_queue_rejections: AtomicU64::new(0),
            http_admission_rejections: AtomicU64::new(0),
            meta_single_ops: AtomicU64::new(0),
            meta_batch_requests: AtomicU64::new(0),
            meta_batch_items: AtomicU64::new(0),
            meta_batch_meta_items: AtomicU64::new(0),
            meta_batch_item_errors: AtomicU64::new(0),
            meta_batch_close_items: AtomicU64::new(0),
            meta_batch_close_errors: AtomicU64::new(0),
            native_meta_conn: Mutex::new(BTreeMap::new()),
            native_meta_conn_next: AtomicU64::new(1),
            external_close_seq,
            native_prune_seq: AtomicU64::new(0),
            dedup_clients: Mutex::new(BTreeMap::new()),
            pressure_wait: Duration::from_millis(0),
            pressure: PressureLog::new(),
            zombie_log: Mutex::new(
                Instant::now()
                    .checked_sub(Duration::from_secs(6))
                    .unwrap_or_else(Instant::now),
            ),
            open_ino_enoent: AtomicU64::new(0),
            checkpoint_capture_ms_max: AtomicU64::new(0),
            gc_runs: AtomicU64::new(0),
            gc_skipped_inflight: AtomicU64::new(0),
            gc_last_run_ns: AtomicU64::new(0),
            gc_candidates_last: AtomicU64::new(0),
            gc_live_last: AtomicU64::new(0),
            gc_deleted_total: AtomicU64::new(0),
            gc_dry_run: AtomicBool::new(true),
            gc_shadow_done: AtomicBool::new(false),
            metadata_objects_last: AtomicU64::new(0),
            metadata_bytes_last: AtomicU64::new(0),
            hot: None,
            meta_cache: Arc::new(
                meta_cache::MetaCache::new(meta_cache::Config::default())
                    .expect("default meta cache config"),
            ),
            prefetch: prefetch::PrefetchConfig::default(),
            prefetch_cursors: Mutex::new(prefetch::Cursors::new(
                prefetch::PrefetchConfig::default().cursor_sessions as usize,
                prefetch::PrefetchConfig::default().cursor_idle_ms,
            )),
            prefetch_permits: Arc::new(tokio::sync::Semaphore::new(PREFETCH_LANES)),
            prefetch_budget: Budget::new(
                prefetch::PrefetchConfig::default().max_file_bytes
                    + prefetch::PrefetchConfig::default().max_meta_bytes.min(8 << 20),
            ),
            grpc_handles: Mutex::new(GrpcHandleTable::new()),
            prefetch_native_requests: AtomicU64::new(0),
            prefetch_requests: AtomicU64::new(0),
            prefetch_errors: AtomicU64::new(0),
            prefetch_dirs: AtomicU64::new(0),
            prefetch_entries: AtomicU64::new(0),
            prefetch_blob_files: AtomicU64::new(0),
            prefetch_blob_bytes: AtomicU64::new(0),
            prefetch_skipped_files: AtomicU64::new(0),
            prefetch_truncated: AtomicU64::new(0),
        }
    }
}

#[cfg(test)]
mod status_lock_tests {
    use super::*;
    use dtfs_core::{
        model::Limits,
        storage::{Chunks, FileBackend},
    };
    use std::sync::{mpsc, Barrier};
    use std::time::Duration;

    // A3-1 counterexample: the status enrichment must acquire `fs` BEFORE
    // `snap_registry`. The writer thread plays snapshot dispatch's legal
    // order (fs write guard, then the registry); the status thread runs the
    // real enrichment. Under the old inversion the status thread holds the
    // registry while waiting for `fs`, the writer waits for the registry, and
    // the watchdog below turns the deadlock into a failure.
    #[test]
    fn status_enrichment_takes_fs_before_registry() {
        let root = std::env::temp_dir().join(format!("dtfs-status-lock-{}", rand::random::<u64>()));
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
        let state = Arc::new(test_support::state(fs, &limits));

        let barrier = Arc::new(Barrier::new(2));
        let (tx, rx) = mpsc::channel();
        let writer = {
            let state = state.clone();
            let barrier = barrier.clone();
            let tx = tx.clone();
            std::thread::spawn(move || {
                let writer_guard = state.fs.lock().unwrap();
                barrier.wait();
                std::thread::sleep(Duration::from_millis(300));
                {
                    let _registry = lock(&state.snap_registry).unwrap();
                    std::thread::sleep(Duration::from_millis(100));
                }
                drop(writer_guard);
                let _ = tx.send(());
            })
        };
        let status = {
            let state = state.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                std::thread::sleep(Duration::from_millis(100));
                let mut value = serde_json::json!({});
                annotate_status(&state, &mut value).unwrap();
                assert!(value.get("snapshot_pending").is_some());
                let _ = tx.send(());
            })
        };
        for _ in 0..2 {
            rx.recv_timeout(Duration::from_secs(10))
                .expect("status must not take fs while holding the registry (A3-1)");
        }
        writer.join().unwrap();
        status.join().unwrap();
        std::fs::remove_dir_all(&root).ok();
    }
}

#[cfg(test)]
mod grpc_lease_tests {
    use super::*;
    use dtfs_core::{
        model::{Kind, Limits},
        storage::{Chunks, FileBackend},
    };

    // A3-26: handles leased to an expired claim mount are closed by the
    // reaper; other mounts keep their handles.
    #[test]
    fn claim_expiry_reclaims_grpc_handles() {
        let root = std::env::temp_dir().join(format!("dtfs-grpc-lease-{}", rand::random::<u64>()));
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
        let root_id = Identity::root();
        let ino = fs
            .create("/lease", Kind::File, 0o600, &root_id, None)
            .unwrap()
            .ino;
        let fh = fs.open(ino, libc::O_RDONLY, &root_id).unwrap();
        let base = fs.handles_live();
        let state = Arc::new(test_support::state(fs, &limits));
        {
            let mut handles = lock(&state.grpc_handles).unwrap();
            handles.insert(fh, (7, root_id.clone()));
            handles.insert(fh + 1_000_000, (9, root_id.clone()));
        }
        let closed =
            reap_grpc_handles(&state, &std::collections::BTreeSet::from([7u64])).unwrap();
        assert_eq!(closed, 1);
        assert_eq!(
            lock(&state.grpc_handles).unwrap().len(),
            1,
            "other mounts keep their handles"
        );
        assert_eq!(state.fs.read().unwrap().handles_live(), base - 1);
        std::fs::remove_dir_all(&root).ok();
    }
}

#[cfg(test)]
mod read_profile_tests {
    use super::*;
    use dtfs_core::{
        model::{Kind, Limits, CHUNK},
        storage::{Chunks, FileBackend},
    };
    use std::path::PathBuf;

    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dataset(hot_bytes: u64) -> (Directory, Arc<State>, u64) {
        let root =
            std::env::temp_dir().join(format!("dtfs-read-profile-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let limits = Limits {
            hot_bytes,
            ..Limits::default()
        };
        let backend = Arc::new(FileBackend::new(root.join("objects")).unwrap());
        let chunks = Chunks::new(
            root.join("cache"),
            backend,
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap();
        let mut fs = Fs::new(Arc::new(chunks), limits.clone()).unwrap();
        let owner = Identity::root();
        let ino = fs
            .create("/data", Kind::File, 0o644, &owner, None)
            .unwrap()
            .ino;
        // 64 MiB spread over 64 extents with distinct content per extent.
        for index in 0..64u64 {
            let mut chunk = vec![7u8; CHUNK];
            chunk[..8].copy_from_slice(&index.to_be_bytes());
            fs.write(ino, index * CHUNK as u64, &chunk, &owner, None)
                .unwrap();
        }
        (
            Directory(root),
            Arc::new(test_support::state(fs, &limits)),
            ino,
        )
    }

    /// Persist a 64 MiB dataset, then reopen the same cache/backend with a
    /// 2 MiB hot budget. The fresh hot map makes every access take the
    /// local-disk verified read path.
    fn cold_disk_dataset(verify_reads: bool) -> (Directory, Arc<State>, u64) {
        let root = std::env::temp_dir().join(format!("dtfs-read-cold-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let mut limits = Limits::default();
        limits.disk_bytes = 1 << 30;
        let backend = Arc::new(FileBackend::new(root.join("objects")).unwrap());
        {
            let chunks = Chunks::new(
                root.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap();
            let mut fs = Fs::new(Arc::new(chunks), limits.clone()).unwrap();
            let owner = Identity::root();
            let ino = fs
                .create("/data", Kind::File, 0o644, &owner, None)
                .unwrap()
                .ino;
            for index in 0..64u64 {
                let mut chunk = vec![7u8; CHUNK];
                chunk[..8].copy_from_slice(&index.to_be_bytes());
                fs.write(ino, index * CHUNK as u64, &chunk, &owner, None)
                    .unwrap();
            }
            fs.sync().unwrap();
        }
        let mut reopen = Limits::default();
        reopen.hot_bytes = 2 * CHUNK as u64;
        reopen.verify_reads = verify_reads;
        let chunks = Chunks::new(
            root.join("cache"),
            backend,
            reopen.hot_bytes,
            reopen.disk_bytes,
        )
        .unwrap();
        let mut fs = Fs::new(Arc::new(chunks), reopen.clone()).unwrap();
        assert!(fs.recover().unwrap());
        let ino = fs.resolve("/data", &Identity::root()).unwrap();
        (
            Directory(root),
            Arc::new(test_support::state(fs, &reopen)),
            ino,
        )
    }

    fn read_4k(state: &State, ino: u64, offset: u64) -> Result<usize> {
        let mut request = Request {
            method: "POST".into(),
            path: raw_io::PATH.into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
            raw_io: Some(raw_io::DataRequest {
                operation: raw_io::Operation::Read,
                inode: ino,
                handle: None,
                offset,
                size: 4096,
            }),
        };
        data_reply(state, &mut request, &Identity::root()).map(|data| data.len())
    }

    fn report(stem: &str, timing: &Timing) {
        eprintln!(
            "{stem}: p50={}us p90={}us p99={}us max={}us n={}",
            timing.percentile(50) / 1000,
            timing.percentile(90) / 1000,
            timing.percentile(99) / 1000,
            timing.maximum.load(Ordering::Relaxed) / 1000,
            timing.count.load(Ordering::Relaxed),
        );
    }

    #[test]
    fn raw_read_profile_reports_percentiles() {
        // Hot (memory-cache) dataset: all 64 extents fit the hot budget.
        let (_hot_dir, hot, ino) = dataset(128 << 20);
        for _ in 0..2000 {
            assert_eq!(read_4k(&hot, ino, 4096).unwrap(), 4096);
        }
        report("raw read hot single", &hot.timings.raw_read_total);
        report("  lock+prepare", &hot.timings.raw_read_lock);
        report("  lease payload", &hot.timings.raw_read_data);

        // 16 concurrent readers over the same hot dataset.
        let mut handles = Vec::new();
        for worker in 0..16u64 {
            let state = Arc::clone(&hot);
            handles.push(std::thread::spawn(move || {
                for index in 0..200u64 {
                    let offset = ((worker * 200 + index) % 64) * CHUNK as u64 + 4096;
                    assert_eq!(read_4k(&state, ino, offset).unwrap(), 4096);
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        report("raw read hot 16p total", &hot.timings.raw_read_total);
        eprintln!(
            "raw read hot 16p inflight peak={} chunk_hits={} chunk_reads={}",
            hot.raw_read_inflight_peak.load(Ordering::Relaxed),
            hot.fs.read().unwrap().chunks.hits.load(Ordering::Relaxed),
            hot.fs.read().unwrap().chunks.reads.load(Ordering::Relaxed),
        );
        // Percentiles are bucket upper bounds; the shared debug container can
        // land the estimate exactly on the 5 ms boundary under host load.
        assert!(
            hot.timings.raw_read_total.percentile(99) <= 5_000_000,
            "hot raw read p99 regression (p99 bucket above 5 ms)"
        );

        // Disk-cache dataset, performance policy (verify_reads=false): every
        // read misses the tiny hot budget and hits local disk without hashing.
        let (_disk_dir, disk, disk_ino) = cold_disk_dataset(false);
        for index in 0..50u64 {
            let offset = (index % 64) * CHUNK as u64 + 4096;
            assert_eq!(read_4k(&disk, disk_ino, offset).unwrap(), 4096);
        }
        report(
            "raw read disk (verify_reads=false)",
            &disk.timings.raw_read_total,
        );
        report("  lock+prepare", &disk.timings.raw_read_lock);
        report("  lease payload", &disk.timings.raw_read_data);
        eprintln!(
            "raw read disk perf chunk_hits={} chunk_reads={}",
            disk.fs.read().unwrap().chunks.hits.load(Ordering::Relaxed),
            disk.fs.read().unwrap().chunks.reads.load(Ordering::Relaxed),
        );
        assert!(
            disk.timings.raw_read_total.percentile(99) <= 2_000_000,
            "disk read perf-mode p99 regression"
        );

        // Same dataset with the verification policy re-enabled: one full-chunk
        // SHA-256 per 4K read (compat/verify profile).
        let (_verify_dir, verified, verified_ino) = cold_disk_dataset(true);
        for index in 0..20u64 {
            let offset = (index % 64) * CHUNK as u64 + 4096;
            assert_eq!(read_4k(&verified, verified_ino, offset).unwrap(), 4096);
        }
        report(
            "raw read disk (verify_reads=true)",
            &verified.timings.raw_read_total,
        );
    }
}

#[cfg(test)]
mod checkpoint_default_tests {
    use super::*;

    /// A dense single-directory million-entry shape serializes to ~408 B of
    /// logical checkpoint JSON per inode (measured 2026-11-19: 1,000,006
    /// inodes -> 407,669,413 bytes). The default segment width must keep a
    /// wide margin under the smallest shipped metadata budget
    /// (`config/server.performance.json` `metadata_bytes` = 112 MiB), because
    /// a segment whose logical payload exceeds that budget fails its encode
    /// with ENOMEM and checkpointing never publishes — permanently, until the
    /// directory shrinks. The previous 262,144 width measured ~102 MiB for
    /// this shape and reproducibly hit that failure.
    #[test]
    fn checkpoint_retry_backoff_is_exponential_and_capped() {
        let base = Duration::from_secs(1);
        let delays: Vec<u64> = (1..=9)
            .map(|consecutive| checkpoint_retry_delay(base, consecutive).as_secs())
            .collect();
        assert_eq!(delays, vec![2, 4, 8, 16, 32, 60, 60, 60, 60]);
        // A longer configured interval is still capped.
        assert_eq!(
            checkpoint_retry_delay(Duration::from_secs(30), 3).as_secs(),
            60
        );
        assert_eq!(checkpoint_retry_delay(base, 0), base);
    }

    #[test]
    fn default_segment_width_keeps_a_metadata_budget_margin() {
        let bytes_per_inode = 408u64;
        let performance_budget = 112u64 << 20;
        let segment = default_checkpoint_segment_inodes() * bytes_per_inode;
        assert!(
            segment * 4 <= performance_budget,
            "default segmented checkpoint range {segment} B must keep >=4x margin under {performance_budget} B"
        );
    }
}

#[cfg(test)]
mod http_tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn write_batch_route_preserves_signed_s3_keys() {
        let path = write_batch::PATH;
        let headers = |value: &str| BTreeMap::from([("authorization".into(), value.into())]);
        assert!(is_write_batch("POST", path, &headers("Bearer test")));
        assert!(is_write_batch("POST", path, &BTreeMap::new()));
        assert!(!is_write_batch(
            "POST",
            path,
            &headers("AWS4-HMAC-SHA256 Credential=test")
        ));
        assert!(!is_write_batch("GET", path, &headers("Bearer test")));
    }

    #[test]
    fn gc_protects_inflight_segments_of_failed_publish() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-gc-inflight-{}-{}",
            std::process::id(),
            dtfs_core::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let limits = Limits {
            checkpoint_segmented: true,
            checkpoint_segment_inodes: 16,
            ..Limits::default()
        };
        let backend: Arc<dyn Backend> =
            Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        let ino = fs
            .create("/a", Kind::File, 0o600, &root, None)
            .unwrap()
            .ino;
        fs.write(ino, 0, b"data!", &root, None).unwrap();
        fs.sync().unwrap();
        let state = test_support::state(fs, &limits);
        // Second publish: encode outside the gate (segments PUT for the new
        // content) but the publication never happens — the classic failed
        // checkpoint whose retry would re-reference the segments.
        let mut task = {
            let mut fs = state.fs.lock().unwrap();
            fs.write(ino, 0, b"next!", &root, None).unwrap();
            fs.prepare_checkpoint().unwrap().unwrap()
        };
        task.attach_inflight_metadata(state.gc_inflight.clone());
        let mut timings = dtfs_core::fs::CheckpointTimings::default();
        let pending = task.encode_timed(&mut timings).unwrap().unwrap();
        drop(pending);
        state
            .fs
            .lock()
            .unwrap()
            .finish_checkpoint(task.generation(), false);
        let backend = state.fs.read().unwrap().chunks.backend().clone();
        let before = dtfs_core::gc::list_metadata(backend.as_ref()).unwrap().len();
        let gc = GcConfig {
            interval_seconds: 1,
            dry_run: false,
            batch: 512,
            retain_roots: 24,
            grace_seconds: 0,
            shadow_first_cycle: false,
            sweep_data: false,
            data_batch: 512,
        };
        metadata_gc_once(&state, backend.as_ref(), &gc).unwrap();
        let protected = dtfs_core::gc::list_metadata(backend.as_ref()).unwrap().len();
        assert_eq!(
            protected, before,
            "in-flight segments of the failed publish must survive the sweep"
        );
        // Releasing the protection lets the next pass reclaim them.
        state.gc_inflight.lock().unwrap().clear();
        metadata_gc_once(&state, backend.as_ref(), &gc).unwrap();
        let after = dtfs_core::gc::list_metadata(backend.as_ref()).unwrap().len();
        assert!(after < protected, "unprotected orphan segments are reclaimed");
        // The durable generation still recovers cold with its content.
        let cold_chunks = Arc::new(
            Chunks::new(
                dir.join("cold"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut cold = Fs::new(cold_chunks, limits).unwrap();
        assert!(cold.recover().unwrap());
        let ino = cold.resolve("/a", &root).unwrap();
        assert_eq!(cold.read(ino, 0, 5, &root, false).unwrap(), b"data!");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn data_gc_does_not_block_checkpoint_publish_during_slow_list() {
        use std::sync::mpsc;

        struct SlowListBackend {
            inner: Arc<FileBackend>,
            list_entered: Mutex<Option<mpsc::Sender<()>>>,
            release_list: Mutex<Option<mpsc::Receiver<()>>>,
        }

        impl Backend for SlowListBackend {
            fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
                self.inner.get(key, max)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn put(&self, key: &str, value: &[u8]) -> Result<()> {
                self.inner.put(key, value)
            }
            fn name(&self) -> &str {
                "slow-list-test"
            }
            fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
                self.inner.list_prefix(prefix)
            }
            fn list_prefix_meta(&self, prefix: &str) -> Result<Vec<dtfs_core::storage::ListedObject>> {
                if prefix == "chunks/" {
                    if let Some(tx) = self.list_entered.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = self.release_list.lock().unwrap().take() {
                        let _ = rx.recv_timeout(Duration::from_secs(10));
                    }
                }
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

        let dir = std::env::temp_dir().join(format!(
            "dtfs-datagc-nonblock-{}-{}",
            std::process::id(),
            dtfs_core::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let limits = Limits {
            checkpoint_segmented: true,
            checkpoint_segment_inodes: 16,
            ..Limits::default()
        };
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let inner = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let backend: Arc<dyn Backend> = Arc::new(SlowListBackend {
            inner: inner.clone(),
            list_entered: Mutex::new(Some(entered_tx)),
            release_list: Mutex::new(Some(release_rx)),
        });
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        let orphan_data = b"orphan-chunk-data-to-sweep";
        let orphan_hash = dtfs_core::storage::digest(orphan_data);
        let ino_old = fs.create("/old", Kind::File, 0o600, &root, None).unwrap().ino;
        fs.write(ino_old, 0, orphan_data, &root, None).unwrap();
        fs.sync().unwrap();
        fs.unlink("/old", false, &root).unwrap();
        fs.sync().unwrap();
        assert!(inner.exists(&format!("chunks/{orphan_hash}")).unwrap());

        let state = Arc::new(test_support::state(fs, &limits));
        let gc = GcConfig {
            interval_seconds: 1,
            dry_run: false,
            batch: 512,
            retain_roots: 2,
            grace_seconds: 0,
            shadow_first_cycle: false,
            sweep_data: true,
            data_batch: 512,
        };
        let gc_state = state.clone();
        let gc_backend = backend.clone();
        let gc_thread = std::thread::spawn(move || metadata_gc_once(&gc_state, gc_backend.as_ref(), &gc));

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("data-gc must enter chunks/ listing");

        // While data-gc is blocked inside slow chunks/ listing, a full
        // checkpoint publish MUST proceed immediately without blocking on
        // state.publish!
        let fresh_data = b"written-during-data-gc-list";
        {
            let mut fs = state.fs.lock().unwrap();
            let ino_new = fs.create("/fresh", Kind::File, 0o600, &root, None).unwrap().ino;
            fs.write(ino_new, 0, fresh_data, &root, None).unwrap();
        }
        flush_state(&state).expect("checkpoint must not block behind data-gc listing");

        release_tx.send(()).unwrap();
        gc_thread.join().unwrap().unwrap();

        assert!(
            !inner.exists(&format!("chunks/{orphan_hash}")).unwrap(),
            "unreachable orphan chunk must be swept"
        );
        let cold_chunks = Arc::new(
            Chunks::new(
                dir.join("cold"),
                inner,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut cold = Fs::new(cold_chunks, limits).unwrap();
        assert!(cold.recover().unwrap());
        let ino = cold.resolve("/fresh", &root).unwrap();
        assert_eq!(
            cold.read(ino, 0, fresh_data.len(), &root, false).unwrap(),
            fresh_data
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn data_gc_concurrent_rewrite_waits_for_inflight_delete_and_survives_recovery() {
        use std::sync::mpsc;

        struct DeleteGateBackend {
            inner: Arc<FileBackend>,
            target_key: String,
            delete_entered: Mutex<Option<mpsc::Sender<()>>>,
            release_delete: Mutex<Option<mpsc::Receiver<()>>>,
        }

        impl Backend for DeleteGateBackend {
            fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
                self.inner.get(key, max)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn put(&self, key: &str, value: &[u8]) -> Result<()> {
                self.inner.put(key, value)
            }
            fn name(&self) -> &str {
                "delete-gate-test"
            }
            fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
                self.inner.list_prefix(prefix)
            }
            fn list_prefix_meta(&self, prefix: &str) -> Result<Vec<dtfs_core::storage::ListedObject>> {
                self.inner.list_prefix_meta(prefix)
            }
            fn delete_batch(&self, keys: &[String]) -> Result<()> {
                if keys.iter().any(|k| k == &self.target_key) {
                    if let Some(tx) = self.delete_entered.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = self.release_delete.lock().unwrap().take() {
                        let _ = rx.recv_timeout(Duration::from_secs(10));
                    }
                }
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

        let dir = std::env::temp_dir().join(format!(
            "dtfs-datagc-rewrite-race-{}-{}",
            std::process::id(),
            dtfs_core::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let limits = Limits {
            checkpoint_segmented: true,
            checkpoint_segment_inodes: 16,
            ..Limits::default()
        };
        let payload = vec![0xA5u8; dtfs_core::model::CHUNK];
        let hash = dtfs_core::storage::digest(&payload);
        let target_key = format!("chunks/{hash}");
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let inner = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let backend: Arc<dyn Backend> = Arc::new(DeleteGateBackend {
            inner: inner.clone(),
            target_key: target_key.clone(),
            delete_entered: Mutex::new(Some(entered_tx)),
            release_delete: Mutex::new(Some(release_rx)),
        });
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        let ino_old = fs.create("/old", Kind::File, 0o600, &root, None).unwrap().ino;
        fs.write(ino_old, 0, &payload, &root, None).unwrap();
        fs.sync().unwrap();
        fs.unlink("/old", false, &root).unwrap();
        fs.sync().unwrap();
        assert!(inner.exists(&target_key).unwrap());

        let state = Arc::new(test_support::state(fs, &limits));
        let gc = GcConfig {
            interval_seconds: 1,
            dry_run: false,
            batch: 512,
            retain_roots: 2,
            grace_seconds: 0,
            shadow_first_cycle: false,
            sweep_data: true,
            data_batch: 512,
        };
        let gc_state = state.clone();
        let gc_backend = backend.clone();
        let gc_thread = std::thread::spawn(move || metadata_gc_once(&gc_state, gc_backend.as_ref(), &gc));

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("data-gc must enter delete_batch for orphan chunk");

        // Concurrently re-write the EXACT same content hash while delete_batch
        // is mid-flight. begin_data_put must serialize behind inflight_deletes
        // so the fresh upload lands strictly AFTER delete_batch finishes.
        let writer_state = state.clone();
        let writer_payload = payload.clone();
        let (reborn_tx, reborn_rx) = mpsc::channel();
        let writer_thread = std::thread::spawn(move || {
            let root = Identity::root();
            {
                let mut fs = writer_state.fs.lock().unwrap();
                let ino = fs.create("/reborn", Kind::File, 0o600, &root, None).unwrap().ino;
                fs.write(ino, 0, &writer_payload, &root, None).unwrap();
            }
            let res = flush_state(&writer_state);
            let _ = reborn_tx.send(());
            res
        });

        assert!(
            reborn_rx.recv_timeout(Duration::from_millis(80)).is_err(),
            "re-upload of identical hash must wait while delete_batch is in flight"
        );

        release_tx.send(()).unwrap();
        gc_thread.join().unwrap().unwrap();
        writer_thread.join().unwrap().unwrap();

        assert!(
            inner.exists(&target_key).unwrap(),
            "reborn chunk must survive after delete_batch + re-upload"
        );
        let cold_chunks = Arc::new(
            Chunks::new(
                dir.join("cold"),
                inner,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut cold = Fs::new(cold_chunks, limits).unwrap();
        assert!(cold.recover().unwrap());
        let ino = cold.resolve("/reborn", &root).unwrap();
        assert_eq!(
            cold.read(ino, 0, payload.len(), &root, false).unwrap(),
            payload
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn poisoned_publish_gate_still_closes_the_checkpoint_window() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-poison-publish-{}-{}",
            std::process::id(),
            dtfs_core::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let limits = Limits {
            checkpoint_segmented: true,
            checkpoint_segment_inodes: 16,
            ..Limits::default()
        };
        let backend: Arc<dyn Backend> = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        let ino = fs
            .create("/a", Kind::File, 0o600, &root, None)
            .unwrap()
            .ino;
        fs.write(ino, 0, b"data!", &root, None).unwrap();
        fs.sync().unwrap();
        let state = test_support::state(fs, &limits);
        // Dirty the tree again: the next cycle opens a real checkpoint window
        // and fills the tier-1 accounting during encode.
        state
            .fs
            .lock()
            .unwrap()
            .write(ino, 0, b"next!", &root, None)
            .unwrap();
        // Poison the publish gate: a panic while its mutex is held turns every
        // later `?` acquisition into EIO — the mid-window poison exit between
        // prepare_checkpoint and finish_checkpoint.
        let panicked = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _gate = state.publish.lock().unwrap();
                    panic!("poison the publish gate");
                })
                .join()
                .is_err()
        });
        assert!(panicked);
        let error = publish_cycle(&state, None).unwrap_err();
        assert_eq!(error.code, libc::EIO);
        // The failed cycle must still balance the window: tier-1 bytes are
        // released and the next prepare is not "checkpoint already in
        // progress".
        assert_eq!(state.fs.read().unwrap().pending_bytes(), 0);
        let second = state
            .fs
            .lock()
            .unwrap()
            .prepare_checkpoint()
            .expect("checkpoint window must be closed")
            .expect("tree is still dirty");
        state
            .fs
            .lock()
            .unwrap()
            .finish_checkpoint(second.generation(), false);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn checkpoint_interval_defaults_and_rejects_outside_bounds() {
        let base = json!({"listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[]});
        let legacy: Config = serde_json::from_value(base.clone()).unwrap();
        assert_eq!(legacy.checkpoint_interval_ms, 1000);
        // CHK-GC defaults: hourly shadow sweeps until explicitly enabled.
        assert_eq!(legacy.gc.interval_seconds, 3600);
        assert!(legacy.gc.dry_run);
        assert_eq!(legacy.gc.batch, 512);
        for value in [1000, 1001, 5000, 10000] {
            let mut config = base.clone();
            config["checkpoint_interval_ms"] = json!(value);
            let parsed: Config = serde_json::from_value(config).unwrap();
            validate_checkpoint_interval(parsed.checkpoint_interval_ms).unwrap();
        }
        for value in [0, 999, 10001, u64::MAX] {
            assert_eq!(
                validate_checkpoint_interval(value).unwrap_err().code,
                libc::EINVAL
            );
        }
        for value in [json!("1000"), json!(1000.5), json!(-1), Value::Null] {
            let mut config = base.clone();
            config["checkpoint_interval_ms"] = value;
            assert!(serde_json::from_value::<Config>(config).is_err());
        }
    }

    fn claim_fixture(allow_root: bool) -> (std::path::PathBuf, State, u64) {
        let root = std::env::temp_dir().join(format!("dtfs-claim-rpc-{}", rand::random::<u64>()));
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
        let sub = fs
            .create("/sub", Kind::Dir, 0o755, &Identity::root(), None)
            .unwrap()
            .ino;
        let state = test_support::state(fs, &limits);
        state.claims.lock().unwrap().set_allow_root(allow_root);
        (root, state, sub)
    }

    #[test]
    fn rpc_claim_root_gate_defaults_to_deny_and_allow_opt_in() {
        let (path, state, sub) = claim_fixture(false);
        let id = Identity::root();
        let root_claim = json!({"ino":1,"exclusive":true,"mount":500});
        let error = claim_rpc(&state, &root_claim, &id).unwrap_err();
        assert_eq!(error.code, libc::EPERM);
        assert!(
            error.message.contains("claim_root_allow"),
            "{}",
            error.message
        );
        // Subtree claims and releases are unaffected by the root gate.
        let sub_claim = json!({"ino":sub,"exclusive":true,"mount":501});
        assert!(
            claim_rpc(&state, &sub_claim, &id).unwrap()["epoch"]
                .as_u64()
                .unwrap()
                > 0
        );
        claim_release_rpc(&state, &json!({"ino":sub,"mount":501}), &id).unwrap();
        // The same handler honors the explicit opt-in.
        state.claims.lock().unwrap().set_allow_root(true);
        let granted = claim_rpc(&state, &root_claim, &id).unwrap();
        assert_eq!(granted["granted_flags"], json!(claim::GRANTED_EXCLUSIVE));
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn rpc_claim_grant_shape_idempotence_and_intersection() {
        let (path, state, sub) = claim_fixture(true);
        let id = Identity::root();
        let claim = json!({"ino":1,"exclusive":true,"mount":500});
        let first = claim_rpc(&state, &claim, &id).unwrap();
        let epoch = first["epoch"].as_u64().unwrap();
        assert!(epoch > 0);
        assert_eq!(first["lease_seconds"], json!(claim::LEASE_SECONDS as u32));
        assert_eq!(first["granted_flags"], json!(claim::GRANTED_EXCLUSIVE));
        assert_eq!(claim_rpc(&state, &claim, &id).unwrap(), first);
        // A descendant root from another mount intersects.
        assert_eq!(
            claim_rpc(
                &state,
                &json!({"ino":sub,"exclusive":true,"mount":501}),
                &id
            )
            .unwrap_err()
            .code,
            libc::EBUSY
        );
        // Another identity claiming the same root also intersects.
        let other = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![],
        };
        assert_eq!(
            claim_rpc(&state, &claim, &other).unwrap_err().code,
            libc::EBUSY
        );
        // Release with the wrong root keeps the claim; the right root is
        // idempotent and lets another mount claim with a newer epoch.
        assert_eq!(
            claim_release_rpc(&state, &json!({"ino":sub,"mount":500}), &id)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        assert_eq!(
            claim_release_rpc(&state, &json!({"ino":1,"mount":500}), &id).unwrap(),
            json!({})
        );
        assert_eq!(
            claim_release_rpc(&state, &json!({"ino":1,"mount":500}), &id).unwrap(),
            json!({})
        );
        let next = claim_rpc(&state, &json!({"ino":1,"exclusive":true,"mount":501}), &id).unwrap();
        assert!(next["epoch"].as_u64().unwrap() > epoch);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn rpc_claim_validates_parameters_and_enforcement() {
        let (path, state, _sub) = claim_fixture(true);
        let id = Identity::root();
        for bad in [
            json!({}),
            json!({"ino":0,"mount":1,"exclusive":true}),
            json!({"ino":1,"mount":0,"exclusive":true}),
            json!({"ino":1,"mount":1}),
        ] {
            assert_eq!(claim_rpc(&state, &bad, &id).unwrap_err().code, libc::EINVAL);
        }
        assert_eq!(
            claim_rpc(&state, &json!({"ino":1,"mount":1,"exclusive":false}), &id)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        let file = state
            .fs
            .lock()
            .unwrap()
            .create("/file", Kind::File, 0o644, &id, None)
            .unwrap()
            .ino;
        assert_eq!(
            claim_rpc(&state, &json!({"ino":file,"mount":1,"exclusive":true}), &id)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        assert_eq!(
            claim_rpc(&state, &json!({"ino":9999,"mount":1,"exclusive":true}), &id)
                .unwrap_err()
                .code,
            libc::ENOENT
        );
        assert_eq!(
            claim_release_rpc(&state, &json!({"ino":0,"mount":1}), &id)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        // Enforcement off matches the native ENOSYS fallback contract.
        *state.claims.lock().unwrap() = claim::Registry::new(claim::Enforcement::Off);
        assert_eq!(
            claim_rpc(&state, &json!({"ino":1,"mount":1,"exclusive":true}), &id)
                .unwrap_err()
                .code,
            libc::ENOSYS
        );
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn admission_fsync_and_claim_config_defaults_are_compat() {
        let base = json!({"listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[]});
        let legacy: Config = serde_json::from_value(base.clone()).unwrap();
        assert_eq!(legacy.fsync, "durable");
        assert_eq!(legacy.exclusive_enforcement, "advisory");
        assert!(!legacy.claim_root_allow);
        assert!(legacy.fuse_listen.is_none());
        assert_eq!(legacy.admission.dirty_age_ms, None);
        assert_eq!(
            legacy.admission.retry_after_secs,
            admission::DEFAULT_RETRY_AFTER_SECS
        );
        let resolved = legacy
            .admission
            .resolve(legacy.limits.memory_bytes)
            .unwrap();
        assert_eq!(resolved.dirty_warn_ms, admission::DEFAULT_DIRTY_WARN_MS);
        assert_eq!(resolved.dirty_reject_ms, admission::DEFAULT_DIRTY_REJECT_MS);
        assert_eq!(resolved.pending_bytes, legacy.limits.memory_bytes / 4);
        assert_eq!(
            flush::FsyncMode::parse(&legacy.fsync).unwrap(),
            flush::FsyncMode::Durable
        );
        assert_eq!(
            claim::Enforcement::parse(&legacy.exclusive_enforcement).unwrap(),
            claim::Enforcement::Advisory
        );
        admission::Controller::new(&legacy.admission, legacy.limits.memory_bytes).unwrap();

        let mut explicit = base.clone();
        explicit["fsync"] = json!("memory");
        explicit["exclusive_enforcement"] = json!("strict");
        explicit["claim_root_allow"] = json!(true);
        explicit["fuse_listen"] = json!("127.0.0.1:7921");
        explicit["admission"] = json!({"dirty_age_ms": 40000, "retry_after_secs": 2});
        let parsed: Config = serde_json::from_value(explicit).unwrap();
        assert_eq!(parsed.fsync, "memory");
        assert!(parsed.claim_root_allow);
        assert_eq!(parsed.fuse_listen.as_deref(), Some("127.0.0.1:7921"));
        assert_eq!(parsed.admission.dirty_age_ms, Some(40000));
        // The compat alias keeps the old rejection bound as long as it stays
        // strictly above the (default) warn stage.
        let resolved = parsed.admission.resolve(parsed.limits.memory_bytes).unwrap();
        assert_eq!(resolved.dirty_reject_ms, 40000);
        assert_eq!(resolved.dirty_warn_ms, admission::DEFAULT_DIRTY_WARN_MS);
        assert_eq!(parsed.admission.retry_after_secs, 2);
        // An alias below the default warn stage would make the warn tier
        // unobservable and is refused at startup (EINVAL) with both effective
        // values named.
        let unobservable = admission::Config {
            dirty_age_ms: Some(10000),
            ..admission::Config::default()
        };
        let error = unobservable
            .resolve(parsed.limits.memory_bytes)
            .unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(
            error.message.contains("dirty_warn_ms=30000 (default)")
                && error
                    .message
                    .contains("dirty_reject_ms=10000 (configured via the dirty_age_ms alias)"),
            "{}",
            error.message
        );
        assert_eq!(
            flush::FsyncMode::parse(&parsed.fsync).unwrap(),
            flush::FsyncMode::Memory
        );
        assert_eq!(
            claim::Enforcement::parse(&parsed.exclusive_enforcement).unwrap(),
            claim::Enforcement::Strict
        );

        assert_eq!(
            flush::FsyncMode::parse("none").unwrap_err().code,
            libc::EINVAL
        );
        assert_eq!(
            claim::Enforcement::parse("on").unwrap_err().code,
            libc::EINVAL
        );
        let oversized = admission::Config {
            dirty_age_ms: Some(admission::MAX_DIRTY_AGE_MS + 1),
            ..admission::Config::default()
        };
        assert!(
            admission::Controller::new(&oversized, legacy.limits.memory_bytes).is_err()
        );
    }

    #[test]
    fn fs_cell_read_side_is_shared_and_excludes_writers() {
        let (path, state, _sub) = claim_fixture(true);
        // Pure metadata reads hold shared guards concurrently...
        let first = state.fs.read().unwrap();
        let second = state.fs.try_read().expect("read side must be shared");
        // ...and a mutation (exclusive guard) is excluded while they are held.
        assert!(state.fs.try_lock().is_err(), "writer must wait for readers");
        drop(second);
        drop(first);
        let _writer = state.fs.lock().unwrap();
        drop(_writer);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn json_reservation_tracks_actual_body_not_the_maximum() {
        assert_eq!(json_rpc_reservation(4096).unwrap(), 8192 + 65536);
        // Former formula reserved 3x the 8 MiB maximum per request.
        assert!(json_rpc_reservation(4096).unwrap() < (8 << 20));
        assert!(json_rpc_reservation((8 << 20) - 1).unwrap() <= 2 * (8u64 << 20) + 65536);
    }

    #[test]
    fn performance_profile_raises_lanes_and_enables_spill_and_grpc() {
        let mut value = json!({"listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[]});
        value["limits"] = serde_json::to_value(Limits::default()).unwrap();
        value["limits"]["page_overwrites"] = json!(true);
        value["limits"]["grouped_overwrites"] = json!(true);
        value["limits"]["packed_overwrites"] = json!(true);
        value["profile"] = json!("performance");
        let mut cfg: Config = serde_json::from_value(value).unwrap();
        assert_eq!(cfg.workers, 8);
        apply_profile(&mut cfg).unwrap();
        assert_eq!(cfg.workers, 32);
        assert_eq!(cfg.native_workers, 32);
        assert!(cfg.raw_batch_spill_window);
        assert!(
            !cfg.limits.verify_reads,
            "performance profile skips local read hashing"
        );
        assert_eq!(cfg.fuse_listen.as_deref(), Some("127.0.0.1:7921"));
        assert_eq!(cfg.limits.memory_bytes, PERF_MEMORY_BYTES);
        assert_eq!(cfg.limits.hot_bytes, PERF_HOT_BYTES);
        assert_eq!(cfg.limits.inflight_bytes, PERF_INFLIGHT_BYTES);
        assert_eq!(cfg.limits.metadata_bytes, PERF_METADATA_BYTES);
        assert!(cfg.limits.packed_overwrites);
        assert!(cfg.limits.grouped_overwrites);
        assert!(cfg.limits.page_overwrites);
        assert!(!cfg.limits.compact_group_overwrites);
        assert!(cfg.limits.checkpoint_group_packs);
        assert!(cfg.limits.checkpoint_compression);
        assert!(cfg.limits.checkpoint_page_deltas);
        assert!(cfg.limits.volatile_packed_writes);
        assert!(cfg.limits.volatile_raw_extents);
        cfg.limits.validate().unwrap();
        let ledger = MemoryLedger::new(&cfg);
        assert!(ledger.fits(), "{}", ledger.render("performance"));
        assert!(ledger.required() <= cfg.limits.memory_bytes);
        // Explicit listener/worker settings are preserved above the floor.
        let mut compat: Config = serde_json::from_value(json!({"listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[]})).unwrap();
        apply_profile(&mut compat).unwrap();
        assert_eq!(compat.workers, 8);
        assert!(compat.fuse_listen.is_none());
        assert!(
            compat.limits.verify_reads,
            "compat keeps full read verification"
        );
        let defaults = Limits::default();
        assert_eq!(compat.limits.memory_bytes, defaults.memory_bytes);
        assert_eq!(compat.limits.hot_bytes, defaults.hot_bytes);
        assert_eq!(compat.limits.inflight_bytes, defaults.inflight_bytes);
        assert_eq!(compat.limits.metadata_bytes, defaults.metadata_bytes);
        assert!(!compat.limits.packed_overwrites);
        assert!(!compat.limits.grouped_overwrites);
        assert!(!compat.limits.page_overwrites);
        assert!(!compat.limits.checkpoint_group_packs);
        let mut bad: Config = serde_json::from_value(json!({"listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[],"profile":"turbo"})).unwrap();
        assert_eq!(apply_profile(&mut bad).unwrap_err().code, libc::EINVAL);
    }

    #[test]
    fn shipped_performance_config_passes_the_memory_ledger() {
        let mut value: serde_json::Value =
            serde_json::from_str(include_str!("../../../config/server.performance.json")).unwrap();
        value["profile"] = json!("performance");
        value["users"] = json!([]);
        let mut cfg: Config = serde_json::from_value(value).unwrap();
        apply_profile(&mut cfg).unwrap();
        cfg.limits.validate().unwrap();
        validate_memory_ledger(&cfg).unwrap();
        assert_eq!(cfg.limits.memory_bytes, PERF_MEMORY_BYTES);
        assert_eq!(cfg.limits.hot_bytes, PERF_HOT_BYTES);
        assert_eq!(cfg.limits.inflight_bytes, PERF_INFLIGHT_BYTES);
        assert_eq!(cfg.limits.metadata_bytes, PERF_METADATA_BYTES);
        // The v3 retest working set (2 GiB) fits the hot cache with 2x headroom.
        assert!(cfg.limits.hot_bytes >= 2 * (2u64 << 30));
    }

    #[test]
    fn fencing_config_defaults_to_the_verified_fallback_and_refuses_unknown_keys() {
        let base = json!({"listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[]});
        let cfg: Config = serde_json::from_value(base.clone()).unwrap();
        assert!(cfg.fencing.enabled, "fencing defaults on");
        assert!(
            !cfg.fencing.require_conditional,
            "the verified epoch fallback is permitted by default"
        );
        assert_eq!(cfg.fencing.max_conflict_retries, 4);
        cfg.fencing.validate().unwrap();

        let mut strict = base.clone();
        strict["fencing"] = json!({"require_conditional": true, "max_conflict_retries": 8});
        let cfg: Config = serde_json::from_value(strict).unwrap();
        assert!(cfg.fencing.enabled);
        assert!(cfg.fencing.require_conditional);
        assert_eq!(cfg.fencing.max_conflict_retries, 8);

        let mut unknown = base.clone();
        unknown["fencing"] = json!({"require_conditional": false, "turbo": true});
        assert!(serde_json::from_value::<Config>(unknown).is_err());

        let mut invalid = base;
        invalid["fencing"] = json!({"max_conflict_retries": 65});
        let cfg: Config = serde_json::from_value(invalid).unwrap();
        assert_eq!(cfg.fencing.validate().unwrap_err().code, libc::EINVAL);
    }

    #[test]
    fn performance_profile_preserves_larger_explicit_budgets() {
        let mut value = json!({"listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[]});
        value["limits"] = serde_json::to_value(Limits::default()).unwrap();
        value["limits"]["memory_bytes"] = json!(16u64 << 30);
        value["limits"]["hot_bytes"] = json!(6u64 << 30);
        value["limits"]["inflight_bytes"] = json!(2u64 << 30);
        value["limits"]["metadata_bytes"] = json!(1u64 << 30);
        value["profile"] = json!("performance");
        let mut cfg: Config = serde_json::from_value(value).unwrap();
        apply_profile(&mut cfg).unwrap();
        assert_eq!(cfg.limits.memory_bytes, 16u64 << 30);
        assert_eq!(cfg.limits.hot_bytes, 6u64 << 30);
        assert_eq!(cfg.limits.inflight_bytes, 2u64 << 30);
        assert_eq!(cfg.limits.metadata_bytes, 1u64 << 30);
        cfg.limits.validate().unwrap();
        assert!(MemoryLedger::new(&cfg).fits());
    }

    #[test]
    fn performance_profile_enables_write_paths_required_by_a4() {
        let mut value = json!({"listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[]});
        value["limits"] = serde_json::to_value(Limits::default()).unwrap();
        value["profile"] = json!("performance");
        let mut cfg: Config = serde_json::from_value(value).unwrap();
        assert!(!cfg.limits.page_overwrites);
        assert!(!cfg.limits.checkpoint_group_packs);
        apply_profile(&mut cfg).unwrap();
        assert!(cfg.limits.packed_overwrites);
        assert!(cfg.limits.grouped_overwrites);
        assert!(cfg.limits.page_overwrites);
        assert!(!cfg.limits.compact_group_overwrites);
        assert!(cfg.limits.checkpoint_group_packs);
        assert!(cfg.limits.checkpoint_compression);
        assert!(cfg.limits.checkpoint_page_deltas);
        assert!(cfg.limits.volatile_packed_writes);
        assert!(cfg.limits.volatile_raw_extents);
        assert!(cfg.raw_batch_spill_window);
        cfg.limits.validate().unwrap();
    }

    #[test]
    fn memory_ledger_counts_runtime_reserves_beyond_limits() {
        let mut value = json!({"listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[]});
        value["limits"] = serde_json::to_value(Limits::default()).unwrap();
        value["profile"] = json!("performance");
        let mut cfg: Config = serde_json::from_value(value).unwrap();
        apply_profile(&mut cfg).unwrap();
        // Limits alone still pass at 6 GiB (hot+inflight+metadata = 5.5 GiB).
        cfg.limits.memory_bytes = 6 << 30;
        cfg.limits.validate().unwrap();
        let ledger = MemoryLedger::new(&cfg);
        assert!(
            !ledger.fits(),
            "runtime reserves must be part of the no-OOM proof: {}",
            ledger.render("performance")
        );
        assert!(ledger.required() > cfg.limits.memory_bytes);
        // Startup refuses the profile instead of risking an OOM kill.
        assert_eq!(validate_memory_ledger(&cfg).unwrap_err().code, libc::ENOMEM);
    }

    #[test]
    fn pressure_errors_are_retryable_ebusy_not_enomem() {
        let (root, state, _sub) = claim_fixture(true);
        let rejected = state.pressure.rejects.load(Ordering::Relaxed);
        let mapped = client_pressure_error(&state, "test", Error::new(libc::ENOMEM, "alloc"));
        assert_eq!(mapped.code, libc::EBUSY);
        assert!(mapped.message.contains("memory pressure"));
        assert_eq!(state.pressure.rejects.load(Ordering::Relaxed), rejected + 1);
        let other = client_pressure_error(&state, "test", Error::new(libc::ENOENT, "missing"));
        assert_eq!(other.code, libc::ENOENT);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn zombie_grace_defaults_to_two_minutes() {
        let cfg: Config = serde_json::from_value(json!({"listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[]})).unwrap();
        assert_eq!(cfg.zombie_grace_ms, 120_000);
    }

    #[test]
    fn pressure_wait_defaults_to_ten_seconds() {
        let cfg: Config = serde_json::from_value(json!({"listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[]})).unwrap();
        assert_eq!(cfg.pressure_wait_ms, 10_000);
    }

    #[test]
    fn max_connections_defaults_to_16384_and_fits_perf_memory_ledger() {
        let mut value = json!({"listen":"127.0.0.1:0","native_listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[],"profile":"performance"});
        value["limits"] = serde_json::to_value(Limits::default()).unwrap();
        let mut cfg: Config = serde_json::from_value(value).unwrap();
        assert_eq!(cfg.max_connections, 16_384);
        assert_eq!(DEFAULT_MAX_CONNECTIONS, 16_384);
        assert_eq!(META_CONNECTIONS, 4096);
        assert_eq!(clamp_max_connections_for_nofile(16_384, Some(65_535)), 16_384);
        assert_eq!(clamp_max_connections_for_nofile(16_384, Some(1_024)), 768);
        assert_eq!(clamp_max_connections_for_nofile(16_384, Some(256)), 128);
        validate_max_connections(cfg.max_connections).unwrap();
        assert_eq!(validate_max_connections(0).unwrap_err().code, libc::EINVAL);
        assert_eq!(
            validate_max_connections(MAX_CONNECTIONS_CAP + 1)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        apply_profile(&mut cfg).unwrap();
        let ledger = MemoryLedger::new(&cfg);
        assert!(ledger.fits(), "{}", ledger.render("performance"));
    }

    #[test]
    fn read_cache_is_optional_strict_and_validated() {
        let base = json!({"listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[]});
        let legacy: Config = serde_json::from_value(base.clone()).unwrap();
        assert!(legacy.read_cache.is_none());

        let mut enabled = base.clone();
        enabled["read_cache"] = json!({"path": "/data/dtfs-read-cache/server-0"});
        let cfg: Config = serde_json::from_value(enabled).unwrap();
        let settings = cfg.read_cache.unwrap();
        assert_eq!(settings.percent, 50);
        assert_eq!(settings.lookup_deadline_ms, 10);
        settings.validate().unwrap();

        let mut unknown = base.clone();
        unknown["read_cache"] = json!({"path": "/data/rc", "bogus": 1});
        assert!(serde_json::from_value::<Config>(unknown).is_err());

        let mut relative = base;
        relative["read_cache"] = json!({"path": "relative/rc"});
        let cfg: Config = serde_json::from_value(relative).unwrap();
        assert_eq!(
            cfg.read_cache.unwrap().validate().unwrap_err().code,
            libc::EINVAL
        );
    }

    #[test]
    fn claim_status_lists_holders_and_reclaims_expired_leases() {
        let (path, state, sub) = claim_fixture(true);
        let root = Identity::root();
        claim_rpc(
            &state,
            &json!({"ino":sub,"exclusive":true,"mount":500}),
            &root,
        )
        .unwrap();
        let status = claim_status(&state, &root).unwrap();
        assert_eq!(status["lease_seconds"], json!(claim::LEASE_SECONDS as u32));
        assert_eq!(status["claims"].as_array().unwrap().len(), 1);
        assert_eq!(status["claims"][0]["mount"], json!(500));
        assert_eq!(status["claims"][0]["root"], json!(sub));
        assert!(status["claims"][0]["age_ms"].as_u64().is_some());
        let user = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![],
        };
        assert_eq!(claim_status(&state, &user).unwrap_err().code, libc::EPERM);
        // Lease TTL expiry: the holder disappears from the listing, leaves a
        // tombstone, and a new mount id can claim the same root.
        state
            .claims
            .lock()
            .unwrap()
            .expire(Instant::now() + Duration::from_secs(claim::LEASE_SECONDS + 1));
        let status = claim_status(&state, &root).unwrap();
        assert!(status["claims"].as_array().unwrap().is_empty());
        assert!(status["tombstones"].as_u64().unwrap() >= 1);
        assert!(claim_rpc(
            &state,
            &json!({"ino":sub,"exclusive":true,"mount":501}),
            &root
        )
        .is_ok());
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn http_fsync_uses_the_shared_channel() {
        let (path, state, _sub) = claim_fixture(true);
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut held = Vec::new();
        for _ in 0..FSYNC_LANES {
            held.push(state.fsync_gate.acquire(deadline).unwrap());
        }
        let error = http_fsync(&state, &json!({"ino":1}), &Identity::root()).unwrap_err();
        assert_eq!(error.code, libc::EBUSY);
        drop(held);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn busy_admission_maps_to_503_with_retry_after() {
        for code in [libc::EBUSY, libc::EAGAIN, libc::ENOMEM] {
            assert_eq!(error_status(&Error::new(code, "capacity"), false), 503);
        }
        assert_eq!(error_status(&Error::new(libc::ENOSPC, "full"), false), 400);
        assert_eq!(error_status(&Error::new(libc::ENOENT, "gone"), false), 404);
        assert_eq!(
            error_status(&Error::new(libc::EACCES, "denied"), false),
            401
        );
        assert_eq!(
            error_status(&Error::new(libc::EROFS, "read only"), true),
            403
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            response_unavailable(&mut stream, 2, b"{}").unwrap();
        });
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(text.contains("Retry-After: 2\r\n"));
        assert!(text.ends_with("{}"));
        server.join().unwrap();
    }

    #[test]
    fn peer_roles_are_opt_in_config_flags() {
        let value = json!({"listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[]});
        let legacy: Config = serde_json::from_value(value.clone()).unwrap();
        assert!(!legacy.peer_read_plans && !legacy.peer_data_only);
        let mut enabled = value;
        enabled["peer_read_plans"] = json!(true);
        let authority: Config = serde_json::from_value(enabled).unwrap();
        assert!(authority.peer_read_plans && !authority.peer_data_only);
    }

    #[test]
    fn grouped_overwrites_config_defaults_and_prerequisite() {
        let mut value = json!({"listen":"127.0.0.1:0","cache_dir":"/private/cache","local_backend":"/private/objects","users":[]});
        let legacy: Config = serde_json::from_value(value.clone()).unwrap();
        assert!(!legacy.limits.grouped_overwrites);
        legacy.limits.validate().unwrap();
        value["limits"] = serde_json::to_value(Limits::default()).unwrap();
        value["limits"]["packed_overwrites"] = json!(true);
        let v2: Config = serde_json::from_value(value.clone()).unwrap();
        assert!(!v2.limits.grouped_overwrites);
        v2.limits.validate().unwrap();
        value["limits"]["grouped_overwrites"] = json!(true);
        let grouped: Config = serde_json::from_value(value.clone()).unwrap();
        assert!(grouped.limits.grouped_overwrites);
        assert!(!grouped.limits.volatile_packed_writes);
        grouped.limits.validate().unwrap();
        value["limits"]["packed_overwrites"] = json!(false);
        let invalid: Config = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(invalid.limits.validate().unwrap_err().code, libc::EINVAL);
        value["limits"]["grouped_overwrites"] = json!("true");
        assert!(serde_json::from_value::<Config>(value).is_err());
    }

    #[test]
    fn writeback_drain_only_exempts_a_fixed_mtime_update() {
        assert!(writeback_mtime_flush(
            "setattr",
            &json!({"ino": 2, "mtime_ns": 3})
        ));
        assert!(writeback_mtime_flush(
            "setattr",
            &json!({"ino": 2, "mtime_ns": 3, "fh": 4})
        ));
        for args in [
            json!({"ino": 2, "mtime_ns": 3, "size": 0}),
            json!({"ino": 2, "mtime_ns": 3, "mode": 0}),
            json!({"ino": 2, "mtime_ns": 3, "fh": "invalid"}),
            json!({"path": "/file", "mtime_ns": 3}),
            json!({"ino": 2, "mtime_ns": -1}),
        ] {
            assert!(!writeback_mtime_flush("setattr", &args));
        }
        assert!(!writeback_mtime_flush(
            "write",
            &json!({"ino": 2, "mtime_ns": 3})
        ));
    }

    #[test]
    fn connection_reuse_requires_a_complete_bearer_rpc() {
        let mut request = Request {
            method: "POST".into(),
            path: "/api/v1/rpc".into(),
            headers: BTreeMap::from([
                ("authorization".into(), "Bearer fixture".into()),
                ("content-length".into(), "2".into()),
            ]),
            body: b"{}".to_vec(),
            raw_io: None,
        };
        assert!(can_keep_alive(&request, true));
        assert!(!can_keep_alive(&request, false));
        request.headers.insert("connection".into(), "close".into());
        assert!(!can_keep_alive(&request, true));
        request.headers.remove("connection");
        request.path = "/api/v1/session".into();
        assert!(!can_keep_alive(&request, true));
        request.path = "/api/v1/rpc".into();
        request.headers.remove("authorization");
        assert!(!can_keep_alive(&request, true));
    }

    #[test]
    fn peer_plan_batch_requires_a_framed_json_post_and_allows_connection_reuse() {
        let mut request = Request {
            method: "POST".into(),
            path: peer::PLAN_BATCH_PATH.into(),
            headers: BTreeMap::from([
                ("authorization".into(), "Bearer fixture".into()),
                ("content-length".into(), "2".into()),
                ("content-type".into(), "application/json".into()),
            ]),
            body: b"{}".to_vec(),
            raw_io: None,
        };
        assert!(peer_plan_batch_framing(&request).is_ok());
        assert!(can_keep_alive(&request, true));
        request.method = "GET".into();
        assert!(peer_plan_batch_framing(&request).is_err());
        assert!(!can_keep_alive(&request, true));
        request.method = "POST".into();
        request
            .headers
            .insert("content-type".into(), "text/plain".into());
        assert!(peer_plan_batch_framing(&request).is_err());
        request
            .headers
            .insert("content-type".into(), "application/json".into());
        request.headers.remove("content-length");
        assert!(peer_plan_batch_framing(&request).is_err());
        assert!(!can_keep_alive(&request, true));
    }
}

#[cfg(test)]
mod reservation_tests {
    use super::*;

    #[test]
    fn four_kilo_read_reserves_reply_bound_only() {
        let bytes = native_reservation_bytes(9, 0, 4096);
        assert_eq!(bytes, 4096 + NATIVE_RESERVATION_OVERHEAD);
        assert!(bytes < 128 * 1024);
    }

    #[test]
    fn one_mib_write_reserves_payload_and_rmw_scratch() {
        let bytes = native_reservation_bytes(10, 1 << 20, 0);
        assert_eq!(
            bytes,
            (1 << 20) + 8 + dtfs_core::model::CHUNK as u64 + NATIVE_RESERVATION_OVERHEAD
        );
        assert!(bytes < 3 << 20);
    }

    #[test]
    fn batch_reserves_payload_and_full_reply_bound() {
        let write = native_reservation_bytes(32, 1 << 20, 1 << 20);
        assert_eq!(
            write,
            (1 << 20)
                + (dtf1_batch::MAX_ITEMS * dtf1_batch::REPLY_BYTES) as u64
                + dtfs_core::model::CHUNK as u64
                + NATIVE_RESERVATION_OVERHEAD
        );
        let read = native_reservation_bytes(31, 900, (1 << 20) as u64);
        assert_eq!(read, 900 + (1 << 20) + NATIVE_RESERVATION_OVERHEAD);
        assert!(read > native_reservation_bytes(9, 0, 1 << 20));
    }
}

#[cfg(test)]
mod timing_tests {
    use super::*;
    #[test]
    fn concurrent_aggregate_is_exact_and_maximum_is_monotonic() {
        let timing = Timing::default();
        std::thread::scope(|scope| {
            for ns in 1..=8 {
                let timing = &timing;
                scope.spawn(move || {
                    for _ in 0..100 {
                        timing.record(Duration::from_nanos(ns));
                    }
                });
            }
        });
        assert_eq!(timing.count.load(Ordering::Relaxed), 800);
        assert_eq!(timing.nanoseconds.load(Ordering::Relaxed), 3600);
        assert_eq!(timing.maximum.load(Ordering::Relaxed), 8);
        timing.record(Duration::ZERO);
        assert_eq!(timing.maximum.load(Ordering::Relaxed), 8);
        let mut metrics = String::new();
        timing.append(&mut metrics, "test");
        assert!(metrics.contains("test_count_total 801\n"));
        assert!(metrics.contains("test_nanoseconds_total 3600\n"));
    }
    #[test]
    fn saturation_never_wraps_and_guard_records_error_exits() {
        let timing = Timing::default();
        let operation = || -> Result<()> {
            let _timer = timing.timer();
            Err(Error::new(libc::EIO, "test error"))
        };
        assert!(operation().is_err());
        assert_eq!(timing.count.load(Ordering::Relaxed), 1);
        timing.count.store(u64::MAX, Ordering::Relaxed);
        timing.nanoseconds.store(u64::MAX - 1, Ordering::Relaxed);
        timing.record(Duration::from_nanos(10));
        assert_eq!(timing.count.load(Ordering::Relaxed), u64::MAX);
        assert_eq!(timing.nanoseconds.load(Ordering::Relaxed), u64::MAX);
    }
}

#[cfg(test)]
mod a05_local_only_tests {
    //! A05 P1/P2: BOS-freeze snapshot contract. A transport-class checkpoint
    //! flush failure keeps a legacy-created snapshot visible as LOCAL_ONLY
    //! (never rolled back); the next successful publish makes it durable and
    //! the surfaces flip to READY. Non-transport failures keep the strict
    //! A3-25 rollback, and deletes never ack without a published delete.

    use super::*;
    use dtfs_core::{
        model::{Kind, Limits},
        storage::{
            Backend, Chunks, ConditionalPut, FileBackend, ObjectVersion, PutPrecondition,
        },
    };
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    /// A BOS stand-in whose `metadata/` subtree is frozen: while frozen (or
    /// while a failure code is armed) every metadata probe/PUT fails, exactly
    /// like the SIGSTOPped A05 proxy. Chunk objects stay reachable so the
    /// checkpoint encode reaches the segment dedup probe.
    struct FreezeBackend {
        inner: FileBackend,
        frozen: AtomicBool,
        fail_code: Mutex<Option<i32>>,
        metadata_puts: AtomicU64,
        segment_probes: AtomicU64,
    }

    impl FreezeBackend {
        fn new(root: PathBuf) -> Result<Self> {
            Ok(Self {
                inner: FileBackend::new(root)?,
                frozen: AtomicBool::new(false),
                fail_code: Mutex::new(None),
                metadata_puts: AtomicU64::new(0),
                segment_probes: AtomicU64::new(0),
            })
        }

        fn freeze(&self) {
            self.frozen.store(true, Ordering::SeqCst);
        }

        fn thaw(&self) {
            self.frozen.store(false, Ordering::SeqCst);
        }

        fn fail_metadata_with(&self, code: i32) {
            *self.fail_code.lock().unwrap() = Some(code);
        }

        fn check(&self, key: &str) -> Result<()> {
            if !key.starts_with("metadata/") {
                return Ok(());
            }
            if let Some(code) = *self.fail_code.lock().unwrap() {
                return Err(Error::new(code, "injected backend failure"));
            }
            if self.frozen.load(Ordering::SeqCst) {
                return Err(Error::new(libc::EHOSTUNREACH, "S3 transport failure"));
            }
            Ok(())
        }

        fn pointer(&self) -> Vec<u8> {
            self.inner.get("metadata/current", 64).unwrap_or_default()
        }
    }

    impl Backend for FreezeBackend {
        fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
            self.check(key)?;
            self.inner.get(key, max)
        }

        fn get_versioned(
            &self,
            key: &str,
            max: usize,
        ) -> Result<(Vec<u8>, Option<ObjectVersion>)> {
            self.check(key)?;
            self.inner.get_versioned(key, max)
        }

        fn put(&self, key: &str, value: &[u8]) -> Result<()> {
            self.check(key)?;
            if key.starts_with("metadata/") {
                self.metadata_puts.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.put(key, value)
        }

        fn put_conditional(
            &self,
            key: &str,
            value: Vec<u8>,
            precondition: PutPrecondition<'_>,
        ) -> Result<ConditionalPut> {
            self.check(key)?;
            self.inner.put_conditional(key, value, precondition)
        }

        fn exists(&self, key: &str) -> Result<bool> {
            if key.starts_with("metadata/seg/") {
                self.segment_probes.fetch_add(1, Ordering::Relaxed);
            }
            self.check(key)?;
            self.inner.exists(key)
        }

        fn name(&self) -> &str {
            "a05-freeze-test"
        }
    }

    struct Fixture {
        dir: PathBuf,
        backend: Arc<FreezeBackend>,
        state: Arc<State>,
        limits: Limits,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn fixture() -> Fixture {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-a05-localonly-{}-{}",
            std::process::id(),
            dtfs_core::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let limits = Limits {
            checkpoint_segmented: true,
            checkpoint_segment_inodes: 16,
            ..Limits::default()
        };
        let backend = Arc::new(FreezeBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        let ino = fs.create("/f", Kind::File, 0o600, &root, None).unwrap().ino;
        fs.write(ino, 0, b"baseline payload", &root, None).unwrap();
        fs.sync().unwrap();
        let mut state = test_support::state(fs, &limits);
        // Keep the retry-gate wait short; the bound itself is production code.
        state.checkpoint_interval = Duration::from_millis(20);
        Fixture {
            dir,
            backend,
            state: Arc::new(state),
            limits,
        }
    }

    /// The HTTP handler's dispatch shape: the snapshot registry intercepts
    /// its own ops first, everything else falls through to `rpc::dispatch`.
    fn dispatch_op(state: &State, op: &str, args: &Value, id: &Identity) -> Result<Value> {
        let mut fs = state.fs.lock().unwrap();
        match snap_registry::dispatch_if_snapshot_op(state, &mut fs, op, args, id) {
            Some(result) => result,
            None => rpc::dispatch(&mut fs, op, args, id),
        }
    }

    fn create_snapshot(state: &State, name: &str) -> Result<Value> {
        let root = Identity::root();
        let dispatched = {
            let mut fs = state.fs.lock().unwrap();
            *lock(&state.snapshot_op_rollback).unwrap() =
                Some(snap_registry::SnapshotRollback::Created(name.into()));
            rpc::dispatch(&mut fs, "snapshot", &json!({"path": "/", "name": name}), &root)
        };
        finish_legacy_snapshot_op(state, "snapshot", dispatched)
    }

    fn entry<'a>(listed: &'a Value, name: &str) -> &'a Value {
        listed
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["name"] == json!(name))
            .expect("snapshot in list")
    }

    #[test]
    fn transport_freeze_keeps_snapshot_local_only_then_publishes_after_thaw() {
        let f = fixture();
        let root = Identity::root();
        let state = &f.state;
        let gen_before = state.fs.read().unwrap().durable_generation();
        let pointer_before = f.backend.pointer();
        let puts_before = f.backend.metadata_puts.load(Ordering::Relaxed);
        let probes_before = f.backend.segment_probes.load(Ordering::Relaxed);

        f.backend.freeze();
        let value = create_snapshot(state, "s1").unwrap();
        assert_eq!(value["state"], json!("LOCAL_ONLY"));
        assert_eq!(value["durable"], json!(false));
        assert_eq!(value["upload_pending"], json!(true));
        assert_eq!(value["degraded"], json!(true));
        assert!(
            value["reason"].as_str().unwrap().contains("transport"),
            "reason names the transport failure: {}",
            value["reason"]
        );

        // No publish during the freeze: published generation and pointer are
        // untouched, and no metadata PUT made it through.
        {
            let fs = state.fs.read().unwrap();
            assert_eq!(fs.durable_generation(), gen_before);
            assert!(fs.snapshots.contains_key("s1"), "snapshot kept, not rolled back");
            let mark = fs.snapshot_local_only_mark("s1").expect("LOCAL_ONLY mark");
            assert!(mark.reason.contains("transport"));
        }
        assert_eq!(
            f.backend.pointer(),
            pointer_before,
            "metadata/current must not advance while frozen"
        );
        assert_eq!(
            f.backend.metadata_puts.load(Ordering::Relaxed),
            puts_before,
            "no metadata PUT may land while frozen"
        );
        assert!(
            f.backend.segment_probes.load(Ordering::Relaxed) > probes_before,
            "the dedup probe is where the frozen encode failed"
        );
        assert_eq!(state.snapshot_local_only_total.load(Ordering::Relaxed), 1);
        assert!(lock(&state.snapshot_op_rollback).unwrap().is_none());

        // Surfaces: snapshots list and snapshot_status both report LOCAL_ONLY
        // with the degraded reason.
        let listed = {
            let mut fs = state.fs.lock().unwrap();
            rpc::dispatch(&mut fs, "snapshots", &json!({}), &root).unwrap()
        };
        let item = entry(&listed, "s1");
        assert_eq!(item["state"], json!("LOCAL_ONLY"));
        assert_eq!(item["durable"], json!(false));
        assert!(item["reason"].as_str().unwrap().contains("transport"));
        {
            let mut fs = state.fs.lock().unwrap();
            let mut registry = lock(&state.snap_registry).unwrap();
            let status =
                snap_registry::status(&mut fs, &mut registry, &json!({"name": "s1"}), &root)
                    .unwrap();
            assert_eq!(status["state"], json!("LOCAL_ONLY"));
            assert_eq!(status["durable"], json!(false));
        }

        // Thaw: the post-recovery durable barrier (what A05 fsyncs) publishes
        // the kept snapshot; the surfaces flip to READY.
        f.backend.thaw();
        flush::fsync(state, None, flush::FsyncMode::Durable).unwrap();
        {
            let fs = state.fs.read().unwrap();
            assert!(fs.durable_generation() > gen_before);
            assert!(
                fs.snapshot_local_only_mark("s1").is_none(),
                "the mark clears once a published generation covers it"
            );
        }
        assert_ne!(f.backend.pointer(), pointer_before);
        let listed = {
            let mut fs = state.fs.lock().unwrap();
            rpc::dispatch(&mut fs, "snapshots", &json!({}), &root).unwrap()
        };
        let item = entry(&listed, "s1");
        assert_eq!(item["state"], json!("READY"));
        assert_eq!(item["durable"], json!(true));

        // The published snapshot survives a cold recovery.
        let cold_chunks = Arc::new(
            Chunks::new(
                f.dir.join("cold"),
                f.backend.clone(),
                f.limits.hot_bytes,
                f.limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut cold = Fs::new(cold_chunks, f.limits.clone()).unwrap();
        assert!(cold.recover().unwrap());
        assert!(cold.snapshots.contains_key("s1"));
    }

    #[test]
    fn permanent_transport_failure_is_typed_and_bounded_without_rollback() {
        let f = fixture();
        let state = &f.state;
        f.backend.freeze();
        let value = create_snapshot(state, "s1").unwrap();
        assert_eq!(value["state"], json!("LOCAL_ONLY"));

        // A later durable barrier under the still-frozen backend surfaces the
        // typed transport error within a bounded wait; the acked snapshot is
        // never rolled back.
        let started = Instant::now();
        let error = flush::fsync(state, None, flush::FsyncMode::Durable).unwrap_err();
        assert_eq!(error.code, libc::EHOSTUNREACH);
        assert!(error.is_transport());
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "bounded failure, took {:?}",
            started.elapsed()
        );
        {
            let fs = state.fs.read().unwrap();
            assert!(
                fs.snapshots.contains_key("s1"),
                "acked local state survives a permanent outage"
            );
            assert!(fs.snapshot_local_only_mark("s1").is_some());
        }

        // A second create under the permanent freeze still acks locally.
        let value = create_snapshot(state, "s2").unwrap();
        assert_eq!(value["state"], json!("LOCAL_ONLY"));
        assert_eq!(state.fs.read().unwrap().snapshots.len(), 2);
        assert_eq!(state.snapshot_local_only_total.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn non_transport_flush_failure_still_rolls_back() {
        let f = fixture();
        let state = &f.state;
        f.backend.fail_metadata_with(libc::EACCES);
        let error = create_snapshot(state, "s1").unwrap_err();
        assert_eq!(error.code, libc::EACCES);
        assert!(!error.is_transport());
        {
            let fs = state.fs.read().unwrap();
            assert!(!fs.snapshots.contains_key("s1"), "strict A3-25 rollback");
            assert!(fs.snapshot_local_only_mark("s1").is_none());
        }
        assert_eq!(state.snapshot_local_only_total.load(Ordering::Relaxed), 0);
        assert!(lock(&state.snapshot_op_rollback).unwrap().is_none());
    }

    #[test]
    fn delete_under_transport_freeze_rolls_back_instead_of_acking() {
        let f = fixture();
        let root = Identity::root();
        let state = &f.state;
        // Healthy create first (durable READY snapshot).
        let value = create_snapshot(state, "s1").unwrap();
        assert_eq!(value["durable"], json!(true));

        f.backend.freeze();
        let dispatched = dispatch_op(
            state,
            "snapshot_delete",
            &json!({"name": "s1"}),
            &root,
        );
        assert!(dispatched.is_ok(), "{dispatched:?}");
        let error =
            finish_legacy_snapshot_op(state, "snapshot_delete", dispatched).unwrap_err();
        assert!(error.is_transport());
        assert!(
            state.fs.read().unwrap().snapshots.contains_key("s1"),
            "a delete that cannot be published must not be acknowledged"
        );
        assert!(lock(&state.snapshot_op_rollback).unwrap().is_none());
    }

    #[test]
    fn admit_write_bypasses_dirty_age_when_checkpoint_disabled() {
        let f = fixture();
        let cfg = admission::Config {
            dirty_warn_ms: Some(1),
            dirty_reject_ms: Some(5),
            ..admission::Config::default()
        };
        let limits = Limits {
            admission_dirty_warn_ms: 1,
            admission_dirty_age_ms: 5,
            ..f.limits.clone()
        };
        let chunks = Arc::new(
            Chunks::new(
                f.dir.join("admit-cache"),
                f.backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let fs = Fs::new(chunks, limits.clone()).unwrap();
        let mut state = test_support::state(fs, &limits);
        state.admission = admission::Controller::new(&cfg, limits.memory_bytes).unwrap();
        {
            let mut fs = state.fs.lock().unwrap();
            fs.create("/d", Kind::Dir, 0o755, &Identity::root(), None)
                .unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
        let err = {
            let fs = state.fs.read().unwrap();
            admit_write(&state, &fs, "native", 1).unwrap_err()
        };
        assert_eq!(err.code, libc::EBUSY);
        state.checkpoint_disabled = true;
        let fs = state.fs.read().unwrap();
        assert!(admit_write(&state, &fs, "native", 1).is_ok());
    }

    #[test]
    fn coherence_listen_is_accounted_in_memory_ledger_and_fits_perf() {
        let mut base_val = json!({
            "listen": "127.0.0.1:0",
            "cache_dir": "/private/cache",
            "local_backend": "/private/objects",
            "users": [],
            "profile": "performance"
        });
        base_val["limits"] = serde_json::to_value(Limits::default()).unwrap();
        let mut cfg_off: Config = serde_json::from_value(base_val.clone()).unwrap();
        apply_profile(&mut cfg_off).unwrap();
        let ledger_off = MemoryLedger::new(&cfg_off);

        base_val["coherence_listen"] = json!("127.0.0.1:19945");
        let mut cfg_on: Config = serde_json::from_value(base_val).unwrap();
        apply_profile(&mut cfg_on).unwrap();
        let ledger_on = MemoryLedger::new(&cfg_on);

        assert_eq!(
            ledger_on.runtime - ledger_off.runtime,
            coherence::COHERENCE_RUNTIME_THREADS * RUNTIME_STACK_BYTES
        );
        assert!(ledger_on.fits(), "{}", ledger_on.render("performance"));
    }

    #[test]
    fn legacy_s3_data_ops_return_501_when_metadata_only_is_true() {
        use dtfs_core::direct::{DirectStorageLayout, DIRECT_MAX_PACK_BYTES, DIRECT_MIN_GC_GRACE_SECS};
        use hmac::{Hmac, Mac};

        let f = fixture();
        let mut state = test_support::state(
            Fs::new(
                Arc::new(
                    Chunks::new(
                        f.dir.join("s3-501-cache"),
                        f.backend.clone(),
                        f.limits.hot_bytes,
                        f.limits.disk_bytes,
                    )
                    .unwrap(),
                ),
                f.limits.clone(),
            )
            .unwrap(),
            &f.limits,
        );
        state.direct = direct_api::DirectApi::new(
            true,
            true,
            DirectStorageLayout {
                layout_epoch: 1,
                chunk_bytes: dtfs_core::model::CHUNK,
                max_pack_bytes: DIRECT_MAX_PACK_BYTES,
                gc_grace_seconds: DIRECT_MIN_GC_GRACE_SECS,
                metadata_only: true,
                targets: Vec::new(),
                local_backend: None,
            },
        );
        state.accounts.push(Account {
            username: "ak".into(),
            password: "pw".into(),
            token: Some("tok".into()),
            s3_secret: Some("sk".into()),
            id: Identity::root(),
        });
        {
            let mut fs = state.fs.lock().unwrap();
            fs.create("/b", Kind::Dir, 0o755, &Identity::root(), None)
                .unwrap();
        }

        fn signed_s3_req(method: &str, path: &str, body: &[u8]) -> Request {
            type HmacSha256 = Hmac<Sha256>;
            fn hmac_sha(key: &[u8], data: &[u8]) -> Vec<u8> {
                let mut m = HmacSha256::new_from_slice(key).unwrap();
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
            let now = time::OffsetDateTime::now_utc();
            let amz_date = now
                .format(&time::macros::format_description!(
                    "[year][month][day]T[hour][minute][second]Z"
                ))
                .unwrap();
            let day = &amz_date[..8];
            let payload_hash = hex::encode(Sha256::digest(body));
            let (raw_path, raw_query) = path.split_once('?').unwrap_or((path, ""));
            let mut pairs: Vec<(&str, &str)> = if raw_query.is_empty() {
                vec![]
            } else {
                raw_query
                    .split('&')
                    .map(|p| p.split_once('=').unwrap_or((p, "")))
                    .collect()
            };
            pairs.sort();
            let canon_query = pairs
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&");
            let canon_headers =
                format!("host:localhost\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
            let signed_headers = "host;x-amz-content-sha256;x-amz-date";
            let canon_req = format!(
                "{method}\n{raw_path}\n{canon_query}\n{canon_headers}\n{signed_headers}\n{payload_hash}"
            );
            let scope = format!("{day}/us-east-1/s3/aws4_request");
            let sts = format!(
                "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
                hex::encode(Sha256::digest(canon_req.as_bytes()))
            );
            let k_date = hmac_sha(b"AWS4sk", day.as_bytes());
            let k_region = hmac_sha(&k_date, b"us-east-1");
            let k_service = hmac_sha(&k_region, b"s3");
            let k_signing = hmac_sha(&k_service, b"aws4_request");
            let sig = hex::encode(hmac_sha(&k_signing, sts.as_bytes()));
            let auth = format!(
                "AWS4-HMAC-SHA256 Credential=ak/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
            );
            let headers = BTreeMap::from([
                ("host".into(), "localhost".into()),
                ("x-amz-content-sha256".into(), payload_hash),
                ("x-amz-date".into(), amz_date),
                ("authorization".into(), auth),
            ]);
            Request {
                method: method.into(),
                path: path.into(),
                headers,
                body: body.to_vec(),
                raw_io: None,
            }
        }

        let run_req = |method: &str, path: &str, body: &[u8]| -> String {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let client = std::thread::spawn(move || {
                let mut s = TcpStream::connect(addr).unwrap();
                let mut buf = String::new();
                s.read_to_string(&mut buf).unwrap();
                buf
            });
            let (mut srv, _) = listener.accept().unwrap();
            let mut req = signed_s3_req(method, path, body);
            handle(&state, &mut req, &mut srv, false).unwrap();
            drop(srv);
            client.join().unwrap()
        };

        for (method, path, body) in [
            ("PUT", "/b/obj.bin", b"hello".as_slice()),
            ("GET", "/b/obj.bin", b"".as_slice()),
            ("PUT", "/b/obj.bin?partNumber=1&uploadId=u1", b"part".as_slice()),
            ("POST", "/b/obj.bin?uploadId=u1", b"<CompleteMultipartUpload/>".as_slice()),
        ] {
            let resp = run_req(method, path, body);
            assert!(
                resp.starts_with("HTTP/1.1 501 "),
                "expected 501 for {method} {path}, got: {resp}"
            );
            assert!(resp.contains("NotImplemented"));
            assert!(resp.contains("route S3 traffic to dtfs-s3 gateway"));
        }

        // Pure-metadata ListBuckets (GET /) still returns 200 OK
        let list_resp = run_req("GET", "/", b"");
        assert!(
            list_resp.starts_with("HTTP/1.1 200 "),
            "expected 200 for ListBuckets, got: {list_resp}"
        );
    }

    #[test]
    fn s_p0_7_space_freeing_ops_break_efbig_retry_gate_and_http_events_work() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-s-p0-7-admit-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let fs = Fs::new(chunks, limits.clone()).unwrap();
        let mut state = test_support::state(fs, &limits);
        state.accounts.push(Account {
            username: "root".into(),
            password: "pw".into(),
            token: Some("p07-tok".into()),
            s3_secret: None,
            id: Identity::root(),
        });
        let root = Identity::root();
        let state = Arc::new(state);

        // 1. Seed a file, then arm EFBIG checkpoint_retry_gate + dirty-age backpressure.
        let file_ino = {
            let mut fs = state.fs.lock().unwrap();
            let ino = fs.create("/victim", Kind::File, 0o644, &root, None).unwrap().ino;
            fs.write(ino, 0, b"payload-bytes", &root, None).unwrap();
            ino
        };
        let failed_gen = state.fs.read().unwrap().tree().generation;
        state
            .checkpoint_failed_generation
            .store(failed_gen, Ordering::Relaxed);
        *state.checkpoint_retry_gate.lock().unwrap() = Some((
            Instant::now() + Duration::from_secs(60),
            Error::new(libc::EFBIG, "metadata checkpoint exceeds budget"),
        ));
        state.admission.observe(
            failed_gen,
            0,
            Instant::now() - Duration::from_secs(3600),
        );

        // 2. Non-space-freeing ops are still backpressured, while ALL space-freeing ops are admitted!
        {
            let fs = state.fs.read().unwrap();
            assert_eq!(admit_write(&state, &fs, "write", file_ino).unwrap_err().code, libc::EBUSY);
            assert_eq!(admit_write(&state, &fs, "create", 1).unwrap_err().code, libc::EBUSY);
            for exempt in [
                "unlink",
                "rmdir",
                "remove_tree",
                "delete_s3_object",
                "delete_objects",
                "delete_bucket",
                "direct_s3_delete_object",
                "direct_s3_delete_objects",
                "direct_s3_delete_bucket",
                "stage_abort_direct",
                "truncate_shrink",
            ] {
                assert!(
                    admit_write(&state, &fs, exempt, file_ino).is_ok(),
                    "space-freeing op `{exempt}` must not be deadlocked by EFBIG/dirty-age gate"
                );
            }
        }
        assert!(mutating("remove_tree"));

        // 3. Before deleting, checkpoint_retry_gate_error returns Some(EFBIG).
        assert_eq!(
            checkpoint_retry_gate_error(&state).unwrap().code,
            libc::EFBIG
        );

        // 4. Shrinking truncate via HTTP RPC succeeds even while dirty-age/EFBIG gate is armed!
        let run_rpc = |body: Value| -> (String, Value) {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let client = std::thread::spawn(move || {
                let mut s = TcpStream::connect(addr).unwrap();
                let mut buf = String::new();
                s.read_to_string(&mut buf).unwrap();
                buf
            });
            let (mut srv, _) = listener.accept().unwrap();
            let payload = serde_json::to_vec(&body).unwrap();
            let mut req = Request {
                method: "POST".into(),
                path: "/api/v1/rpc".into(),
                headers: BTreeMap::from([
                    ("host".into(), "localhost".into()),
                    ("authorization".into(), "Bearer p07-tok".into()),
                    ("content-type".into(), "application/json".into()),
                ]),
                body: payload,
                raw_io: None,
            };
            handle(&state, &mut req, &mut srv, false).unwrap();
            drop(srv);
            let resp = client.join().unwrap();
            let parsed: Value = serde_json::from_str(resp.split_once("\r\n\r\n").unwrap().1).unwrap();
            (resp, parsed)
        };

        let (_, trunc_res) = run_rpc(json!({
            "op": "truncate",
            "args": { "ino": file_ino, "size": 0 }
        }));
        assert_eq!(trunc_res["ok"], json!(true));

        // 5. Generation advanced -> checkpoint_retry_gate_error clears IMMEDIATELY without waiting 60s!
        assert!(
            checkpoint_retry_gate_error(&state).is_none(),
            "EFBIG retry gate must clear as soon as a space-freeing op advances generation"
        );
        state.admission.observe(0, 0, Instant::now());

        // 6. HTTP create_open emits coherence event with actual `stat.ino` (not 0),
        // and HTTP rename emits EntryChanged for BOTH old_parent and new_parent!
        {
            let mut fs = state.fs.lock().unwrap();
            fs.create("/d1", Kind::Dir, 0o755, &root, None).unwrap();
            fs.create("/d2", Kind::Dir, 0o755, &root, None).unwrap();
        }
        let d1_ino = state.fs.read().unwrap().resolve("/d1", &root).unwrap();
        let d2_ino = state.fs.read().unwrap().resolve("/d2", &root).unwrap();
        let seq0 = state.coherence.current_seq();
        let (_, co_res) = run_rpc(json!({
            "op": "create_open",
            "args": { "path": "/d1/item.txt", "mode": 0o644, "flags": libc::O_CREAT | libc::O_RDWR }
        }));
        assert_eq!(co_res["ok"], json!(true));
        let created_ino = co_res["result"]["stat"]["ino"].as_u64().unwrap();
        assert!(created_ino > 0);
        let evs_co = state.coherence.poll_events(99, seq0);
        assert!(
            evs_co.events.iter().any(|e| e.ino == created_ino && e.parent_ino == d1_ino),
            "HTTP create_open must emit real stat.ino in EntryChanged event"
        );

        let seq1 = state.coherence.current_seq();
        let (_, ren_res) = run_rpc(json!({
            "op": "rename",
            "args": { "source": "/d1/item.txt", "target": "/d2/moved.txt", "flags": 0 }
        }));
        assert_eq!(ren_res["ok"], json!(true));
        let evs_ren = state.coherence.poll_events(99, seq1);
        assert!(
            evs_ren.events.iter().any(|e| {
                e.kind == dtfs_core::direct::CoherenceEventKind::EntryChanged
                    && e.parent_ino == d1_ino
                    && e.name.as_deref() == Some("item.txt")
            }),
            "HTTP rename must emit EntryChanged for old_parent"
        );
        assert!(
            evs_ren.events.iter().any(|e| {
                e.kind == dtfs_core::direct::CoherenceEventKind::EntryChanged
                    && e.parent_ino == d2_ino
                    && e.name.as_deref() == Some("moved.txt")
            }),
            "HTTP rename must emit EntryChanged for new_parent"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave3_data_gc_once_off_lock_skips_second_walk_when_unchanged_and_rechecks_on_mutation() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-wave3-offlock-gc-{}",
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let limits = Limits::default();
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        let live_ino = fs
            .create("/live.bin", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        let live_payload = b"wave3-live-chunk-payload";
        fs.write(live_ino, 0, live_payload, &root, None).unwrap();
        let live_digest = dtfs_core::storage::digest(live_payload);
        let live_key = format!("chunks/{live_digest}");
        backend.put(&live_key, live_payload).unwrap();

        // Seed two orphan backend chunk objects (not referenced by `fs`).
        let dead1_payload = b"wave3-orphan-dead-1";
        let dead1_digest = dtfs_core::storage::digest(dead1_payload);
        let dead1_key = format!("chunks/{dead1_digest}");
        backend.put(&dead1_key, dead1_payload).unwrap();

        let revived_payload = b"wave3-orphan-revived-mid-gc";
        let revived_digest = dtfs_core::storage::digest(revived_payload);
        let revived_key = format!("chunks/{revived_digest}");
        backend.put(&revived_key, revived_payload).unwrap();

        let state = Arc::new(test_support::state(fs, &limits));
        let gc = GcConfig {
            interval_seconds: 1,
            dry_run: false,
            batch: 64,
            retain_roots: 2,
            grace_seconds: 0,
            shadow_first_cycle: false,
            sweep_data: true,
            data_batch: 64,
        };

        // 1. Unchanged `tree_generation`: `data_gc_once` deletes both orphans,
        //    preserves live chunk, and skips the 2nd full tree walk (1 derive call).
        let derives_before = DATA_GC_OFF_LOCK_DERIVES.load(Ordering::Relaxed);
        data_gc_once(&state, backend.as_ref(), &gc, false).unwrap();
        let derives_after_unchanged = DATA_GC_OFF_LOCK_DERIVES.load(Ordering::Relaxed);
        assert_eq!(
            derives_after_unchanged - derives_before,
            1,
            "unchanged tree_generation must skip the 2nd full live-set walk"
        );
        assert!(backend.exists(&live_key).unwrap());
        assert!(!backend.exists(&dead1_key).unwrap());
        assert!(!backend.exists(&revived_key).unwrap());

        // 2. Concurrent mutation between Phase 1 and Phase 2:
        //    re-seed a dead chunk + a chunk that gets newly referenced inside the hook
        //    via `state.fs.lock()` (proving `state.fs` is NOT locked during GC!).
        backend.put(&dead1_key, dead1_payload).unwrap();
        backend.put(&revived_key, revived_payload).unwrap();
        let hook_state = Arc::clone(&state);
        *DATA_GC_RECHECK_HOOK.lock().unwrap() = Some(Box::new(move || {
            // Must acquire `fs.lock()` immediately without blocking on GC.
            let mut fs = hook_state.fs.try_lock().expect("fs must be unlocked during data_gc_once");
            let ino = fs
                .create("/revived.bin", Kind::File, 0o644, &Identity::root(), None)
                .unwrap()
                .ino;
            // Write identical bytes so `tree_generation` bumps and `revived_digest` becomes live.
            fs.write(ino, 0, revived_payload, &Identity::root(), None)
                .unwrap();
        }));
        let derives_before2 = DATA_GC_OFF_LOCK_DERIVES.load(Ordering::Relaxed);
        data_gc_once(&state, backend.as_ref(), &gc, false).unwrap();
        let derives_after_mutated = DATA_GC_OFF_LOCK_DERIVES.load(Ordering::Relaxed);
        assert_eq!(
            derives_after_mutated - derives_before2,
            2,
            "mutated tree_generation must run a 2nd off-lock live-set walk"
        );
        assert!(
            backend.exists(&revived_key).unwrap(),
            "chunk revived by concurrent mutation must be preserved by off-lock recheck"
        );
        assert!(
            !backend.exists(&dead1_key).unwrap(),
            "truly dead chunk must still be deleted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave4_remove_tree_chunked_releases_fs_lock_between_chunks_and_guards_csidata() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-wave4-rm-chunked-{}-{}",
            std::process::id(),
            dtfs_core::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let mut limits = Limits::default();
        limits.max_inodes = 16_000;
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let fs = Fs::new(chunks, limits.clone()).unwrap();
        let state = Arc::new(test_support::state(fs, &limits));
        let root = Identity::root();
        {
            let mut fs = state.fs.lock().unwrap();
            let top = fs
                .create_node_at(1, "chunk_rm", Kind::Dir, 0o755, 0, None, &root, None)
                .unwrap();
            for d in 0..20 {
                let sub = fs
                    .create_node_at(
                        top.ino,
                        &format!("d{d:02}"),
                        Kind::Dir,
                        0o755,
                        0,
                        None,
                        &root,
                        None,
                    )
                    .unwrap();
                for f in 0..100 {
                    fs.create_node_at(
                        sub.ino,
                        &format!("f{f:03}"),
                        Kind::File,
                        0o644,
                        0,
                        None,
                        &root,
                        None,
                    )
                    .unwrap();
                }
            }
            fs.create_node_at(1, ".csidata", Kind::Dir, 0o755, 0, None, &root, None)
                .unwrap();
        }

        // Reserved root guard still rejects `/.csidata` with EPERM.
        assert_eq!(
            rpc::remove_tree_chunked(&state, &json!({"path": "/.csidata"}), &root)
                .unwrap_err()
                .code,
            libc::EPERM
        );

        // Concurrent readers can interleave while `remove_tree_chunked` removes 2,000+ files.
        let done = Arc::new(AtomicBool::new(false));
        let reads = Arc::new(AtomicU64::new(0));
        let reader_state = Arc::clone(&state);
        let reader_done = Arc::clone(&done);
        let reader_reads = Arc::clone(&reads);
        let reader = std::thread::spawn(move || {
            while !reader_done.load(Ordering::Acquire) {
                let fs = reader_state.fs.read().unwrap();
                let _ = fs.tree_generation();
                reader_reads.fetch_add(1, Ordering::Relaxed);
                drop(fs);
                std::thread::yield_now();
            }
        });

        rpc::remove_tree_chunked(&state, &json!({"path": "/chunk_rm"}), &root).unwrap();
        done.store(true, Ordering::Release);
        reader.join().unwrap();

        let fs = state.fs.read().unwrap();
        assert_eq!(fs.resolve("/chunk_rm", &root).unwrap_err().code, libc::ENOENT);
        assert!(fs.resolve("/.csidata", &root).is_ok());
        drop(fs);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave5_expire_zombies_drains_burst_in_bounded_chunks_with_o1_idle_skip() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-wave5-zombie-chunked-{}-{}",
            std::process::id(),
            dtfs_core::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let mut limits = Limits::default();
        limits.max_inodes = 16_000;
        limits.zombie_grace_ms = 60_000;
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let fs = Fs::new(chunks, limits.clone()).unwrap();
        let state = Arc::new(test_support::state(fs, &limits));
        let root = Identity::root();
        let total = ZOMBIE_REAP_CHUNK_LIMIT * 4 + 37;
        {
            let mut fs = state.fs.lock().unwrap();
            for i in 0..total {
                let name = format!("z{i:05}");
                fs.create_node_at(1, &name, Kind::File, 0o644, 0, None, &root, None)
                    .unwrap();
                fs.unlink_at(1, &name, false, &root).unwrap();
            }
            assert_eq!(fs.zombie_active(), total);
        }

        // Before grace elapses, expire_zombies_at returns 0 via the O(1) read lock.
        let now = Instant::now();
        assert_eq!(expire_zombies_at(&state, now), 0);
        assert_eq!(state.fs.read().unwrap().zombie_active(), total);

        // Concurrent readers can interleave while expire_zombies_at drains 4+ chunks.
        let done = Arc::new(AtomicBool::new(false));
        let reads = Arc::new(AtomicU64::new(0));
        let reader_state = Arc::clone(&state);
        let reader_done = Arc::clone(&done);
        let reader_reads = Arc::clone(&reads);
        let reader = std::thread::spawn(move || {
            while !reader_done.load(Ordering::Acquire) {
                let fs = reader_state.fs.read().unwrap();
                let _ = fs.zombie_active();
                reader_reads.fetch_add(1, Ordering::Relaxed);
                drop(fs);
                std::thread::yield_now();
            }
        });

        let reaped = expire_zombies_at(&state, now + Duration::from_secs(61));
        done.store(true, Ordering::Release);
        reader.join().unwrap();

        assert_eq!(reaped, total);
        let fs = state.fs.read().unwrap();
        assert_eq!(fs.zombie_active(), 0);
        assert_eq!(fs.zombie_reaped(), total as u64);
        drop(fs);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cold_data_gc_once_fails_closed_on_missing_or_corrupt_pack_shard() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-cold-pr-failclosed-{}-{}",
            std::process::id(),
            dtfs_core::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend: Arc<dyn Backend> =
            Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let mut limits = Limits::default();
        limits.max_inodes = 1_000_000;
        limits.cold_metadata_enabled = true;
        limits.hot_inode_pages_max = 1;
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        fs.lease_inodes(4096).unwrap();
        let cold_file = fs
            .create_node_at(1, "cold.bin", Kind::File, 0o644, 0, None, &root, None)
            .unwrap();
        let payload = b"cold-pack-protected-by-pr-shard";
        let chunk_digest = dtfs_core::storage::digest(payload);
        let pack_digest = dtfs_core::storage::digest(payload);
        let live_pack_key = format!("group-packs/{pack_digest}");
        backend.put(&live_pack_key, payload).unwrap();
        fs.commit_data_batch(
            &dtfs_core::direct::DirectCommitBatchRequest {
                mount_id: 1,
                claim_epoch: 1,
                lease_id: None,
                packs: vec![dtfs_core::direct::DirectPackCommit {
                    pack: pack_digest.clone(),
                    members: vec![dtfs_core::direct::DirectPackMember {
                        id: chunk_digest.clone(),
                        offset: 0,
                        len: payload.len() as u32,
                    }],
                }],
                standalone_digests: Vec::new(),
                writes: vec![dtfs_core::direct::DirectWriteCommit {
                    ino: cold_file.ino,
                    chunk_index: 0,
                    chunk_len: payload.len() as u32,
                    file_size: payload.len() as u64,
                    exact_size: true,
                    digest: chunk_digest,
                    mtime_mode: dtfs_core::direct::DirectMtimeMode::Now,
                    mtime_ns: 0,
                }],
            },
            &root,
        )
        .unwrap();
        fs.sync().unwrap();
        assert_eq!(fs.cold_meta_stats().cold_pages, 1);

        let pr_keys = backend.list_prefix("metadata/pr/").unwrap();
        assert_eq!(pr_keys.len(), 1);
        let pr_key = pr_keys[0].clone();
        let orig_pr = backend.get(&pr_key, 1 << 20).unwrap();

        let orphan_key = format!("group-packs/{}", "9".repeat(64));
        backend.put(&orphan_key, b"orphan-pack").unwrap();

        let state = Arc::new(test_support::state(fs, &limits));
        let gc = GcConfig {
            dry_run: false,
            sweep_data: true,
            grace_seconds: 0,
            data_batch: 64,
            ..Default::default()
        };

        // 1. Corrupt metadata/pr/* -> data_gc_once must abort fail-closed and delete NOTHING.
        let mut corrupt = orig_pr.clone();
        *corrupt.last_mut().unwrap() ^= 0xFF;
        backend.put(&pr_key, &corrupt).unwrap();
        assert_eq!(
            data_gc_once(&state, backend.as_ref(), &gc, false)
                .unwrap_err()
                .code,
            libc::EIO
        );
        assert!(backend.exists(&live_pack_key).unwrap());
        assert!(backend.exists(&orphan_key).unwrap());

        // 2. Delete metadata/pr/* -> data_gc_once must abort fail-closed with ENOENT.
        backend.delete_batch(&[pr_key.clone()]).unwrap();
        assert_eq!(
            data_gc_once(&state, backend.as_ref(), &gc, false)
                .unwrap_err()
                .code,
            libc::ENOENT
        );
        assert!(backend.exists(&live_pack_key).unwrap());
        assert!(backend.exists(&orphan_key).unwrap());

        // 3. Restore valid metadata/pr/* -> data_gc_once retains live pack and reaps orphan!
        backend.put(&pr_key, &orig_pr).unwrap();
        data_gc_once(&state, backend.as_ref(), &gc, false).unwrap();
        assert!(backend.exists(&live_pack_key).unwrap());
        assert!(!backend.exists(&orphan_key).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
