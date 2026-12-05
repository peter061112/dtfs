//! Shared pooled multi-shard async BOS client + optional local-directory backend.
//!
//! Features:
//! - Single shared async `reqwest::Client` (rustls-tls, TCP_NODELAY, HTTP keep-alive pool)
//!   shared across all S3/BOS buckets (`dtfs-shard-0..4`).
//! - Exact FNV-1a32 sharding via `dtfs_core::bos::route::route_key`.
//! - Pre-hashed AWS SigV4 signing (zero double SHA-256, zero HEAD-before-PUT).
//! - Concurrent batched PUTs (`JoinSet` + `Semaphore`) with exponential retry.
//! - Async single-flight deduplication + coalesced `Range: bytes=start-end` GETs
//!   for nearby members inside the same `group-packs/<sha256>` blob (`gap <= 64 KiB`,
//!   `span <= 16 MiB`).
//! - Mandatory SHA-256 verification on every fetched chunk/member.

use crate::config::Config;
use crate::metrics::Metrics;
use bytes::Bytes;
use dtfs_core::{
    bos::route::route_key,
    direct::{DirectBucketTarget, DirectObjectLoc, DirectStorageLayout, DIRECT_MAX_PACK_BYTES},
    Error, Result,
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

pub const EMPTY_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MAX_RETRIES: usize = 5;
const MAX_RETRY_DELAY_MS: u64 = 2_000;
const PACK_CACHE_MAX_BYTES: usize = crate::config::DEFAULT_PACK_BLOB_CACHE_MAX_BYTES;
pub(crate) const MAX_CONCURRENT_SHA256_VERIFIES: usize = 8;
const BOS_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(25);
static LOCAL_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static BOS_ERR_LOG_SEQ: AtomicU64 = AtomicU64::new(0);

fn retry_delay_ms(attempt: usize) -> u64 {
    50u64
        .saturating_mul(3u64.saturating_pow(attempt.saturating_sub(1) as u32))
        .min(MAX_RETRY_DELAY_MS)
}

fn log_bos_error_ratelimited(op: &str, bucket: &str, key: &str, err: &Error) {
    let n = BOS_ERR_LOG_SEQ.fetch_add(1, Ordering::Relaxed);
    if n < 20 || n % 64 == 0 {
        eprintln!(
            "dtfs-clientd BOS {op} error (#{n}): bucket={bucket} key={key} errno={} msg={}",
            err.code, err.message
        );
    }
}

/// Bounded LRU cache of recently fetched whole `group-packs/<sha256>` blobs so
/// sequential small-file or sequential chunk cold reads fetch each 8 MiB pack
/// from BOS ONCE instead of issuing thousands of tiny Range GETs.
struct PackBlobCache {
    entries: HashMap<String, (Arc<Vec<u8>>, u64)>,
    order: BTreeMap<u64, String>,
    used_bytes: usize,
    max_bytes: usize,
    seq: u64,
}

impl PackBlobCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            used_bytes: 0,
            max_bytes,
            seq: 0,
        }
    }

    fn get(&mut self, pack: &str) -> Option<Arc<Vec<u8>>> {
        let (blob, old_seq) = self.entries.get_mut(pack)?;
        self.order.remove(old_seq);
        self.seq = self.seq.wrapping_add(1);
        *old_seq = self.seq;
        self.order.insert(self.seq, pack.to_owned());
        Some(Arc::clone(blob))
    }

    fn insert(&mut self, pack: String, blob: Arc<Vec<u8>>) {
        let sz = blob.len();
        if sz == 0 || sz > self.max_bytes {
            return;
        }
        if let Some((prev, old_seq)) = self.entries.remove(&pack) {
            self.order.remove(&old_seq);
            self.used_bytes = self.used_bytes.saturating_sub(prev.len());
        }
        while self.used_bytes + sz > self.max_bytes {
            let Some((&oldest_seq, oldest_key)) = self.order.iter().next() else {
                break;
            };
            let oldest_key = oldest_key.clone();
            self.order.remove(&oldest_seq);
            if let Some((evicted, _)) = self.entries.remove(&oldest_key) {
                self.used_bytes = self.used_bytes.saturating_sub(evicted.len());
            }
        }
        self.seq = self.seq.wrapping_add(1);
        self.used_bytes += sz;
        self.order.insert(self.seq, pack.clone());
        self.entries.insert(pack, (blob, self.seq));
    }

    fn remove(&mut self, pack: &str) {
        if let Some((prev, old_seq)) = self.entries.remove(pack) {
            self.order.remove(&old_seq);
            self.used_bytes = self.used_bytes.saturating_sub(prev.len());
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.used_bytes = 0;
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[derive(Debug, Clone)]
pub struct PutObject {
    pub key: String,
    pub sha256: String,
    pub data: Bytes,
}

enum BackendMode {
    Local(PathBuf),
    S3 {
        http: reqwest::Client,
        targets: Vec<DirectBucketTarget>,
        data_indices: Vec<usize>,
        authority_index: usize,
        access_key: String,
        secret_key: String,
    },
}

type FlightResult = std::result::Result<Arc<Vec<u8>>, Error>;

struct InflightMap {
    map: Mutex<HashMap<String, watch::Sender<Option<FlightResult>>>>,
}

impl InflightMap {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }
}

/// RAII leader guard for a single-flight digest. Ensures waiters are always woken
/// even if the leader task fails, panics, or is cancelled.
struct FlightLeader {
    digest: String,
    inflight: Arc<InflightMap>,
    tx: watch::Sender<Option<FlightResult>>,
    finished: bool,
}

impl FlightLeader {
    fn finish(mut self, res: FlightResult) {
        {
            let mut guard = self
                .inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.remove(&self.digest);
        }
        let _ = self.tx.send(Some(res));
        self.finished = true;
    }
}

impl Drop for FlightLeader {
    fn drop(&mut self) {
        if !self.finished {
            {
                let mut guard = self
                    .inflight
                    .map
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.remove(&self.digest);
            }
            let _ = self
                .tx
                .send(Some(Err(Error::new(libc::EIO, "BOS single-flight cancelled"))));
        }
    }
}

type PutFlightResult = std::result::Result<(), Error>;

struct PutInflightMap {
    map: Mutex<HashMap<String, watch::Sender<Option<PutFlightResult>>>>,
}

impl PutInflightMap {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }
}

/// RAII leader guard for a single-flight PUT key. Coalesces concurrent uploads of
/// identical immutable content-addressed blobs so Baidu BOS does not reject them
/// with HTTP 412 `PreconditionFailed` (`Uploading conflict`), while guaranteeing
/// waiters are always woken even on leader error/panic/cancellation.
struct PutFlightLeader {
    key: String,
    inflight: Arc<PutInflightMap>,
    tx: watch::Sender<Option<PutFlightResult>>,
    finished: bool,
}

impl PutFlightLeader {
    fn finish(mut self, res: PutFlightResult) {
        {
            let mut guard = self
                .inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.remove(&self.key);
        }
        let _ = self.tx.send(Some(res));
        self.finished = true;
    }
}

impl Drop for PutFlightLeader {
    fn drop(&mut self) {
        if !self.finished {
            {
                let mut guard = self
                    .inflight
                    .map
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.remove(&self.key);
            }
            let _ = self.tx.send(Some(Err(Error::new(
                libc::EIO,
                "BOS PUT single-flight cancelled",
            ))));
        }
    }
}

const RECENT_RANGE_PACKS_CAP: usize = 256;

/// Asynchronous GCRA network rate limiter in bits/second.
/// - `rate == None`: unlimited (zero-overhead fast path).
/// - `rate == Some(0)`: transfer direction paused (`EAGAIN`), matching `dtfs-client` and `dtfs.ko`.
/// - `rate == Some(bps)`: paces cumulative bytes transferred at `bps / 8` bytes/sec.
struct AsyncRateLimiter {
    rate_bps: Option<u64>,
    next_slot: Mutex<tokio::time::Instant>,
}

impl AsyncRateLimiter {
    fn new(rate_bps: Option<u64>) -> Self {
        Self {
            rate_bps,
            next_slot: Mutex::new(tokio::time::Instant::now()),
        }
    }

    async fn charge(&self, bytes: usize, max_wait: Duration) -> Result<u64> {
        if bytes == 0 {
            return Ok(0);
        }
        let Some(bps) = self.rate_bps else {
            return Ok(0);
        };
        if bps == 0 {
            return Err(Error::new(libc::EAGAIN, "transfer direction paused"));
        }
        let nanos = ((bytes as u128)
            .saturating_mul(8)
            .saturating_mul(1_000_000_000))
            .div_ceil(bps as u128);
        let dur = Duration::from_nanos(nanos.min(u64::MAX as u128) as u64);
        if dur > max_wait {
            return Err(Error::new(libc::EAGAIN, "transfer exceeds rate deadline"));
        }
        let delay = {
            let now = tokio::time::Instant::now();
            let mut next = self.next_slot.lock().unwrap_or_else(|e| e.into_inner());
            let start = (*next).max(now);
            let end = start + dur;
            let wait = end.saturating_duration_since(now);
            if wait > max_wait {
                return Err(Error::new(libc::EAGAIN, "rate queue budget exhausted"));
            }
            *next = end;
            wait
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        Ok(delay.as_millis() as u64)
    }
}

fn pack_cache_budget(ram_read_bytes: u64, pack_blob_cache_max_bytes: usize) -> usize {
    if ram_read_bytes == 0 || pack_blob_cache_max_bytes == 0 {
        return 0;
    }
    (ram_read_bytes / 2).min(pack_blob_cache_max_bytes as u64) as usize
}

pub struct BosPool {
    mode: BackendMode,
    semaphore: Arc<Semaphore>,
    verify_sem: Arc<Semaphore>,
    metrics: Arc<Metrics>,
    inflight: Arc<InflightMap>,
    pack_inflight: Arc<InflightMap>,
    put_inflight: Arc<PutInflightMap>,
    pack_cache: Mutex<PackBlobCache>,
    /// Tracks pack IDs recently served via sparse Range GET; a 2nd miss on the same
    /// pack indicates spatial/directory locality (e.g. small-file scan) and promotes
    /// the fetch to a whole-pack load into `pack_cache` so remaining siblings hit RAM.
    recent_range_packs: Mutex<VecDeque<String>>,
    /// Monotonic epoch bumped by `clear_pack_cache` so in-flight whole-pack fetches
    /// cannot repopulate `pack_cache` after a cache drop.
    drop_epoch: AtomicU64,
    max_pack_bytes: usize,
    read_limiter: AsyncRateLimiter,
    write_limiter: AsyncRateLimiter,
    rate_max_wait: Duration,
}

impl BosPool {
    pub fn clear_pack_cache(&self) {
        self.drop_epoch.fetch_add(1, Ordering::AcqRel);
        self.pack_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.recent_range_packs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    fn evict_pack_cache(&self, pack: &str) {
        self.pack_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(pack);
    }

    #[cfg(test)]
    pub(crate) fn is_pack_cached(&self, pack: &str) -> bool {
        self.pack_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .contains_key(pack)
    }

    /// Returns `true` if `pack` was already seen in a recent sparse Range GET (so caller
    /// should promote to whole-pack fetch), otherwise records `pack` and returns `false`.
    fn should_promote_range_to_whole_pack(&self, pack: &str) -> bool {
        let mut recent = self
            .recent_range_packs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if recent.iter().any(|p| p == pack) {
            return true;
        }
        if recent.len() >= RECENT_RANGE_PACKS_CAP {
            recent.pop_front();
        }
        recent.push_back(pack.to_owned());
        false
    }

    async fn get_whole_pack_cached(&self, pack: &str) -> Result<Arc<Vec<u8>>> {
        {
            let mut cache = self.pack_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(blob) = cache.get(pack) {
                return Ok(blob);
            }
        }
        let leader_or_waiter = {
            let mut guard = self
                .pack_inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = guard.get(pack) {
                Err(tx.subscribe())
            } else {
                let (tx, _rx) = watch::channel(None);
                guard.insert(pack.to_owned(), tx.clone());
                Ok(FlightLeader {
                    digest: pack.to_owned(),
                    inflight: Arc::clone(&self.pack_inflight),
                    tx,
                    finished: false,
                })
            }
        };
        match leader_or_waiter {
            Ok(leader) => {
                let epoch_at_start = self.drop_epoch.load(Ordering::Acquire);
                let key = format!("group-packs/{pack}");
                let fetched = self.get_full_with_retry(&key, self.max_pack_bytes).await;
                let verified = match fetched {
                    Ok(bytes) if bytes.is_empty() => {
                        Err(Error::new(libc::EIO, "BOS pack object is empty"))
                    }
                    Ok(bytes) => verify_digest_async(&self.verify_sem, bytes, pack.to_owned()).await,
                    Err(e) => Err(e),
                };
                match verified {
                    Ok(arc) => {
                        // Only cache verified complete pack blobs, and never repopulate
                        // across a concurrent `clear_pack_cache()` epoch bump.
                        if self.drop_epoch.load(Ordering::Acquire) == epoch_at_start {
                            self.pack_cache
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(pack.to_owned(), Arc::clone(&arc));
                        }
                        leader.finish(Ok(Arc::clone(&arc)));
                        Ok(arc)
                    }
                    Err(e) => {
                        self.evict_pack_cache(pack);
                        leader.finish(Err(e.clone()));
                        Err(e)
                    }
                }
            }
            Err(mut rx) => {
                let waited = rx
                    .wait_for(|v| v.is_some())
                    .await
                    .map_err(|_| Error::new(libc::EIO, "pack single-flight sender dropped"))?;
                waited.as_ref().expect("wait_for Some").clone()
            }
        }
    }
    pub fn from_config_and_layout(
        cfg: &Config,
        layout: &DirectStorageLayout,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        let local_override = cfg
            .local_backend
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                layout
                    .local_backend
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let pack_budget = pack_cache_budget(cfg.ram_read_bytes, cfg.pack_blob_cache_max_bytes);
        let rate_max_wait = Duration::from_secs(cfg.bos_timeout_secs.max(120));
        if let Some(dir) = local_override {
            let root = PathBuf::from(dir);
            fs::create_dir_all(&root)?;
            return Ok(Self {
                mode: BackendMode::Local(root),
                semaphore: Arc::new(Semaphore::new(cfg.bos_max_concurrency.max(1))),
                verify_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_SHA256_VERIFIES)),
                metrics,
                inflight: Arc::new(InflightMap::new()),
                pack_inflight: Arc::new(InflightMap::new()),
                put_inflight: Arc::new(PutInflightMap::new()),
                pack_cache: Mutex::new(PackBlobCache::new(pack_budget)),
                recent_range_packs: Mutex::new(VecDeque::new()),
                drop_epoch: AtomicU64::new(0),
                max_pack_bytes: layout.max_pack_bytes.clamp(1024 * 1024, DIRECT_MAX_PACK_BYTES),
                read_limiter: AsyncRateLimiter::new(cfg.read_bps),
                write_limiter: AsyncRateLimiter::new(cfg.write_bps),
                rate_max_wait,
            });
        }
        let access_key = std::env::var(&cfg.bos_access_key_env).map_err(|_| {
            Error::new(
                libc::EACCES,
                format!("missing BOS access key env {}", cfg.bos_access_key_env),
            )
        })?;
        let secret_key = std::env::var(&cfg.bos_secret_key_env).map_err(|_| {
            Error::new(
                libc::EACCES,
                format!("missing BOS secret key env {}", cfg.bos_secret_key_env),
            )
        })?;
        let mut pool = Self::new_s3_with_timeout(
            layout.targets.clone(),
            access_key,
            secret_key,
            cfg.bos_max_concurrency,
            cfg.bos_pool_idle_per_host,
            layout.max_pack_bytes,
            cfg.bos_timeout_secs,
            metrics,
        )?;
        pool.pack_cache = Mutex::new(PackBlobCache::new(pack_budget));
        pool.read_limiter = AsyncRateLimiter::new(cfg.read_bps);
        pool.write_limiter = AsyncRateLimiter::new(cfg.write_bps);
        pool.rate_max_wait = rate_max_wait;
        Ok(pool)
    }

    pub fn new_local(
        root: PathBuf,
        max_concurrency: usize,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        fs::create_dir_all(&root)?;
        Ok(Self {
            mode: BackendMode::Local(root),
            semaphore: Arc::new(Semaphore::new(max_concurrency.max(1))),
            verify_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_SHA256_VERIFIES)),
            metrics,
            inflight: Arc::new(InflightMap::new()),
            pack_inflight: Arc::new(InflightMap::new()),
            put_inflight: Arc::new(PutInflightMap::new()),
            pack_cache: Mutex::new(PackBlobCache::new(PACK_CACHE_MAX_BYTES)),
            recent_range_packs: Mutex::new(VecDeque::new()),
            drop_epoch: AtomicU64::new(0),
            max_pack_bytes: DIRECT_MAX_PACK_BYTES,
            read_limiter: AsyncRateLimiter::new(None),
            write_limiter: AsyncRateLimiter::new(None),
            rate_max_wait: Duration::from_secs(120),
        })
    }

    pub fn new_s3(
        targets: Vec<DirectBucketTarget>,
        access_key: String,
        secret_key: String,
        max_concurrency: usize,
        pool_idle_per_host: usize,
        max_pack_bytes: usize,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        Self::new_s3_with_timeout(
            targets,
            access_key,
            secret_key,
            max_concurrency,
            pool_idle_per_host,
            max_pack_bytes,
            crate::config::DEFAULT_BOS_TIMEOUT_SECS,
            metrics,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_s3_with_timeout(
        targets: Vec<DirectBucketTarget>,
        access_key: String,
        secret_key: String,
        max_concurrency: usize,
        pool_idle_per_host: usize,
        max_pack_bytes: usize,
        bos_timeout_secs: u64,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        if targets.is_empty() {
            return Err(Error::new(libc::EINVAL, "no BOS targets configured"));
        }
        let authority_index = targets
            .iter()
            .position(|t| matches!(t.role.as_str(), "metadata" | "metadata-data"))
            .unwrap_or(0);
        let data_indices: Vec<usize> = targets
            .iter()
            .enumerate()
            .filter(|(_, t)| matches!(t.role.as_str(), "data" | "metadata-data"))
            .map(|(idx, _)| idx)
            .collect();
        if data_indices.is_empty() {
            return Err(Error::new(libc::EINVAL, "no BOS data buckets in layout"));
        }
        let timeout_secs = bos_timeout_secs.clamp(5, 600);
        let http = reqwest::Client::builder()
            .tcp_nodelay(true)
            .pool_max_idle_per_host(pool_idle_per_host.max(1))
            .pool_idle_timeout(BOS_POOL_IDLE_TIMEOUT)
            .timeout(Duration::from_secs(timeout_secs))
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::new(libc::EIO, format!("BOS reqwest client init: {e}")))?;

        Ok(Self {
            mode: BackendMode::S3 {
                http,
                targets,
                data_indices,
                authority_index,
                access_key,
                secret_key,
            },
            semaphore: Arc::new(Semaphore::new(max_concurrency.max(1))),
            verify_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_SHA256_VERIFIES)),
            metrics,
            inflight: Arc::new(InflightMap::new()),
            pack_inflight: Arc::new(InflightMap::new()),
            put_inflight: Arc::new(PutInflightMap::new()),
            pack_cache: Mutex::new(PackBlobCache::new(PACK_CACHE_MAX_BYTES)),
            recent_range_packs: Mutex::new(VecDeque::new()),
            drop_epoch: AtomicU64::new(0),
            max_pack_bytes: max_pack_bytes.clamp(1024 * 1024, DIRECT_MAX_PACK_BYTES),
            read_limiter: AsyncRateLimiter::new(None),
            write_limiter: AsyncRateLimiter::new(None),
            rate_max_wait: Duration::from_secs(timeout_secs.max(120)),
        })
    }

    /// Return the configured PackBlobCache maximum capacity in bytes.
    pub fn pack_cache_max_bytes(&self) -> usize {
        self.pack_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .max_bytes
    }

    /// Return the currently used PackBlobCache bytes.
    pub fn pack_cache_used_bytes(&self) -> usize {
        self.pack_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .used_bytes
    }

    /// Resolve the primary shard target index for `key` matching `MultiBucketBackend::route_index`.
    pub fn route_target_index(&self, key: &str) -> Result<usize> {
        match &self.mode {
            BackendMode::Local(_) => Ok(0),
            BackendMode::S3 {
                data_indices,
                authority_index,
                ..
            } => {
                let r = route_key(key, data_indices.len())?;
                Ok(if r == 0 {
                    *authority_index
                } else {
                    data_indices[r - 1]
                })
            }
        }
    }

    /// Upload a batch of pack/chunk objects concurrently across shards.
    /// Concurrent uploads of identical content-addressed keys are coalesced
    /// via `put_inflight` so only the leader acquires a semaphore permit and
    /// hits BOS (preventing Baidu BOS HTTP 412 `Uploading conflict` errors).
    pub async fn put_packs_batch(self: &Arc<Self>, objects: Vec<PutObject>) -> Result<()> {
        if objects.is_empty() {
            return Ok(());
        }
        let mut set = JoinSet::new();
        for obj in objects {
            let pool = Arc::clone(self);
            set.spawn(async move { pool.put_one_with_retry(&obj).await });
        }
        let mut first_err: Option<Error> = None;
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(Error::new(libc::EIO, format!("BOS put task failed: {e}")));
                    }
                }
            }
        }
        if let Some(err) = first_err {
            Err(err)
        } else {
            Ok(())
        }
    }

    async fn put_one_with_retry(&self, obj: &PutObject) -> Result<()> {
        safe_key(&obj.key)?;
        let leader_or_waiter = {
            let mut guard = self
                .put_inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = guard.get(&obj.key) {
                Err(tx.subscribe())
            } else {
                let (tx, _rx) = watch::channel(None);
                guard.insert(obj.key.clone(), tx.clone());
                Ok(PutFlightLeader {
                    key: obj.key.clone(),
                    inflight: Arc::clone(&self.put_inflight),
                    tx,
                    finished: false,
                })
            }
        };
        match leader_or_waiter {
            Ok(leader) => {
                let res = self.put_one_leader(obj).await;
                leader.finish(res.clone());
                res
            }
            Err(mut rx) => {
                let waited = rx
                    .wait_for(|v| v.is_some())
                    .await
                    .map_err(|_| Error::new(libc::EIO, "BOS PUT single-flight sender dropped"))?;
                waited.as_ref().expect("wait_for guaranteed Some").clone()
            }
        }
    }

    async fn put_one_leader(&self, obj: &PutObject) -> Result<()> {
        let waited_ms = self
            .write_limiter
            .charge(obj.data.len(), self.rate_max_wait)
            .await?;
        if waited_ms > 0 {
            self.metrics
                .bos_write_throttle_ms_total
                .fetch_add(waited_ms, Ordering::Relaxed);
        }
        let _permit = self
            .semaphore
            .acquire()
            .await
            .map_err(|_| Error::new(libc::EIO, "BOS semaphore closed"))?;
        match &self.mode {
            BackendMode::Local(root) => {
                let path = root.join(&obj.key);
                let data = obj.data.clone();
                let len = data.len() as u64;
                tokio::task::spawn_blocking(move || local_atomic_write(&path, &data))
                    .await
                    .map_err(|e| Error::new(libc::EIO, format!("local put join: {e}")))??;
                self.metrics
                    .bos_put_requests_total
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .bos_put_bytes_total
                    .fetch_add(len, Ordering::Relaxed);
                Ok(())
            }
            BackendMode::S3 {
                http,
                targets,
                access_key,
                secret_key,
                ..
            } => {
                let target_idx = self.route_target_index(&obj.key)?;
                let target = &targets[target_idx];
                let mut attempt = 0usize;
                loop {
                    let res = s3_put_object(
                        http,
                        target,
                        access_key,
                        secret_key,
                        &obj.key,
                        &obj.sha256,
                        obj.data.clone(),
                    )
                    .await;
                    match res {
                        Ok(()) => {
                            self.metrics
                                .bos_put_requests_total
                                .fetch_add(1, Ordering::Relaxed);
                            self.metrics
                                .bos_put_bytes_total
                                .fetch_add(obj.data.len() as u64, Ordering::Relaxed);
                            return Ok(());
                        }
                        Err(e) if attempt < MAX_RETRIES && is_retryable_bos_err(&e) => {
                            attempt += 1;
                            self.metrics
                                .bos_retries_total
                                .fetch_add(1, Ordering::Relaxed);
                            let delay_ms = retry_delay_ms(attempt);
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        Err(e) => {
                            self.metrics.bos_errors_total.fetch_add(1, Ordering::Relaxed);
                            log_bos_error_ratelimited("PUT", &target.bucket, &obj.key, &e);
                            return Err(e);
                        }
                    }
                }
            }
        }
    }

    /// Fetch a batch of chunk/packed objects with async single-flight deduplication,
    /// whole-pack caching (128 MiB LRU), and mandatory SHA-256 verification.
    pub async fn fetch_objects(
        self: &Arc<Self>,
        locs: Vec<DirectObjectLoc>,
    ) -> Result<HashMap<String, Arc<Vec<u8>>>> {
        self.fetch_objects_with_hint(&locs, false).await
    }

    /// Fetch a batch of chunk/packed objects with an explicit sparse Range GET hint.
    ///
    /// - When `prefer_range_get == false` (default for sequential/multi-member/large reads),
    ///   packed members fetch & cache the whole `group-packs/<pack>` blob in the 128 MiB
    ///   `PackBlobCache`.
    /// - When `prefer_range_get == true` (small non-sequential random reads `<= 64 KiB`),
    ///   if the pack is already in `PackBlobCache` it is sliced from RAM with 0 BOS GETs;
    ///   otherwise a single-member pack miss issues an exact `Range: bytes=off-(off+len-1)`
    ///   GET via `get_range_with_retry` to avoid 8-16 MiB read amplification.
    pub async fn fetch_objects_with_hint(
        self: &Arc<Self>,
        locs: &[DirectObjectLoc],
        prefer_range_get: bool,
    ) -> Result<HashMap<String, Arc<Vec<u8>>>> {
        if locs.is_empty() {
            return Ok(HashMap::new());
        }
        // Deduplicate requested locations by digest.
        let mut unique: HashMap<String, DirectObjectLoc> = HashMap::with_capacity(locs.len());
        for loc in locs {
            let d = loc_digest(loc).to_owned();
            unique.entry(d).or_insert_with(|| loc.clone());
        }

        // Partition into single-flight leaders vs followers.
        let mut waiters: Vec<(String, watch::Receiver<Option<FlightResult>>)> = Vec::new();
        let mut leaders: Vec<(DirectObjectLoc, FlightLeader)> = Vec::new();
        {
            let mut guard = self
                .inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (digest, loc) in unique {
                if let Some(tx) = guard.get(&digest) {
                    waiters.push((digest, tx.subscribe()));
                } else {
                    let (tx, _rx) = watch::channel(None);
                    guard.insert(digest.clone(), tx.clone());
                    leaders.push((
                        loc,
                        FlightLeader {
                            digest,
                            inflight: Arc::clone(&self.inflight),
                            tx,
                            finished: false,
                        },
                    ));
                }
            }
        }

        // Split leaders into standalone chunks vs packed members grouped by pack blob.
        let mut standalone: Vec<(String, FlightLeader)> = Vec::new();
        let mut by_pack: BTreeMap<String, Vec<(u32, u32, String, FlightLeader)>> = BTreeMap::new();
        for (loc, leader) in leaders {
            match loc {
                DirectObjectLoc::Chunk { digest } => standalone.push((digest, leader)),
                DirectObjectLoc::Packed {
                    digest,
                    pack,
                    pack_offset,
                    pack_len,
                } => {
                    by_pack
                        .entry(pack)
                        .or_default()
                        .push((pack_offset, pack_len, digest, leader));
                }
            }
        }

        let mut results: HashMap<String, Arc<Vec<u8>>> =
            HashMap::with_capacity(standalone.len() + waiters.len() + by_pack.len() * 4);
        let mut set: JoinSet<Result<Vec<(String, Arc<Vec<u8>>)>>> = JoinSet::new();

        // Spawn standalone chunk GETs.
        for (digest, leader) in standalone {
            let pool = Arc::clone(self);
            let permit = self
                .semaphore
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| Error::new(libc::EIO, "BOS semaphore closed"))?;
            set.spawn(async move {
                let _permit = permit;
                let key = format!("chunks/{digest}");
                let fetched = pool.get_full_with_retry(&key, pool.max_pack_bytes).await;
                let verified = match fetched {
                    Ok(bytes) => verify_digest_async(&pool.verify_sem, bytes, digest.clone()).await,
                    Err(e) => Err(e),
                };
                match verified {
                    Ok(arc_bytes) => {
                        pool.metrics
                            .bos_fetches_total
                            .fetch_add(1, Ordering::Relaxed);
                        leader.finish(Ok(Arc::clone(&arc_bytes)));
                        Ok(vec![(digest, arc_bytes)])
                    }
                    Err(e) => {
                        leader.finish(Err(e.clone()));
                        Err(e)
                    }
                }
            });
        }

        // Packed members: hit 128 MiB PackBlobCache first, else either sparse Range GET
        // (when `prefer_range_get && members.len() == 1`) or whole-pack single-flight fetch.
        let max_span = self.max_pack_bytes as u64;
        for (pack, mut members) in by_pack {
            members.sort_by_key(|(off, _, _, _)| *off);
            for item in &members {
                let item_end = (item.0 as u64).checked_add(item.1 as u64);
                if item.1 == 0 || item_end.is_none_or(|e| e > max_span) {
                    let err = Error::new(libc::EINVAL, "pack member exceeds max pack size");
                    for (_, _, _, leader) in members {
                        leader.finish(Err(err.clone()));
                    }
                    return Err(err);
                }
            }

            let cached_blob = self
                .pack_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&pack);

            if cached_blob.is_none()
                && prefer_range_get
                && members.len() == 1
                && !self.should_promote_range_to_whole_pack(&pack)
            {
                // Smart sparse Range GET: fetch ONLY `[pack_offset .. pack_offset + pack_len)`
                // instead of pulling an entire 8-16 MiB pack for a single small random read.
                let (off, len, digest, leader) = members.pop().expect("single member");
                let pool = Arc::clone(self);
                let permit = self
                    .semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| Error::new(libc::EIO, "BOS semaphore closed"))?;
                set.spawn(async move {
                    let _permit = permit;
                    let key = format!("group-packs/{pack}");
                    let fetched = pool
                        .get_range_with_retry(&key, off as u64, len as usize)
                        .await;
                    let verified = match fetched {
                        Ok(bytes) => verify_digest_async(&pool.verify_sem, bytes, digest.clone()).await,
                        Err(e) => Err(e),
                    };
                    match verified {
                        Ok(arc_bytes) => {
                            pool.metrics
                                .bos_fetches_total
                                .fetch_add(1, Ordering::Relaxed);
                            leader.finish(Ok(Arc::clone(&arc_bytes)));
                            Ok(vec![(digest, arc_bytes)])
                        }
                        Err(e) => {
                            leader.finish(Err(e.clone()));
                            Err(e)
                        }
                    }
                });
                continue;
            }

            if members.len() > 1 {
                self.metrics
                    .coalesced_range_gets_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            let pool = Arc::clone(self);
            let permit = if cached_blob.is_some() {
                None
            } else {
                Some(
                    self.semaphore
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| Error::new(libc::EIO, "BOS semaphore closed"))?,
                )
            };
            set.spawn(async move {
                let _permit = permit;
                let pack_blob = match cached_blob {
                    Some(b) => b,
                    None => match pool.get_whole_pack_cached(&pack).await {
                        Ok(b) => b,
                        Err(e) => {
                            for (_, _, _, leader) in members {
                                leader.finish(Err(e.clone()));
                            }
                            return Err(e);
                        }
                    },
                };
                let member_specs: Vec<(usize, usize, String)> = members
                    .iter()
                    .map(|(off, len, d, _)| (*off as usize, *len as usize, d.clone()))
                    .collect();
                let total_verify_bytes: usize = member_specs.iter().map(|(_, l, _)| *l).sum();
                let verify_fn = move || {
                    let mut out: Vec<Result<Arc<Vec<u8>>>> = Vec::with_capacity(member_specs.len());
                    for (off, len, expected) in member_specs {
                        if off + len > pack_blob.len() {
                            out.push(Err(Error::new(
                                libc::EIO,
                                "pack blob shorter than member range",
                            )));
                            continue;
                        }
                        let slice = pack_blob[off..off + len].to_vec();
                        let actual = sha256_hex(&slice);
                        if actual != expected {
                            out.push(Err(Error::new(
                                libc::EIO,
                                format!(
                                    "pack member sha256 mismatch: expected {expected}, got {actual}"
                                ),
                            )));
                        } else {
                            out.push(Ok(Arc::new(slice)));
                        }
                    }
                    out
                };
                let verified_members = if total_verify_bytes < 64 * 1024 {
                    verify_fn()
                } else {
                    let verify_permit = pool
                        .verify_sem
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| Error::new(libc::EIO, "BOS verify semaphore closed"))?;
                    tokio::task::spawn_blocking(move || {
                        let _verify_permit = verify_permit;
                        verify_fn()
                    })
                    .await
                    .map_err(|e| Error::new(libc::EIO, format!("verify join: {e}")))?
                };
                let mut ok_out = Vec::with_capacity(members.len());
                let mut first_err: Option<Error> = None;
                for ((_, _, digest, leader), res) in members.into_iter().zip(verified_members) {
                    match res {
                        Ok(arc_bytes) => {
                            pool.metrics
                                .bos_fetches_total
                                .fetch_add(1, Ordering::Relaxed);
                            leader.finish(Ok(Arc::clone(&arc_bytes)));
                            ok_out.push((digest, arc_bytes));
                        }
                        Err(e) => {
                            leader.finish(Err(e.clone()));
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                    }
                }
                if let Some(e) = first_err {
                    // Never leave a pack blob in `pack_cache` if any member slice failed
                    // bounds or SHA-256 verification.
                    pool.evict_pack_cache(&pack);
                    Err(e)
                } else {
                    Ok(ok_out)
                }
            });
        }

        // Collect leader results.
        let mut first_err: Option<Error> = None;
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(pairs)) => {
                    for (d, b) in pairs {
                        results.insert(d, b);
                    }
                }
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(Error::new(libc::EIO, format!("BOS fetch task: {e}")));
                    }
                }
            }
        }

        // Collect follower results (single-flight waits).
        for (digest, mut rx) in waiters {
            let waited = rx.wait_for(|v| v.is_some()).await;
            match waited {
                Ok(guard) => match guard.as_ref().expect("wait_for guaranteed Some") {
                    Ok(arc_bytes) => {
                        results.insert(digest, Arc::clone(arc_bytes));
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e.clone());
                        }
                    }
                },
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(Error::new(libc::EIO, "BOS single-flight sender dropped"));
                    }
                }
            }
        }

        if let Some(err) = first_err {
            Err(err)
        } else {
            Ok(results)
        }
    }

    async fn get_full_with_retry(&self, key: &str, max_bytes: usize) -> Result<Vec<u8>> {
        safe_key(key)?;
        let bytes = match &self.mode {
            BackendMode::Local(root) => {
                let path = root.join(key);
                let bytes = tokio::task::spawn_blocking(move || local_read_full(&path, max_bytes))
                    .await
                    .map_err(|e| Error::new(libc::EIO, format!("local get join: {e}")))??;
                self.metrics
                    .bos_get_requests_total
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .bos_get_bytes_total
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                bytes
            }
            BackendMode::S3 {
                http,
                targets,
                data_indices,
                access_key,
                secret_key,
                ..
            } => {
                let primary = self.route_target_index(key)?;
                let res = self
                    .s3_get_retry_target(
                        http,
                        &targets[primary],
                        access_key,
                        secret_key,
                        key,
                        None,
                        max_bytes,
                    )
                    .await;
                match res {
                    Ok(bytes) => bytes,
                    Err(e) if e.code == libc::ENOENT && data_indices.len() > 1 => {
                        let mut found = None;
                        for &idx in data_indices {
                            if idx == primary {
                                continue;
                            }
                            match self
                                .s3_get_retry_target(
                                    http,
                                    &targets[idx],
                                    access_key,
                                    secret_key,
                                    key,
                                    None,
                                    max_bytes,
                                )
                                .await
                            {
                                Ok(bytes) => {
                                    found = Some(bytes);
                                    break;
                                }
                                Err(fe) if fe.code == libc::ENOENT => continue,
                                Err(fe) => return Err(fe),
                            }
                        }
                        match found {
                            Some(bytes) => bytes,
                            None => return Err(e),
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        let waited_ms = self
            .read_limiter
            .charge(bytes.len(), self.rate_max_wait)
            .await?;
        if waited_ms > 0 {
            self.metrics
                .bos_read_throttle_ms_total
                .fetch_add(waited_ms, Ordering::Relaxed);
        }
        Ok(bytes)
    }

    async fn get_range_with_retry(
        &self,
        key: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        safe_key(key)?;
        if len == 0 || offset.checked_add(len as u64).is_none_or(|e| e > self.max_pack_bytes as u64) {
            return Err(Error::new(libc::EINVAL, "invalid BOS range"));
        }
        let bytes = match &self.mode {
            BackendMode::Local(root) => {
                let path = root.join(key);
                let bytes =
                    tokio::task::spawn_blocking(move || local_read_range(&path, offset, len))
                        .await
                        .map_err(|e| Error::new(libc::EIO, format!("local range join: {e}")))??;
                self.metrics
                    .bos_get_requests_total
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .bos_get_bytes_total
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                bytes
            }
            BackendMode::S3 {
                http,
                targets,
                data_indices,
                access_key,
                secret_key,
                ..
            } => {
                let primary = self.route_target_index(key)?;
                let res = self
                    .s3_get_retry_target(
                        http,
                        &targets[primary],
                        access_key,
                        secret_key,
                        key,
                        Some((offset, len)),
                        len,
                    )
                    .await;
                match res {
                    Ok(bytes) => bytes,
                    Err(e) if e.code == libc::ENOENT && data_indices.len() > 1 => {
                        let mut found = None;
                        for &idx in data_indices {
                            if idx == primary {
                                continue;
                            }
                            match self
                                .s3_get_retry_target(
                                    http,
                                    &targets[idx],
                                    access_key,
                                    secret_key,
                                    key,
                                    Some((offset, len)),
                                    len,
                                )
                                .await
                            {
                                Ok(bytes) => {
                                    found = Some(bytes);
                                    break;
                                }
                                Err(fe) if fe.code == libc::ENOENT => continue,
                                Err(fe) => return Err(fe),
                            }
                        }
                        match found {
                            Some(bytes) => bytes,
                            None => return Err(e),
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        let waited_ms = self
            .read_limiter
            .charge(bytes.len(), self.rate_max_wait)
            .await?;
        if waited_ms > 0 {
            self.metrics
                .bos_read_throttle_ms_total
                .fetch_add(waited_ms, Ordering::Relaxed);
        }
        Ok(bytes)
    }

    #[allow(clippy::too_many_arguments)]
    async fn s3_get_retry_target(
        &self,
        http: &reqwest::Client,
        target: &DirectBucketTarget,
        access_key: &str,
        secret_key: &str,
        key: &str,
        range: Option<(u64, usize)>,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        let mut attempt = 0usize;
        loop {
            match s3_get_object(
                http,
                target,
                access_key,
                secret_key,
                key,
                range,
                max_bytes,
                self.max_pack_bytes,
            )
            .await
            {
                Ok(bytes) => {
                    self.metrics
                        .bos_get_requests_total
                        .fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .bos_get_bytes_total
                        .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    return Ok(bytes);
                }
                Err(e) if attempt < MAX_RETRIES && is_retryable_bos_err(&e) => {
                    attempt += 1;
                    self.metrics
                        .bos_retries_total
                        .fetch_add(1, Ordering::Relaxed);
                    let delay_ms = retry_delay_ms(attempt);
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                Err(e) => {
                    if e.code != libc::ENOENT {
                        self.metrics.bos_errors_total.fetch_add(1, Ordering::Relaxed);
                        log_bos_error_ratelimited("GET", &target.bucket, key, &e);
                    }
                    return Err(e);
                }
            }
        }
    }
}

pub fn loc_digest(loc: &DirectObjectLoc) -> &str {
    match loc {
        DirectObjectLoc::Chunk { digest } => digest,
        DirectObjectLoc::Packed { digest, .. } => digest,
    }
}

async fn verify_digest_async(
    verify_sem: &Arc<Semaphore>,
    bytes: Vec<u8>,
    expected: String,
) -> Result<Arc<Vec<u8>>> {
    if bytes.len() < 64 * 1024 {
        let actual = sha256_hex(&bytes);
        if actual != expected {
            return Err(Error::new(
                libc::EIO,
                format!("chunk sha256 mismatch: expected {expected}, got {actual}"),
            ));
        }
        return Ok(Arc::new(bytes));
    }
    let verify_permit = verify_sem
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| Error::new(libc::EIO, "BOS verify semaphore closed"))?;
    tokio::task::spawn_blocking(move || {
        let _verify_permit = verify_permit;
        let actual = sha256_hex(&bytes);
        if actual != expected {
            return Err(Error::new(
                libc::EIO,
                format!("chunk sha256 mismatch: expected {expected}, got {actual}"),
            ));
        }
        Ok(Arc::new(bytes))
    })
    .await
    .map_err(|e| Error::new(libc::EIO, format!("sha256 verify join: {e}")))?
}

fn is_retryable_bos_err(err: &Error) -> bool {
    matches!(
        err.code,
        libc::EHOSTUNREACH
            | libc::ETIMEDOUT
            | libc::ECONNRESET
            | libc::ECONNREFUSED
            | libc::EBUSY
            | libc::EAGAIN
    )
}

fn safe_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.starts_with('/')
        || key
            .split('/')
            .any(|s| s == ".." || s == "." || s.is_empty())
    {
        Err(Error::new(libc::EINVAL, "invalid BOS object key"))
    } else {
        Ok(())
    }
}

fn hmac_sha256(key: &[u8], value: &str) -> Vec<u8> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 accepts arbitrary key sizes");
    mac.update(value.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn encode_uri_path(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~/".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn build_signed_request(
    http: &reqwest::Client,
    method: reqwest::Method,
    target: &DirectBucketTarget,
    access_key: &str,
    secret_key: &str,
    key: &str,
    payload_sha256: &str,
    body: Bytes,
    range: Option<(u64, usize)>,
) -> Result<reqwest::RequestBuilder> {
    let prefix = target.prefix.trim_matches('/');
    let suffix = if prefix.is_empty() {
        format!("{}/{}", target.bucket, key)
    } else {
        format!("{}/{}/{}", target.bucket, prefix, key)
    };
    let url = format!(
        "{}/{}",
        target.endpoint.trim_end_matches('/'),
        encode_uri_path(&suffix)
    );
    let parsed = reqwest::Url::parse(&url)
        .map_err(|_| Error::new(libc::EINVAL, "invalid BOS endpoint URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.query().is_some() {
        return Err(Error::new(
            libc::EINVAL,
            "BOS endpoint cannot contain credentials or query",
        ));
    }
    let host = match parsed.port() {
        Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
        None => parsed.host_str().unwrap_or("").to_owned(),
    };
    let now = time::OffsetDateTime::now_utc();
    let date = now
        .format(time::macros::format_description!("[year][month][day]"))
        .map_err(|_| Error::new(libc::EIO, "sigv4 date format"))?;
    let stamp = now
        .format(time::macros::format_description!(
            "[year][month][day]T[hour][minute][second]Z"
        ))
        .map_err(|_| Error::new(libc::EIO, "sigv4 timestamp format"))?;

    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_headers = format!(
        "host:{host}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{stamp}\n"
    );
    let canonical_request = format!(
        "{}\n{}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha256}",
        method.as_str(),
        parsed.path()
    );
    let scope = format!("{date}/{}/s3/aws4_request", target.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let kd = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), &date);
    let kr = hmac_sha256(&kd, &target.region);
    let ks = hmac_sha256(&kr, "s3");
    let k_signing = hmac_sha256(&ks, "aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, &string_to_sign));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    let is_put = method == reqwest::Method::PUT;
    let mut req = http
        .request(method, parsed)
        .header("host", host)
        .header("x-amz-date", stamp)
        .header("x-amz-content-sha256", payload_sha256)
        .header("authorization", authorization);
    if is_put || !body.is_empty() {
        req = req.body(body);
    }
    if let Some((offset, len)) = range {
        let end_incl = offset + (len as u64) - 1;
        req = req.header("range", format!("bytes={offset}-{end_incl}"));
    }
    Ok(req)
}

async fn drain_small_response_body(resp: reqwest::Response) {
    // Drain bounded error/status bodies (<= 64 KiB) so hyper returns HTTP keep-alive
    // connections cleanly to the pool without downloading an unexpected multi-MiB body.
    const MAX_DRAIN_BYTES: u64 = 64 * 1024;
    if resp.content_length().is_some_and(|cl| cl > MAX_DRAIN_BYTES) {
        return;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), resp.bytes()).await;
}

/// Drain a bounded error response body (<= 64 KiB) for HTTP keep-alive reuse and
/// extract a compact single-line diagnostic snippet (<= 240 bytes) for retry
/// classification (e.g. BOS/S3 HTTP 400 `RequestTimeout` / `SlowDown`) and logging.
async fn read_error_snippet_and_drain(resp: reqwest::Response) -> String {
    const MAX_DRAIN_BYTES: u64 = 64 * 1024;
    const MAX_SNIPPET_BYTES: usize = 240;
    if resp.content_length().is_some_and(|cl| cl > MAX_DRAIN_BYTES) {
        return String::new();
    }
    let Ok(Ok(bytes)) = tokio::time::timeout(Duration::from_secs(2), resp.bytes()).await else {
        return String::new();
    };
    let slice = &bytes[..bytes.len().min(MAX_SNIPPET_BYTES)];
    String::from_utf8_lossy(slice)
        .replace(['\r', '\n'], " ")
        .trim()
        .to_owned()
}

pub(crate) fn is_retryable_bos_http_error(status: u16, snippet: &str) -> bool {
    status == 408
        || status == 429
        || status >= 500
        || (status == 409 && snippet.contains("OperationAborted"))
        || (status == 400
            && (snippet.contains("RequestTimeout")
                || snippet.contains("SlowDown")
                || snippet.contains("InternalError")))
}

pub(crate) fn is_retryable_bos_put_error(status: u16, snippet: &str) -> bool {
    // Baidu BOS rejects concurrent identical PUTs on the same key with HTTP 412
    // PreconditionFailed ("Uploading conflict, it must be someone uploading the
    // same file."). DTFS PUTs are strictly unconditional uploads of immutable
    // content-addressed blobs, so HTTP 412 is always a transient lock conflict.
    status == 412 || is_retryable_bos_http_error(status, snippet)
}

async fn s3_put_object(
    http: &reqwest::Client,
    target: &DirectBucketTarget,
    access_key: &str,
    secret_key: &str,
    key: &str,
    payload_sha256: &str,
    body: Bytes,
) -> Result<()> {
    let req = build_signed_request(
        http,
        reqwest::Method::PUT,
        target,
        access_key,
        secret_key,
        key,
        payload_sha256,
        body,
        None,
    )?;
    let resp = req
        .send()
        .await
        .map_err(|e| Error::new(libc::EHOSTUNREACH, format!("BOS PUT transport: {e}")))?;
    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        drain_small_response_body(resp).await;
        return Ok(());
    }
    let snippet = read_error_snippet_and_drain(resp).await;
    if is_retryable_bos_put_error(status, &snippet) {
        Err(Error::new(
            libc::EBUSY,
            if snippet.is_empty() {
                format!("BOS PUT HTTP {status}")
            } else {
                format!("BOS PUT HTTP {status}: {snippet}")
            },
        ))
    } else if status == 403 {
        Err(Error::new(
            libc::EACCES,
            if snippet.is_empty() {
                "BOS PUT 403 Forbidden".to_owned()
            } else {
                format!("BOS PUT 403 Forbidden: {snippet}")
            },
        ))
    } else {
        Err(Error::new(
            libc::EIO,
            if snippet.is_empty() {
                format!("BOS PUT HTTP {status}")
            } else {
                format!("BOS PUT HTTP {status}: {snippet}")
            },
        ))
    }
}

#[allow(clippy::too_many_arguments)]
async fn s3_get_object(
    http: &reqwest::Client,
    target: &DirectBucketTarget,
    access_key: &str,
    secret_key: &str,
    key: &str,
    range: Option<(u64, usize)>,
    max_bytes: usize,
    max_pack_bytes: usize,
) -> Result<Vec<u8>> {
    let req = build_signed_request(
        http,
        reqwest::Method::GET,
        target,
        access_key,
        secret_key,
        key,
        EMPTY_SHA256,
        Bytes::new(),
        range,
    )?;
    let resp = req
        .send()
        .await
        .map_err(|e| Error::new(libc::EHOSTUNREACH, format!("BOS GET transport: {e}")))?;
    let status = resp.status().as_u16();
    if status == 404 {
        drain_small_response_body(resp).await;
        return Err(Error::new(libc::ENOENT, "BOS object not found"));
    }
    if !resp.status().is_success() {
        let snippet = read_error_snippet_and_drain(resp).await;
        if is_retryable_bos_http_error(status, &snippet) {
            return Err(Error::new(
                libc::EBUSY,
                if snippet.is_empty() {
                    format!("BOS GET HTTP {status}")
                } else {
                    format!("BOS GET HTTP {status}: {snippet}")
                },
            ));
        }
        if status == 403 {
            return Err(Error::new(
                libc::EACCES,
                if snippet.is_empty() {
                    "BOS GET 403 Forbidden".to_owned()
                } else {
                    format!("BOS GET 403 Forbidden: {snippet}")
                },
            ));
        }
        return Err(Error::new(
            libc::EIO,
            if snippet.is_empty() {
                format!("BOS GET HTTP {status}")
            } else {
                format!("BOS GET HTTP {status}: {snippet}")
            },
        ));
    }
    if let Some((offset, len)) = range {
        let end = offset + len as u64;
        if status != 206 {
            drain_small_response_body(resp).await;
            return Err(Error::new(
                libc::EIO,
                format!("BOS Range GET returned HTTP {status}"),
            ));
        }
        if let Some(cr) = resp
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
        {
            let prefix = format!("bytes {offset}-{}/", end - 1);
            let total = cr.strip_prefix(&prefix).and_then(|s| s.parse::<u64>().ok());
            if total.is_none_or(|t| t < end || t > max_pack_bytes as u64) {
                drain_small_response_body(resp).await;
                return Err(Error::new(
                    libc::EIO,
                    format!("BOS invalid Content-Range: {cr}"),
                ));
            }
        }
        if let Some(cl) = resp.content_length() {
            if cl != len as u64 {
                drain_small_response_body(resp).await;
                return Err(Error::new(libc::EIO, "BOS Range GET length mismatch"));
            }
        }
    }
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            drain_small_response_body(resp).await;
            return Err(Error::new(libc::EFBIG, "BOS GET exceeds max_bytes"));
        }
    }
    let body = resp
        .bytes()
        .await
        .map_err(|e| Error::new(libc::EHOSTUNREACH, format!("BOS GET body read: {e}")))?;
    if body.len() > max_bytes {
        return Err(Error::new(libc::EFBIG, "BOS GET body exceeds max_bytes"));
    }
    if let Some((_, len)) = range {
        if body.len() != len {
            return Err(Error::new(libc::EIO, "BOS Range GET short body"));
        }
    }
    Ok(body.to_vec())
}

fn local_atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::new(libc::EINVAL, "no parent dir"))?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".tmp-bos-{}-{}",
        std::process::id(),
        LOCAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
    let res = (|| -> Result<()> {
        f.write_all(data)?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn local_read_full(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let mut f = File::open(path)?;
    let meta = f.metadata()?;
    if meta.len() > max_bytes as u64 {
        return Err(Error::new(libc::EFBIG, "local BOS object exceeds bound"));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

fn local_read_range(path: &Path, offset: u64, len: usize) -> Result<Vec<u8>> {
    let mut f = File::open(path)?;
    let size = f.metadata()?.len();
    if offset + (len as u64) > size {
        return Err(Error::new(libc::EIO, "local BOS range out of bounds"));
    }
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn verify_sem_bounds_sha256_blocking_verification_to_8_permits() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-bospool-verify-sem-{}-{}",
            std::process::id(),
            LOCAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let metrics = Arc::new(Metrics::default());
        let pool = Arc::new(BosPool::new_local(dir.clone(), 16, metrics).unwrap());
        assert_eq!(
            pool.verify_sem.available_permits(),
            MAX_CONCURRENT_SHA256_VERIFIES
        );
        assert_eq!(MAX_CONCURRENT_SHA256_VERIFIES, 8);

        // Store one 128 KiB standalone chunk and one 128 KiB packed blob in local backend.
        let chunk_payload = vec![0x42u8; 128 * 1024];
        let chunk_digest = sha256_hex(&chunk_payload);
        let pack_member = vec![0x55u8; 128 * 1024];
        let member_digest = sha256_hex(&pack_member);
        let pack_digest = member_digest.clone();
        pool.put_packs_batch(vec![
            PutObject {
                key: format!("chunks/{chunk_digest}"),
                sha256: chunk_digest.clone(),
                data: Bytes::from(chunk_payload.clone()),
            },
            PutObject {
                key: format!("group-packs/{pack_digest}"),
                sha256: pack_digest.clone(),
                data: Bytes::from(pack_member.clone()),
            },
        ])
        .await
        .unwrap();

        // Hold all 8 verify_sem permits: >= 64 KiB SHA-256 verification must block until released.
        let held = pool
            .verify_sem
            .clone()
            .acquire_many_owned(MAX_CONCURRENT_SHA256_VERIFIES as u32)
            .await
            .unwrap();
        assert_eq!(pool.verify_sem.available_permits(), 0);

        let pool_c = Arc::clone(&pool);
        let cd = chunk_digest.clone();
        let mut chunk_task = tokio::spawn(async move {
            pool_c
                .fetch_objects(vec![DirectObjectLoc::Chunk { digest: cd }])
                .await
        });

        let pool_p = Arc::clone(&pool);
        let md = member_digest.clone();
        let pd = pack_digest.clone();
        let mut pack_task = tokio::spawn(async move {
            pool_p
                .fetch_objects(vec![DirectObjectLoc::Packed {
                    digest: md,
                    pack: pd,
                    pack_offset: 0,
                    pack_len: 128 * 1024,
                }])
                .await
        });

        // Neither verification task can complete while all 8 verify_sem permits are held.
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut chunk_task)
                .await
                .is_err(),
            "chunk SHA-256 verification must wait on verify_sem"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut pack_task)
                .await
                .is_err(),
            "pack-member SHA-256 verification must wait on verify_sem"
        );

        // Release permits -> both tasks complete cleanly and restore all 8 permits.
        drop(held);
        let got_chunk = chunk_task.await.unwrap().unwrap();
        assert_eq!(got_chunk.get(&chunk_digest).unwrap().as_slice(), &chunk_payload[..]);
        let got_pack = pack_task.await.unwrap().unwrap();
        assert_eq!(got_pack.get(&member_digest).unwrap().as_slice(), &pack_member[..]);
        assert!(pool.is_pack_cached(&pack_digest));

        // Second fetch of the cached pack bypasses `get_whole_pack_cached` and directly hits
        // the pack-member `spawn_blocking` verify path — confirm it also respects `verify_sem`.
        let held_cached = pool
            .verify_sem
            .clone()
            .acquire_many_owned(MAX_CONCURRENT_SHA256_VERIFIES as u32)
            .await
            .unwrap();
        let pool_p2 = Arc::clone(&pool);
        let md2 = member_digest.clone();
        let pd2 = pack_digest.clone();
        let mut cached_pack_task = tokio::spawn(async move {
            pool_p2
                .fetch_objects(vec![DirectObjectLoc::Packed {
                    digest: md2,
                    pack: pd2,
                    pack_offset: 0,
                    pack_len: 128 * 1024,
                }])
                .await
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut cached_pack_task)
                .await
                .is_err(),
            "cached pack-member SHA-256 verification must wait on verify_sem"
        );
        drop(held_cached);
        let got_pack2 = cached_pack_task.await.unwrap().unwrap();
        assert_eq!(got_pack2.get(&member_digest).unwrap().as_slice(), &pack_member[..]);
        assert_eq!(
            pool.verify_sem.available_permits(),
            MAX_CONCURRENT_SHA256_VERIFIES
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
