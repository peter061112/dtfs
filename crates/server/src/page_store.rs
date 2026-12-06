//! Off-lock single-flight cold inode page loader (`PageStore`) with bounded
//! local NVMe LZ4 LRU cache (`DTFSLZ02`, legacy `DTFSLZ01`) and BOS `DTFSPG02`
//! (legacy `DTFSPG01`) zstd backing.
//!
//! All NVMe disk I/O, BOS object GETs, decompression, and NVMe write-through
//! execute strictly **outside** `state.fs` (and `claims`/`coherence`) locks:
//!
//! 1. Callers run metadata operations under `FsCell::read()` or `FsCell::lock()`.
//! 2. When `dtfs_core::fs::Fs` returns `Err(err)` with `err.is_page_fault()`,
//!    the `Fs` lock guard is dropped immediately before invoking
//!    [`State::resolve_cold_page_faults`].
//! 3. [`PageStore::fetch_pages`] deduplicates page IDs, coalesces concurrent
//!    faults for the same `(page_id, digest)` onto a single leader via a
//!    `Condvar` single-flight table, reads from local NVMe LZ4 cache first (or
//!    fetches `metadata/pg/<digest>` from BOS + verifies SHA-256 + writes
//!    through LZ4 atomically to NVMe), and fetches multi-page faults in
//!    parallel (`min(pages, 8)` scoped threads).
//! 4. [`resolve_cold_page_faults_with`] re-acquires a brief `fs.lock()`,
//!    verifies the page is still cold with a matching digest (safely skipping
//!    stale concurrent mutations), and installs the decoded page idempotently
//!    via `Fs::install_loaded_page` without bumping `tree.generation`.

use crate::{FsCell, State};
use dtfs_core::{
    fs::Fs,
    model::Inode,
    page_codec::{
        decode_inodes_from_body, decode_single_inode_from_body, decompress_page_lz4,
        decompress_page_zstd, encode_page_lz4_from_body, page_object_key, DecodedPageBody,
        PAGE_DECODE_MAX_BYTES,
    },
    storage::Backend,
    Error, Result,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Condvar, Mutex,
    },
    time::Instant,
};

/// Default local NVMe LZ4 cache budget for cold inode pages (4 GiB).
pub const DEFAULT_COLD_PAGE_NVME_BYTES: u64 = 4 << 30;
/// Default in-memory LRU budget for content-addressed decompressed cold page
/// bodies (`DecodedPageBody`) used by zero-lock single-inode point reads (64 MiB).
pub const DEFAULT_COLD_PAGE_RAW_CACHE_BYTES: usize = 64 << 20;
/// Maximum fault-retry iterations for a single metadata operation (supports deep
/// paths and multi-inode operations while preventing livelock).
pub const MAX_PAGE_FAULT_RETRIES: usize = 64;
/// Maximum ancestor-walk fault rounds when pre-faulting parent chains up to `/`.
pub const MAX_ANCESTOR_FAULT_ROUNDS: usize = 512;
/// Maximum concurrent page fetches within a single multi-page fault batch.
pub const MAX_PARALLEL_PAGE_FETCHES: usize = 8;
/// Maximum ancestry depth mirrored from `claim::MAX_ANCESTRY_DEPTH`.
const MAX_ANCESTRY_DEPTH: usize = 4096;
/// Hysteresis slack above `hot_inode_pages_max` before fault resolution trims
/// clean hot pages back toward the cap (prevents thrashing during multi-page ops).
const FAULT_EVICT_HYSTERESIS_PAGES: usize = 8;
/// Maximum pages evicted per single fault batch to keep off-lock drop work bounded.
const FAULT_EVICT_MAX_PAGES_PER_BATCH: usize = 16;

/// Return freed small-object glibc heap arenas back to the OS after cold-page
/// evictions, throttled to at most once every 10 seconds.
///
/// MUST ONLY be called strictly **outside** `state.fs.lock()` and **after**
/// dropping the evicted page maps.
pub(crate) fn maybe_trim_heap_after_eviction(evicted_pages: usize) {
    if evicted_pages == 0 {
        return;
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        const HEAP_TRIM_INTERVAL_SECS: u64 = 10;
        static LAST_TRIM_EPOCH_SECS: AtomicU64 = AtomicU64::new(0);
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now_secs == 0 {
            return;
        }
        let last = LAST_TRIM_EPOCH_SECS.load(Ordering::Relaxed);
        if now_secs.saturating_sub(last) < HEAP_TRIM_INTERVAL_SECS {
            return;
        }
        if LAST_TRIM_EPOCH_SECS
            .compare_exchange(last, now_secs, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        extern "C" {
            fn malloc_trim(pad: libc::size_t) -> libc::c_int;
        }
        // SAFETY: `malloc_trim(0)` is a thread-safe glibc allocator hint that
        // returns free small-object arena memory back to the OS.
        unsafe {
            let _ = malloc_trim(0);
        }
    }
}

type DecodedPage = BTreeMap<u64, Arc<Inode>>;
type FlightOutcome = std::result::Result<Arc<DecodedPage>, (i32, String)>;
type FlightSlot = Arc<(Mutex<Option<FlightOutcome>>, Condvar)>;
type RawFlightOutcome = std::result::Result<Arc<DecodedPageBody>, (i32, String)>;
type RawFlightSlot = Arc<(Mutex<Option<RawFlightOutcome>>, Condvar)>;

enum PageLoadSource {
    RawCache,
    Nvme,
    Bos,
}

struct RawCacheEntry {
    page_id: u64,
    body: Arc<DecodedPageBody>,
    bytes: usize,
    seq: u64,
}

struct RawPageCache {
    budget_bytes: usize,
    used_bytes: usize,
    next_seq: u64,
    entries: HashMap<String, RawCacheEntry>,
    lru: BTreeMap<u64, String>,
}

impl RawPageCache {
    fn new(budget_bytes: usize) -> Self {
        Self {
            budget_bytes,
            used_bytes: 0,
            next_seq: 1,
            entries: HashMap::new(),
            lru: BTreeMap::new(),
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        seq
    }

    fn get(&mut self, digest: &str, expected_page_id: u64) -> Option<Arc<DecodedPageBody>> {
        let (old_seq, body) = {
            let entry = self.entries.get(digest)?;
            if entry.page_id != expected_page_id {
                return None;
            }
            (entry.seq, Arc::clone(&entry.body))
        };
        self.lru.remove(&old_seq);
        let new_seq = self.alloc_seq();
        if let Some(entry) = self.entries.get_mut(digest) {
            entry.seq = new_seq;
        }
        self.lru.insert(new_seq, digest.to_owned());
        Some(body)
    }

    /// Insert `(digest, page_id, body)` if within budget and return any evicted
    /// `Arc<DecodedPageBody>` handles to drop strictly outside the LRU lock.
    fn insert_and_evict(
        &mut self,
        digest: &str,
        page_id: u64,
        body: Arc<DecodedPageBody>,
    ) -> Vec<Arc<DecodedPageBody>> {
        let bytes = body.len();
        if self.budget_bytes == 0 || bytes > self.budget_bytes {
            return Vec::new();
        }
        let mut evicted = Vec::new();
        if let Some(old) = self.entries.remove(digest) {
            self.lru.remove(&old.seq);
            self.used_bytes = self.used_bytes.saturating_sub(old.bytes);
            evicted.push(old.body);
        }
        let seq = self.alloc_seq();
        self.entries.insert(
            digest.to_owned(),
            RawCacheEntry {
                page_id,
                body,
                bytes,
                seq,
            },
        );
        self.lru.insert(seq, digest.to_owned());
        self.used_bytes = self.used_bytes.saturating_add(bytes);

        while self.used_bytes > self.budget_bytes {
            let Some((_, oldest_digest)) = self.lru.pop_first() else {
                break;
            };
            if let Some(old) = self.entries.remove(&oldest_digest) {
                self.used_bytes = self.used_bytes.saturating_sub(old.bytes);
                evicted.push(old.body);
            }
        }
        evicted
    }
}

fn is_safe_digest_name(digest: &str) -> bool {
    !digest.is_empty()
        && digest.len() <= 128
        && digest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn nvme_page_path(base_dir: &Path, digest: &str) -> Option<PathBuf> {
    if !is_safe_digest_name(digest) {
        return None;
    }
    let shard = if digest.len() >= 2 {
        &digest[..2]
    } else {
        "00"
    };
    Some(base_dir.join(shard).join(format!("{digest}.lz4")))
}

struct NvmePageIndex {
    dir: PathBuf,
    budget_bytes: u64,
    used_bytes: u64,
    next_seq: u64,
    /// `digest -> (file_size_bytes, access_seq)`
    entries: HashMap<String, (u64, u64)>,
    /// `access_seq -> digest` (oldest access first)
    lru: BTreeMap<u64, String>,
}

impl NvmePageIndex {
    fn new(dir: PathBuf, budget_bytes: u64) -> Self {
        Self {
            dir,
            budget_bytes,
            used_bytes: 0,
            next_seq: 1,
            entries: HashMap::new(),
            lru: BTreeMap::new(),
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        seq
    }

    fn touch(&mut self, digest: &str) -> bool {
        let Some((size, old_seq)) = self.entries.get(digest).copied() else {
            return false;
        };
        self.lru.remove(&old_seq);
        let new_seq = self.alloc_seq();
        self.entries.insert(digest.to_owned(), (size, new_seq));
        self.lru.insert(new_seq, digest.to_owned());
        true
    }

    fn remove(&mut self, digest: &str) -> Option<u64> {
        let (size, seq) = self.entries.remove(digest)?;
        self.lru.remove(&seq);
        self.used_bytes = self.used_bytes.saturating_sub(size);
        Some(size)
    }

    /// Register `digest` (`size` bytes) as most-recently-used and return any
    /// evicted file paths to unlink after dropping the index mutex.
    fn insert_and_evict(&mut self, digest: &str, size: u64) -> Vec<PathBuf> {
        if let Some((old_size, old_seq)) = self.entries.remove(digest) {
            self.lru.remove(&old_seq);
            self.used_bytes = self.used_bytes.saturating_sub(old_size);
        }
        let seq = self.alloc_seq();
        self.entries.insert(digest.to_owned(), (size, seq));
        self.lru.insert(seq, digest.to_owned());
        self.used_bytes = self.used_bytes.saturating_add(size);

        let mut evicted_paths = Vec::new();
        while self.used_bytes > self.budget_bytes {
            let Some((_, oldest_digest)) = self.lru.pop_first() else {
                break;
            };
            if let Some((old_size, _)) = self.entries.remove(&oldest_digest) {
                self.used_bytes = self.used_bytes.saturating_sub(old_size);
                if let Some(path) = nvme_page_path(&self.dir, &oldest_digest) {
                    evicted_paths.push(path);
                }
            }
        }
        evicted_paths
    }
}

/// Snapshot of [`PageStore`] runtime counters for Prometheus `/metrics` & tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PageStoreStats {
    pub faults_total: u64,
    pub fault_nvme_hits_total: u64,
    pub fault_bos_hits_total: u64,
    pub fault_coalesced_total: u64,
    pub fault_errors_total: u64,
    pub fault_nanoseconds_total: u64,
    pub nvme_cache_bytes: u64,
    pub nvme_cache_pages: u64,
    pub nvme_evictions_total: u64,
    pub point_reads_total: u64,
    pub point_read_raw_hits_total: u64,
    pub raw_cache_bytes: u64,
    pub raw_cache_pages: u64,
}

/// Off-lock single-flight cold-page loader with bounded local NVMe LZ4 cache
/// and bounded content-addressed raw-body LRU for zero-lock single-inode point reads.
pub struct PageStore {
    backend: Arc<dyn Backend>,
    nvme: Option<Mutex<NvmePageIndex>>,
    nvme_dir: Option<PathBuf>,
    nvme_budget_bytes: u64,
    raw_cache: Mutex<RawPageCache>,
    cleanup_dir: Option<PathBuf>,
    tmp_seq: AtomicU64,
    flights: Mutex<HashMap<(u64, String), FlightSlot>>,
    raw_flights: Mutex<HashMap<(u64, String), RawFlightSlot>>,
    pub faults_total: AtomicU64,
    pub fault_nvme_hits_total: AtomicU64,
    pub fault_bos_hits_total: AtomicU64,
    pub fault_coalesced_total: AtomicU64,
    pub fault_errors_total: AtomicU64,
    pub fault_nanoseconds_total: AtomicU64,
    pub nvme_cache_bytes: AtomicU64,
    pub nvme_cache_pages: AtomicU64,
    pub nvme_evictions_total: AtomicU64,
    pub point_reads_total: AtomicU64,
    pub point_read_raw_hits_total: AtomicU64,
    pub raw_cache_bytes: AtomicU64,
    pub raw_cache_pages: AtomicU64,
}

impl Drop for PageStore {
    fn drop(&mut self) {
        if let Some(dir) = &self.cleanup_dir {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

struct FlightLeaderGuard<'a> {
    store: &'a PageStore,
    key: (u64, String),
    slot: Option<FlightSlot>,
    finished: bool,
}

impl<'a> FlightLeaderGuard<'a> {
    fn finish(mut self, outcome: FlightOutcome) {
        self.publish(outcome);
    }

    fn publish(&mut self, outcome: FlightOutcome) {
        if self.finished {
            return;
        }
        self.finished = true;
        {
            let mut flights = self
                .store
                .flights
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            flights.remove(&self.key);
        }
        if let Some(slot) = self.slot.take() {
            let mut guard = slot
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(outcome);
            slot.1.notify_all();
        }
    }
}

impl Drop for FlightLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.publish(Err((libc::EIO, "cold page loader aborted".into())));
        }
    }
}

struct RawFlightLeaderGuard<'a> {
    store: &'a PageStore,
    key: (u64, String),
    slot: Option<RawFlightSlot>,
    finished: bool,
}

impl<'a> RawFlightLeaderGuard<'a> {
    fn finish(mut self, outcome: RawFlightOutcome) {
        self.publish(outcome);
    }

    fn publish(&mut self, outcome: RawFlightOutcome) {
        if self.finished {
            return;
        }
        self.finished = true;
        {
            let mut flights = self
                .store
                .raw_flights
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            flights.remove(&self.key);
        }
        if let Some(slot) = self.slot.take() {
            let mut guard = slot
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(outcome);
            slot.1.notify_all();
        }
    }
}

impl Drop for RawFlightLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.publish(Err((libc::EIO, "cold raw page loader aborted".into())));
        }
    }
}

impl PageStore {
    /// Create a [`PageStore`] backed by `backend` with an optional local NVMe
    /// LZ4 cache rooted at `<cache_dir>/cold-pages` bounded by `nvme_budget_bytes`
    /// and the default 64 MiB content-addressed raw-body LRU cache.
    #[allow(dead_code)]
    pub fn new(
        cache_dir: Option<PathBuf>,
        backend: Arc<dyn Backend>,
        nvme_budget_bytes: u64,
    ) -> Result<Self> {
        Self::new_with_raw_cache(
            cache_dir,
            backend,
            nvme_budget_bytes,
            DEFAULT_COLD_PAGE_RAW_CACHE_BYTES,
        )
    }

    /// Create a [`PageStore`] with explicit local NVMe LZ4 budget and explicit
    /// content-addressed raw-body LRU budget (`raw_cache_budget_bytes`).
    pub fn new_with_raw_cache(
        cache_dir: Option<PathBuf>,
        backend: Arc<dyn Backend>,
        nvme_budget_bytes: u64,
        raw_cache_budget_bytes: usize,
    ) -> Result<Self> {
        Self::new_inner(
            cache_dir,
            backend,
            nvme_budget_bytes,
            raw_cache_budget_bytes,
            None,
        )
    }

    /// Test-only helper creating a [`PageStore`] with an isolated ephemeral
    /// NVMe cache directory that is cleaned up automatically on `Drop`.
    #[cfg(test)]
    pub fn new_ephemeral(backend: Arc<dyn Backend>, nvme_budget_bytes: u64) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-cold-pages-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        Self::new_inner(
            Some(dir.clone()),
            backend,
            nvme_budget_bytes,
            DEFAULT_COLD_PAGE_RAW_CACHE_BYTES,
            Some(dir),
        )
        .expect("ephemeral page store init")
    }

    fn new_inner(
        cache_dir: Option<PathBuf>,
        backend: Arc<dyn Backend>,
        nvme_budget_bytes: u64,
        raw_cache_budget_bytes: usize,
        cleanup_dir: Option<PathBuf>,
    ) -> Result<Self> {
        let mut initial_bytes = 0u64;
        let mut initial_pages = 0u64;
        let mut initial_evictions = 0u64;
        let (nvme, nvme_dir) = if let Some(root) = cache_dir.filter(|_| nvme_budget_bytes > 0) {
            let cold_dir = root.join("cold-pages");
            let mut index = NvmePageIndex::new(cold_dir.clone(), nvme_budget_bytes);
            if cold_dir.is_dir() {
                let mut found: Vec<(std::time::SystemTime, String, u64)> = Vec::new();
                if let Ok(shards) = fs::read_dir(&cold_dir) {
                    for shard_entry in shards.flatten() {
                        let shard_path = shard_entry.path();
                        if !shard_path.is_dir() {
                            continue;
                        }
                        if let Ok(files) = fs::read_dir(&shard_path) {
                            for file_entry in files.flatten() {
                                let path = file_entry.path();
                                let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                                    continue;
                                };
                                if fname.starts_with(".tmp.") {
                                    let _ = fs::remove_file(&path);
                                    continue;
                                }
                                let Some(digest) = fname.strip_suffix(".lz4") else {
                                    continue;
                                };
                                if !is_safe_digest_name(digest) {
                                    continue;
                                }
                                if let Ok(meta) = file_entry.metadata() {
                                    if meta.is_file() {
                                        let mtime = meta
                                            .modified()
                                            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                                        found.push((mtime, digest.to_owned(), meta.len()));
                                    }
                                }
                            }
                        }
                    }
                }
                // Replay oldest mtime first so most-recently-used pages survive startup budget trim.
                found.sort_by_key(|(mtime, _, _)| *mtime);
                for (_, digest, len) in found {
                    let evicted = index.insert_and_evict(&digest, len);
                    for path in evicted {
                        let _ = fs::remove_file(path);
                        initial_evictions = initial_evictions.saturating_add(1);
                    }
                }
                initial_bytes = index.used_bytes;
                initial_pages = index.entries.len() as u64;
            }
            (Some(Mutex::new(index)), Some(cold_dir))
        } else {
            (None, None)
        };

        Ok(Self {
            backend,
            nvme,
            nvme_dir,
            nvme_budget_bytes,
            raw_cache: Mutex::new(RawPageCache::new(raw_cache_budget_bytes)),
            cleanup_dir,
            tmp_seq: AtomicU64::new(1),
            flights: Mutex::new(HashMap::new()),
            raw_flights: Mutex::new(HashMap::new()),
            faults_total: AtomicU64::new(0),
            fault_nvme_hits_total: AtomicU64::new(0),
            fault_bos_hits_total: AtomicU64::new(0),
            fault_coalesced_total: AtomicU64::new(0),
            fault_errors_total: AtomicU64::new(0),
            fault_nanoseconds_total: AtomicU64::new(0),
            nvme_cache_bytes: AtomicU64::new(initial_bytes),
            nvme_cache_pages: AtomicU64::new(initial_pages),
            nvme_evictions_total: AtomicU64::new(initial_evictions),
            point_reads_total: AtomicU64::new(0),
            point_read_raw_hits_total: AtomicU64::new(0),
            raw_cache_bytes: AtomicU64::new(0),
            raw_cache_pages: AtomicU64::new(0),
        })
    }

    pub fn stats(&self) -> PageStoreStats {
        PageStoreStats {
            faults_total: self.faults_total.load(Ordering::Relaxed),
            fault_nvme_hits_total: self.fault_nvme_hits_total.load(Ordering::Relaxed),
            fault_bos_hits_total: self.fault_bos_hits_total.load(Ordering::Relaxed),
            fault_coalesced_total: self.fault_coalesced_total.load(Ordering::Relaxed),
            fault_errors_total: self.fault_errors_total.load(Ordering::Relaxed),
            fault_nanoseconds_total: self.fault_nanoseconds_total.load(Ordering::Relaxed),
            nvme_cache_bytes: self.nvme_cache_bytes.load(Ordering::Relaxed),
            nvme_cache_pages: self.nvme_cache_pages.load(Ordering::Relaxed),
            nvme_evictions_total: self.nvme_evictions_total.load(Ordering::Relaxed),
            point_reads_total: self.point_reads_total.load(Ordering::Relaxed),
            point_read_raw_hits_total: self.point_read_raw_hits_total.load(Ordering::Relaxed),
            raw_cache_bytes: self.raw_cache_bytes.load(Ordering::Relaxed),
            raw_cache_pages: self.raw_cache_pages.load(Ordering::Relaxed),
        }
    }

    fn sync_nvme_gauges(&self, index: &NvmePageIndex) {
        self.nvme_cache_bytes
            .store(index.used_bytes, Ordering::Relaxed);
        self.nvme_cache_pages
            .store(index.entries.len() as u64, Ordering::Relaxed);
    }

    fn sync_raw_cache_gauges(&self, cache: &RawPageCache) {
        self.raw_cache_bytes
            .store(cache.used_bytes as u64, Ordering::Relaxed);
        self.raw_cache_pages
            .store(cache.entries.len() as u64, Ordering::Relaxed);
    }

    fn try_get_raw_cache(&self, page_id: u64, digest: &str) -> Option<Arc<DecodedPageBody>> {
        let mut cache = self
            .raw_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.get(digest, page_id)
    }

    fn insert_raw_cache(&self, page_id: u64, digest: &str, body: Arc<DecodedPageBody>) {
        let evicted = {
            let mut cache = self
                .raw_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let evicted = cache.insert_and_evict(digest, page_id, body);
            self.sync_raw_cache_gauges(&cache);
            evicted
        };
        // Drop evicted raw page buffers strictly outside the LRU mutex.
        drop(evicted);
    }

    fn try_read_nvme_raw(&self, page_id: u64, digest: &str) -> Option<DecodedPageBody> {
        let base_dir = self.nvme_dir.as_deref()?;
        let nvme_lock = self.nvme.as_ref()?;
        let path = nvme_page_path(base_dir, digest)?;
        let bytes = fs::read(&path).ok()?;
        let file_len = bytes.len() as u64;
        match decompress_page_lz4(&bytes) {
            Ok((decoded_pid, body)) if decoded_pid == page_id => {
                let evicted = {
                    let mut index = nvme_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let evicted = if index.touch(digest) {
                        Vec::new()
                    } else if file_len <= index.budget_bytes {
                        index.insert_and_evict(digest, file_len)
                    } else {
                        Vec::new()
                    };
                    self.sync_nvme_gauges(&index);
                    evicted
                };
                if !evicted.is_empty() {
                    self.nvme_evictions_total
                        .fetch_add(evicted.len() as u64, Ordering::Relaxed);
                    for old_path in evicted {
                        let _ = fs::remove_file(old_path);
                    }
                }
                Some(body)
            }
            _ => {
                // Corrupt or mismatched NVMe cache file: purge and fall back to BOS.
                {
                    let mut index = nvme_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    index.remove(digest);
                    self.sync_nvme_gauges(&index);
                }
                let _ = fs::remove_file(&path);
                None
            }
        }
    }

    fn write_through_nvme_body(&self, page_id: u64, digest: &str, body: &DecodedPageBody) {
        if self.nvme_budget_bytes == 0 {
            return;
        }
        let (Some(base_dir), Some(nvme_lock)) = (self.nvme_dir.as_deref(), self.nvme.as_ref())
        else {
            return;
        };
        let Some(final_path) = nvme_page_path(base_dir, digest) else {
            return;
        };
        let Ok(lz4_bytes) = encode_page_lz4_from_body(page_id, body) else {
            return;
        };
        let size = lz4_bytes.len() as u64;
        if size > self.nvme_budget_bytes {
            return;
        }
        let Some(parent) = final_path.parent() else {
            return;
        };
        if fs::create_dir_all(parent).is_err() {
            return;
        }
        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".tmp.{}.{seq}", std::process::id()));
        if fs::write(&tmp_path, &lz4_bytes).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return;
        }
        if fs::rename(&tmp_path, &final_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return;
        }
        let evicted = {
            let mut index = nvme_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let evicted = index.insert_and_evict(digest, size);
            self.sync_nvme_gauges(&index);
            evicted
        };
        if !evicted.is_empty() {
            self.nvme_evictions_total
                .fetch_add(evicted.len() as u64, Ordering::Relaxed);
            for old_path in evicted {
                let _ = fs::remove_file(old_path);
            }
        }
    }

    /// Load a decompressed raw cold page body `(page_id, digest)` via:
    /// 1. Bounded content-addressed raw-body LRU (~1 µs hit),
    /// 2. Single-flight coalesced NVMe LZ4 read (`decompress_page_lz4`),
    /// 3. BOS zstd GET (`decompress_page_zstd`) + zero-decode NVMe LZ4 write-through.
    ///
    /// Returns `(Arc<DecodedPageBody>, was_raw_cache_hit)`.
    fn fetch_raw_page_tracked(
        &self,
        page_id: u64,
        digest: &str,
    ) -> Result<(Arc<DecodedPageBody>, bool)> {
        if let Some(body) = self.try_get_raw_cache(page_id, digest) {
            return Ok((body, true));
        }

        let key = (page_id, digest.to_owned());
        let existing_slot: Option<RawFlightSlot> = {
            let mut flights = self
                .raw_flights
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cold raw page flight table poisoned"))?;
            if let Some(slot) = flights.get(&key) {
                Some(Arc::clone(slot))
            } else {
                let slot: RawFlightSlot = Arc::new((Mutex::new(None), Condvar::new()));
                flights.insert(key.clone(), Arc::clone(&slot));
                None
            }
        };

        if let Some(slot) = existing_slot {
            let mut outcome = slot
                .0
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cold raw page flight slot poisoned"))?;
            while outcome.is_none() {
                outcome = slot
                    .1
                    .wait(outcome)
                    .map_err(|_| Error::new(libc::EIO, "cold raw page flight condvar poisoned"))?;
            }
            return match outcome.as_ref().expect("checked is_some") {
                Ok(arc) => Ok((Arc::clone(arc), false)),
                Err((code, msg)) => Err(Error::new(*code, msg.clone())),
            };
        }

        let slot = {
            let flights = self
                .raw_flights
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cold raw page flight table poisoned"))?;
            flights
                .get(&key)
                .cloned()
                .ok_or_else(|| Error::new(libc::EIO, "cold raw page flight leader slot missing"))?
        };
        let guard = RawFlightLeaderGuard {
            store: self,
            key,
            slot: Some(slot),
            finished: false,
        };

        // Close check-then-insert TOCTOU race if a concurrent leader just populated raw_cache.
        if let Some(body) = self.try_get_raw_cache(page_id, digest) {
            guard.finish(Ok(Arc::clone(&body)));
            return Ok((body, true));
        }

        let load_res: Result<DecodedPageBody> = (|| {
            if let Some(body) = self.try_read_nvme_raw(page_id, digest) {
                return Ok(body);
            }
            let object_key = page_object_key(digest);
            let raw = self.backend.get(&object_key, PAGE_DECODE_MAX_BYTES)?;
            let (decoded_pid, _header, body) = decompress_page_zstd(&raw, Some(digest))?;
            if decoded_pid != page_id {
                return Err(Error::new(
                    libc::EIO,
                    format!(
                        "cold page id mismatch: expected {page_id}, decoded {decoded_pid}"
                    ),
                ));
            }
            self.write_through_nvme_body(page_id, digest, &body);
            Ok(body)
        })();

        match load_res {
            Ok(body) => {
                let arc = Arc::new(body);
                self.insert_raw_cache(page_id, digest, Arc::clone(&arc));
                guard.finish(Ok(Arc::clone(&arc)));
                Ok((arc, false))
            }
            Err(err) => {
                guard.finish(Err((err.code, err.message.clone())));
                Err(err)
            }
        }
    }

    /// Fetch a decompressed raw cold page body `(page_id, digest)` off-lock
    /// (backed by raw-body LRU -> NVMe LZ4 -> BOS zstd).
    #[allow(dead_code)]
    pub fn fetch_raw_page(&self, page_id: u64, digest: &str) -> Result<Arc<DecodedPageBody>> {
        self.fetch_raw_page_tracked(page_id, digest)
            .map(|(body, _)| body)
    }

    /// Fast inline raw-cache-only cold point-read probe for async gRPC handlers.
    ///
    /// Returns:
    /// - `Ok(Some(inode_opt))` on raw-body LRU hit (zero disk/BOS I/O; records
    ///   both `point_reads_total` and `point_read_raw_hits_total`),
    /// - `Ok(None)` on raw-body LRU miss (caller should dispatch
    ///   [`Self::read_cold_inode`] on a blocking thread).
    pub fn try_read_cold_inode_raw_hit(
        &self,
        page_id: u64,
        digest: &str,
        target_ino: u64,
    ) -> Result<Option<Option<Arc<Inode>>>> {
        let Some(body) = self.try_get_raw_cache(page_id, digest) else {
            return Ok(None);
        };
        self.point_reads_total.fetch_add(1, Ordering::Relaxed);
        self.point_read_raw_hits_total
            .fetch_add(1, Ordering::Relaxed);
        Ok(Some(decode_single_inode_from_body(
            page_id, &body, target_ino,
        )?))
    }

    /// Fast inline raw-cache-only batch cold point-read probe for async gRPC
    /// handlers (`list_cookie`). Locks `raw_cache` ONCE across all unique pages:
    /// - Returns `Ok(Some(map))` if EVERY unique `(page_id, digest)` hits the
    ///   raw-body LRU (zero disk/BOS I/O; records `point_reads_total` and
    ///   `point_read_raw_hits_total`),
    /// - Returns `Ok(None)` if ANY unique page misses `raw_cache` (records no
    ///   counters so the caller's blocking `read_cold_inodes_batch` counts them
    ///   exactly once).
    pub fn try_read_cold_inodes_raw_batch(
        &self,
        requests: &[(u64, String, u64)],
    ) -> Result<Option<HashMap<u64, Option<Arc<Inode>>>>> {
        if requests.is_empty() {
            return Ok(Some(HashMap::new()));
        }
        let mut bodies: HashMap<(u64, String), Arc<DecodedPageBody>> = HashMap::new();
        {
            let mut cache = self
                .raw_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (page_id, digest, _) in requests {
                let key = (*page_id, digest.clone());
                if bodies.contains_key(&key) {
                    continue;
                }
                let Some(body) = cache.get(digest, *page_id) else {
                    return Ok(None);
                };
                bodies.insert(key, body);
            }
        }
        let count = requests.len() as u64;
        self.point_reads_total.fetch_add(count, Ordering::Relaxed);
        self.point_read_raw_hits_total
            .fetch_add(count, Ordering::Relaxed);
        let mut out: HashMap<u64, Option<Arc<Inode>>> = HashMap::with_capacity(requests.len());
        for (page_id, digest, target_ino) in requests {
            if !out.contains_key(target_ino) {
                let key = (*page_id, digest.clone());
                let body = bodies
                    .get(&key)
                    .ok_or_else(|| Error::new(libc::EIO, "missing cached cold raw page"))?;
                let decoded = decode_single_inode_from_body(*page_id, body, *target_ino)?;
                out.insert(*target_ino, decoded);
            }
        }
        Ok(Some(out))
    }

    /// Zero-lock single-inode point read from cold page `(page_id, digest)`
    /// without promoting the 4,096-inode page into `Fs::tree.inodes` or
    /// acquiring `fs.write()`.
    pub fn read_cold_inode(
        &self,
        page_id: u64,
        digest: &str,
        target_ino: u64,
    ) -> Result<Option<Arc<Inode>>> {
        self.point_reads_total.fetch_add(1, Ordering::Relaxed);
        let (body, raw_hit) = self.fetch_raw_page_tracked(page_id, digest)?;
        if raw_hit {
            self.point_read_raw_hits_total
                .fetch_add(1, Ordering::Relaxed);
        }
        decode_single_inode_from_body(page_id, &body, target_ino)
    }

    /// Zero-lock batch cold-inode point read for `requests: &[(page_id, digest, target_ino)]`.
    ///
    /// Deduplicates unique `(page_id, digest)` pages, serves raw-body LRU hits
    /// under a single mutex acquisition, fetches missing raw pages in parallel
    /// (up to `MAX_PARALLEL_PAGE_FETCHES = 8` scoped threads), and decodes ONLY
    /// the requested `target_ino`s.
    pub fn read_cold_inodes_batch(
        &self,
        requests: &[(u64, String, u64)],
    ) -> Result<HashMap<u64, Option<Arc<Inode>>>> {
        if requests.is_empty() {
            return Ok(HashMap::new());
        }
        self.point_reads_total
            .fetch_add(requests.len() as u64, Ordering::Relaxed);

        let mut bodies: HashMap<(u64, String), (Arc<DecodedPageBody>, bool)> = HashMap::new();
        let mut missing: Vec<(u64, String)> = Vec::new();
        {
            let mut seen: HashSet<(u64, String)> = HashSet::new();
            let mut cache = self
                .raw_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (page_id, digest, _) in requests {
                let key = (*page_id, digest.clone());
                if !seen.insert(key.clone()) {
                    continue;
                }
                if let Some(body) = cache.get(digest, *page_id) {
                    bodies.insert(key, (body, true));
                } else {
                    missing.push(key);
                }
            }
        }

        if missing.len() == 1 {
            let (pid, ref digest) = missing[0];
            let (body, raw_hit) = self.fetch_raw_page_tracked(pid, digest)?;
            bodies.insert((pid, digest.clone()), (body, raw_hit));
        } else if missing.len() > 1 {
            let workers = missing.len().min(MAX_PARALLEL_PAGE_FETCHES);
            let next_idx = AtomicUsize::new(0);
            let slots: Vec<Mutex<Option<Result<(u64, String, Arc<DecodedPageBody>, bool)>>>> =
                (0..missing.len()).map(|_| Mutex::new(None)).collect();

            std::thread::scope(|scope| {
                for _ in 0..workers {
                    let missing = &missing;
                    let next_idx = &next_idx;
                    let slots = &slots;
                    scope.spawn(move || loop {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= missing.len() {
                            break;
                        }
                        let (pid, ref digest) = missing[idx];
                        let res = self
                            .fetch_raw_page_tracked(pid, digest)
                            .map(|(body, raw_hit)| (pid, digest.clone(), body, raw_hit));
                        let mut slot = slots[idx]
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        *slot = Some(res);
                    });
                }
            });

            for slot in slots {
                let (pid, digest, body, raw_hit) = slot
                    .into_inner()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .ok_or_else(|| {
                        Error::new(libc::EIO, "parallel cold raw page fetch worker exited")
                    })??;
                bodies.insert((pid, digest), (body, raw_hit));
            }
        }

        let mut raw_hits = 0u64;
        let mut out: HashMap<u64, Option<Arc<Inode>>> = HashMap::with_capacity(requests.len());
        for (page_id, digest, target_ino) in requests {
            let key = (*page_id, digest.clone());
            let (body, was_hit) = bodies
                .get(&key)
                .ok_or_else(|| Error::new(libc::EIO, "missing fetched cold raw page"))?;
            if *was_hit {
                raw_hits += 1;
            }
            if !out.contains_key(target_ino) {
                let decoded = decode_single_inode_from_body(*page_id, body, *target_ino)?;
                out.insert(*target_ino, decoded);
            }
        }
        if raw_hits > 0 {
            self.point_read_raw_hits_total
                .fetch_add(raw_hits, Ordering::Relaxed);
        }
        Ok(out)
    }

    /// Fetch and decode a single cold inode page `(page_id, digest)` off-lock
    /// with single-flight coalescing across concurrent callers.
    pub fn fetch_one(&self, page_id: u64, digest: &str) -> Result<DecodedPage> {
        let started = Instant::now();
        let key = (page_id, digest.to_owned());

        let existing_slot: Option<FlightSlot> = {
            let mut flights = self
                .flights
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cold page flight table poisoned"))?;
            if let Some(slot) = flights.get(&key) {
                Some(Arc::clone(slot))
            } else {
                let slot: FlightSlot = Arc::new((Mutex::new(None), Condvar::new()));
                flights.insert(key.clone(), Arc::clone(&slot));
                None
            }
        };

        self.faults_total.fetch_add(1, Ordering::Relaxed);

        if let Some(slot) = existing_slot {
            self.fault_coalesced_total.fetch_add(1, Ordering::Relaxed);
            let mut outcome = slot
                .0
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cold page flight slot poisoned"))?;
            while outcome.is_none() {
                outcome = slot
                    .1
                    .wait(outcome)
                    .map_err(|_| Error::new(libc::EIO, "cold page flight condvar poisoned"))?;
            }
            let elapsed_ns = started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            self.fault_nanoseconds_total
                .fetch_add(elapsed_ns, Ordering::Relaxed);
            return match outcome.as_ref().expect("checked is_some") {
                Ok(arc) => Ok((**arc).clone()),
                Err((code, msg)) => Err(Error::new(*code, msg.clone())),
            };
        }

        // Leader path: retrieve our own slot and wrap in an RAII panic-safe guard.
        let slot = {
            let flights = self
                .flights
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cold page flight table poisoned"))?;
            flights
                .get(&key)
                .cloned()
                .ok_or_else(|| Error::new(libc::EIO, "cold page flight leader slot missing"))?
        };
        let guard = FlightLeaderGuard {
            store: self,
            key,
            slot: Some(slot),
            finished: false,
        };

        let load_res: Result<(DecodedPage, PageLoadSource)> = (|| {
            if let Some(body) = self.try_get_raw_cache(page_id, digest) {
                let inodes = decode_inodes_from_body(page_id, &body)?;
                return Ok((inodes, PageLoadSource::RawCache));
            }
            if let Some(body) = self.try_read_nvme_raw(page_id, digest) {
                let inodes = decode_inodes_from_body(page_id, &body)?;
                return Ok((inodes, PageLoadSource::Nvme));
            }
            let object_key = page_object_key(digest);
            let raw = self.backend.get(&object_key, PAGE_DECODE_MAX_BYTES)?;
            let (decoded_pid, header, body) = decompress_page_zstd(&raw, Some(digest))?;
            if decoded_pid != page_id {
                return Err(Error::new(
                    libc::EIO,
                    format!(
                        "cold page id mismatch: expected {page_id}, decoded {decoded_pid}"
                    ),
                ));
            }
            let inodes = decode_inodes_from_body(page_id, &body)?;
            if inodes.len() != usize::from(header.inode_count) {
                return Err(Error::new(
                    libc::EIO,
                    "DTFSPG inode count does not match header",
                ));
            }
            self.write_through_nvme_body(page_id, digest, &body);
            Ok((inodes, PageLoadSource::Bos))
        })();

        let elapsed_ns = started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.fault_nanoseconds_total
            .fetch_add(elapsed_ns, Ordering::Relaxed);

        match load_res {
            Ok((inodes, source)) => {
                match source {
                    PageLoadSource::RawCache => {}
                    PageLoadSource::Nvme => {
                        self.fault_nvme_hits_total.fetch_add(1, Ordering::Relaxed);
                    }
                    PageLoadSource::Bos => {
                        self.fault_bos_hits_total.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let arc = Arc::new(inodes);
                guard.finish(Ok(Arc::clone(&arc)));
                Ok(Arc::try_unwrap(arc).unwrap_or_else(|shared| (*shared).clone()))
            }
            Err(err) => {
                self.fault_errors_total.fetch_add(1, Ordering::Relaxed);
                guard.finish(Err((err.code, err.message.clone())));
                Err(err)
            }
        }
    }

    /// Fetch and decode one or more cold inode pages off-lock.
    ///
    /// Deduplicates by `page_id`; fetches a single page inline on the calling
    /// thread and fans out multi-page batches across up to
    /// `min(unique.len(), 8)` scoped threads so a 512-write batch touching 8
    /// cold pages completes in one parallel BOS RTT.
    pub fn fetch_pages(&self, pages: &[(u64, String)]) -> Result<Vec<(u64, String, DecodedPage)>> {
        if pages.is_empty() {
            return Ok(Vec::new());
        }
        let mut unique_map: BTreeMap<u64, String> = BTreeMap::new();
        for (pid, digest) in pages {
            unique_map
                .entry(*pid)
                .or_insert_with(|| digest.clone());
        }
        let unique: Vec<(u64, String)> = unique_map.into_iter().collect();
        if unique.len() == 1 {
            let (pid, digest) = &unique[0];
            let inodes = self.fetch_one(*pid, digest)?;
            return Ok(vec![(*pid, digest.clone(), inodes)]);
        }

        let workers = unique.len().min(MAX_PARALLEL_PAGE_FETCHES);
        let next_idx = AtomicUsize::new(0);
        let slots: Vec<Mutex<Option<Result<(u64, String, DecodedPage)>>>> = (0..unique.len())
            .map(|_| Mutex::new(None))
            .collect();

        std::thread::scope(|scope| {
            for _ in 0..workers {
                let unique = &unique;
                let next_idx = &next_idx;
                let slots = &slots;
                scope.spawn(move || loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= unique.len() {
                        break;
                    }
                    let (pid, ref digest) = unique[idx];
                    let res = self
                        .fetch_one(pid, digest)
                        .map(|inodes| (pid, digest.clone(), inodes));
                    let mut slot = slots[idx]
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *slot = Some(res);
                });
            }
        });

        let mut out = Vec::with_capacity(unique.len());
        for slot in slots {
            let item = slot
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .ok_or_else(|| Error::new(libc::EIO, "parallel cold page fetch worker exited"))??;
            out.push(item);
        }
        Ok(out)
    }

    /// Append `PageStore` metrics in Prometheus text exposition format.
    pub fn append_metrics(&self, out: &mut String) {
        use std::fmt::Write as _;
        let s = self.stats();
        let _ = writeln!(
            out,
            concat!(
                "dtfs_cold_meta_faults_total {}\n",
                "dtfs_cold_meta_fault_nvme_hits_total {}\n",
                "dtfs_cold_meta_fault_bos_hits_total {}\n",
                "dtfs_cold_meta_fault_coalesced_total {}\n",
                "dtfs_cold_meta_fault_errors_total {}\n",
                "dtfs_cold_meta_fault_nanoseconds_total {}\n",
                "dtfs_cold_meta_nvme_cache_bytes {}\n",
                "dtfs_cold_meta_nvme_cache_pages {}\n",
                "dtfs_cold_meta_nvme_evictions_total {}\n",
                "dtfs_cold_meta_point_reads_total {}\n",
                "dtfs_cold_meta_point_read_raw_hits_total {}\n",
                "dtfs_cold_meta_raw_cache_bytes {}\n",
                "dtfs_cold_meta_raw_cache_pages {}"
            ),
            s.faults_total,
            s.fault_nvme_hits_total,
            s.fault_bos_hits_total,
            s.fault_coalesced_total,
            s.fault_errors_total,
            s.fault_nanoseconds_total,
            s.nvme_cache_bytes,
            s.nvme_cache_pages,
            s.nvme_evictions_total,
            s.point_reads_total,
            s.point_read_raw_hits_total,
            s.raw_cache_bytes,
            s.raw_cache_pages,
        );
    }
}

/// Off-lock fault resolver usable by both [`State`] and [`crate::coherence::CoherenceHub`].
///
/// Fetches `pages` strictly outside `fs_cell`, acquires a brief `fs_cell.lock()`
/// to install each page idempotently iff its cold digest still matches, and if
/// `hot_pages > hot_inode_pages_max + 8` detaches oldest clean pages to drop
/// strictly **after** releasing `fs_cell.lock()` (followed by throttled off-lock
/// `malloc_trim(0)`).
pub(crate) fn resolve_cold_page_faults_with(
    fs_cell: &FsCell,
    page_store: &PageStore,
    pages: &[(u64, String)],
) -> Result<usize> {
    if pages.is_empty() {
        return Ok(0);
    }
    let fetched = page_store.fetch_pages(pages)?;
    let mut installed = 0usize;
    let mut stale_inodes = Vec::new();
    let dropped = {
        let mut fs = fs_cell.lock()?;
        for (page_id, digest, inodes) in fetched {
            let Some(cold_ref) = fs.cold_page_ref(page_id) else {
                stale_inodes.push(inodes);
                continue;
            };
            if cold_ref.digest != digest {
                // Concurrent mutation + re-eviction changed this page's digest;
                // safely skip and let caller's retry loop re-read the new digest.
                stale_inodes.push(inodes);
                continue;
            }
            if fs.install_loaded_page(page_id, cold_ref, inodes) {
                installed += 1;
            }
        }
        let cap = fs.limits.hot_inode_pages_max;
        let hot_pages = fs.hot_page_count();
        if cap > 0 && hot_pages > cap.saturating_add(FAULT_EVICT_HYSTERESIS_PAGES) {
            let target = cap
                .max(installed.saturating_add(1))
                .max(hot_pages.saturating_sub(FAULT_EVICT_MAX_PAGES_PER_BATCH));
            fs.evict_cold_pages_to_deferred(target)
        } else {
            Vec::new()
        }
    };
    drop(stale_inodes);
    let evicted = dropped.len();
    drop(dropped);
    maybe_trim_heap_after_eviction(evicted);
    Ok(installed)
}

/// Fast-path O(1) check when `!fs.has_cold_pages()`; otherwise verifies that
/// every inode in `inos` and its full parent chain up to root are resident in
/// hot RAM. Returns `Err(Error::page_fault_batch(...))` naming all cold pages
/// encountered so callers drop `fs` and fault them off-lock before invoking
/// `Ancestry::parent_of` / `Ancestry::is_ancestor` (`ClaimRegistry` / `CoherenceHub`).
pub(crate) fn ensure_ancestors_hot_locked(fs: &Fs, inos: &[u64]) -> Result<()> {
    if !fs.has_cold_pages() || inos.is_empty() {
        return Ok(());
    }
    let mut visited = HashSet::with_capacity(inos.len().min(64));
    let mut faults: Vec<(u64, String)> = Vec::new();
    for &start in inos {
        if start == 0 {
            continue;
        }
        let mut at = start;
        for _ in 0..=MAX_ANCESTRY_DEPTH {
            if !visited.insert(at) {
                break;
            }
            match fs.inode(at) {
                Ok(node) => {
                    if node.parent == 0 || node.parent == at {
                        break;
                    }
                    at = node.parent;
                }
                Err(err) if err.is_page_fault() => {
                    faults.extend_from_slice(err.fault_pages());
                    break;
                }
                Err(_) => break,
            }
        }
    }
    if faults.is_empty() {
        Ok(())
    } else {
        faults.sort_by_key(|(pid, _)| *pid);
        faults.dedup_by_key(|(pid, _)| *pid);
        Err(Error::page_fault_batch(faults))
    }
}

/// Pre-fault all cold pages covering `inos` and every ancestor up to root `/`
/// strictly off-lock (never holding `fs`, `claims`, or `coherence` across I/O).
/// Fast O(1) no-op when `fs.has_cold_pages()` is `false`.
pub(crate) fn prefetch_ancestors_faultable_with(
    fs_cell: &FsCell,
    page_store: &PageStore,
    inos: &[u64],
) -> Result<()> {
    if inos.is_empty() {
        return Ok(());
    }
    {
        let fs = fs_cell.read()?;
        if !fs.has_cold_pages() {
            return Ok(());
        }
    }
    let mut pending: Vec<u64> = inos.iter().copied().filter(|&i| i != 0).collect();
    if pending.is_empty() {
        return Ok(());
    }
    pending.sort_unstable();
    pending.dedup();
    let mut cleared = HashSet::with_capacity(pending.len().min(64));
    for _ in 0..MAX_ANCESTOR_FAULT_ROUNDS {
        let mut faults: Vec<(u64, String)> = Vec::new();
        let mut next_pending: Vec<u64> = Vec::new();
        {
            let fs = fs_cell.read()?;
            if !fs.has_cold_pages() {
                return Ok(());
            }
            for &start in &pending {
                let mut at = start;
                for _ in 0..=MAX_ANCESTRY_DEPTH {
                    if !cleared.insert(at) {
                        break;
                    }
                    match fs.inode(at) {
                        Ok(node) => {
                            if node.parent == 0 || node.parent == at {
                                break;
                            }
                            at = node.parent;
                        }
                        Err(err) if err.is_page_fault() => {
                            cleared.remove(&at);
                            faults.extend_from_slice(err.fault_pages());
                            next_pending.push(at);
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        if faults.is_empty() {
            return Ok(());
        }
        resolve_cold_page_faults_with(fs_cell, page_store, &faults)?;
        next_pending.sort_unstable();
        next_pending.dedup();
        pending = next_pending;
    }
    Err(Error::new(
        libc::EAGAIN,
        "cold ancestor page fault retries exceeded",
    ))
}

impl State {
    /// Resolve one or more cold inode page faults completely off-lock and
    /// install them idempotently under a brief `fs.lock()`.
    pub(crate) fn resolve_cold_page_faults(&self, pages: &[(u64, String)]) -> Result<usize> {
        resolve_cold_page_faults_with(&self.fs, &self.page_store, pages)
    }

    /// Execute a read-only `Fs` operation with automatic off-lock cold-page
    /// fault resolution and bounded retries (`MAX_PAGE_FAULT_RETRIES = 64`).
    pub(crate) fn fs_read_faultable<T>(&self, mut op: impl FnMut(&Fs) -> Result<T>) -> Result<T> {
        for _ in 0..MAX_PAGE_FAULT_RETRIES {
            let outcome = {
                let fs = self.fs.read()?;
                op(&fs)
            };
            match outcome {
                Err(err) if err.is_page_fault() => {
                    let faults = err.fault_pages().to_vec();
                    self.resolve_cold_page_faults(&faults)?;
                }
                other => return other,
            }
        }
        let fs = self.fs.read()?;
        op(&fs)
    }

    /// Execute a mutating `Fs` operation with automatic off-lock cold-page
    /// fault resolution and bounded retries (`MAX_PAGE_FAULT_RETRIES = 64`).
    pub(crate) fn fs_write_faultable<T>(
        &self,
        mut op: impl FnMut(&mut Fs) -> Result<T>,
    ) -> Result<T> {
        for _ in 0..MAX_PAGE_FAULT_RETRIES {
            let outcome = {
                let mut fs = self.fs.lock()?;
                op(&mut fs)
            };
            match outcome {
                Err(err) if err.is_page_fault() => {
                    let faults = err.fault_pages().to_vec();
                    self.resolve_cold_page_faults(&faults)?;
                }
                other => return other,
            }
        }
        let mut fs = self.fs.lock()?;
        op(&mut fs)
    }

    /// Pre-fault all cold pages containing `inos` in a single parallel batch
    /// off-lock. Fast O(1) no-op when `fs.has_cold_pages()` is `false`.
    pub(crate) fn prefetch_inodes_faultable(&self, inos: &[u64]) -> Result<()> {
        if inos.is_empty() {
            return Ok(());
        }
        let missing = {
            let fs = self.fs.read()?;
            if !fs.has_cold_pages() {
                return Ok(());
            }
            fs.missing_cold_pages_for_inodes(inos)
        };
        if !missing.is_empty() {
            self.resolve_cold_page_faults(&missing)?;
        }
        Ok(())
    }

    /// Pre-fault all cold pages along the parent chains of `inos` up to root `/`
    /// before invoking `ClaimRegistry::enforce_strict` or `CoherenceHub`
    /// ancestry walks. Fast O(1) no-op when `fs.has_cold_pages()` is `false`.
    pub(crate) fn prefetch_ancestors_faultable(&self, inos: &[u64]) -> Result<()> {
        prefetch_ancestors_faultable_with(&self.fs, &self.page_store, inos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtfs_core::{
        model::{Identity, Kind, INODE_PAGE_SHIFT},
        page_codec::{encode_page_lz4, encode_page_zstd},
        storage::FileBackend,
    };
    use std::sync::Barrier;

    struct CountingBackend {
        inner: FileBackend,
        gets: AtomicU64,
        delay: std::time::Duration,
    }

    impl Backend for CountingBackend {
        fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
            self.gets.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                std::thread::sleep(self.delay);
            }
            self.inner.get(key, max)
        }
        fn put(&self, key: &str, value: &[u8]) -> Result<()> {
            self.inner.put(key, value)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn name(&self) -> &str {
            "counting-file"
        }
    }

    fn make_page(page_id: u64, count: u64) -> BTreeMap<u64, Arc<Inode>> {
        let id = Identity::root();
        let mut map = BTreeMap::new();
        for i in 0..count {
            let ino = (page_id << INODE_PAGE_SHIFT) + i;
            let mut node = Inode::new(ino, Kind::File, 0o644, &id);
            node.name = format!("f-{page_id}-{i}");
            node.stat.size = 128 + i;
            map.insert(ino, Arc::new(node));
        }
        map
    }

    #[test]
    fn single_flight_coalesces_concurrent_faults_and_nvme_hits_on_re_fault() {
        let root = std::env::temp_dir().join(format!(
            "dtfs-ps-sf-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let backend = Arc::new(CountingBackend {
            inner: FileBackend::new(root.join("obj")).unwrap(),
            gets: AtomicU64::new(0),
            delay: std::time::Duration::from_millis(30),
        });
        let page = make_page(3, 64);
        let (encoded, cold_ref) = encode_page_zstd(3, &page).unwrap();
        backend
            .put(&page_object_key(&cold_ref.digest), &encoded)
            .unwrap();

        let store = Arc::new(
            PageStore::new(Some(root.join("cache")), backend.clone(), 64 << 20).unwrap(),
        );
        let threads = 12usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::new();
        for _ in 0..threads {
            let st = Arc::clone(&store);
            let bar = Arc::clone(&barrier);
            let dig = cold_ref.digest.clone();
            handles.push(std::thread::spawn(move || {
                bar.wait();
                st.fetch_one(3, &dig).unwrap()
            }));
        }
        for h in handles {
            assert_eq!(h.join().unwrap(), page);
        }
        let s1 = store.stats();
        assert_eq!(
            backend.gets.load(Ordering::SeqCst),
            1,
            "12 concurrent faults must coalesce into exactly 1 BOS GET"
        );
        assert_eq!(s1.faults_total, threads as u64);
        assert_eq!(s1.fault_bos_hits_total, 1);
        assert_eq!(s1.fault_coalesced_total, (threads - 1) as u64);
        assert_eq!(s1.nvme_cache_pages, 1);
        assert!(s1.nvme_cache_bytes > 0);

        // Second fault hits local NVMe LZ4 cache without touching BOS.
        let reloaded = store.fetch_one(3, &cold_ref.digest).unwrap();
        assert_eq!(reloaded, page);
        let s2 = store.stats();
        assert_eq!(backend.gets.load(Ordering::SeqCst), 1);
        assert_eq!(s2.fault_nvme_hits_total, 1);

        // Corrupt the local NVMe file: PageStore must purge it and fall back to BOS.
        let lz4_path = nvme_page_path(&root.join("cache/cold-pages"), &cold_ref.digest).unwrap();
        let mut corrupt = fs::read(&lz4_path).unwrap();
        *corrupt.last_mut().unwrap() ^= 0xAA;
        fs::write(&lz4_path, &corrupt).unwrap();

        let recovered = store.fetch_one(3, &cold_ref.digest).unwrap();
        assert_eq!(recovered, page);
        assert_eq!(backend.gets.load(Ordering::SeqCst), 2);
        assert_eq!(store.stats().fault_bos_hits_total, 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parallel_fetch_and_nvme_lru_eviction_enforce_budget() {
        let root = std::env::temp_dir().join(format!(
            "dtfs-ps-lru-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let backend = Arc::new(CountingBackend {
            inner: FileBackend::new(root.join("obj")).unwrap(),
            gets: AtomicU64::new(0),
            delay: std::time::Duration::ZERO,
        });
        let mut refs = Vec::new();
        let mut one_lz4_len = 0u64;
        for pid in 1..=10u64 {
            let page = make_page(pid, 128);
            let (encoded, cold_ref) = encode_page_zstd(pid, &page).unwrap();
            if one_lz4_len == 0 {
                one_lz4_len = encode_page_lz4(pid, &page).unwrap().len() as u64;
            }
            backend
                .put(&page_object_key(&cold_ref.digest), &encoded)
                .unwrap();
            refs.push((pid, cold_ref.digest, page));
        }

        // Budget holds ~3 pages so fetching 10 pages must evict >= 6 pages.
        let budget = one_lz4_len * 3 + one_lz4_len / 2;
        let store = PageStore::new(Some(root.join("cache")), backend.clone(), budget).unwrap();

        let reqs: Vec<(u64, String)> = refs
            .iter()
            .map(|(pid, d, _)| (*pid, d.clone()))
            .chain(std::iter::once((refs[0].0, refs[0].1.clone()))) // duplicate page_id
            .collect();
        let fetched = store.fetch_pages(&reqs).unwrap();
        assert_eq!(fetched.len(), 10);
        for ((pid, digest, expected), (fpid, fdigest, finodes)) in refs.iter().zip(fetched.iter()) {
            assert_eq!(pid, fpid);
            assert_eq!(digest, fdigest);
            assert_eq!(expected, finodes);
        }
        let s = store.stats();
        assert_eq!(s.fault_bos_hits_total, 10);
        assert!(s.nvme_cache_bytes <= budget);
        assert!(s.nvme_cache_pages <= 3);
        assert!(s.nvme_evictions_total >= 7);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_cold_page_faults_pins_hot_pages_above_hysteresis_and_trims_safely() {
        let root = std::env::temp_dir().join(format!(
            "dtfs-ps-evict-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let backend = Arc::new(FileBackend::new(root.join("obj")).unwrap());
        let limits = dtfs_core::model::Limits {
            memory_bytes: 256 << 20,
            hot_bytes: 32 << 20,
            inflight_bytes: 16 << 20,
            metadata_bytes: 16 << 20,
            max_inodes: 100_000,
            cold_metadata_enabled: true,
            hot_inode_pages_max: 2,
            metadata_store_bytes: 0,
            durable_dedup_window_max: 0,
            ..dtfs_core::model::Limits::default()
        };
        limits.validate().unwrap();
        let chunks = Arc::new(
            dtfs_core::storage::Chunks::new(
                root.join("chunks"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let id = Identity::root();
        let mut fs = Fs::new(chunks, limits).unwrap();
        let dir = fs.create("/d", Kind::Dir, 0o755, &id, None).unwrap();
        // Create 42,000 files across 11 inode pages (page 0 + cold pages 1..=10).
        for i in 0..42_000u64 {
            fs.create_node_at(
                dir.ino,
                &format!("f-{i:05}"),
                Kind::File,
                0o644,
                0,
                None,
                &id,
                None,
            )
            .unwrap();
        }
        fs.sync().unwrap();
        fs.evict_cold_pages_to(1);
        assert_eq!(fs.hot_page_count(), 1);
        let refs: Vec<(u64, String)> = (1..=10u64)
            .map(|pid| {
                let r = fs.cold_page_ref(pid).expect("page must be cold");
                (pid, r.digest)
            })
            .collect();
        let evictions_base = fs.cold_evictions_total();

        let fs_cell = FsCell::new(fs);
        let store = PageStore::new(Some(root.join("cache")), backend.clone(), 64 << 20).unwrap();

        // Fault 9 pages one by one: hot_pages reaches 1 (page 0) + 9 = 10 == cap(2) + 8,
        // so hysteresis keeps all 10 hot without premature eviction.
        for item in &refs[..9] {
            let installed =
                resolve_cold_page_faults_with(&fs_cell, &store, std::slice::from_ref(item))
                    .unwrap();
            assert_eq!(installed, 1);
        }
        assert_eq!(fs_cell.read().unwrap().hot_page_count(), 10);
        assert_eq!(fs_cell.read().unwrap().cold_evictions_total(), evictions_base);

        // Faulting the 10th cold page pushes hot_pages to 11 > cap(2) + 8 = 10 ->
        // resolve_cold_page_faults_with must immediately evict back down to cap(2) off-lock!
        let installed =
            resolve_cold_page_faults_with(&fs_cell, &store, std::slice::from_ref(&refs[9]))
                .unwrap();
        assert_eq!(installed, 1);
        let hot_after = fs_cell.read().unwrap().hot_page_count();
        let evictions_after = fs_cell.read().unwrap().cold_evictions_total();
        assert_eq!(
            hot_after, 2,
            "hot_pages must be trimmed tightly back to hot_inode_pages_max once > cap + 8"
        );
        assert_eq!(evictions_after, evictions_base + 9);
        // The freshly faulted page must remain hot (newest LRU tick).
        assert!(fs_cell.read().unwrap().cold_page_ref(refs[9].0).is_none());

        // Exercise direct trim helper (both 0 and >0).
        maybe_trim_heap_after_eviction(0);
        maybe_trim_heap_after_eviction(4);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn raw_body_lru_hit_miss_eviction_and_zero_decode_nvme_writethrough() {
        let root = std::env::temp_dir().join(format!(
            "dtfs-ps-raw-lru-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let backend = Arc::new(CountingBackend {
            inner: FileBackend::new(root.join("obj")).unwrap(),
            gets: AtomicU64::new(0),
            delay: std::time::Duration::ZERO,
        });

        let mut pages = Vec::new();
        let mut one_raw_len = 0usize;
        for pid in 1..=6u64 {
            let page = make_page(pid, 128);
            let (encoded, cold_ref) = encode_page_zstd(pid, &page).unwrap();
            if one_raw_len == 0 {
                let (_, _, body) = decompress_page_zstd(&encoded, Some(&cold_ref.digest)).unwrap();
                one_raw_len = body.len();
            }
            backend
                .put(&page_object_key(&cold_ref.digest), &encoded)
                .unwrap();
            pages.push((pid, cold_ref.digest, page));
        }

        // Raw LRU budget holds 2 pages (~2.5x one_raw_len), while NVMe budget holds all 6 pages.
        let raw_budget = one_raw_len * 2 + one_raw_len / 2;
        let store = PageStore::new_with_raw_cache(
            Some(root.join("cache")),
            backend.clone(),
            64 << 20,
            raw_budget,
        )
        .unwrap();

        // 1. First cold point-read on page 1: 1 BOS GET, writes through to NVMe without full decode,
        //    caches raw body in RAM, and records 0 full-page faults.
        let (pid1, ref dig1, ref map1) = pages[0];
        let ino_a = (pid1 << INODE_PAGE_SHIFT) + 7;
        let got_a = store.read_cold_inode(pid1, dig1, ino_a).unwrap().unwrap();
        assert_eq!(got_a, map1[&ino_a]);
        assert_eq!(backend.gets.load(Ordering::SeqCst), 1);
        let s1 = store.stats();
        assert_eq!(s1.faults_total, 0);
        assert_eq!(s1.point_reads_total, 1);
        assert_eq!(s1.point_read_raw_hits_total, 0);
        assert_eq!(s1.raw_cache_pages, 1);
        assert_eq!(s1.raw_cache_bytes, one_raw_len as u64);
        assert_eq!(s1.nvme_cache_pages, 1);

        // Verify the NVMe write-through file written without full decode is valid DTFSLZ02.
        let nvme_file = nvme_page_path(&root.join("cache/cold-pages"), dig1).unwrap();
        let nvme_raw = fs::read(&nvme_file).unwrap();
        assert_eq!(
            dtfs_core::page_codec::decode_page_lz4(&nvme_raw).unwrap(),
            (pid1, map1.clone())
        );

        // 2. Second point-read on another inode in page 1 + missing inode: hits raw LRU (0 BOS GETs).
        let ino_b = (pid1 << INODE_PAGE_SHIFT) + 99;
        let got_b = store.read_cold_inode(pid1, dig1, ino_b).unwrap().unwrap();
        assert_eq!(got_b, map1[&ino_b]);
        let missing_ino = (pid1 << INODE_PAGE_SHIFT) + 999;
        assert!(store.read_cold_inode(pid1, dig1, missing_ino).unwrap().is_none());
        assert_eq!(backend.gets.load(Ordering::SeqCst), 1);
        let s2 = store.stats();
        assert_eq!(s2.point_reads_total, 3);
        assert_eq!(s2.point_read_raw_hits_total, 2);

        // 3. Full-page `fetch_one` while page 1 is warm in raw LRU skips disk & BOS I/O completely.
        let promoted = store.fetch_one(pid1, dig1).unwrap();
        assert_eq!(promoted, *map1);
        assert_eq!(backend.gets.load(Ordering::SeqCst), 1);
        assert_eq!(store.stats().fault_bos_hits_total, 0);
        assert_eq!(store.stats().fault_nvme_hits_total, 0);

        // 4. Point-read pages 2, 3, 4 -> strictly enforces raw LRU byte budget (<= 2 pages in RAM),
        //    evicting page 1 from raw LRU while NVMe retains all 4 pages.
        for &(pid, ref dig, ref map) in &pages[1..4] {
            let ino = (pid << INODE_PAGE_SHIFT) + 12;
            let node = store.read_cold_inode(pid, dig, ino).unwrap().unwrap();
            assert_eq!(node, map[&ino]);
        }
        assert_eq!(backend.gets.load(Ordering::SeqCst), 4);
        let s3 = store.stats();
        assert!(s3.raw_cache_bytes <= raw_budget as u64);
        assert!(s3.raw_cache_pages <= 2);
        assert_eq!(s3.nvme_cache_pages, 4);

        // 5. Re-reading evicted page 1 hits local NVMe LZ4 (0 additional BOS GETs!) and re-caches raw body.
        let got_a_again = store.read_cold_inode(pid1, dig1, ino_a).unwrap().unwrap();
        assert_eq!(got_a_again, map1[&ino_a]);
        assert_eq!(
            backend.gets.load(Ordering::SeqCst),
            4,
            "re-reading raw-LRU-evicted page must hit local NVMe LZ4, not BOS"
        );
        assert!(store.stats().raw_cache_pages <= 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_cold_inodes_batch_parallel_fetch_and_single_flight_coalescing() {
        let root = std::env::temp_dir().join(format!(
            "dtfs-ps-batch-pt-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let backend = Arc::new(CountingBackend {
            inner: FileBackend::new(root.join("obj")).unwrap(),
            gets: AtomicU64::new(0),
            delay: std::time::Duration::from_millis(15),
        });

        let mut pages = Vec::new();
        for pid in 1..=10u64 {
            let page = make_page(pid, 64);
            let (encoded, cold_ref) = encode_page_zstd(pid, &page).unwrap();
            backend
                .put(&page_object_key(&cold_ref.digest), &encoded)
                .unwrap();
            pages.push((pid, cold_ref.digest, page));
        }

        let store = Arc::new(
            PageStore::new(Some(root.join("cache")), backend.clone(), 64 << 20).unwrap(),
        );

        // 1. Single-flight coalescing across 12 concurrent threads on `fetch_raw_page` for page 1.
        let threads = 12usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::new();
        for _ in 0..threads {
            let st = Arc::clone(&store);
            let bar = Arc::clone(&barrier);
            let dig = pages[0].1.clone();
            handles.push(std::thread::spawn(move || {
                bar.wait();
                st.fetch_raw_page(1, &dig).unwrap()
            }));
        }
        for h in handles {
            let body = h.join().unwrap();
            let decoded = decode_inodes_from_body(1, &body).unwrap();
            assert_eq!(decoded, pages[0].2);
        }
        assert_eq!(
            backend.gets.load(Ordering::SeqCst),
            1,
            "12 concurrent fetch_raw_page calls must coalesce into 1 BOS GET"
        );

        // 2. Parallel batch point-read across all 10 pages (page 1 warm in raw LRU, pages 2..=10 cold),
        //    including multiple inodes per page, duplicate requests, and missing inodes.
        let mut batch_reqs: Vec<(u64, String, u64)> = Vec::new();
        for &(pid, ref dig, _) in &pages {
            let base = pid << INODE_PAGE_SHIFT;
            batch_reqs.push((pid, dig.clone(), base + 1));
            batch_reqs.push((pid, dig.clone(), base + 33));
            batch_reqs.push((pid, dig.clone(), base + 999)); // missing
        }
        // Duplicate of page 1 item 1
        batch_reqs.push((1, pages[0].1.clone(), (1 << INODE_PAGE_SHIFT) + 1));

        // 1b. Inline raw-only batch probe when only page 1 is cached -> returns `Ok(None)`
        //     with zero backend GETs and zero counter increments.
        let probe_miss = store.try_read_cold_inodes_raw_batch(&batch_reqs).unwrap();
        assert!(probe_miss.is_none());
        assert_eq!(backend.gets.load(Ordering::SeqCst), 1);
        assert_eq!(store.stats().point_reads_total, 0);

        let res1 = store.read_cold_inodes_batch(&batch_reqs).unwrap();
        assert_eq!(backend.gets.load(Ordering::SeqCst), 10);
        for &(pid, _, ref map) in &pages {
            let base = pid << INODE_PAGE_SHIFT;
            assert_eq!(res1[&(base + 1)].as_ref(), Some(&map[&(base + 1)]));
            assert_eq!(res1[&(base + 33)].as_ref(), Some(&map[&(base + 33)]));
            assert_eq!(res1[&(base + 999)], None);
        }
        let s1 = store.stats();
        assert_eq!(s1.faults_total, 0);
        assert_eq!(s1.point_reads_total, batch_reqs.len() as u64);
        assert_eq!(s1.point_read_raw_hits_total, 4); // 3 items on page 1 + 1 duplicate on page 1
        assert_eq!(s1.raw_cache_pages, 10);
        assert_eq!(s1.nvme_cache_pages, 10);

        // 3. Repeat exact batch -> 100% raw-LRU hits, ZERO BOS GETs!
        let res2 = store.read_cold_inodes_batch(&batch_reqs).unwrap();
        assert_eq!(res2, res1);
        assert_eq!(backend.gets.load(Ordering::SeqCst), 10);
        let s2 = store.stats();
        assert_eq!(s2.point_reads_total, (batch_reqs.len() * 2) as u64);
        assert_eq!(s2.point_read_raw_hits_total, 4 + batch_reqs.len() as u64);

        // 4. Inline raw-only batch probe when all 10 pages are warm -> `Ok(Some(..))`!
        let res3 = store
            .try_read_cold_inodes_raw_batch(&batch_reqs)
            .unwrap()
            .expect("all pages warm in raw_cache");
        assert_eq!(res3, res1);
        assert_eq!(backend.gets.load(Ordering::SeqCst), 10);
        let s3 = store.stats();
        assert_eq!(s3.point_reads_total, (batch_reqs.len() * 3) as u64);
        assert_eq!(
            s3.point_read_raw_hits_total,
            4 + (batch_reqs.len() * 2) as u64
        );

        let _ = fs::remove_dir_all(&root);
    }
}
