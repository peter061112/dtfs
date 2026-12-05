//! Direct-BOS Streaming Data Plane for `dtfs-s3` (0 payload bytes through `dtfs-server`).
//!
//! Unifies 5-shard BOS/S3 (`fnv1a32` sharding via `dtfs_core::bos::route::route_key`)
//! and `local_backend` (byte-for-byte identical to `dtfs_core::storage::FileBackend`)
//! with:
//! - GC-safe `<= 120s` TTL `known_durable` dedup cache with `ESTALE` eviction & recovery
//! - Double-defended `ReadPlanCache` (4096-bucket `inval_epochs` + `min_generation`)
//! - Tier-1 RAM Chunk LRU + Whole-Pack 128 MiB LRU + Optional Tier-3 NVMe CAS
//! - Legacy 4 KiB page overlay merging (P1-2)
//! - Bounded-RAM 4-chunk lookahead streaming reader (`stream_object_range`)
//! - Bounded-RAM streaming 1 MiB chunker + 8–16 MiB pack uploader (`DirectStreamUploader`)

use crate::auth::EMPTY_SHA256;
use crate::config::ResolvedConfig;
use crate::error::S3Error;
use crate::meta_client::{CallerAuth, MetaClient};
use crate::metrics::S3Metrics;
use bytes::Bytes;
use dtfs_core::{
    bos::route::route_key,
    direct::{
        DirectBucketTarget, DirectObjectLoc, DirectPackCommit, DirectPackMember, DirectReadExtent,
        DirectReadPlan, DirectReadPlanItem, DirectS3ChunkRef, DirectS3Conditions,
        DirectS3PublishObjectReply, DirectS3PublishObjectRequest, DirectS3StageAppendRequest,
        DirectS3StagePublishRequest, DirectStorageLayout, DIRECT_MAX_COMMIT_PACKS,
        DIRECT_MAX_LEASE_KEYS, DIRECT_MAX_PACK_BYTES, DIRECT_S3_MAX_PUBLISH_CHUNKS,
    },
    model::CHUNK,
    Error, Result,
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{mpsc, watch, OnceCell, Semaphore};
use tokio::task::JoinSet;

const MAX_BOS_RETRIES: usize = 4;
const PACK_CACHE_MAX_BYTES: usize = 128 * 1024 * 1024;
const MAX_KNOWN_DURABLE_ENTRIES: usize = 262_144;
const MAX_CACHED_INODE_PLANS: usize = 65_536;
const READ_PLAN_TTL: Duration = Duration::from_secs(5);
const READ_PLAN_EPOCH_BUCKETS: usize = 4096;
const STREAM_CHANNEL_CAPACITY: usize = 4;
const STREAM_PREFETCH_DEPTH: usize = 4;
const STREAM_PLAN_WINDOW_BYTES: usize = 8 * CHUNK;
const PACK_FLUSH_THRESHOLD_BYTES: usize = 8 * CHUNK;
const UPLOAD_LEASE_TTL_SECS: u64 = 300;
const UPLOAD_LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(120);
const MAX_CONCURRENT_BLOCKING_IO: usize = 16;
const MAX_ESTALE_RETRIES: usize = 2;
const PAGE_BYTES: usize = 4096;

static LOCAL_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn loc_digest(loc: &DirectObjectLoc) -> &str {
    match loc {
        DirectObjectLoc::Chunk { digest } => digest,
        DirectObjectLoc::Packed { digest, .. } => digest,
    }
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

// ============================================================================
// Bounded Byte LRU (shared by Tier-1 RAM Chunk Cache & Whole-Pack Cache)
// ============================================================================

struct ByteLru {
    entries: HashMap<String, (Arc<Vec<u8>>, u64)>,
    order: BTreeMap<u64, String>,
    used_bytes: usize,
    max_bytes: usize,
    seq: u64,
}

impl ByteLru {
    fn new(max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            used_bytes: 0,
            max_bytes,
            seq: 0,
        }
    }

    fn get(&mut self, key: &str) -> Option<Arc<Vec<u8>>> {
        let (blob, old_seq) = self.entries.get_mut(key)?;
        self.order.remove(old_seq);
        self.seq = self.seq.wrapping_add(1);
        *old_seq = self.seq;
        self.order.insert(self.seq, key.to_owned());
        Some(Arc::clone(blob))
    }

    fn insert(&mut self, key: String, blob: Arc<Vec<u8>>) {
        let sz = blob.len();
        if self.max_bytes == 0 || sz == 0 || sz > self.max_bytes {
            return;
        }
        if let Some((prev, old_seq)) = self.entries.remove(&key) {
            self.order.remove(&old_seq);
            self.used_bytes = self.used_bytes.saturating_sub(prev.len());
        }
        while self.used_bytes.saturating_add(sz) > self.max_bytes {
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
        self.used_bytes = self.used_bytes.saturating_add(sz);
        self.order.insert(self.seq, key.clone());
        self.entries.insert(key, (blob, self.seq));
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.used_bytes = 0;
    }
}

// ============================================================================
// Optional Tier-3 NVMe CAS (`<cache_dir>/cas/<xx>/<sha256>`)
// ============================================================================

struct NvmeCasIndex {
    approx_bytes: u64,
    /// Maps digest -> (size_bytes, lru_seq).
    entries: HashMap<String, (u64, u64)>,
    /// Ordered oldest -> newest: lru_seq -> digest.
    order: BTreeMap<u64, String>,
    next_seq: u64,
}

impl NvmeCasIndex {
    fn new() -> Self {
        Self {
            approx_bytes: 0,
            entries: HashMap::new(),
            order: BTreeMap::new(),
            next_seq: 1,
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }

    fn insert(&mut self, digest: String, sz: u64) {
        if let Some((old_sz, old_seq)) = self.entries.remove(&digest) {
            self.order.remove(&old_seq);
            self.approx_bytes = self.approx_bytes.saturating_sub(old_sz);
        }
        let seq = self.alloc_seq();
        self.approx_bytes = self.approx_bytes.saturating_add(sz);
        self.order.insert(seq, digest.clone());
        self.entries.insert(digest, (sz, seq));
    }

    fn touch(&mut self, digest: &str) -> bool {
        let Some((sz, old_seq)) = self.entries.get(digest).copied() else {
            return false;
        };
        self.order.remove(&old_seq);
        let seq = self.alloc_seq();
        self.order.insert(seq, digest.to_owned());
        self.entries.insert(digest.to_owned(), (sz, seq));
        true
    }

    fn remove(&mut self, digest: &str) {
        if let Some((old_sz, old_seq)) = self.entries.remove(digest) {
            self.order.remove(&old_seq);
            self.approx_bytes = self.approx_bytes.saturating_sub(old_sz);
        }
    }

    fn pop_oldest_except(&mut self, skip_digest: Option<&str>) -> Option<String> {
        let victim_seq = self
            .order
            .iter()
            .find(|(_, d)| skip_digest != Some(d.as_str()))
            .map(|(&seq, _)| seq)?;
        let digest = self.order.remove(&victim_seq)?;
        if let Some((old_sz, _)) = self.entries.remove(&digest) {
            self.approx_bytes = self.approx_bytes.saturating_sub(old_sz);
        }
        Some(digest)
    }
}

struct NvmeCas {
    root: PathBuf,
    max_bytes: u64,
    index: Mutex<NvmeCasIndex>,
}

impl NvmeCas {
    fn open(cache_dir: &Path, max_bytes: u64) -> Option<Self> {
        if max_bytes == 0 {
            return None;
        }
        let root = cache_dir.join("cas");
        if fs::create_dir_all(&root).is_err() {
            return None;
        }

        // Scan existing cached chunk files so disk usage stays bounded across restarts.
        let mut discovered: Vec<(SystemTime, String, u64, PathBuf)> = Vec::new();
        if let Ok(top_entries) = fs::read_dir(&root) {
            for sub in top_entries.flatten() {
                if !sub.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    continue;
                }
                let Ok(files) = fs::read_dir(sub.path()) else {
                    continue;
                };
                for file_ent in files.flatten() {
                    let path = file_ent.path();
                    let Some(name) = file_ent.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
                        continue;
                    }
                    let Ok(meta) = file_ent.metadata() else {
                        continue;
                    };
                    if !meta.is_file() {
                        continue;
                    }
                    let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                    discovered.push((mtime, name, meta.len(), path));
                }
            }
        }
        discovered.sort_by_key(|(mtime, _, _, _)| *mtime);

        let mut idx = NvmeCasIndex::new();
        for (_, digest, sz, _) in discovered {
            idx.insert(digest, sz);
        }

        // Immediately evict oldest files if persisted cache exceeds current `max_bytes`.
        let mut startup_evict: Vec<PathBuf> = Vec::new();
        while idx.approx_bytes > max_bytes {
            let Some(old_digest) = idx.pop_oldest_except(None) else {
                break;
            };
            if old_digest.len() == 64 {
                startup_evict.push(root.join(&old_digest[..2]).join(&old_digest));
            }
        }
        for p in startup_evict {
            let _ = fs::remove_file(p);
        }

        Some(Self {
            root,
            max_bytes,
            index: Mutex::new(idx),
        })
    }

    fn path_for(&self, digest: &str) -> Option<PathBuf> {
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Some(self.root.join(&digest[..2]).join(digest))
    }

    #[cfg(test)]
    fn approx_bytes(&self) -> u64 {
        self.index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .approx_bytes
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// Reads and SHA-256-verifies a chunk from NVMe CAS. Any disk error or
    /// checksum mismatch is treated as a silent cache miss.
    fn get(&self, digest: &str) -> Option<Arc<Vec<u8>>> {
        let path = self.path_for(digest)?;
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(_) => {
                self.index
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(digest);
                return None;
            }
        };
        if bytes.len() > CHUNK || sha256_hex(&bytes) != digest {
            let _ = fs::remove_file(&path);
            self.index
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(digest);
            return None;
        }
        {
            let mut idx = self.index.lock().unwrap_or_else(|e| e.into_inner());
            if !idx.touch(digest) {
                idx.insert(digest.to_owned(), bytes.len() as u64);
            }
        }
        Some(Arc::new(bytes))
    }

    /// Atomically writes a verified chunk to NVMe CAS, evicting oldest entries
    /// (deleting their files and decrementing `approx_bytes`) to stay within `max_bytes`.
    fn put(&self, digest: &str, data: &[u8]) {
        let data_len = data.len() as u64;
        if data.is_empty() || data.len() > CHUNK || data_len > self.max_bytes {
            return;
        }
        let Some(path) = self.path_for(digest) else {
            return;
        };

        // Check existing entry & collect LRU eviction victims without holding lock across disk I/O.
        let victims: Vec<PathBuf> = {
            let mut idx = self.index.lock().unwrap_or_else(|e| e.into_inner());
            if idx.entries.contains_key(digest) {
                if path.is_file() {
                    idx.touch(digest);
                    return;
                }
                idx.remove(digest);
            }
            let mut to_evict = Vec::new();
            while idx.approx_bytes.saturating_add(data_len) > self.max_bytes {
                let Some(old_digest) = idx.pop_oldest_except(Some(digest)) else {
                    break;
                };
                if let Some(p) = self.path_for(&old_digest) {
                    to_evict.push(p);
                }
            }
            to_evict
        };
        for p in victims {
            let _ = fs::remove_file(p);
        }

        let Some(parent) = path.parent() else {
            return;
        };
        if fs::create_dir_all(parent).is_err() {
            return;
        }
        let tmp = parent.join(format!(
            ".cas-{}-{}",
            std::process::id(),
            LOCAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let ok = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)
            .and_then(|mut f| {
                f.write_all(data)?;
                fs::rename(&tmp, &path)
            })
            .is_ok();
        if !ok {
            let _ = fs::remove_file(&tmp);
            return;
        }

        let extra_victims: Vec<PathBuf> = {
            let mut idx = self.index.lock().unwrap_or_else(|e| e.into_inner());
            idx.insert(digest.to_owned(), data_len);
            let mut to_evict = Vec::new();
            while idx.approx_bytes > self.max_bytes {
                let Some(old_digest) = idx.pop_oldest_except(Some(digest)) else {
                    break;
                };
                if let Some(p) = self.path_for(&old_digest) {
                    to_evict.push(p);
                }
            }
            to_evict
        };
        for p in extra_victims {
            let _ = fs::remove_file(p);
        }
    }
}

// ============================================================================
// GC-Safe 120s TTL `known_durable` Dedup Cache
// ============================================================================

pub(crate) struct KnownDurableCache {
    ttl: Duration,
    max_entries: usize,
    entries: HashMap<String, (Instant, Option<DirectObjectLoc>)>,
    insertion_order: VecDeque<(String, Instant)>,
}

impl KnownDurableCache {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        let clamped_ttl = ttl.min(Duration::from_secs(120));
        Self {
            ttl: clamped_ttl,
            max_entries: max_entries.max(1),
            entries: HashMap::new(),
            insertion_order: VecDeque::new(),
        }
    }

    fn contains_at(&mut self, digest: &str, now: Instant) -> bool {
        if self.ttl.is_zero() {
            return false;
        }
        match self.entries.get(digest).map(|(ts, _)| *ts) {
            Some(ts) if now.saturating_duration_since(ts) <= self.ttl => true,
            Some(_) => {
                self.entries.remove(digest);
                false
            }
            None => false,
        }
    }

    pub fn get_loc(&self, digest: &str) -> Option<DirectObjectLoc> {
        self.get_loc_at(digest, Instant::now())
    }

    fn get_loc_at(&self, digest: &str, now: Instant) -> Option<DirectObjectLoc> {
        if self.ttl.is_zero() {
            return None;
        }
        self.entries.get(digest).and_then(|(ts, loc)| {
            if now.saturating_duration_since(*ts) <= self.ttl {
                loc.clone()
            } else {
                None
            }
        })
    }

    pub fn record_with_loc(&mut self, digest: String, loc: Option<DirectObjectLoc>) {
        self.insert_at_with_loc(digest, loc, Instant::now());
    }

    fn insert_at(&mut self, digest: String, now: Instant) {
        self.insert_at_with_loc(digest, None, now);
    }

    fn insert_at_with_loc(&mut self, digest: String, loc: Option<DirectObjectLoc>, now: Instant) {
        if self.ttl.is_zero() {
            return;
        }
        // Preserve any known unexpired physical location (e.g. `Packed`) when a
        // subsequent `check_digests` refresh arrives without location metadata.
        let merged_loc = match loc {
            Some(new_loc) => Some(new_loc),
            None => self.entries.get(&digest).and_then(|(ts, existing_loc)| {
                if now.saturating_duration_since(*ts) <= self.ttl {
                    existing_loc.clone()
                } else {
                    None
                }
            }),
        };
        while !self.entries.contains_key(&digest) && self.entries.len() >= self.max_entries {
            let Some((old_key, old_ts)) = self.insertion_order.pop_front() else {
                self.entries.clear();
                break;
            };
            if self.entries.get(&old_key).map(|(ts, _)| *ts) == Some(old_ts) {
                self.entries.remove(&old_key);
            }
        }
        self.entries.insert(digest.clone(), (now, merged_loc));
        self.insertion_order.push_back((digest, now));
        if self.insertion_order.len() > self.max_entries * 2 {
            self.compact(now);
        }
    }

    fn evict(&mut self, digests: &[String]) {
        for d in digests {
            self.entries.remove(d);
        }
    }

    fn compact(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, (ts, _)| now.saturating_duration_since(*ts) <= ttl);
        self.insertion_order
            .retain(|(k, ts)| self.entries.get(k).map(|(ets, _)| *ets) == Some(*ts));
    }
}

// ============================================================================
// Double-Defended ReadPlanCache (Bug #6: inval_epochs + min_generation)
// ============================================================================

#[derive(Debug, Clone)]
struct CachedChunkPlan {
    extent_size: usize,
    base: Option<DirectObjectLoc>,
    overlay: Option<DirectObjectLoc>,
    overlay_pages: Vec<dtfs_core::direct::DirectPageOverlay>,
}

#[derive(Debug, Clone)]
struct CachedInodePlan {
    fetched_at: Instant,
    seq: u64,
    file_size: u64,
    generation: u64,
    chunks: HashMap<u64, CachedChunkPlan>,
}

struct ReadPlanCache {
    ttl: Duration,
    entries: HashMap<u64, CachedInodePlan>,
    order: BTreeMap<u64, u64>, // seq -> ino
    next_seq: u64,
}

impl ReadPlanCache {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: HashMap::new(),
            order: BTreeMap::new(),
            next_seq: 1,
        }
    }

    fn invalidate(&mut self, ino: u64) {
        if ino == 0 {
            self.entries.clear();
            self.order.clear();
        } else if let Some(old) = self.entries.remove(&ino) {
            self.order.remove(&old.seq);
        }
    }

    fn lookup(
        &mut self,
        ino: u64,
        offset: u64,
        size: usize,
        min_generation: u64,
        now: Instant,
    ) -> Option<DirectReadPlan> {
        if self.ttl.is_zero() {
            return None;
        }
        let stale = match self.entries.get(&ino) {
            Some(e) => {
                now.saturating_duration_since(e.fetched_at) > self.ttl
                    || e.generation < min_generation
            }
            None => return None,
        };
        if stale {
            self.invalidate(ino);
            return None;
        }
        let entry = self.entries.get(&ino)?;
        if size == 0 || offset >= entry.file_size {
            let plan = DirectReadPlan {
                ino,
                errno: 0,
                file_size: entry.file_size,
                generation: entry.generation,
                read_size: 0,
                extents: Vec::new(),
            };
            self.touch(ino);
            return Some(plan);
        }
        let end = offset.saturating_add(size as u64).min(entry.file_size);
        let read_size = (end - offset) as usize;
        let start_chunk = offset / (CHUNK as u64);
        let end_chunk = (end - 1) / (CHUNK as u64);
        for c in start_chunk..=end_chunk {
            if !entry.chunks.contains_key(&c) {
                return None;
            }
        }
        let mut extents = Vec::with_capacity((end_chunk - start_chunk + 1) as usize);
        let mut cursor = offset;
        while cursor < end {
            let cidx = cursor / (CHUNK as u64);
            let inside = (cursor % (CHUNK as u64)) as usize;
            let chunk_limit = ((cidx + 1) * (CHUNK as u64)).min(end);
            let len = (chunk_limit - cursor) as usize;
            let cached = &entry.chunks[&cidx];
            extents.push(DirectReadExtent {
                chunk_index: cidx,
                inside_offset: inside,
                len,
                extent_size: cached.extent_size,
                base: cached.base.clone(),
                overlay: cached.overlay.clone(),
                overlay_pages: cached.overlay_pages.clone(),
            });
            cursor = chunk_limit;
        }
        let plan = DirectReadPlan {
            ino,
            errno: 0,
            file_size: entry.file_size,
            generation: entry.generation,
            read_size,
            extents,
        };
        self.touch(ino);
        Some(plan)
    }

    fn merge_plan(&mut self, req: &DirectReadPlanItem, plan: &DirectReadPlan, now: Instant) {
        if self.ttl.is_zero() || plan.errno != 0 {
            return;
        }
        self.ensure_capacity(plan.ino);
        let entry = self.entries.entry(plan.ino).or_insert_with(|| {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            self.order.insert(seq, plan.ino);
            CachedInodePlan {
                fetched_at: now,
                seq,
                file_size: plan.file_size,
                generation: plan.generation,
                chunks: HashMap::new(),
            }
        });
        if entry.generation > plan.generation {
            // Never regress to an older generation.
            return;
        }
        if entry.generation != plan.generation || entry.file_size != plan.file_size {
            entry.chunks.clear();
            entry.generation = plan.generation;
            entry.file_size = plan.file_size;
        }
        entry.fetched_at = now;
        for ext in &plan.extents {
            entry.chunks.insert(
                ext.chunk_index,
                CachedChunkPlan {
                    extent_size: ext.extent_size,
                    base: ext.base.clone(),
                    overlay: ext.overlay.clone(),
                    overlay_pages: ext.overlay_pages.clone(),
                },
            );
        }
        if req.size > 0 && req.offset < plan.file_size {
            let end = req
                .offset
                .saturating_add(req.size as u64)
                .min(plan.file_size);
            let start_chunk = req.offset / (CHUNK as u64);
            let end_chunk = (end - 1) / (CHUNK as u64);
            for c in start_chunk..=end_chunk {
                entry.chunks.entry(c).or_insert_with(|| {
                    let chunk_start = c * (CHUNK as u64);
                    let ext_sz = plan
                        .file_size
                        .saturating_sub(chunk_start)
                        .min(CHUNK as u64) as usize;
                    CachedChunkPlan {
                        extent_size: ext_sz,
                        base: None,
                        overlay: None,
                        overlay_pages: Vec::new(),
                    }
                });
            }
        }
        self.touch(plan.ino);
    }

    fn touch(&mut self, ino: u64) {
        if let Some(entry) = self.entries.get_mut(&ino) {
            let old_seq = entry.seq;
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            entry.seq = seq;
            self.order.remove(&old_seq);
            self.order.insert(seq, ino);
        }
    }

    fn ensure_capacity(&mut self, incoming_ino: u64) {
        if self.entries.contains_key(&incoming_ino) {
            return;
        }
        while self.entries.len() >= MAX_CACHED_INODE_PLANS {
            let Some((_, victim)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&victim);
        }
    }
}

// ============================================================================
// Async Single-Flight Deduplication
// ============================================================================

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

struct FlightLeader {
    key: String,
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
            guard.remove(&self.key);
        }
        let _ = self.tx.send(Some(res));
        self.finished = true;
    }
}

impl Drop for FlightLeader {
    fn drop(&mut self) {
        if !self.finished {
            let mut guard = self
                .inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.remove(&self.key);
            let _ = self
                .tx
                .send(Some(Err(Error::new(libc::EIO, "BOS single-flight cancelled"))));
        }
    }
}

// ============================================================================
// Unified Physical Storage Backend (5-Shard BOS/S3 + FileBackend local_backend)
// ============================================================================

pub enum StorageBackend {
    Local {
        root: PathBuf,
        max_pack_bytes: usize,
    },
    S3 {
        http: reqwest::Client,
        targets: Vec<DirectBucketTarget>,
        data_indices: Vec<usize>,
        authority_index: usize,
        access_key: String,
        secret_key: String,
        max_pack_bytes: usize,
    },
}

impl StorageBackend {
    pub fn from_layout(
        resolved: &ResolvedConfig,
        layout: &DirectStorageLayout,
    ) -> Result<Self> {
        let max_pack_bytes = layout.max_pack_bytes.clamp(CHUNK, DIRECT_MAX_PACK_BYTES);
        if let Some(ref dir) = layout.local_backend {
            let root = PathBuf::from(dir);
            fs::create_dir_all(&root)?;
            return Ok(Self::Local {
                root,
                max_pack_bytes,
            });
        }
        if layout.targets.is_empty() {
            return Err(Error::new(
                libc::EINVAL,
                "dtfs-server layout has neither BOS targets nor local_backend",
            ));
        }
        let access_key = resolved
            .bos_access_key
            .clone()
            .ok_or_else(|| Error::new(libc::EACCES, "missing bos_access_key for direct BOS"))?;
        let secret_key = resolved
            .bos_secret_key
            .clone()
            .ok_or_else(|| Error::new(libc::EACCES, "missing bos_secret_key for direct BOS"))?;

        let authority_index = layout
            .targets
            .iter()
            .position(|t| matches!(t.role.as_str(), "metadata" | "metadata-data"))
            .unwrap_or(0);
        let data_indices: Vec<usize> = layout
            .targets
            .iter()
            .enumerate()
            .filter(|(_, t)| matches!(t.role.as_str(), "data" | "metadata-data"))
            .map(|(idx, _)| idx)
            .collect();
        if data_indices.is_empty() {
            return Err(Error::new(libc::EINVAL, "no BOS data buckets in layout"));
        }

        let http = reqwest::Client::builder()
            .tcp_nodelay(true)
            .tcp_keepalive(Some(Duration::from_secs(30)))
            .pool_max_idle_per_host(64)
            .pool_idle_timeout(Duration::from_secs(90))
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::new(libc::EIO, format!("BOS reqwest client init: {e}")))?;

        Ok(Self::S3 {
            http,
            targets: layout.targets.clone(),
            data_indices,
            authority_index,
            access_key,
            secret_key,
            max_pack_bytes,
        })
    }

    pub fn max_pack_bytes(&self) -> usize {
        match self {
            Self::Local { max_pack_bytes, .. } | Self::S3 { max_pack_bytes, .. } => {
                *max_pack_bytes
            }
        }
    }

    /// Computes the exact shard target index matching `dtfs_core::bos::route::route_key`
    /// and `MultiBucketBackend`.
    pub fn route_target_index(&self, key: &str) -> Result<usize> {
        match self {
            Self::Local { .. } => Ok(0),
            Self::S3 {
                data_indices,
                authority_index,
                ..
            } => route_target_index_from_roles(key, data_indices, *authority_index),
        }
    }

    async fn put_object(
        &self,
        key: &str,
        sha256: &str,
        data: Bytes,
        metrics: &S3Metrics,
    ) -> Result<()> {
        safe_key(key)?;
        let len = data.len() as u64;
        match self {
            Self::Local { root, .. } => {
                let path = root.join(key);
                tokio::task::spawn_blocking(move || local_atomic_write(&path, &data))
                    .await
                    .map_err(|e| Error::new(libc::EIO, format!("local put join: {e}")))??;
                metrics.add_bos_put_bytes(len);
                Ok(())
            }
            Self::S3 {
                http,
                targets,
                access_key,
                secret_key,
                ..
            } => {
                let target_idx = self.route_target_index(key)?;
                let target = &targets[target_idx];
                let mut attempt = 0usize;
                loop {
                    let res = s3_put_object(
                        http,
                        target,
                        access_key,
                        secret_key,
                        key,
                        sha256,
                        data.clone(),
                    )
                    .await;
                    match res {
                        Ok(()) => {
                            metrics.add_bos_put_bytes(len);
                            return Ok(());
                        }
                        Err(e) if attempt < MAX_BOS_RETRIES && is_retryable_bos_err(&e) => {
                            attempt += 1;
                            let delay_ms = 50u64 * 3u64.pow((attempt - 1) as u32);
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }

    async fn get_full_object(
        &self,
        key: &str,
        max_bytes: usize,
        metrics: &S3Metrics,
    ) -> Result<Vec<u8>> {
        safe_key(key)?;
        match self {
            Self::Local { root, .. } => {
                let path = root.join(key);
                let bytes = tokio::task::spawn_blocking(move || local_read_full(&path, max_bytes))
                    .await
                    .map_err(|e| Error::new(libc::EIO, format!("local get join: {e}")))??;
                metrics.add_bos_get_bytes(bytes.len() as u64);
                Ok(bytes)
            }
            Self::S3 {
                http,
                targets,
                data_indices,
                access_key,
                secret_key,
                max_pack_bytes,
                ..
            } => {
                let primary = self.route_target_index(key)?;
                let res = s3_get_retry_target(
                    http,
                    &targets[primary],
                    access_key,
                    secret_key,
                    key,
                    None,
                    max_bytes,
                    *max_pack_bytes,
                    metrics,
                )
                .await;
                match res {
                    Ok(bytes) => Ok(bytes),
                    Err(e) if e.code == libc::ENOENT && data_indices.len() > 1 => {
                        for &idx in data_indices {
                            if idx == primary {
                                continue;
                            }
                            match s3_get_retry_target(
                                http,
                                &targets[idx],
                                access_key,
                                secret_key,
                                key,
                                None,
                                max_bytes,
                                *max_pack_bytes,
                                metrics,
                            )
                            .await
                            {
                                Ok(bytes) => return Ok(bytes),
                                Err(fe) if fe.code == libc::ENOENT => continue,
                                Err(fe) => return Err(fe),
                            }
                        }
                        Err(e)
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }
}

/// Pure routing helper matching `dtfs_core::bos::route::route_key` & `MultiBucketBackend`.
pub fn route_target_index_from_roles(
    key: &str,
    data_indices: &[usize],
    authority_index: usize,
) -> Result<usize> {
    let r = route_key(key, data_indices.len())?;
    Ok(if r == 0 {
        authority_index
    } else {
        data_indices[r - 1]
    })
}

// ============================================================================
// Pure Legacy 4 KiB Overlay Renderer (P1-2)
// ============================================================================

/// Renders a `DirectReadExtent` slice by merging `base` (or zero-fill sparse hole),
/// optional legacy full-chunk `overlay`, and all legacy 4 KiB `overlay_pages`, then
/// returning `[extent.inside_offset .. extent.inside_offset + extent.len)`.
pub fn render_extent(
    extent: &DirectReadExtent,
    chunks: &HashMap<String, Arc<Vec<u8>>>,
) -> Result<Bytes> {
    if extent.len == 0 {
        return Ok(Bytes::new());
    }
    let slice_end = extent
        .inside_offset
        .checked_add(extent.len)
        .filter(|&e| e <= CHUNK)
        .ok_or_else(|| Error::new(libc::EINVAL, "extent slice exceeds CHUNK"))?;

    // Fast path: no legacy overlays at all (all v0.2/v0.3 writes).
    if extent.overlay.is_none() && extent.overlay_pages.is_empty() {
        return match extent.base.as_ref() {
            None => Ok(Bytes::from(vec![0u8; extent.len])),
            Some(loc) => {
                let d = loc_digest(loc);
                let data = chunks.get(d).ok_or_else(|| {
                    Error::new(libc::EIO, format!("missing fetched base chunk {d}"))
                })?;
                // Respect per-chunk valid byte ceiling (`extent_size`, e.g. after
                // pure-metadata non-1MiB truncate shrink + later sparse extend).
                let valid_len = data.len().min(extent.extent_size);
                if slice_end <= valid_len {
                    Ok(Bytes::copy_from_slice(&data[extent.inside_offset..slice_end]))
                } else {
                    let mut out = vec![0u8; extent.len];
                    if extent.inside_offset < valid_len {
                        let avail = valid_len - extent.inside_offset;
                        out[..avail].copy_from_slice(&data[extent.inside_offset..valid_len]);
                    }
                    Ok(Bytes::from(out))
                }
            }
        };
    }

    // General path: materialize full extent up to `buf_len`, apply base -> overlay -> 4 KiB pages.
    let buf_len = extent.extent_size.max(slice_end).min(CHUNK);
    let mut buf = vec![0u8; buf_len];

    if let Some(ref base_loc) = extent.base {
        let d = loc_digest(base_loc);
        let data = chunks
            .get(d)
            .ok_or_else(|| Error::new(libc::EIO, format!("missing base chunk {d}")))?;
        let copy_len = data.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&data[..copy_len]);
    }

    if let Some(ref ov_loc) = extent.overlay {
        let d = loc_digest(ov_loc);
        let data = chunks
            .get(d)
            .ok_or_else(|| Error::new(libc::EIO, format!("missing overlay chunk {d}")))?;
        let copy_len = data.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&data[..copy_len]);
    }

    for page in &extent.overlay_pages {
        let page_off = (page.page_in_chunk as usize).saturating_mul(PAGE_BYTES);
        if page_off >= buf.len() {
            continue;
        }
        let d = loc_digest(&page.loc);
        let pdata = chunks
            .get(d)
            .ok_or_else(|| Error::new(libc::EIO, format!("missing 4KiB page overlay {d}")))?;
        let copy_len = pdata.len().min(PAGE_BYTES).min(buf.len() - page_off);
        buf[page_off..page_off + copy_len].copy_from_slice(&pdata[..copy_len]);
    }

    Ok(Bytes::copy_from_slice(&buf[extent.inside_offset..slice_end]))
}

// ============================================================================
// DataPlane Core Engine
// ============================================================================

/// Direct-BOS data plane shared across all S3 requests and multipart sessions.
pub struct DataPlane {
    resolved: Arc<ResolvedConfig>,
    meta: Arc<MetaClient>,
    metrics: Arc<S3Metrics>,
    backend: OnceCell<Arc<StorageBackend>>,
    known_durable: Mutex<KnownDurableCache>,
    read_plan_cache: Mutex<ReadPlanCache>,
    inval_epochs: Box<[AtomicU64; READ_PLAN_EPOCH_BUCKETS]>,
    ram_chunks: Mutex<ByteLru>,
    pack_cache: Mutex<ByteLru>,
    chunk_inflight: Arc<InflightMap>,
    pack_inflight: Arc<InflightMap>,
    nvme_cas: Option<Arc<NvmeCas>>,
    bos_sem: Arc<Semaphore>,
    blocking_sem: Arc<Semaphore>,
}

impl DataPlane {
    pub fn new(
        resolved: Arc<ResolvedConfig>,
        meta: Arc<MetaClient>,
        metrics: Arc<S3Metrics>,
    ) -> Self {
        let nvme_cas = resolved
            .config
            .cache_dir
            .as_deref()
            .and_then(|dir| NvmeCas::open(dir, resolved.config.nvme_cas_bytes))
            .map(Arc::new);
        let epochs: Vec<AtomicU64> = (0..READ_PLAN_EPOCH_BUCKETS)
            .map(|_| AtomicU64::new(0))
            .collect();
        let inval_epochs: Box<[AtomicU64; READ_PLAN_EPOCH_BUCKETS]> = epochs
            .into_boxed_slice()
            .try_into()
            .ok()
            .expect("fixed 4096 epoch array");

        Self {
            known_durable: Mutex::new(KnownDurableCache::new(
                resolved.known_durable_ttl(),
                MAX_KNOWN_DURABLE_ENTRIES,
            )),
            read_plan_cache: Mutex::new(ReadPlanCache::new(READ_PLAN_TTL)),
            inval_epochs,
            ram_chunks: Mutex::new(ByteLru::new(resolved.config.ram_read_cache_bytes)),
            pack_cache: Mutex::new(ByteLru::new(PACK_CACHE_MAX_BYTES)),
            chunk_inflight: Arc::new(InflightMap::new()),
            pack_inflight: Arc::new(InflightMap::new()),
            nvme_cas,
            bos_sem: Arc::new(Semaphore::new(
                resolved.config.max_concurrent_bos_ops.max(1),
            )),
            blocking_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_BLOCKING_IO)),
            resolved,
            meta,
            metrics,
            backend: OnceCell::new(),
        }
    }

    /// Creates a `DataPlane` with a pre-discovered `DirectStorageLayout` (ideal
    /// for startup pre-warming and unit/integration tests).
    pub fn new_with_layout(
        resolved: Arc<ResolvedConfig>,
        meta: Arc<MetaClient>,
        metrics: Arc<S3Metrics>,
        layout: &DirectStorageLayout,
    ) -> Result<Self> {
        let dp = Self::new(Arc::clone(&resolved), meta, metrics);
        let backend = Arc::new(StorageBackend::from_layout(&resolved, layout)?);
        let _ = dp.backend.set(backend);
        Ok(dp)
    }

    /// Lazily (and single-flight) discovers storage geometry from `dtfs-server`.
    pub async fn ensure_layout(&self, auth: Option<&CallerAuth>) -> Result<Arc<StorageBackend>> {
        let backend = self
            .backend
            .get_or_try_init(|| async {
                let layout = self.meta.get_layout(auth).await?;
                let sb = StorageBackend::from_layout(&self.resolved, &layout)?;
                Ok::<Arc<StorageBackend>, Error>(Arc::new(sb))
            })
            .await?;
        Ok(Arc::clone(backend))
    }

    pub fn metrics(&self) -> &Arc<S3Metrics> {
        &self.metrics
    }

    pub fn meta(&self) -> &Arc<MetaClient> {
        &self.meta
    }

    pub fn config(&self) -> &Arc<ResolvedConfig> {
        &self.resolved
    }

    // ---- Coherence / ReadPlanCache Double Defense ----

    fn epoch_bucket(&self, ino: u64) -> &AtomicU64 {
        &self.inval_epochs[(ino as usize) % READ_PLAN_EPOCH_BUCKETS]
    }

    pub fn invalidate_inode(&self, ino: u64) {
        if ino == 0 {
            self.invalidate_all();
            return;
        }
        self.epoch_bucket(ino).fetch_add(1, Ordering::AcqRel);
        self.read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate(ino);
    }

    pub fn invalidate_all(&self) {
        for slot in self.inval_epochs.iter() {
            slot.fetch_add(1, Ordering::AcqRel);
        }
        self.read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate(0);
    }

    fn try_insert_read_plan_guarded(
        &self,
        req: &DirectReadPlanItem,
        plan: &DirectReadPlan,
        min_generation: u64,
        epoch_before: u64,
        now: Instant,
    ) -> bool {
        let epoch_after = self.epoch_bucket(req.ino).load(Ordering::Acquire);
        if epoch_after != epoch_before || plan.generation < min_generation || plan.errno != 0 {
            return false;
        }
        let mut cache = self
            .read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Re-check epoch under cache mutex to close any TOCTOU window with `invalidate_inode`.
        if self.epoch_bucket(req.ino).load(Ordering::Acquire) != epoch_before {
            return false;
        }
        cache.merge_plan(req, plan, now);
        true
    }

    /// Fetches a generation-pinned `DirectReadPlan`, using `ReadPlanCache` only
    /// when `cached.generation >= min_generation` and guarding insertions with
    /// `inval_epochs` (Bug #6 double defense).
    pub async fn get_read_plan(
        &self,
        auth: &CallerAuth,
        ino: u64,
        offset: u64,
        size: usize,
        min_generation: u64,
    ) -> Result<DirectReadPlan> {
        let now = Instant::now();
        {
            let mut cache = self
                .read_plan_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(plan) = cache.lookup(ino, offset, size, min_generation, now) {
                return Ok(plan);
            }
        }

        let epoch_before = self.epoch_bucket(ino).load(Ordering::Acquire);
        let item = DirectReadPlanItem { ino, offset, size };
        let plans = self.meta.read_plan_batch(auth, vec![item.clone()]).await?;
        let plan = plans
            .into_iter()
            .next()
            .ok_or_else(|| Error::new(libc::EIO, "empty read-plan reply"))?;
        if plan.errno != 0 {
            return Err(Error::new(plan.errno, "read-plan failed"));
        }
        // Record physical locations (especially Packed) into `known_durable` so
        // subsequent deduped unaligned multipart completes can resolve chunk locations.
        let mut plan_locs: Vec<(String, Option<DirectObjectLoc>)> = Vec::new();
        for ext in &plan.extents {
            if let Some(ref b) = ext.base {
                plan_locs.push((loc_digest(b).to_owned(), Some(b.clone())));
            }
            if let Some(ref o) = ext.overlay {
                plan_locs.push((loc_digest(o).to_owned(), Some(o.clone())));
            }
        }
        if !plan_locs.is_empty() {
            self.mark_known_durable_with_locs(plan_locs);
        }
        self.try_insert_read_plan_guarded(&item, &plan, min_generation, epoch_before, Instant::now());
        Ok(plan)
    }

    // ---- GC-Safe 120s TTL `known_durable` helpers ----

    pub fn is_known_durable(&self, digest: &str) -> bool {
        self.known_durable
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_at(digest, Instant::now())
    }

    pub fn mark_known_durable<I>(&self, digests: I)
    where
        I: IntoIterator<Item = String>,
    {
        let now = Instant::now();
        let mut kd = self.known_durable.lock().unwrap_or_else(|e| e.into_inner());
        for d in digests {
            kd.insert_at(d, now);
        }
    }

    pub fn record_with_loc(&self, digest: String, loc: Option<DirectObjectLoc>) {
        self.known_durable
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_with_loc(digest, loc);
    }

    pub fn mark_known_durable_with_locs<I>(&self, items: I)
    where
        I: IntoIterator<Item = (String, Option<DirectObjectLoc>)>,
    {
        let now = Instant::now();
        let mut kd = self.known_durable.lock().unwrap_or_else(|e| e.into_inner());
        for (digest, loc) in items {
            kd.insert_at_with_loc(digest, loc, now);
        }
    }

    pub fn known_durable_loc(&self, digest: &str) -> Option<DirectObjectLoc> {
        self.known_durable
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_loc(digest)
    }

    pub fn get_loc(&self, digest: &str) -> Option<DirectObjectLoc> {
        self.known_durable_loc(digest)
    }

    pub fn evict_durable(&self, digests: &[String]) {
        self.known_durable
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evict(digests);
    }

    // ---- Tier-1 RAM + Tier-3 NVMe CAS Chunk Cache ----

    pub fn get_cached_chunk(&self, digest: &str) -> Option<Arc<Vec<u8>>> {
        if let Some(hit) = self
            .ram_chunks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(digest)
        {
            return Some(hit);
        }
        if let Some(ref cas) = self.nvme_cas {
            if let Some(hit) = cas.get(digest) {
                self.ram_chunks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(digest.to_owned(), Arc::clone(&hit));
                return Some(hit);
            }
        }
        None
    }

    /// Async cache lookup that checks RAM LRU first and offloads NVMe CAS disk read +
    /// SHA-256 verification to `spawn_blocking` gated by `blocking_sem`.
    pub async fn get_cached_chunk_async(&self, digest: &str) -> Option<Arc<Vec<u8>>> {
        if let Some(hit) = self
            .ram_chunks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(digest)
        {
            return Some(hit);
        }
        if let Some(ref cas) = self.nvme_cas {
            let permit = self.blocking_sem.clone().acquire_owned().await.ok()?;
            let cas = Arc::clone(cas);
            let digest_owned = digest.to_owned();
            let hit = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                cas.get(&digest_owned)
            })
            .await
            .ok()
            .flatten();
            if let Some(hit) = hit {
                self.ram_chunks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(digest.to_owned(), Arc::clone(&hit));
                return Some(hit);
            }
        }
        None
    }

    pub fn cache_chunk(&self, digest: String, data: Arc<Vec<u8>>) {
        if let Some(ref cas) = self.nvme_cas {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                if let Ok(permit) = self.blocking_sem.clone().try_acquire_owned() {
                    let cas = Arc::clone(cas);
                    let d = digest.clone();
                    let bytes = Arc::clone(&data);
                    rt.spawn_blocking(move || {
                        let _permit = permit;
                        cas.put(&d, &bytes);
                    });
                }
            } else {
                cas.put(&digest, &data);
            }
        }
        self.ram_chunks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(digest, data);
    }

    pub fn clear_read_caches(&self) {
        self.ram_chunks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.pack_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.invalidate_all();
    }

    // ---- Direct BOS / Local Backend Chunk & Pack Fetching ----

    async fn get_whole_pack_cached(
        self: &Arc<Self>,
        backend: &Arc<StorageBackend>,
        pack: &str,
    ) -> Result<Arc<Vec<u8>>> {
        {
            let mut cache = self.pack_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(blob) = cache.get(pack) {
                return Ok(blob);
            }
        }
        let (mut rx, maybe_leader) = {
            let mut guard = self
                .pack_inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = guard.get(pack) {
                (tx.subscribe(), None)
            } else {
                let (tx, rx) = watch::channel(None);
                guard.insert(pack.to_owned(), tx.clone());
                let leader = FlightLeader {
                    key: pack.to_owned(),
                    inflight: Arc::clone(&self.pack_inflight),
                    tx,
                    finished: false,
                };
                (rx, Some(leader))
            }
        };

        // Run the actual BOS HTTP fetch in a detached task so cancelling one caller
        // (e.g. client disconnect / `abort_prefetch`) NEVER poisons concurrent followers!
        if let Some(leader) = maybe_leader {
            let dp = Arc::clone(self);
            let bk = Arc::clone(backend);
            let pack_owned = pack.to_owned();
            tokio::spawn(async move {
                let key = format!("group-packs/{pack_owned}");
                match bk
                    .get_full_object(&key, bk.max_pack_bytes(), &dp.metrics)
                    .await
                {
                    Ok(bytes) => {
                        let arc = Arc::new(bytes);
                        dp.pack_cache
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(pack_owned, Arc::clone(&arc));
                        leader.finish(Ok(arc));
                    }
                    Err(e) => {
                        leader.finish(Err(e));
                    }
                }
            });
        }

        let waited = rx
            .wait_for(|v| v.is_some())
            .await
            .map_err(|_| Error::new(libc::EIO, "pack single-flight dropped"))?;
        waited.as_ref().expect("wait_for Some").clone()
    }

    /// Fetches a batch of chunk/packed locations with RAM LRU -> NVMe CAS ->
    /// Whole-Pack LRU / BOS single-flight deduplication and mandatory SHA-256 verification.
    pub async fn fetch_objects(
        self: &Arc<Self>,
        auth: Option<&CallerAuth>,
        locs: Vec<DirectObjectLoc>,
    ) -> Result<HashMap<String, Arc<Vec<u8>>>> {
        if locs.is_empty() {
            return Ok(HashMap::new());
        }
        let mut results: HashMap<String, Arc<Vec<u8>>> = HashMap::with_capacity(locs.len());
        let mut missing: HashMap<String, DirectObjectLoc> = HashMap::new();

        for loc in locs {
            let d = loc_digest(&loc).to_owned();
            if results.contains_key(&d) || missing.contains_key(&d) {
                continue;
            }
            if let Some(hit) = self.get_cached_chunk_async(&d).await {
                results.insert(d, hit);
            } else {
                missing.insert(d, loc);
            }
        }
        if missing.is_empty() {
            return Ok(results);
        }

        let backend = self.ensure_layout(auth).await?;

        // Partition missing digests into single-flight leaders vs followers.
        // Every leader ALSO subscribes to `rx` and runs its fetch in a detached
        // `tokio::spawn` task so caller cancellation NEVER poisons followers!
        let mut waiters: Vec<(String, watch::Receiver<Option<FlightResult>>)> = Vec::new();
        let mut leaders: Vec<(DirectObjectLoc, FlightLeader)> = Vec::new();
        {
            let mut guard = self
                .chunk_inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (digest, loc) in missing {
                if let Some(tx) = guard.get(&digest) {
                    waiters.push((digest, tx.subscribe()));
                } else {
                    let (tx, rx) = watch::channel(None);
                    guard.insert(digest.clone(), tx.clone());
                    waiters.push((digest.clone(), rx));
                    leaders.push((
                        loc,
                        FlightLeader {
                            key: digest,
                            inflight: Arc::clone(&self.chunk_inflight),
                            tx,
                            finished: false,
                        },
                    ));
                }
            }
        }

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

        for (digest, leader) in standalone {
            let dp = Arc::clone(self);
            let bk = Arc::clone(&backend);
            tokio::spawn(async move {
                let _permit = match dp.bos_sem.clone().acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => {
                        leader.finish(Err(Error::new(libc::EIO, "BOS semaphore closed")));
                        return;
                    }
                };
                let key = format!("chunks/{digest}");
                let fetched = bk.get_full_object(&key, CHUNK, &dp.metrics).await;
                let verified = match fetched {
                    Ok(bytes) => verify_digest_async(&dp.blocking_sem, bytes, digest.clone()).await,
                    Err(e) => Err(e),
                };
                match verified {
                    Ok(arc) => {
                        dp.cache_chunk(digest, Arc::clone(&arc));
                        leader.finish(Ok(arc));
                    }
                    Err(e) => {
                        leader.finish(Err(e));
                    }
                }
            });
        }

        let max_pack_bytes = backend.max_pack_bytes() as u64;
        for (pack, members) in by_pack {
            let dp = Arc::clone(self);
            let bk = Arc::clone(&backend);
            tokio::spawn(async move {
                for (off, len, _, _) in &members {
                    let end = (*off as u64).checked_add(*len as u64);
                    if *len == 0 || end.is_none_or(|e| e > max_pack_bytes) {
                        let err = Error::new(libc::EINVAL, "pack member exceeds max pack size");
                        for (_, _, _, leader) in members {
                            leader.finish(Err(err.clone()));
                        }
                        return;
                    }
                }
                let _permit = match dp.bos_sem.clone().acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => {
                        let err = Error::new(libc::EIO, "BOS semaphore closed");
                        for (_, _, _, leader) in members {
                            leader.finish(Err(err.clone()));
                        }
                        return;
                    }
                };
                let pack_blob = match dp.get_whole_pack_cached(&bk, &pack).await {
                    Ok(b) => b,
                    Err(e) => {
                        for (_, _, _, leader) in members {
                            leader.finish(Err(e.clone()));
                        }
                        return;
                    }
                };
                let specs: Vec<(usize, usize, String)> = members
                    .iter()
                    .map(|(o, l, d, _)| (*o as usize, *l as usize, d.clone()))
                    .collect();
                let total_bytes: usize = specs.iter().map(|(_, l, _)| *l).sum();
                let verify_fn = move || {
                    let mut out: Vec<Result<Arc<Vec<u8>>>> = Vec::with_capacity(specs.len());
                    for (off, len, expected) in specs {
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
                let verified_res = if total_bytes < 64 * 1024 {
                    Ok(verify_fn())
                } else {
                    match dp.blocking_sem.clone().acquire_owned().await {
                        Ok(bpermit) => tokio::task::spawn_blocking(move || {
                            let _bpermit = bpermit;
                            verify_fn()
                        })
                        .await
                        .map_err(|e| Error::new(libc::EIO, format!("pack verify join: {e}"))),
                        Err(_) => Err(Error::new(libc::EIO, "blocking semaphore closed")),
                    }
                };
                let verified = match verified_res {
                    Ok(v) => v,
                    Err(e) => {
                        for (_, _, _, leader) in members {
                            leader.finish(Err(e.clone()));
                        }
                        return;
                    }
                };
                for ((_, _, digest, leader), res) in members.into_iter().zip(verified) {
                    match res {
                        Ok(arc) => {
                            dp.cache_chunk(digest, Arc::clone(&arc));
                            leader.finish(Ok(arc));
                        }
                        Err(e) => {
                            leader.finish(Err(e));
                        }
                    }
                }
            });
        }

        let mut first_err: Option<Error> = None;
        for (digest, mut rx) in waiters {
            match rx.wait_for(|v| v.is_some()).await {
                Ok(guard) => match guard.as_ref().expect("wait_for Some") {
                    Ok(arc) => {
                        results.insert(digest, Arc::clone(arc));
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e.clone());
                        }
                    }
                },
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(Error::new(libc::EIO, "chunk single-flight dropped"));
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

    /// Fetches a single verified chunk by digest (checking RAM LRU -> NVMe CAS -> BOS/local).
    pub async fn fetch_chunk_bytes(
        self: &Arc<Self>,
        auth: Option<&CallerAuth>,
        digest: &str,
        hint: Option<&DirectObjectLoc>,
    ) -> Result<Arc<Vec<u8>>> {
        if let Some(hit) = self.get_cached_chunk_async(digest).await {
            return Ok(hit);
        }
        let loc = hint.cloned().unwrap_or_else(|| DirectObjectLoc::Chunk {
            digest: digest.to_owned(),
        });
        let map = self.fetch_objects(auth, vec![loc]).await?;
        map.get(digest)
            .cloned()
            .ok_or_else(|| Error::new(libc::ENOENT, format!("chunk {digest} unavailable")))
    }

    /// Streams `[offset .. offset + length)` directly from BOS/local/CAS with
    /// bounded channel depth (`4` chunks = `4 MiB`) and 4-chunk parallel lookahead.
    pub fn stream_object_range(
        self: &Arc<Self>,
        auth: CallerAuth,
        ino: u64,
        min_generation: u64,
        offset: u64,
        length: u64,
    ) -> mpsc::Receiver<std::result::Result<Bytes, S3Error>> {
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let dp = Arc::clone(self);

        tokio::spawn(async move {
            if length == 0 {
                return;
            }
            let mut cursor = offset;
            let end = offset.saturating_add(length);
            let mut prefetch: VecDeque<tokio::task::JoinHandle<Result<Bytes>>> =
                VecDeque::with_capacity(STREAM_PREFETCH_DEPTH);

            while cursor < end {
                let window_len = (end - cursor).min(STREAM_PLAN_WINDOW_BYTES as u64) as usize;
                let plan = match dp
                    .get_read_plan(&auth, ino, cursor, window_len, min_generation)
                    .await
                {
                    Ok(p) => p,
                    Err(e) => {
                        abort_prefetch(&mut prefetch);
                        let _ = tx.send(Err(S3Error::from_dtfs_error(&e))).await;
                        return;
                    }
                };
                if plan.extents.is_empty() {
                    break;
                }
                let mut produced_in_window = 0u64;
                for extent in plan.extents {
                    produced_in_window = produced_in_window.saturating_add(extent.len as u64);
                    let dp_chunk = Arc::clone(&dp);
                    let auth_chunk = auth.clone();
                    let handle = tokio::spawn(async move {
                        let mut locs = Vec::new();
                        if let Some(ref b) = extent.base {
                            locs.push(b.clone());
                        }
                        if let Some(ref o) = extent.overlay {
                            locs.push(o.clone());
                        }
                        for p in &extent.overlay_pages {
                            locs.push(p.loc.clone());
                        }
                        let fetched = if locs.is_empty() {
                            HashMap::new()
                        } else {
                            dp_chunk.fetch_objects(Some(&auth_chunk), locs).await?
                        };
                        render_extent(&extent, &fetched)
                    });
                    prefetch.push_back(handle);

                    if prefetch.len() >= STREAM_PREFETCH_DEPTH {
                        let Some(front) = prefetch.pop_front() else {
                            continue;
                        };
                        match front.await {
                            Ok(Ok(bytes)) => {
                                if tx.send(Ok(bytes)).await.is_err() {
                                    abort_prefetch(&mut prefetch);
                                    return;
                                }
                            }
                            Ok(Err(e)) => {
                                abort_prefetch(&mut prefetch);
                                let _ = tx.send(Err(S3Error::from_dtfs_error(&e))).await;
                                return;
                            }
                            Err(e) => {
                                abort_prefetch(&mut prefetch);
                                let _ = tx
                                    .send(Err(S3Error::internal_error(format!(
                                        "prefetch task failed: {e}"
                                    ))))
                                    .await;
                                return;
                            }
                        }
                    }
                }
                if produced_in_window == 0 {
                    break;
                }
                cursor = cursor.saturating_add(produced_in_window);
            }

            while let Some(front) = prefetch.pop_front() {
                match front.await {
                    Ok(Ok(bytes)) => {
                        if tx.send(Ok(bytes)).await.is_err() {
                            abort_prefetch(&mut prefetch);
                            return;
                        }
                    }
                    Ok(Err(e)) => {
                        abort_prefetch(&mut prefetch);
                        let _ = tx.send(Err(S3Error::from_dtfs_error(&e))).await;
                        return;
                    }
                    Err(e) => {
                        abort_prefetch(&mut prefetch);
                        let _ = tx
                            .send(Err(S3Error::internal_error(format!(
                                "prefetch task failed: {e}"
                            ))))
                            .await;
                        return;
                    }
                }
            }
        });

        rx
    }

    /// Best-effort release of a set of `UploadLease` IDs on error/abort.
    pub async fn release_leases(&self, auth: &CallerAuth, lease_ids: &[String]) {
        for lease_id in lease_ids {
            if !lease_id.is_empty() {
                let _ = self.meta.release_upload_lease(auth, lease_id.clone()).await;
            }
        }
    }

    /// Uploads a batch of `(digest, chunk_bytes)` pairs as immutable `<= max_pack_bytes`
    /// `group-packs/<sha256>` objects directly to BOS/local, acquiring sharded
    /// `UploadLease`(s) BEFORE any BOS PUT.
    pub async fn upload_packed_chunks(
        self: &Arc<Self>,
        auth: &CallerAuth,
        items: Vec<(String, Bytes)>,
    ) -> Result<(Vec<DirectPackCommit>, Vec<String>, Vec<String>)> {
        if items.is_empty() {
            return Ok((Vec::new(), Vec::new(), Vec::new()));
        }
        let backend = self.ensure_layout(Some(auth)).await?;
        let max_pack = backend.max_pack_bytes();

        for (digest, bytes) in &items {
            self.cache_chunk(digest.clone(), Arc::new(bytes.to_vec()));
        }

        // Partition into packs <= max_pack and compute pack SHA-256 off the Tokio workers.
        let built_packs = build_packs_off_thread(&self.blocking_sem, items, max_pack).await?;

        // Pin all pack keys via sharded UploadLeases BEFORE putting to BOS (Hard GC Invariant).
        let pack_keys: Vec<String> = built_packs
            .iter()
            .map(|(pack_id, _, _)| format!("group-packs/{pack_id}"))
            .collect();
        let mut lease_ids = Vec::new();
        for key_shard in pack_keys.chunks(DIRECT_MAX_LEASE_KEYS) {
            match self
                .meta
                .acquire_upload_lease(auth, key_shard.to_vec(), UPLOAD_LEASE_TTL_SECS)
                .await
            {
                Ok(reply) => lease_ids.push(reply.lease_id),
                Err(err) => {
                    if !lease_ids.is_empty() {
                        self.release_leases(auth, &lease_ids).await;
                    }
                    return Err(err);
                }
            }
        }

        // Upload packs concurrently across shards under `bos_sem`.
        let mut set: JoinSet<Result<()>> = JoinSet::new();
        for (pack_id, blob, _) in &built_packs {
            let bk = Arc::clone(&backend);
            let metrics = Arc::clone(&self.metrics);
            let key = format!("group-packs/{pack_id}");
            let sha = pack_id.clone();
            let data = blob.clone();
            let permit = match self.bos_sem.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => {
                    set.abort_all();
                    self.release_leases(auth, &lease_ids).await;
                    return Err(Error::new(libc::EIO, "BOS semaphore closed"));
                }
            };
            set.spawn(async move {
                let _permit = permit;
                bk.put_object(&key, &sha, data, &metrics).await
            });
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
                        first_err = Some(Error::new(libc::EIO, format!("BOS put task: {e}")));
                    }
                }
            }
        }
        if let Some(err) = first_err {
            self.release_leases(auth, &lease_ids).await;
            return Err(err);
        }

        // Mark member digests known durable (<= 120s TTL) WITH their packed locations.
        let mut member_locs = Vec::new();
        let mut commits = Vec::with_capacity(built_packs.len());
        for (_, _, commit) in built_packs {
            for m in &commit.members {
                member_locs.push((
                    m.id.clone(),
                    Some(DirectObjectLoc::Packed {
                        digest: m.id.clone(),
                        pack: commit.pack.clone(),
                        pack_offset: m.offset,
                        pack_len: m.len,
                    }),
                ));
            }
            commits.push(commit);
        }
        self.mark_known_durable_with_locs(member_locs);

        Ok((commits, lease_ids, pack_keys))
    }

    /// Publishes an uploaded chunk set atomically to `dtfs-server` (single-RTT
    /// `publish_object` for `<= 8192` chunks / `<= 512` packs, or multi-batch
    /// `stage_begin -> stage_append -> stage_publish` for `> 8 GiB` objects),
    /// with automatic GC-safe `ESTALE` eviction and re-upload recovery (max 2 retries).
    pub async fn publish_with_estale_recovery(
        self: &Arc<Self>,
        auth: &CallerAuth,
        dtfs_path: String,
        uploaded: UploadedObjectChunks,
        xattrs: BTreeMap<String, String>,
        conditions: DirectS3Conditions,
        source_hints: Option<&HashMap<String, DirectObjectLoc>>,
    ) -> Result<DirectS3PublishObjectReply> {
        self.publish_with_estale_recovery_opts(
            auth,
            dtfs_path,
            uploaded,
            xattrs,
            conditions,
            source_hints,
            true,
        )
        .await
    }

    /// Extended variant of [`publish_with_estale_recovery`] controlling whether caller-owned
    /// `uploaded.lease_ids` are released on error / precondition failure (`412`/`503`).
    ///
    /// Pass `release_leases_on_error = false` on aligned `CompleteMultipartUpload` so a failed
    /// complete NEVER unpins the multipart session's active part leases (either client-side
    /// or server-side on `precondition_status != 0`).
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_with_estale_recovery_opts(
        self: &Arc<Self>,
        auth: &CallerAuth,
        dtfs_path: String,
        mut uploaded: UploadedObjectChunks,
        xattrs: BTreeMap<String, String>,
        conditions: DirectS3Conditions,
        source_hints: Option<&HashMap<String, DirectObjectLoc>>,
        release_leases_on_error: bool,
    ) -> Result<DirectS3PublishObjectReply> {
        let initial_leases: HashSet<String> = uploaded.lease_ids.iter().cloned().collect();
        let mut attempt = 0usize;
        loop {
            // When `release_leases_on_error` is false, omit leases from the publish RPC
            // so `dtfs-server` will NOT release caller-owned leases on `precondition_status != 0`;
            // release strictly after publish succeeds (or only recovery-added leases on error).
            let send_leases_to_server = release_leases_on_error;
            let res = self
                .publish_once(
                    auth,
                    &dtfs_path,
                    &uploaded,
                    &xattrs,
                    &conditions,
                    send_leases_to_server,
                )
                .await;
            match res {
                Ok(reply) => {
                    if reply.precondition_status != 0 {
                        if release_leases_on_error {
                            self.release_leases(auth, &uploaded.lease_ids).await;
                        } else {
                            let recovery_only: Vec<String> = uploaded
                                .lease_ids
                                .iter()
                                .filter(|id| !initial_leases.contains(*id))
                                .cloned()
                                .collect();
                            if !recovery_only.is_empty() {
                                self.release_leases(auth, &recovery_only).await;
                            }
                        }
                    } else if !send_leases_to_server && !uploaded.lease_ids.is_empty() {
                        self.release_leases(auth, &uploaded.lease_ids).await;
                    }
                    return Ok(reply);
                }
                Err(err) if err.code == libc::ESTALE && attempt < MAX_ESTALE_RETRIES => {
                    attempt += 1;
                    self.metrics.inc_estale_retries();
                    if let Err(rec_err) = self
                        .recover_estale_chunks(auth, &mut uploaded, source_hints)
                        .await
                    {
                        if release_leases_on_error {
                            self.release_leases(auth, &uploaded.lease_ids).await;
                        } else {
                            let recovery_only: Vec<String> = uploaded
                                .lease_ids
                                .iter()
                                .filter(|id| !initial_leases.contains(*id))
                                .cloned()
                                .collect();
                            if !recovery_only.is_empty() {
                                self.release_leases(auth, &recovery_only).await;
                            }
                        }
                        return Err(rec_err);
                    }
                }
                Err(err) => {
                    if release_leases_on_error {
                        self.release_leases(auth, &uploaded.lease_ids).await;
                    } else {
                        let recovery_only: Vec<String> = uploaded
                            .lease_ids
                            .iter()
                            .filter(|id| !initial_leases.contains(*id))
                            .cloned()
                            .collect();
                        if !recovery_only.is_empty() {
                            self.release_leases(auth, &recovery_only).await;
                        }
                    }
                    return Err(err);
                }
            }
        }
    }

    async fn publish_once(
        &self,
        auth: &CallerAuth,
        dtfs_path: &str,
        uploaded: &UploadedObjectChunks,
        xattrs: &BTreeMap<String, String>,
        conditions: &DirectS3Conditions,
        send_leases_to_server: bool,
    ) -> Result<DirectS3PublishObjectReply> {
        let rpc_leases = if send_leases_to_server {
            uploaded.lease_ids.clone()
        } else {
            Vec::new()
        };
        // Fast single-RTT path for <= 8192 chunks and <= 512 packs (<= 8 GiB).
        if uploaded.chunks.len() <= DIRECT_S3_MAX_PUBLISH_CHUNKS
            && uploaded.packs.len() <= DIRECT_MAX_COMMIT_PACKS
            && uploaded.standalone_digests.len() <= DIRECT_S3_MAX_PUBLISH_CHUNKS
        {
            return self
                .meta
                .publish_object(
                    auth,
                    DirectS3PublishObjectRequest {
                        path: dtfs_path.to_owned(),
                        total_size: uploaded.total_size,
                        chunks: uploaded.chunks.clone(),
                        packs: uploaded.packs.clone(),
                        standalone_digests: uploaded.standalone_digests.clone(),
                        lease_ids: rpc_leases,
                        xattrs: xattrs.clone(),
                        conditions: conditions.clone(),
                        mount_id: 0,
                        act_as: None,
                    },
                )
                .await;
        }

        // Multi-batch staged publish for > 8 GiB objects (P0-3).
        let begin = self.meta.stage_begin(auth, dtfs_path.to_owned()).await?;

        let mut pack_cursor = 0usize;
        let mut standalone_cursor = 0usize;
        let mut chunk_cursor = 0usize;

        while pack_cursor < uploaded.packs.len()
            || standalone_cursor < uploaded.standalone_digests.len()
            || chunk_cursor < uploaded.chunks.len()
        {
            let pack_end = (pack_cursor + DIRECT_MAX_COMMIT_PACKS).min(uploaded.packs.len());
            let sa_end = (standalone_cursor + DIRECT_S3_MAX_PUBLISH_CHUNKS)
                .min(uploaded.standalone_digests.len());
            // Register all packs/standalone digests first so chunk durability checks always pass.
            let chunk_end = if pack_end == uploaded.packs.len()
                && sa_end == uploaded.standalone_digests.len()
            {
                (chunk_cursor + DIRECT_S3_MAX_PUBLISH_CHUNKS).min(uploaded.chunks.len())
            } else {
                chunk_cursor
            };

            let append_res = self
                .meta
                .stage_append(
                    auth,
                    DirectS3StageAppendRequest {
                        ino: begin.ino,
                        fh: begin.fh,
                        chunks: uploaded.chunks[chunk_cursor..chunk_end].to_vec(),
                        packs: uploaded.packs[pack_cursor..pack_end].to_vec(),
                        standalone_digests: uploaded.standalone_digests[standalone_cursor..sa_end]
                            .to_vec(),
                        mount_id: 0,
                        act_as: None,
                    },
                )
                .await;
            if let Err(err) = append_res {
                let _ = self
                    .meta
                    .stage_abort(auth, begin.ino, begin.fh, Vec::new())
                    .await;
                return Err(err);
            }
            pack_cursor = pack_end;
            standalone_cursor = sa_end;
            chunk_cursor = chunk_end;
        }

        let pub_res = self
            .meta
            .stage_publish(
                auth,
                DirectS3StagePublishRequest {
                    ino: begin.ino,
                    fh: begin.fh,
                    path: dtfs_path.to_owned(),
                    total_size: uploaded.total_size,
                    lease_ids: rpc_leases,
                    xattrs: xattrs.clone(),
                    conditions: conditions.clone(),
                    mount_id: 0,
                    act_as: None,
                },
            )
            .await;
        if let Err(err) = pub_res {
            let _ = self
                .meta
                .stage_abort(auth, begin.ino, begin.fh, Vec::new())
                .await;
            return Err(err);
        }
        pub_res
    }

    async fn recover_estale_chunks(
        self: &Arc<Self>,
        auth: &CallerAuth,
        uploaded: &mut UploadedObjectChunks,
        source_hints: Option<&HashMap<String, DirectObjectLoc>>,
    ) -> Result<()> {
        let mut already_in_commit = HashSet::new();
        for p in &uploaded.packs {
            for m in &p.members {
                already_in_commit.insert(m.id.clone());
            }
        }
        for d in &uploaded.standalone_digests {
            already_in_commit.insert(d.clone());
        }

        let mut referenced_deduped: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        for c in &uploaded.chunks {
            if !already_in_commit.contains(&c.digest) && seen.insert(c.digest.clone()) {
                referenced_deduped.push(c.digest.clone());
            }
        }
        if referenced_deduped.is_empty() {
            return Err(Error::new(
                libc::ESTALE,
                "ESTALE returned despite no deduped chunks",
            ));
        }

        // Evict all candidate digests from local 120s known_durable cache.
        self.evict_durable(&referenced_deduped);

        // Ask dtfs-server which subset is actually still durable.
        let server_durable: HashSet<String> = self
            .meta
            .check_digests(auth, referenced_deduped.clone())
            .await?
            .into_iter()
            .collect();
        let missing: Vec<String> = referenced_deduped
            .into_iter()
            .filter(|d| !server_durable.contains(d))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }

        let mut to_reupload: Vec<(String, Bytes)> = Vec::with_capacity(missing.len());
        for digest in missing {
            if let Some(raw) = uploaded.retained_chunks.get(&digest) {
                to_reupload.push((digest, raw.clone()));
            } else if let Some(cached) = self.get_cached_chunk_async(&digest).await {
                to_reupload.push((digest, Bytes::copy_from_slice(&cached)));
            } else if let Some(hint) = source_hints.and_then(|m| m.get(&digest)) {
                let fetched = self
                    .fetch_chunk_bytes(Some(auth), &digest, Some(hint))
                    .await
                    .map_err(|_| {
                        Error::new(
                            libc::ESTALE,
                            "stale deduped chunk unavailable for re-upload",
                        )
                    })?;
                to_reupload.push((digest, Bytes::copy_from_slice(&fetched)));
            } else {
                return Err(Error::new(
                    libc::ESTALE,
                    "stale deduped chunk payload already evicted from local buffer",
                ));
            }
        }

        let (new_packs, new_leases, new_keys) =
            self.upload_packed_chunks(auth, to_reupload).await?;
        uploaded.packs.extend(new_packs);
        uploaded.lease_ids.extend(new_leases);
        uploaded.pinned_keys.extend(new_keys);
        Ok(())
    }
}

fn abort_prefetch(queue: &mut VecDeque<tokio::task::JoinHandle<Result<Bytes>>>) {
    while let Some(h) = queue.pop_front() {
        h.abort();
    }
}

// ============================================================================
// Streaming Direct-BOS Uploader (Bounded <= 32 MiB RAM per Stream)
// ============================================================================

/// Result of streaming an object or multipart part directly to BOS/local.
#[derive(Debug, Clone)]
pub struct UploadedObjectChunks {
    pub total_size: u64,
    pub chunks: Vec<DirectS3ChunkRef>,
    pub packs: Vec<DirectPackCommit>,
    pub standalone_digests: Vec<String>,
    pub lease_ids: Vec<String>,
    /// Physical BOS keys (`group-packs/<sha256>`) pinned by `lease_ids`.
    pub pinned_keys: Vec<String>,
    /// Sharded `(lease_id, pinned_keys)` pairs (`<= DIRECT_MAX_LEASE_KEYS` each)
    /// for periodic multipart lease renewal.
    pub lease_shards: Vec<(String, Vec<String>)>,
    /// Optional retained raw chunk bytes (bounded to `max_part_stream_bytes`, default 32 MiB)
    /// enabling immediate zero-read `ESTALE` recovery if GC raced with a cached digest.
    pub retained_chunks: HashMap<String, Bytes>,
}

/// Zero-server-RAM streaming uploader: splits arbitrary incoming byte slices into
/// 1 MiB chunks, deduplicates against 120s `known_durable` + `check_digests`,
/// packs unique chunks into 8–16 MiB `group-packs/<sha256>` blobs under an
/// `UploadLease`, PUTs directly to 5-shard BOS (or `local_backend`), and drops
/// payload buffers immediately.
///
/// Runs a lightweight background renewal task (every 120s) across ALL acquired
/// lease shards for long >5 min single `PutObject` or >=20 GiB unaligned
/// `CompleteMultipartUpload` streams, and releases all active leases on `Drop`
/// if cancelled/aborted before `finish()` completes.
pub struct DirectStreamUploader {
    dp: Arc<DataPlane>,
    auth: CallerAuth,
    current_chunk: Vec<u8>,
    pending_chunks: Vec<(u64, Bytes)>,
    pending_bytes: usize,
    pack_flush_threshold: usize,
    next_chunk_index: u64,
    total_size: u64,
    chunks: Vec<DirectS3ChunkRef>,
    packs: Vec<DirectPackCommit>,
    standalone_digests: Vec<String>,
    uploaded_in_stream: HashSet<String>,
    lease_ids: Vec<String>,
    pinned_keys: Vec<String>,
    lease_shards: Arc<Mutex<Vec<(String, Vec<String>)>>>,
    lease_renew_lock: Arc<tokio::sync::Mutex<()>>,
    renew_task: Option<tokio::task::JoinHandle<()>>,
    disarmed: bool,
    current_lease_id: Option<String>,
    current_lease_keys: Vec<String>,
    retained_chunks: HashMap<String, Bytes>,
    retained_bytes: usize,
    retain_limit: usize,
}

impl DirectStreamUploader {
    pub fn new(dp: Arc<DataPlane>, auth: CallerAuth) -> Self {
        let retain_limit = dp.config().config.max_part_stream_bytes;
        Self::with_limits(dp, auth, PACK_FLUSH_THRESHOLD_BYTES, retain_limit)
    }

    pub fn with_limits(
        dp: Arc<DataPlane>,
        auth: CallerAuth,
        pack_flush_threshold: usize,
        retain_limit: usize,
    ) -> Self {
        Self {
            dp,
            auth,
            current_chunk: Vec::new(),
            pending_chunks: Vec::new(),
            pending_bytes: 0,
            pack_flush_threshold: pack_flush_threshold.clamp(CHUNK, DIRECT_MAX_PACK_BYTES),
            next_chunk_index: 0,
            total_size: 0,
            chunks: Vec::new(),
            packs: Vec::new(),
            standalone_digests: Vec::new(),
            uploaded_in_stream: HashSet::new(),
            lease_ids: Vec::new(),
            pinned_keys: Vec::new(),
            lease_shards: Arc::new(Mutex::new(Vec::new())),
            lease_renew_lock: Arc::new(tokio::sync::Mutex::new(())),
            renew_task: None,
            disarmed: false,
            current_lease_id: None,
            current_lease_keys: Vec::new(),
            retained_chunks: HashMap::new(),
            retained_bytes: 0,
            retain_limit,
        }
    }

    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    fn ensure_renew_task(&mut self) {
        if self.renew_task.is_some() {
            return;
        }
        let dp = Arc::clone(&self.dp);
        let auth = self.auth.clone();
        let shards = Arc::clone(&self.lease_shards);
        let renew_lock = Arc::clone(&self.lease_renew_lock);
        self.renew_task = Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(UPLOAD_LEASE_RENEW_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Consume immediate first tick so first renewal fires after 120s.
            interval.tick().await;
            loop {
                interval.tick().await;
                let _guard = renew_lock.lock().await;
                let snapshot: Vec<(String, Vec<String>)> = shards
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                for (lease_id, keys) in snapshot {
                    if lease_id.is_empty() || keys.is_empty() {
                        continue;
                    }
                    let capped = if keys.len() > DIRECT_MAX_LEASE_KEYS {
                        keys[..DIRECT_MAX_LEASE_KEYS].to_vec()
                    } else {
                        keys
                    };
                    let _ = dp
                        .meta
                        .renew_upload_lease(&auth, lease_id, capped, UPLOAD_LEASE_TTL_SECS)
                        .await;
                }
            }
        }));
    }

    /// Feeds arbitrary incoming payload bytes into the 1 MiB chunker, automatically
    /// flushing packs directly to BOS whenever buffered chunks hit the threshold.
    pub async fn push(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let need = CHUNK - self.current_chunk.len();
            let take = need.min(data.len());
            if self.current_chunk.is_empty() && take == CHUNK {
                let chunk_bytes = Bytes::copy_from_slice(&data[..CHUNK]);
                self.push_completed_chunk(chunk_bytes).await?;
            } else {
                if self.current_chunk.is_empty() {
                    self.current_chunk.reserve(CHUNK.min(data.len().max(64 * 1024)));
                }
                self.current_chunk.extend_from_slice(&data[..take]);
                if self.current_chunk.len() == CHUNK {
                    let full = std::mem::take(&mut self.current_chunk);
                    self.push_completed_chunk(Bytes::from(full)).await?;
                }
            }
            self.total_size = self.total_size.saturating_add(take as u64);
            data = &data[take..];
        }
        Ok(())
    }

    async fn push_completed_chunk(&mut self, bytes: Bytes) -> Result<()> {
        let cidx = self.next_chunk_index;
        self.next_chunk_index = self.next_chunk_index.saturating_add(1);
        self.pending_bytes = self.pending_bytes.saturating_add(bytes.len());
        self.pending_chunks.push((cidx, bytes));
        if self.pending_bytes >= self.pack_flush_threshold {
            self.flush_pending().await?;
        }
        Ok(())
    }

    async fn flush_pending(&mut self) -> Result<()> {
        if self.pending_chunks.is_empty() {
            return Ok(());
        }
        let batch = std::mem::take(&mut self.pending_chunks);
        let batch_bytes = std::mem::replace(&mut self.pending_bytes, 0);

        // Compute SHA-256 per 1 MiB chunk off the async executor when batch is non-trivial.
        let hashed: Vec<(u64, Bytes, String)> = if batch_bytes >= 256 * 1024 {
            let permit = self
                .dp
                .blocking_sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| Error::new(libc::EIO, "blocking semaphore closed"))?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                batch
                    .into_iter()
                    .map(|(cidx, b)| {
                        let d = sha256_hex(&b);
                        (cidx, b, d)
                    })
                    .collect()
            })
            .await
            .map_err(|e| Error::new(libc::EIO, format!("chunk sha256 join: {e}")))?
        } else {
            batch
                .into_iter()
                .map(|(cidx, b)| {
                    let d = sha256_hex(&b);
                    (cidx, b, d)
                })
                .collect()
        };

        let mut unique_batch: BTreeMap<String, Bytes> = BTreeMap::new();
        for (cidx, bytes, digest) in hashed {
            self.chunks.push(DirectS3ChunkRef {
                chunk_index: cidx,
                chunk_len: bytes.len() as u32,
                digest: digest.clone(),
            });
            unique_batch.entry(digest).or_insert(bytes);
        }

        // Retain bounded raw chunks for immediate ESTALE recovery + warm local read cache.
        for (digest, bytes) in &unique_batch {
            if !self.retained_chunks.contains_key(digest)
                && self.retained_bytes.saturating_add(bytes.len()) <= self.retain_limit
            {
                self.retained_bytes = self.retained_bytes.saturating_add(bytes.len());
                self.retained_chunks.insert(digest.clone(), bytes.clone());
            }
            self.dp
                .cache_chunk(digest.clone(), Arc::new(bytes.to_vec()));
        }

        // Partition against (1) already uploaded in this stream, (2) 120s local known_durable,
        // and (3) server check_digests.
        let mut need_server_check: Vec<String> = Vec::new();
        let mut local_dedup_hits = 0u64;
        for digest in unique_batch.keys() {
            if self.uploaded_in_stream.contains(digest) {
                local_dedup_hits += 1;
            } else if self.dp.is_known_durable(digest) {
                local_dedup_hits += 1;
            } else {
                need_server_check.push(digest.clone());
            }
        }
        if local_dedup_hits > 0 {
            self.dp.metrics.inc_dedup_hits(local_dedup_hits);
        }

        let server_durable: HashSet<String> = if need_server_check.is_empty() {
            HashSet::new()
        } else {
            let durable = self
                .dp
                .meta
                .check_digests(&self.auth, need_server_check.clone())
                .await?;
            if !durable.is_empty() {
                self.dp.metrics.inc_dedup_hits(durable.len() as u64);
                self.dp.mark_known_durable(durable.iter().cloned());
            }
            durable.into_iter().collect()
        };

        let mut to_upload: Vec<(String, Bytes)> = Vec::new();
        for digest in need_server_check {
            if !server_durable.contains(&digest) {
                if let Some(bytes) = unique_batch.remove(&digest) {
                    to_upload.push((digest, bytes));
                }
            }
        }
        if to_upload.is_empty() {
            return Ok(());
        }

        let backend = self.dp.ensure_layout(Some(&self.auth)).await?;
        let max_pack = backend.max_pack_bytes();

        // Pack remaining unique chunks into <= max_pack immutable `group-packs/<sha256>` blobs
        // and compute 8–16 MiB pack SHA-256 off the Tokio worker threads.
        let built_packs =
            build_packs_off_thread(&self.dp.blocking_sem, to_upload, max_pack).await?;

        // Acquire / extend sharded UploadLease BEFORE putting packs to BOS (Hard GC Invariant).
        let new_keys: Vec<String> = built_packs
            .iter()
            .map(|(pid, _, _)| format!("group-packs/{pid}"))
            .collect();
        self.pin_lease_keys(&new_keys).await?;

        // Upload packs directly to BOS / local_backend.
        let mut set: JoinSet<Result<()>> = JoinSet::new();
        for (pack_id, blob, _) in &built_packs {
            let bk = Arc::clone(&backend);
            let metrics = Arc::clone(&self.dp.metrics);
            let key = format!("group-packs/{pack_id}");
            let sha = pack_id.clone();
            let data = blob.clone();
            let permit = self
                .dp
                .bos_sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| Error::new(libc::EIO, "BOS semaphore closed"))?;
            set.spawn(async move {
                let _permit = permit;
                bk.put_object(&key, &sha, data, &metrics).await
            });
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
                        first_err = Some(Error::new(libc::EIO, format!("BOS put join: {e}")));
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }

        let mut newly_durable = Vec::new();
        for (_, _, commit) in built_packs {
            for m in &commit.members {
                self.uploaded_in_stream.insert(m.id.clone());
                newly_durable.push((
                    m.id.clone(),
                    Some(DirectObjectLoc::Packed {
                        digest: m.id.clone(),
                        pack: commit.pack.clone(),
                        pack_offset: m.offset,
                        pack_len: m.len,
                    }),
                ));
            }
            self.packs.push(commit);
        }
        self.dp.mark_known_durable_with_locs(newly_durable);
        Ok(())
    }

    async fn pin_lease_keys(&mut self, new_keys: &[String]) -> Result<()> {
        if new_keys.is_empty() {
            return Ok(());
        }
        let renew_lock = Arc::clone(&self.lease_renew_lock);
        let _renew_guard = renew_lock.lock().await;
        let mut cursor = 0usize;
        while cursor < new_keys.len() {
            let room = DIRECT_MAX_LEASE_KEYS.saturating_sub(self.current_lease_keys.len());
            if room == 0 {
                self.current_lease_id = None;
                self.current_lease_keys.clear();
                continue;
            }
            let take = room.min(new_keys.len() - cursor);
            let mut candidate_keys = self.current_lease_keys.clone();
            for key in &new_keys[cursor..cursor + take] {
                candidate_keys.push(key.clone());
            }

            let reply = match self.current_lease_id.clone() {
                Some(existing_id) => {
                    self.dp
                        .meta
                        .renew_upload_lease(
                            &self.auth,
                            existing_id,
                            candidate_keys.clone(),
                            UPLOAD_LEASE_TTL_SECS,
                        )
                        .await?
                }
                None => {
                    let r = self
                        .dp
                        .meta
                        .acquire_upload_lease(
                            &self.auth,
                            candidate_keys.clone(),
                            UPLOAD_LEASE_TTL_SECS,
                        )
                        .await?;
                    self.current_lease_id = Some(r.lease_id.clone());
                    r
                }
            };
            for key in &new_keys[cursor..cursor + take] {
                self.pinned_keys.push(key.clone());
            }
            self.current_lease_keys = candidate_keys;
            cursor += take;

            {
                let mut shards = self
                    .lease_shards
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some((_, shard_keys)) = shards
                    .iter_mut()
                    .find(|(id, _)| id == &reply.lease_id)
                {
                    *shard_keys = self.current_lease_keys.clone();
                } else {
                    shards.push((reply.lease_id.clone(), self.current_lease_keys.clone()));
                }
            }
            if !self.lease_ids.contains(&reply.lease_id) {
                self.lease_ids.push(reply.lease_id);
            }
            self.ensure_renew_task();
        }
        Ok(())
    }

    /// Flushes any remaining tail chunk and returns the lightweight chunk/pack/lease descriptors.
    pub async fn finish(mut self) -> Result<UploadedObjectChunks> {
        if !self.current_chunk.is_empty() {
            let tail = std::mem::take(&mut self.current_chunk);
            if let Err(err) = self.push_completed_chunk(Bytes::from(tail)).await {
                self.abort().await;
                return Err(err);
            }
        }
        if let Err(err) = self.flush_pending().await {
            self.abort().await;
            return Err(err);
        }
        if let Some(handle) = self.renew_task.take() {
            handle.abort();
            let _ = handle.await;
        }
        self.disarmed = true;
        let lease_shards = std::mem::take(
            &mut *self
                .lease_shards
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        Ok(UploadedObjectChunks {
            total_size: self.total_size,
            chunks: std::mem::take(&mut self.chunks),
            packs: std::mem::take(&mut self.packs),
            standalone_digests: std::mem::take(&mut self.standalone_digests),
            lease_ids: std::mem::take(&mut self.lease_ids),
            pinned_keys: std::mem::take(&mut self.pinned_keys),
            lease_shards,
            retained_chunks: std::mem::take(&mut self.retained_chunks),
        })
    }

    /// Aborts an incomplete stream and immediately releases all pinned `UploadLease`s.
    pub async fn abort(mut self) {
        if let Some(handle) = self.renew_task.take() {
            handle.abort();
            let _ = handle.await;
        }
        let _guard = self.lease_renew_lock.lock().await;
        self.disarmed = true;
        let lease_ids = std::mem::take(&mut self.lease_ids);
        self.dp.release_leases(&self.auth, &lease_ids).await;
    }
}

impl Drop for DirectStreamUploader {
    fn drop(&mut self) {
        if let Some(handle) = self.renew_task.take() {
            handle.abort();
        }
        if !self.disarmed && !self.lease_ids.is_empty() {
            self.disarmed = true;
            let dp = Arc::clone(&self.dp);
            let auth = self.auth.clone();
            let lease_ids = std::mem::take(&mut self.lease_ids);
            let renew_lock = Arc::clone(&self.lease_renew_lock);
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _guard = renew_lock.lock().await;
                    dp.release_leases(&auth, &lease_ids).await;
                });
            }
        }
    }
}

// ============================================================================
// BOS S3 SigV4 & Local FileBackend I/O Helpers
// ============================================================================

async fn build_packs_off_thread(
    sem: &Arc<Semaphore>,
    to_upload: Vec<(String, Bytes)>,
    max_pack: usize,
) -> Result<Vec<(String, Bytes, DirectPackCommit)>> {
    let total_bytes: usize = to_upload.iter().map(|(_, b)| b.len()).sum();
    let build_fn = move || {
        let mut built_packs: Vec<(String, Bytes, DirectPackCommit)> = Vec::new();
        let mut cur_blob = Vec::new();
        let mut cur_members = Vec::new();

        for (digest, bytes) in to_upload {
            if !cur_blob.is_empty() && cur_blob.len() + bytes.len() > max_pack {
                let raw = std::mem::take(&mut cur_blob);
                let mems = std::mem::take(&mut cur_members);
                let pack_id = sha256_hex(&raw);
                built_packs.push((
                    pack_id.clone(),
                    Bytes::from(raw),
                    DirectPackCommit {
                        pack: pack_id,
                        members: mems,
                    },
                ));
            }
            let offset = cur_blob.len() as u32;
            let len = bytes.len() as u32;
            cur_blob.extend_from_slice(&bytes);
            cur_members.push(DirectPackMember {
                id: digest,
                offset,
                len,
            });
        }
        if !cur_members.is_empty() {
            let pack_id = sha256_hex(&cur_blob);
            built_packs.push((
                pack_id.clone(),
                Bytes::from(cur_blob),
                DirectPackCommit {
                    pack: pack_id,
                    members: cur_members,
                },
            ));
        }
        built_packs
    };

    if total_bytes < 256 * 1024 {
        Ok(build_fn())
    } else {
        let permit = sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::new(libc::EIO, "blocking semaphore closed"))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            build_fn()
        })
        .await
        .map_err(|e| Error::new(libc::EIO, format!("pack sha256 join: {e}")))
    }
}

async fn verify_digest_async(
    sem: &Arc<Semaphore>,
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
    let permit = sem
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| Error::new(libc::EIO, "blocking semaphore closed"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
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

#[allow(clippy::too_many_arguments)]
fn build_signed_bos_request(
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

    let mut req = http
        .request(method, parsed)
        .header("host", host)
        .header("x-amz-date", stamp)
        .header("x-amz-content-sha256", payload_sha256)
        .header("authorization", authorization)
        .body(body);
    if let Some((offset, len)) = range {
        let end_incl = offset + (len as u64) - 1;
        req = req.header("range", format!("bytes={offset}-{end_incl}"));
    }
    Ok(req)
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
    let req = build_signed_bos_request(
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
    let _ = resp.bytes().await;
    if (200..300).contains(&status) {
        Ok(())
    } else if status == 429 || status >= 500 {
        Err(Error::new(libc::EBUSY, format!("BOS PUT HTTP {status}")))
    } else if status == 403 {
        Err(Error::new(libc::EACCES, "BOS PUT 403 Forbidden"))
    } else {
        Err(Error::new(libc::EIO, format!("BOS PUT HTTP {status}")))
    }
}

#[allow(clippy::too_many_arguments)]
async fn s3_get_retry_target(
    http: &reqwest::Client,
    target: &DirectBucketTarget,
    access_key: &str,
    secret_key: &str,
    key: &str,
    range: Option<(u64, usize)>,
    max_bytes: usize,
    max_pack_bytes: usize,
    metrics: &S3Metrics,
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
            max_pack_bytes,
        )
        .await
        {
            Ok(bytes) => {
                metrics.add_bos_get_bytes(bytes.len() as u64);
                return Ok(bytes);
            }
            Err(e) if attempt < MAX_BOS_RETRIES && is_retryable_bos_err(&e) => {
                attempt += 1;
                let delay_ms = 50u64 * 3u64.pow((attempt - 1) as u32);
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn drain_small_error_body(resp: reqwest::Response) {
    // Drain small error bodies (<= 64 KiB) so reqwest keeps the HTTP/1.1 connection
    // reusable in the pool instead of closing and re-handshaking on 404/503/403.
    if resp.content_length().is_none_or(|cl| cl <= 64 * 1024) {
        let _ = resp.bytes().await;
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
    let req = build_signed_bos_request(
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
        drain_small_error_body(resp).await;
        return Err(Error::new(libc::ENOENT, "BOS object not found"));
    }
    if status == 429 || status >= 500 {
        drain_small_error_body(resp).await;
        return Err(Error::new(libc::EBUSY, format!("BOS GET HTTP {status}")));
    }
    if status == 403 {
        drain_small_error_body(resp).await;
        return Err(Error::new(libc::EACCES, "BOS GET 403 Forbidden"));
    }
    if let Some((offset, len)) = range {
        let end = offset + len as u64;
        if status != 206 {
            drain_small_error_body(resp).await;
            return Err(Error::new(
                libc::EIO,
                format!("BOS Range GET returned HTTP {status}"),
            ));
        }
        let bad_cr: Option<String> = resp
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok())
            .and_then(|cr| {
                let prefix = format!("bytes {offset}-{}/", end - 1);
                let total = cr.strip_prefix(&prefix).and_then(|s| s.parse::<u64>().ok());
                if total.is_none_or(|t| t < end || t > max_pack_bytes as u64) {
                    Some(cr.to_owned())
                } else {
                    None
                }
            });
        if let Some(cr_owned) = bad_cr {
            drain_small_error_body(resp).await;
            return Err(Error::new(
                libc::EIO,
                format!("BOS invalid Content-Range: {cr_owned}"),
            ));
        }
    } else if !resp.status().is_success() {
        drain_small_error_body(resp).await;
        return Err(Error::new(libc::EIO, format!("BOS GET HTTP {status}")));
    }
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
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

/// Atomic file write matching `dtfs_core::storage::FileBackend::put` on-disk layout.
fn local_atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::new(libc::EINVAL, "no parent dir"))?;
    if !parent.is_dir() {
        fs::create_dir_all(parent)?;
    }
    let tmp = parent.join(format!(
        ".dtfs-s3-{}-{}",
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
        return Err(Error::new(libc::EFBIG, "local object exceeds bound"));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Collects unique pack/chunk digests already declared inside `packs` + `standalone_digests`.
#[allow(dead_code)]
pub fn collect_declared_digests(
    packs: &[DirectPackCommit],
    standalone_digests: &[String],
) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for p in packs {
        for m in &p.members {
            set.insert(m.id.clone());
        }
    }
    for d in standalone_digests {
        set.insert(d.clone());
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::S3GatewayConfig;
    use dtfs_core::bos::route::fnv1a32;
    use dtfs_core::direct::DirectPageOverlay;

    fn make_test_data_plane() -> DataPlane {
        let mut cfg = S3GatewayConfig::default();
        cfg.admin_bearer_token = Some("test-token".into());
        let resolved = Arc::new(cfg.resolve_credentials().unwrap());
        let meta = Arc::new(MetaClient::from_resolved(&resolved).unwrap());
        let metrics = Arc::new(S3Metrics::new());
        DataPlane::new(resolved, meta, metrics)
    }

    #[test]
    fn bos_sharding_matches_fnv1a32_and_route_key() {
        // 5-shard layout: bucket 0 = metadata-data, buckets 1..4 = data (all 5 are data shards).
        let data_indices = vec![0usize, 1, 2, 3, 4];
        let digest = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let chunk_key = format!("chunks/{digest}");
        let pack_key = format!("group-packs/{digest}");
        let expected_shard = (fnv1a32(digest.as_bytes()) as usize) % data_indices.len();

        let idx_chunk = route_target_index_from_roles(&chunk_key, &data_indices, 0).unwrap();
        let idx_pack = route_target_index_from_roles(&pack_key, &data_indices, 0).unwrap();
        assert_eq!(idx_chunk, data_indices[expected_shard]);
        assert_eq!(idx_pack, idx_chunk);

        // Metadata-only bucket 0 + 4 separate data buckets (indices 1..=4).
        let split_data_indices = vec![1usize, 2, 3, 4];
        let expected_split = (fnv1a32(digest.as_bytes()) as usize) % 4;
        assert_eq!(
            route_target_index_from_roles(&chunk_key, &split_data_indices, 0).unwrap(),
            split_data_indices[expected_split]
        );
        assert_eq!(
            route_target_index_from_roles("metadata/current", &split_data_indices, 0).unwrap(),
            0
        );
    }

    #[test]
    fn render_extent_merges_base_overlay_and_4kib_pages() {
        let base_data = vec![b'A'; 16384];
        let base_digest = sha256_hex(&base_data);

        let ov_data = vec![b'B'; 8192];
        let ov_digest = sha256_hex(&ov_data);

        let mut page1 = vec![b'P'; 4096];
        page1[0] = b'X';
        page1[4095] = b'Y';
        let page1_digest = sha256_hex(&page1);

        let page3 = vec![b'Z'; 4096];
        let page3_digest = sha256_hex(&page3);

        let mut chunks = HashMap::new();
        chunks.insert(base_digest.clone(), Arc::new(base_data));
        chunks.insert(ov_digest.clone(), Arc::new(ov_data));
        chunks.insert(page1_digest.clone(), Arc::new(page1));
        chunks.insert(page3_digest.clone(), Arc::new(page3));

        // Merge order: base (16K 'A') -> overlay (first 8K 'B') -> page 1 (4K..8K 'X'..'Y') -> page 3 (12K..16K 'Z')
        let extent = DirectReadExtent {
            chunk_index: 0,
            inside_offset: 4090,
            len: 8210, // covers [4090..12300): 6 bytes 'B', 4096 bytes page1, 4096 bytes 'A', 12 bytes 'Z'
            extent_size: 16384,
            base: Some(DirectObjectLoc::Chunk {
                digest: base_digest,
            }),
            overlay: Some(DirectObjectLoc::Chunk { digest: ov_digest }),
            overlay_pages: vec![
                DirectPageOverlay {
                    page_in_chunk: 1,
                    loc: DirectObjectLoc::Chunk {
                        digest: page1_digest,
                    },
                },
                DirectPageOverlay {
                    page_in_chunk: 3,
                    loc: DirectObjectLoc::Chunk {
                        digest: page3_digest,
                    },
                },
            ],
        };

        let out = render_extent(&extent, &chunks).unwrap();
        assert_eq!(out.len(), 8210);
        assert_eq!(&out[0..6], &[b'B'; 6]);
        assert_eq!(out[6], b'X');
        assert_eq!(&out[7..6 + 4095], &[b'P'; 4094]);
        assert_eq!(out[6 + 4095], b'Y');
        assert_eq!(&out[6 + 4096..6 + 4096 + 4096], &[b'A'; 4096]);
        assert_eq!(&out[6 + 4096 + 4096..], &[b'Z'; 12]);

        // Sparse hole extent (base=None, no overlays) yields all zeroes.
        let hole = DirectReadExtent {
            chunk_index: 1,
            inside_offset: 100,
            len: 256,
            extent_size: 1024,
            base: None,
            overlay: None,
            overlay_pages: Vec::new(),
        };
        assert_eq!(render_extent(&hole, &chunks).unwrap().as_ref(), &[0u8; 256]);
    }

    #[test]
    fn read_plan_cache_double_defense_inval_epoch_and_min_generation() {
        let dp = make_test_data_plane();
        let ino = 42u64;
        let req = DirectReadPlanItem {
            ino,
            offset: 0,
            size: 4096,
        };
        let plan_gen5 = DirectReadPlan {
            ino,
            errno: 0,
            file_size: 4096,
            generation: 5,
            read_size: 4096,
            extents: vec![DirectReadExtent {
                chunk_index: 0,
                inside_offset: 0,
                len: 4096,
                extent_size: 4096,
                base: None,
                overlay: None,
                overlay_pages: Vec::new(),
            }],
        };

        // 1. In-flight invalidation race (Bug #6): snapshot epoch, invalidate while RPC in flight,
        //    then attempt to insert stale reply -> MUST be rejected!
        let epoch_before = dp.epoch_bucket(ino).load(Ordering::Acquire);
        dp.invalidate_inode(ino);
        assert!(
            !dp.try_insert_read_plan_guarded(&req, &plan_gen5, 5, epoch_before, Instant::now())
        );
        {
            let mut cache = dp.read_plan_cache.lock().unwrap();
            assert!(cache.lookup(ino, 0, 4096, 5, Instant::now()).is_none());
        }

        // 2. Clean insertion when epoch unchanged succeeds.
        let epoch_clean = dp.epoch_bucket(ino).load(Ordering::Acquire);
        assert!(dp.try_insert_read_plan_guarded(&req, &plan_gen5, 5, epoch_clean, Instant::now()));

        // 3. Lookup with min_generation <= 5 hits; min_generation == 6 MUST bypass & evict!
        {
            let mut cache = dp.read_plan_cache.lock().unwrap();
            let hit = cache.lookup(ino, 0, 4096, 5, Instant::now());
            assert_eq!(hit.unwrap().generation, 5);
            let miss = cache.lookup(ino, 0, 4096, 6, Instant::now());
            assert!(miss.is_none());
        }

        // 4. `invalidate_all()` bumps all epochs so in-flight RPCs cannot re-insert.
        let epoch_all = dp.epoch_bucket(ino).load(Ordering::Acquire);
        dp.invalidate_all();
        assert!(!dp.try_insert_read_plan_guarded(&req, &plan_gen5, 5, epoch_all, Instant::now()));
    }

    #[test]
    fn known_durable_cache_enforces_120s_ttl_and_eviction() {
        // Requesting 999s is strictly clamped to 120s.
        let mut kd = KnownDurableCache::new(Duration::from_secs(999), 1024);
        assert_eq!(kd.ttl, Duration::from_secs(120));

        let t0 = Instant::now();
        let d1 = "a".repeat(64);
        let d2 = "b".repeat(64);
        kd.insert_at(d1.clone(), t0);
        kd.insert_at(d2.clone(), t0);

        assert!(kd.contains_at(&d1, t0 + Duration::from_secs(119)));
        assert!(kd.contains_at(&d1, t0 + Duration::from_secs(120)));
        assert!(!kd.contains_at(&d1, t0 + Duration::from_secs(121)));

        // Explicit ESTALE eviction immediately removes digest even before TTL.
        kd.evict(std::slice::from_ref(&d2));
        assert!(!kd.contains_at(&d2, t0 + Duration::from_secs(1)));
    }

    #[test]
    fn known_durable_cache_records_locations_and_expires_after_ttl() {
        let mut kd = KnownDurableCache::new(Duration::from_secs(120), 1024);
        let t0 = Instant::now();
        let d1 = "1".repeat(64);
        let pack_id = "f".repeat(64);
        let packed_loc = DirectObjectLoc::Packed {
            digest: d1.clone(),
            pack: pack_id.clone(),
            pack_offset: 1024,
            pack_len: 4096,
        };

        // Record location via public API & via timestamped API.
        kd.insert_at_with_loc(d1.clone(), Some(packed_loc.clone()), t0);
        assert_eq!(kd.get_loc_at(&d1, t0 + Duration::from_secs(60)), Some(packed_loc.clone()));

        // A location-less refresh (e.g. from `check_digests`) MUST preserve existing Packed loc!
        kd.insert_at(d1.clone(), t0 + Duration::from_secs(60));
        assert_eq!(
            kd.get_loc_at(&d1, t0 + Duration::from_secs(120)),
            Some(packed_loc.clone())
        );

        // Past TTL relative to refreshed timestamp -> returns None.
        assert_eq!(kd.get_loc_at(&d1, t0 + Duration::from_secs(181)), None);

        // Public `record_with_loc` / `get_loc` round-trip.
        let d2 = "2".repeat(64);
        let loc2 = DirectObjectLoc::Packed {
            digest: d2.clone(),
            pack: pack_id,
            pack_offset: 0,
            pack_len: 1024,
        };
        kd.record_with_loc(d2.clone(), Some(loc2.clone()));
        assert_eq!(kd.get_loc(&d2), Some(loc2));

        // Explicit eviction clears location too.
        kd.evict(std::slice::from_ref(&d2));
        assert_eq!(kd.get_loc(&d2), None);
    }

    #[test]
    fn nvme_cas_startup_scan_and_lru_eviction_enforces_cap() {
        let uniq = format!(
            "dtfs-s3-nvme-cas-lru-{}-{}",
            std::process::id(),
            LOCAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(uniq);
        fs::create_dir_all(&dir).unwrap();

        let b1 = vec![b'1'; 1000];
        let d1 = sha256_hex(&b1);
        let b2 = vec![b'2'; 1000];
        let d2 = sha256_hex(&b2);
        let b3 = vec![b'3'; 1000];
        let d3 = sha256_hex(&b3);

        // Cap at 2500 bytes: fits at most 2 chunks (2000 bytes).
        {
            let cas = NvmeCas::open(&dir, 2500).expect("open NvmeCas");
            cas.put(&d1, &b1);
            cas.put(&d2, &b2);
            assert_eq!(cas.approx_bytes(), 2000);
            assert_eq!(cas.len(), 2);

            // Touch d1 via `get` so d2 becomes the oldest (LRU victim).
            assert_eq!(cas.get(&d1).unwrap().as_slice(), b1.as_slice());

            // Inserting d3 (1000 bytes) must evict d2 (NOT d1) and keep approx_bytes <= 2500!
            cas.put(&d3, &b3);
            assert!(cas.approx_bytes() <= 2500);
            assert_eq!(cas.approx_bytes(), 2000);
            assert_eq!(cas.len(), 2);
            assert!(cas.get(&d2).is_none());
            assert!(!cas.path_for(&d2).unwrap().exists());
            assert_eq!(cas.get(&d1).unwrap().as_slice(), b1.as_slice());
            assert_eq!(cas.get(&d3).unwrap().as_slice(), b3.as_slice());
        }

        // Re-open with the same dir: startup scan must initialize `approx_bytes` = 2000 & len = 2.
        {
            let cas_reopened = NvmeCas::open(&dir, 2500).expect("reopen NvmeCas");
            assert_eq!(cas_reopened.approx_bytes(), 2000);
            assert_eq!(cas_reopened.len(), 2);
            assert!(cas_reopened.get(&d1).is_some());
            assert!(cas_reopened.get(&d3).is_some());
        }

        // Re-open with a smaller cap (1500 bytes): startup scan must immediately evict down to <= 1500.
        {
            let cas_shrunk = NvmeCas::open(&dir, 1500).expect("reopen shrunk NvmeCas");
            assert!(cas_shrunk.approx_bytes() <= 1500);
            assert_eq!(cas_shrunk.approx_bytes(), 1000);
            assert_eq!(cas_shrunk.len(), 1);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn local_backend_matches_file_backend_layout_byte_for_byte() {
        use dtfs_core::storage::{Backend as _, FileBackend};

        let uniq = format!(
            "dtfs-s3-local-interop-{}-{}",
            std::process::id(),
            LOCAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(uniq);
        fs::create_dir_all(&dir).unwrap();

        let file_backend = FileBackend::new(dir.clone()).unwrap();
        let metrics = S3Metrics::new();

        let mut cfg = S3GatewayConfig::default();
        cfg.admin_bearer_token = Some("tok".into());
        let resolved = cfg.resolve_credentials().unwrap();
        let layout = DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(dir.to_string_lossy().into_owned()),
        };
        let storage = StorageBackend::from_layout(&resolved, &layout).unwrap();

        // 1. Write via dtfs-s3 StorageBackend::Local -> read via dtfs_core::storage::FileBackend.
        let pack_bytes = b"hello packed blob from dtfs-s3!".to_vec();
        let pack_sha = sha256_hex(&pack_bytes);
        let pack_key = format!("group-packs/{pack_sha}");
        storage
            .put_object(&pack_key, &pack_sha, Bytes::from(pack_bytes.clone()), &metrics)
            .await
            .unwrap();
        assert_eq!(file_backend.get(&pack_key, DIRECT_MAX_PACK_BYTES).unwrap(), pack_bytes);

        // 2. Write via dtfs_core::storage::FileBackend -> read via dtfs-s3 StorageBackend::Local.
        let chunk_bytes = b"chunk written by dtfs-server FileBackend".to_vec();
        let chunk_sha = sha256_hex(&chunk_bytes);
        let chunk_key = format!("chunks/{chunk_sha}");
        file_backend.put(&chunk_key, &chunk_bytes).unwrap();
        let read_back = storage
            .get_full_object(&chunk_key, CHUNK, &metrics)
            .await
            .unwrap();
        assert_eq!(read_back, chunk_bytes);

        let _ = fs::remove_dir_all(&dir);
    }
}
