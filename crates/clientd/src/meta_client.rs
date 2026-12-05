//! Pooled HTTP keep-alive client for `dtfs-server` `/api/v1/direct/*` metadata endpoints
//! plus short-lived TTL read-plan cache invalidated immediately on write/truncate/discard/barrier.

use crate::metrics::Metrics;
use dtfs_core::{
    direct::{
        DirectCheckDigestsReply, DirectCheckDigestsRequest, DirectCommitBatchReply,
        DirectCommitBatchRequest, DirectObjectLoc, DirectPageOverlay, DirectReadExtent,
        DirectReadPlan, DirectReadPlanBatchReply, DirectReadPlanBatchRequest, DirectReadPlanItem,
        DirectStorageLayout, DirectUploadLeaseReply, DirectUploadLeaseRequest,
        DIRECT_CHECK_DIGESTS_PATH, DIRECT_COMMIT_BATCH_PATH, DIRECT_LAYOUT_PATH,
        DIRECT_MAX_CHECK_DIGESTS, DIRECT_MAX_READ_PLAN_ITEMS, DIRECT_READ_PLAN_BATCH_PATH,
        DIRECT_UPLOAD_LEASE_PATH,
    },
    model::CHUNK,
    Error, Result,
};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

const MAX_CACHED_INODE_PLANS: usize = 65_536;
const INO_EPOCH_SLOTS: usize = 4096;
const META_TRANSPORT_RETRIES: usize = 2;
/// Strictly below `dtfs-server`'s 15s HTTP/1.1 idle-connection close so `reqwest`
/// retires idle sockets proactively before the peer sends FIN/RST.
pub(crate) const META_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone)]
struct CachedChunkPlan {
    extent_size: usize,
    base: Option<DirectObjectLoc>,
    overlay: Option<DirectObjectLoc>,
    overlay_pages: Vec<DirectPageOverlay>,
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
    clear_epoch: u64,
    ino_epochs: [u64; INO_EPOCH_SLOTS],
}

impl ReadPlanCache {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: HashMap::new(),
            order: BTreeMap::new(),
            next_seq: 1,
            clear_epoch: 0,
            ino_epochs: [0; INO_EPOCH_SLOTS],
        }
    }

    #[inline]
    fn epoch_slot(ino: u64) -> usize {
        (ino as usize) & (INO_EPOCH_SLOTS - 1)
    }

    fn remove_entry(&mut self, ino: u64) {
        if let Some(old) = self.entries.remove(&ino) {
            self.order.remove(&old.seq);
        }
    }

    fn invalidate(&mut self, ino: u64) -> usize {
        if ino == 0 {
            self.clear_epoch = self.clear_epoch.wrapping_add(1);
            self.entries.clear();
            self.order.clear();
            return 0;
        }
        let slot = Self::epoch_slot(ino);
        self.ino_epochs[slot] = self.ino_epochs[slot].wrapping_add(1);
        self.remove_entry(ino);
        self.entries.len()
    }

    fn lookup(
        &mut self,
        item: &DirectReadPlanItem,
        now: Instant,
        min_generation: Option<u64>,
    ) -> Option<DirectReadPlan> {
        if self.ttl.is_zero() {
            return None;
        }
        let (expired, stale_gen) = self.entries.get(&item.ino).map(|e| {
            let exp = now.duration_since(e.fetched_at) > self.ttl;
            let stale = min_generation
                .is_some_and(|min_gen| min_gen == u64::MAX || e.generation < min_gen);
            (exp, stale)
        })?;
        if expired || stale_gen {
            self.invalidate(item.ino);
            return None;
        }
        let entry = self.entries.get_mut(&item.ino)?;
        if item.size == 0 || item.offset >= entry.file_size {
            let plan = DirectReadPlan {
                ino: item.ino,
                errno: 0,
                file_size: entry.file_size,
                generation: entry.generation,
                read_size: 0,
                extents: Vec::new(),
            };
            self.touch(item.ino);
            return Some(plan);
        }
        let end = item
            .offset
            .saturating_add(item.size as u64)
            .min(entry.file_size);
        let read_size = (end - item.offset) as usize;
        let start_chunk = item.offset / (CHUNK as u64);
        let end_chunk = (end - 1) / (CHUNK as u64);
        for c in start_chunk..=end_chunk {
            if !entry.chunks.contains_key(&c) {
                return None;
            }
        }
        let mut extents = Vec::with_capacity((end_chunk - start_chunk + 1) as usize);
        let mut cursor = item.offset;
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
            ino: item.ino,
            errno: 0,
            file_size: entry.file_size,
            generation: entry.generation,
            read_size,
            extents,
        };
        self.touch(item.ino);
        Some(plan)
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
        if entry.generation != plan.generation || entry.file_size != plan.file_size {
            entry.chunks.clear();
            entry.generation = plan.generation;
            entry.file_size = plan.file_size;
        }
        entry.fetched_at = now;
        // Record every returned extent.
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
        // Any chunk inside the queried range within `file_size` that had no extent is an explicit hole.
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

    fn record_committed(
        &mut self,
        ino: u64,
        file_size: u64,
        final_generation: u64,
        batch_gen_delta: u64,
        chunks: Vec<(u64, usize, DirectObjectLoc)>,
        now: Instant,
    ) {
        let slot = Self::epoch_slot(ino);
        self.ino_epochs[slot] = self.ino_epochs[slot].wrapping_add(1);
        if self.ttl.is_zero() || chunks.is_empty() {
            return;
        }
        self.ensure_capacity(ino);
        let entry = self.entries.entry(ino).or_insert_with(|| {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            self.order.insert(seq, ino);
            CachedInodePlan {
                fetched_at: now,
                seq,
                file_size,
                generation: final_generation,
                chunks: HashMap::new(),
            }
        });
        let contiguous_gen =
            entry.generation.saturating_add(batch_gen_delta) == final_generation
                || entry.generation == final_generation;
        if !contiguous_gen {
            entry.chunks.clear();
        }
        entry.fetched_at = now;
        entry.file_size = file_size;
        entry.generation = final_generation;
        for (cidx, extent_size, loc) in chunks {
            entry.chunks.insert(
                cidx,
                CachedChunkPlan {
                    extent_size,
                    base: Some(loc),
                    overlay: None,
                    overlay_pages: Vec::new(),
                },
            );
        }
        self.touch(ino);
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

pub struct MetaClient {
    http: reqwest::Client,
    base_url: String,
    auth_header: String,
    mount_id: AtomicU64,
    coherence_epoch: AtomicU64,
    read_plan_cache: Mutex<ReadPlanCache>,
    cached_inodes_count: AtomicUsize,
    metrics: Arc<Metrics>,
}

impl MetaClient {
    pub fn new(
        server_http: String,
        token: String,
        read_plan_ttl_ms: u64,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        let http = reqwest::Client::builder()
            .tcp_nodelay(true)
            .pool_max_idle_per_host(32)
            .pool_idle_timeout(META_POOL_IDLE_TIMEOUT)
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::new(libc::EIO, format!("meta reqwest client init: {e}")))?;

        Ok(Self {
            http,
            base_url: server_http.trim_end_matches('/').to_owned(),
            auth_header: format!("Bearer {token}"),
            mount_id: AtomicU64::new(0),
            coherence_epoch: AtomicU64::new(0),
            read_plan_cache: Mutex::new(ReadPlanCache::new(Duration::from_millis(
                read_plan_ttl_ms,
            ))),
            cached_inodes_count: AtomicUsize::new(0),
            metrics,
        })
    }

    /// Attach `X-DTFS-Mount: <mount_id>` to direct HTTP requests (`read-plan-batch`,
    /// `commit-batch`, etc.) so `dtfs-server`'s `CoherenceHub` skips self-recall
    /// and self-origin event echoes.
    pub fn set_mount_id(&self, mount_id: u64) {
        self.mount_id.store(mount_id, Ordering::Release);
    }

    pub fn mount_id(&self) -> u64 {
        self.mount_id.load(Ordering::Acquire)
    }

    /// Attach `X-DTFS-Coherence-Epoch: <epoch>` to `commit-batch` requests so
    /// non-exclusive mounts still get recall-timeout split-brain fencing without
    /// colliding with exclusive `claims.active_epoch`.
    pub fn set_coherence_epoch(&self, epoch: u64) {
        self.coherence_epoch.store(epoch, Ordering::Release);
    }

    pub fn coherence_epoch(&self) -> u64 {
        self.coherence_epoch.load(Ordering::Acquire)
    }

    pub async fn get_layout(&self) -> Result<DirectStorageLayout> {
        let url = format!("{}{}", self.base_url, DIRECT_LAYOUT_PATH);
        let max_attempts = META_TRANSPORT_RETRIES + 1;
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            let res = self
                .http
                .get(&url)
                .header("authorization", &self.auth_header)
                .send()
                .await;
            match res {
                Ok(resp) => {
                    let status = resp.status();
                    if is_retryable_http_status(status.as_u16()) && attempt < max_attempts {
                        drain_small_meta_body(resp).await;
                        tokio::time::sleep(meta_retry_delay(attempt)).await;
                        continue;
                    }
                    match resp.bytes().await {
                        Ok(bytes) => return decode_json_response(status, &bytes),
                        Err(e) if attempt < max_attempts => {
                            let _ = e;
                            tokio::time::sleep(meta_retry_delay(attempt)).await;
                        }
                        Err(e) => {
                            return Err(Error::new(
                                libc::EHOSTUNREACH,
                                format!("direct layout body read: {e}"),
                            ))
                        }
                    }
                }
                Err(e) if attempt < max_attempts => {
                    tokio::time::sleep(meta_retry_delay(attempt)).await;
                    let _ = e;
                }
                Err(e) => {
                    return Err(Error::new(
                        libc::EHOSTUNREACH,
                        format!("direct layout request failed: {e}"),
                    ))
                }
            }
        }
    }

    pub async fn check_digests(&self, digests: Vec<String>) -> Result<Vec<String>> {
        if digests.is_empty() {
            return Ok(Vec::new());
        }
        let mut durable = Vec::new();
        for chunk in digests.chunks(DIRECT_MAX_CHECK_DIGESTS) {
            let req = DirectCheckDigestsRequest {
                digests: chunk.to_vec(),
            };
            let reply: DirectCheckDigestsReply = self
                .post_json_retryable(DIRECT_CHECK_DIGESTS_PATH, &req, true)
                .await?;
            durable.extend(reply.durable);
        }
        Ok(durable)
    }

    pub async fn acquire_upload_lease(
        &self,
        mount_id: u64,
        keys: Vec<String>,
        ttl_secs: u64,
    ) -> Result<DirectUploadLeaseReply> {
        let req = DirectUploadLeaseRequest {
            lease_id: None,
            mount_id,
            keys,
            ttl_secs,
            release: false,
        };
        self.post_json_retryable(DIRECT_UPLOAD_LEASE_PATH, &req, true)
            .await
    }

    pub async fn release_upload_lease(&self, mount_id: u64, lease_id: String) -> Result<()> {
        let req = DirectUploadLeaseRequest {
            lease_id: Some(lease_id),
            mount_id,
            keys: Vec::new(),
            ttl_secs: 30,
            release: true,
        };
        let _: DirectUploadLeaseReply = self
            .post_json_retryable(DIRECT_UPLOAD_LEASE_PATH, &req, true)
            .await?;
        Ok(())
    }

    pub async fn commit_batch(
        &self,
        req: &DirectCommitBatchRequest,
    ) -> Result<DirectCommitBatchReply> {
        let reply: DirectCommitBatchReply = self
            .post_json_retryable(DIRECT_COMMIT_BATCH_PATH, req, false)
            .await?;
        self.metrics
            .commit_batches_total
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .commit_writes_total
            .fetch_add(reply.committed as u64, Ordering::Relaxed);
        Ok(reply)
    }

    /// Resolve a batch of read plans, using the TTL read-plan cache unless `bypass_cache` is true.
    pub async fn get_read_plan_batch(
        &self,
        items: Vec<DirectReadPlanItem>,
        bypass_cache: bool,
    ) -> Result<Vec<DirectReadPlan>> {
        self.get_read_plan_batch_min_gen(items, bypass_cache, None)
            .await
    }

    /// Resolve a batch of read plans with optional per-inode minimum generation verification.
    ///
    /// When `min_generation == Some(min_gen)` and `bypass_cache == false`, any cached inode
    /// entry with `entry.generation < min_gen` (or unconditionally when `min_gen == u64::MAX`)
    /// is treated as a `ReadPlanCache` miss and refreshed from `dtfs-server`, while preserving
    /// all content-addressed Tier-1 RAM and Tier-3 NVMe CAS chunk hits.
    pub async fn get_read_plan_batch_min_gen(
        &self,
        items: Vec<DirectReadPlanItem>,
        bypass_cache: bool,
        min_generation: Option<u64>,
    ) -> Result<Vec<DirectReadPlan>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let now = Instant::now();
        let mut results: Vec<Option<DirectReadPlan>> = vec![None; items.len()];
        let mut misses: Vec<(usize, DirectReadPlanItem, u64, u64)> = Vec::new();

        if !bypass_cache {
            let mut cache = self
                .read_plan_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut raw_misses: Vec<(usize, DirectReadPlanItem)> = Vec::new();
            for (idx, item) in items.iter().enumerate() {
                if let Some(plan) = cache.lookup(item, now, min_generation) {
                    self.metrics
                        .read_plan_cache_hits_total
                        .fetch_add(1, Ordering::Relaxed);
                    results[idx] = Some(plan);
                } else {
                    raw_misses.push((idx, item.clone()));
                }
            }
            // Snapshot `(clear_epoch, ino_epochs[ino & 4095])` under the lock AFTER lookups
            // complete so any concurrent `invalidate` or `record_committed` during the RPC
            // prevents stale pre-commit plans from poisoning `ReadPlanCache`.
            let snap_clear = cache.clear_epoch;
            for (idx, item) in raw_misses {
                let snap_ino = cache.ino_epochs[ReadPlanCache::epoch_slot(item.ino)];
                misses.push((idx, item, snap_clear, snap_ino));
            }
            self.cached_inodes_count
                .store(cache.entries.len(), Ordering::Release);
        } else {
            for (idx, item) in items.iter().enumerate() {
                misses.push((idx, item.clone(), 0, 0));
            }
        }

        if !misses.is_empty() {
            let chunk_ranges: Vec<(usize, usize)> = (0..misses.len())
                .step_by(DIRECT_MAX_READ_PLAN_ITEMS)
                .map(|start| (start, (start + DIRECT_MAX_READ_PLAN_ITEMS).min(misses.len())))
                .collect();

            let chunk_replies: Vec<(usize, usize, DirectReadPlanBatchReply)> =
                if chunk_ranges.len() == 1 {
                    let (start, end) = chunk_ranges[0];
                    let req = DirectReadPlanBatchRequest {
                        reads: misses[start..end]
                            .iter()
                            .map(|(_, it, _, _)| it.clone())
                            .collect(),
                    };
                    self.metrics
                        .read_plan_rpc_total
                        .fetch_add(1, Ordering::Relaxed);
                    let reply: DirectReadPlanBatchReply = self
                        .post_json_retryable(DIRECT_READ_PLAN_BATCH_PATH, &req, true)
                        .await?;
                    vec![(start, end, reply)]
                } else {
                    const MAX_CONCURRENT_PLAN_RPCS: usize = 4;
                    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PLAN_RPCS));
                    let mut set = tokio::task::JoinSet::new();
                    let url = format!("{}{}", self.base_url, DIRECT_READ_PLAN_BATCH_PATH);
                    let mid = self.mount_id.load(Ordering::Acquire);
                    for (start, end) in chunk_ranges {
                        let req = DirectReadPlanBatchRequest {
                            reads: misses[start..end]
                                .iter()
                                .map(|(_, it, _, _)| it.clone())
                                .collect(),
                        };
                        self.metrics
                            .read_plan_rpc_total
                            .fetch_add(1, Ordering::Relaxed);
                        let permit = sem
                            .clone()
                            .acquire_owned()
                            .await
                            .map_err(|_| Error::new(libc::EIO, "read-plan semaphore closed"))?;
                        let http = self.http.clone();
                        let url_c = url.clone();
                        let auth_c = self.auth_header.clone();
                        set.spawn(async move {
                            let _permit = permit;
                            let reply: DirectReadPlanBatchReply = post_json_http(
                                &http,
                                &url_c,
                                &auth_c,
                                mid,
                                0,
                                DIRECT_READ_PLAN_BATCH_PATH,
                                &req,
                                true,
                            )
                            .await?;
                            Ok::<(usize, usize, DirectReadPlanBatchReply), Error>((
                                start, end, reply,
                            ))
                        });
                    }
                    let mut collected = Vec::new();
                    while let Some(joined) = set.join_next().await {
                        let item = joined
                            .map_err(|e| Error::new(libc::EIO, format!("read-plan join: {e}")))??;
                        collected.push(item);
                    }
                    collected.sort_by_key(|(start, _, _)| *start);
                    collected
                };

            for (start, end, reply) in chunk_replies {
                let batch = &misses[start..end];
                if reply.plans.len() != batch.len() {
                    return Err(Error::new(
                        libc::EIO,
                        "read-plan-batch reply count mismatch",
                    ));
                }
                if !bypass_cache {
                    let fetched_at = Instant::now();
                    let mut cache = self
                        .read_plan_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    for ((orig_idx, req_item, snap_clear, snap_ino), plan) in
                        batch.iter().zip(reply.plans.into_iter())
                    {
                        let slot = ReadPlanCache::epoch_slot(req_item.ino);
                        let epochs_unchanged = cache.clear_epoch == *snap_clear
                            && cache.ino_epochs[slot] == *snap_ino;
                        if epochs_unchanged {
                            if plan.errno == 0 {
                                cache.merge_plan(req_item, &plan, fetched_at);
                            } else if plan.errno == libc::ENOENT {
                                cache.remove_entry(req_item.ino);
                            }
                        }
                        results[*orig_idx] = Some(plan);
                    }
                    self.cached_inodes_count
                        .store(cache.entries.len(), Ordering::Release);
                } else {
                    for ((orig_idx, _, _, _), plan) in batch.iter().zip(reply.plans.into_iter()) {
                        results[*orig_idx] = Some(plan);
                    }
                }
            }
        }

        Ok(results
            .into_iter()
            .map(|p| p.expect("all read plan slots populated"))
            .collect())
    }

    pub fn invalidate_read_plan(&self, ino: u64) {
        let remaining = self
            .read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate(ino);
        self.cached_inodes_count.store(remaining, Ordering::Release);
    }

    /// Batch-invalidate cached read plans under a single mutex acquisition.
    pub fn invalidate_read_plan_batch(&self, inos: impl IntoIterator<Item = u64>) {
        let mut iter = inos.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        let mut cache = self
            .read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut remaining = cache.entries.len();
        for ino in iter {
            remaining = cache.invalidate(ino);
        }
        drop(cache);
        self.cached_inodes_count.store(remaining, Ordering::Release);
    }

    pub fn is_read_plan_cached(&self, ino: u64) -> bool {
        if self.cached_inodes_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .contains_key(&ino)
    }

    /// Synchronous read-plan cache lookup without issuing any RPC.
    ///
    /// Returns `Some(plan)` if a non-expired cached entry for `ino` covers `[offset, offset+size)`
    /// (or reaches EOF) and satisfies `min_generation` (when `Some`), and `None` on any miss,
    /// expiration, gap, or stale generation.
    pub fn lookup_read_plan_cached_sync(
        &self,
        ino: u64,
        offset: u64,
        size: usize,
        min_generation: Option<u64>,
    ) -> Option<DirectReadPlan> {
        if ino == 0 || self.cached_inodes_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let item = DirectReadPlanItem { ino, offset, size };
        let mut cache = self
            .read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let plan = cache.lookup(&item, Instant::now(), min_generation);
        let remaining = cache.entries.len();
        drop(cache);
        self.cached_inodes_count.store(remaining, Ordering::Release);
        if plan.is_some() {
            self.metrics
                .read_plan_cache_hits_total
                .fetch_add(1, Ordering::Relaxed);
        }
        plan
    }

    pub fn record_committed_chunks(
        &self,
        ino: u64,
        file_size: u64,
        final_generation: u64,
        batch_gen_delta: u64,
        chunks: Vec<(u64, usize, DirectObjectLoc)>,
    ) {
        let mut cache = self
            .read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.record_committed(
            ino,
            file_size,
            final_generation,
            batch_gen_delta,
            chunks,
            Instant::now(),
        );
        self.cached_inodes_count
            .store(cache.entries.len(), Ordering::Release);
    }

    /// Batch-record committed chunk locations for many inodes under a single mutex acquisition.
    pub fn record_committed_chunks_batch(
        &self,
        items: impl IntoIterator<Item = (u64, u64, u64, u64, Vec<(u64, usize, DirectObjectLoc)>)>,
    ) {
        let mut iter = items.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        let now = Instant::now();
        let mut cache = self
            .read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (ino, file_size, final_generation, batch_gen_delta, chunks) in iter {
            cache.record_committed(
                ino,
                file_size,
                final_generation,
                batch_gen_delta,
                chunks,
                now,
            );
        }
        let len = cache.entries.len();
        drop(cache);
        self.cached_inodes_count.store(len, Ordering::Release);
    }

    async fn post_json_retryable<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        body: &Req,
        retry_transport: bool,
    ) -> Result<Resp> {
        let url = format!("{}{}", self.base_url, path);
        let mid = self.mount_id.load(Ordering::Acquire);
        let coherence_epoch = if path == DIRECT_COMMIT_BATCH_PATH {
            self.coherence_epoch.load(Ordering::Acquire)
        } else {
            0
        };
        post_json_http(
            &self.http,
            &url,
            &self.auth_header,
            mid,
            coherence_epoch,
            path,
            body,
            retry_transport,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn post_json_http<Req: Serialize, Resp: DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    auth_header: &str,
    mount_id: u64,
    coherence_epoch: u64,
    path: &str,
    body: &Req,
    retry_transport: bool,
) -> Result<Resp> {
    let max_attempts = META_TRANSPORT_RETRIES + 1;
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        let mut req_builder = http.post(url).header("authorization", auth_header);
        if mount_id != 0 {
            req_builder = req_builder.header("x-dtfs-mount", mount_id.to_string());
        }
        if coherence_epoch != 0 {
            req_builder =
                req_builder.header("x-dtfs-coherence-epoch", coherence_epoch.to_string());
        }
        let res = req_builder.json(body).send().await;
        match res {
            Ok(resp) => {
                let status = resp.status();
                if is_retryable_http_status(status.as_u16()) && attempt < max_attempts {
                    drain_small_meta_body(resp).await;
                    tokio::time::sleep(meta_retry_delay(attempt)).await;
                    continue;
                }
                match resp.bytes().await {
                    Ok(bytes) => return decode_json_response(status, &bytes),
                    Err(e) if retry_transport && attempt < max_attempts => {
                        let _ = e;
                        tokio::time::sleep(meta_retry_delay(attempt)).await;
                    }
                    Err(e) => {
                        return Err(Error::new(
                            libc::EHOSTUNREACH,
                            format!("direct API POST {path} body read: {e}"),
                        ))
                    }
                }
            }
            Err(e)
                if attempt < max_attempts
                    && (retry_transport || is_stale_keepalive_or_connect_err(&e)) =>
            {
                tokio::time::sleep(meta_retry_delay(attempt)).await;
                let _ = e;
            }
            Err(e) => {
                return Err(Error::new(
                    libc::EHOSTUNREACH,
                    format!("direct API POST {path} transport failed: {e}"),
                ))
            }
        }
    }
}

#[inline]
fn is_retryable_http_status(status: u16) -> bool {
    status == 429 || status == 503
}

#[inline]
fn meta_retry_delay(attempt: usize) -> Duration {
    let shift = attempt.saturating_sub(1).min(3) as u32;
    Duration::from_millis(50u64.saturating_mul(1u64 << shift).min(500))
}

async fn drain_small_meta_body(resp: reqwest::Response) {
    const MAX_DRAIN_BYTES: u64 = 64 * 1024;
    if resp.content_length().is_some_and(|cl| cl > MAX_DRAIN_BYTES) {
        return;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), resp.bytes()).await;
}

fn is_stale_keepalive_or_connect_err(err: &reqwest::Error) -> bool {
    if err.is_timeout() {
        return false;
    }
    if err.is_connect() {
        return true;
    }
    let mut src = std::error::Error::source(err);
    while let Some(e) = src {
        if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::NotConnected
            ) {
                return true;
            }
        }
        let lower = e.to_string().to_ascii_lowercase();
        if lower.contains("connection closed before message completed")
            || lower.contains("channel closed")
            || lower.contains("connection reset")
            || lower.contains("broken pipe")
            || lower.contains("unexpected eof")
        {
            return true;
        }
        src = e.source();
    }
    false
}

fn decode_json_response<T: DeserializeOwned>(
    status: reqwest::StatusCode,
    bytes: &[u8],
) -> Result<T> {
    if status.is_success() {
        return serde_json::from_slice(bytes)
            .map_err(|e| Error::new(libc::EIO, format!("direct API JSON decode: {e}")));
    }
    Err(parse_error_response(status.as_u16(), bytes))
}

pub(crate) fn parse_error_response(status: u16, bytes: &[u8]) -> Error {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) {
        // 1. Nested structured server error (`{"ok": false, "error": {"code": ..., "message": ...}}`
        //    or `{"error": {"errno": ..., "message": ...}}`) takes precedence over top-level fields.
        if let Some(err_obj) = val.get("error").and_then(|v| v.as_object()) {
            if let Some(code) = err_obj
                .get("code")
                .or_else(|| err_obj.get("errno"))
                .and_then(|v| v.as_i64())
            {
                if (1..=4095).contains(&code) {
                    let msg = err_obj
                        .get("message")
                        .and_then(|v| v.as_str())
                        .or_else(|| val.get("message").and_then(|v| v.as_str()))
                        .unwrap_or("direct API error");
                    return Error::new(code as i32, msg);
                }
            }
        }
        // 2. Flat error (`{"code": ..., "message": ...}` or `{"errno": ..., "error": "..."}`).
        if let Some(code) = val
            .get("code")
            .or_else(|| val.get("errno"))
            .and_then(|v| v.as_i64())
        {
            if (1..=4095).contains(&code) {
                let msg = val
                    .get("message")
                    .or_else(|| val.get("error"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("direct API error");
                return Error::new(code as i32, msg);
            }
        }
    }
    let code = match status {
        400 => libc::EINVAL,
        401 | 403 => libc::EACCES,
        404 => libc::ENOENT,
        409 => libc::ESTALE,
        413 => libc::EFBIG,
        429 | 503 => libc::EBUSY,
        _ => libc::EIO,
    };
    let text = String::from_utf8_lossy(bytes);
    Error::new(
        code,
        format!("direct API HTTP {status}: {text}"),
    )
}
