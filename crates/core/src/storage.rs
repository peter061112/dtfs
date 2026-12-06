//! Immutable, checksum-verified chunks. Backend failures never publish partial data.
use crate::{
    budget::{Budget, Reservation},
    direct::{is_valid_digest, DirectPackCommit, DIRECT_MAX_PACK_BYTES},
    model::{PackedLocation, CHUNK},
    overlay_keys::PAGE_BYTES,
    Error, Result,
};
use base64::Engine;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    ops::Bound::{Excluded, Unbounded},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc, Arc, Condvar, Mutex, MutexGuard,
    },
    thread,
    time::{Duration, Instant},
};
pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

thread_local! {
    /// Bytes whose content already existed when this thread admitted a write.
    /// The server brackets a client write and takes the value for per-client
    /// dedup accounting; non-client threads simply discard it on the next
    /// bracket. This is a control surface, not a standalone metric.
    static DEDUP_HIT_BYTES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn record_dedup_hit(bytes: u64) {
    DEDUP_HIT_BYTES.with(|cell| cell.set(cell.get().saturating_add(bytes)));
}

/// Take and reset the calling thread's dedup-hit byte count.
pub fn take_dedup_hit_bytes() -> u64 {
    DEDUP_HIT_BYTES.with(|cell| cell.replace(0))
}

/// Retention grace period (180 s) for recently committed client-direct durable
/// digests across full-checkpoint `replace_full` sweeps, preventing spurious
/// `ESTALE` re-uploads for concurrent writers that passed `CheckDigests`.
pub(crate) const DIRECT_DURABLE_GRACE_NS: u64 = 180 * 1_000_000_000;
/// Hard cap on retained grace entries in `DurableChunks::direct`.
pub(crate) const DIRECT_DURABLE_MAX_ENTRIES: usize = 500_000;
/// Target upper bound on frozen direct epochs so lookups stay O(1) without
/// stalling `fs.lock()` on large epoch merges.
const DIRECT_MAX_FROZEN_EPOCHS: usize = 32;
/// O(1) rotation threshold for `direct_delta`: once active delta reaches this
/// size, freeze it into an immutable `DirectEpoch` so timestamps stay tight
/// and cap enforcement always evicts whole epochs in O(1).
const DIRECT_EPOCH_ROTATE_ENTRIES: usize = 16_384;
/// Maximum size of an unshared epoch eligible for in-place per-entry filtering.
/// Larger or shared epochs are never scanned or cloned under `fs.lock()`.
const DIRECT_FILTER_INLINE_MAX: usize = 1_024;
/// Maximum size of the smaller epoch merged in-place during coalescing so
/// `replace_full` stays sub-millisecond under `fs.lock()`.
const DIRECT_COALESCE_MAX_SMALLER: usize = 4_096;
/// Minimum cap threshold for O(1) whole-epoch eviction when over capacity.
/// Below this (e.g. tight unit-test caps), fall back to exact per-entry eviction.
const DIRECT_WHOLE_EPOCH_EVICT_MIN_CAP: usize = 4_096;

#[derive(Clone)]
struct DirectEpoch {
    entries: Arc<HashMap<String, (u64, u64)>>,
    max_gen: u64,
    min_ts: u64,
    max_ts: u64,
}

impl DirectEpoch {
    fn from_map(map: HashMap<String, (u64, u64)>) -> Option<Self> {
        if map.is_empty() {
            return None;
        }
        let (max_gen, min_ts, max_ts) = map_bounds(&map);
        Some(Self {
            entries: Arc::new(map),
            max_gen,
            min_ts,
            max_ts,
        })
    }
}

fn map_bounds(map: &HashMap<String, (u64, u64)>) -> (u64, u64, u64) {
    let mut max_gen = 0u64;
    let mut min_ts = u64::MAX;
    let mut max_ts = 0u64;
    for &(g, ts) in map.values() {
        max_gen = max_gen.max(g);
        min_ts = min_ts.min(ts);
        max_ts = max_ts.max(ts);
    }
    if map.is_empty() {
        (0, 0, 0)
    } else {
        (max_gen, min_ts, max_ts)
    }
}

/// Backend proofs from the last full checkpoint, its published page deltas,
/// and client-direct BOS commits not yet folded into a full checkpoint.
#[derive(Clone, Default)]
pub(crate) struct DurableChunks {
    full: Arc<BTreeSet<String>>,
    recent: Vec<Arc<BTreeSet<String>>>,
    /// Immutable frozen epochs of client-direct durable digests from prior
    /// checkpoint windows (ordered oldest-to-newest). Sharing these `Arc`s
    /// with an in-flight `PreparedCheckpoint` never triggers a COW deep-clone
    /// on subsequent `insert_direct` calls, and `replace_full` drops expired
    /// epochs in O(1) without scanning entries against `full`.
    direct_frozen: Vec<DirectEpoch>,
    /// Mutable active delta for client-direct durable digests recorded since
    /// the last `snapshot_for_checkpoint()`. Rotated to a fresh empty map on
    /// snapshot so writes during BOS checkpoint uploads always see
    /// `Arc::strong_count == 1`.
    direct_delta: Arc<HashMap<String, (u64, u64)>>,
    direct_delta_max_gen: u64,
    direct_delta_min_ts: u64,
    direct_delta_max_ts: u64,
    /// Optional bounded hot dedup window cap (set when `cold_metadata_enabled`
    /// or `durable_dedup_window_max > 0`). When `Some(cap)`, `full` stays empty
    /// and all durable proofs live in the bounded `direct_frozen` + `direct_delta`
    /// ring capped at `cap` entries.
    dedup_window_max: Option<usize>,
}

impl DurableChunks {
    pub(crate) fn from_full(full: Arc<BTreeSet<String>>) -> Self {
        Self {
            full,
            recent: Vec::new(),
            direct_frozen: Vec::new(),
            direct_delta: Arc::new(HashMap::new()),
            direct_delta_max_gen: 0,
            direct_delta_min_ts: 0,
            direct_delta_max_ts: 0,
            dedup_window_max: None,
        }
    }

    pub(crate) fn new_bounded(cap: usize) -> Self {
        Self {
            full: Arc::new(BTreeSet::new()),
            recent: Vec::new(),
            direct_frozen: Vec::new(),
            direct_delta: Arc::new(HashMap::new()),
            direct_delta_max_gen: 0,
            direct_delta_min_ts: 0,
            direct_delta_max_ts: 0,
            dedup_window_max: Some(cap.max(1)),
        }
    }

    #[inline]
    pub(crate) fn is_bounded(&self) -> bool {
        self.dedup_window_max.is_some()
    }

    #[inline]
    fn effective_direct_cap(&self) -> usize {
        self.dedup_window_max.unwrap_or(DIRECT_DURABLE_MAX_ENTRIES)
    }

    pub(crate) fn total_len(&self) -> usize {
        self.full.len()
            + self.recent.iter().map(|s| s.len()).sum::<usize>()
            + self.direct_len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.full.is_empty()
            && self.recent.is_empty()
            && self.direct_delta.is_empty()
            && self.direct_frozen.is_empty()
    }

    pub(crate) fn direct_len(&self) -> usize {
        self.direct_delta.len()
            + self
                .direct_frozen
                .iter()
                .map(|epoch| epoch.entries.len())
                .sum::<usize>()
    }

    #[cfg(test)]
    pub(crate) fn frozen_ptrs(&self) -> Vec<usize> {
        self.direct_frozen
            .iter()
            .map(|epoch| Arc::as_ptr(&epoch.entries) as usize)
            .collect()
    }

    fn contains_direct(&self, id: &str) -> bool {
        if self.direct_delta.contains_key(id) {
            return true;
        }
        self.direct_frozen
            .iter()
            .rev()
            .any(|epoch| epoch.entries.contains_key(id))
    }

    pub(crate) fn contains(&self, id: &str) -> bool {
        self.full.contains(id)
            || self.contains_direct(id)
            || self.recent.iter().any(|chunks| chunks.contains(id))
    }

    pub(crate) fn has_recent(&self) -> bool {
        !self.recent.is_empty()
    }

    pub(crate) fn append(&mut self, chunks: Arc<BTreeSet<String>>) {
        if !chunks.is_empty() {
            self.recent.push(chunks);
        }
    }

    pub(crate) fn replace_recent(
        &mut self,
        chunks: Arc<BTreeSet<String>>,
    ) -> Vec<Arc<BTreeSet<String>>> {
        let old = std::mem::take(&mut self.recent);
        self.append(chunks);
        old
    }

    fn freeze_delta(&mut self) {
        if self.direct_delta.is_empty() {
            return;
        }
        let entries = std::mem::replace(&mut self.direct_delta, Arc::new(HashMap::new()));
        let max_gen = std::mem::take(&mut self.direct_delta_max_gen);
        let min_ts = std::mem::take(&mut self.direct_delta_min_ts);
        let max_ts = std::mem::take(&mut self.direct_delta_max_ts);
        self.direct_frozen.push(DirectEpoch {
            entries,
            max_gen,
            min_ts,
            max_ts,
        });
    }

    /// Capture an O(1) immutable snapshot for an in-flight `PreparedCheckpoint`.
    /// Freezes the current `direct_delta` into `direct_frozen` and installs a
    /// fresh empty `direct_delta` (`Arc::strong_count == 1`), so subsequent
    /// `insert_direct` calls during BOS checkpoint uploads never trigger a
    /// COW deep-clone of prior direct entries.
    pub(crate) fn snapshot_for_checkpoint(&mut self) -> Self {
        self.freeze_delta();
        Self {
            full: Arc::clone(&self.full),
            recent: self.recent.clone(),
            direct_frozen: self.direct_frozen.clone(),
            direct_delta: Arc::new(HashMap::new()),
            direct_delta_max_gen: 0,
            direct_delta_min_ts: 0,
            direct_delta_max_ts: 0,
            dedup_window_max: self.dedup_window_max,
        }
    }

    /// Record digests persisted by an incremental `DTFSC003` checkpoint into the
    /// bounded hot dedup window without creating an unbounded `full` set.
    pub(crate) fn record_checkpoint_durable(
        &mut self,
        digests: impl IntoIterator<Item = String>,
        generation: u64,
        now_ns: u64,
    ) -> Vec<Arc<HashMap<String, (u64, u64)>>> {
        let _ = self.insert_direct_at(digests, generation, now_ns);
        self.prune_expired_direct(generation, now_ns)
    }

    /// Record client-direct durable digests at `generation`. Returns how many
    /// unique digests were not previously known durable.
    pub(crate) fn insert_direct(
        &mut self,
        digests: impl IntoIterator<Item = String>,
        generation: u64,
    ) -> usize {
        self.insert_direct_at(digests, generation, crate::now_ns())
    }

    pub(crate) fn insert_direct_at(
        &mut self,
        digests: impl IntoIterator<Item = String>,
        generation: u64,
        now_ns: u64,
    ) -> usize {
        let mut iter = digests.into_iter().peekable();
        if iter.peek().is_none() {
            return 0;
        }
        if Arc::strong_count(&self.direct_delta) > 1 {
            self.freeze_delta();
        }
        let mut newly_marked = 0usize;
        let was_empty = self.direct_delta.is_empty();
        let full = &self.full;
        let recent = &self.recent;
        let frozen = &self.direct_frozen;
        let delta = Arc::make_mut(&mut self.direct_delta);
        for id in iter {
            let was_durable = full.contains(&id)
                || delta.contains_key(&id)
                || frozen
                    .iter()
                    .rev()
                    .any(|epoch| epoch.entries.contains_key(&id))
                || recent.iter().any(|chunks| chunks.contains(&id));
            if !was_durable {
                newly_marked += 1;
            }
            delta
                .entry(id)
                .and_modify(|(existing_gen, existing_ts)| {
                    *existing_gen = (*existing_gen).max(generation);
                    *existing_ts = (*existing_ts).max(now_ns);
                })
                .or_insert((generation, now_ns));
        }
        if !delta.is_empty() {
            if was_empty {
                self.direct_delta_max_gen = generation;
                self.direct_delta_min_ts = now_ns;
                self.direct_delta_max_ts = now_ns;
            } else {
                self.direct_delta_max_gen = self.direct_delta_max_gen.max(generation);
                self.direct_delta_min_ts = self.direct_delta_min_ts.min(now_ns);
                self.direct_delta_max_ts = self.direct_delta_max_ts.max(now_ns);
            }
        }
        let cap = self.effective_direct_cap();
        let rotate_threshold = DIRECT_EPOCH_ROTATE_ENTRIES.min((cap / 4).max(1));
        if self.direct_delta.len() >= rotate_threshold {
            self.freeze_delta();
        }
        if self.direct_len() > cap {
            let _dropped =
                self.trim_direct_cap_inner(generation, now_ns, DIRECT_DURABLE_GRACE_NS, cap);
        }
        newly_marked
    }

    fn filter_direct_map_in_place(
        mut map: HashMap<String, (u64, u64)>,
        full: &BTreeSet<String>,
        cutoff_generation: u64,
        now_ns: u64,
        grace_ns: u64,
    ) -> (HashMap<String, (u64, u64)>, u64, u64, u64) {
        let mut max_gen = 0u64;
        let mut min_ts = u64::MAX;
        let mut max_ts = 0u64;
        map.retain(|k, &mut (g, ts)| {
            if full.contains(k) {
                return false;
            }
            if g > cutoff_generation || now_ns.saturating_sub(ts) < grace_ns {
                max_gen = max_gen.max(g);
                min_ts = min_ts.min(ts);
                max_ts = max_ts.max(ts);
                true
            } else {
                false
            }
        });
        if map.is_empty() {
            (map, 0, 0, 0)
        } else {
            (map, max_gen, min_ts, max_ts)
        }
    }

    fn trim_direct_cap_inner(
        &mut self,
        protect_gen_gt: u64,
        now_ns: u64,
        grace_ns: u64,
        cap: usize,
    ) -> Vec<DirectEpoch> {
        let mut dropped = Vec::new();
        if self.direct_len() <= cap {
            return dropped;
        }
        // 1. First drop any wholly expired frozen epochs in O(1).
        let mut kept = Vec::with_capacity(self.direct_frozen.len());
        for epoch in self.direct_frozen.drain(..) {
            if epoch.max_gen <= protect_gen_gt && now_ns.saturating_sub(epoch.max_ts) >= grace_ns {
                dropped.push(epoch);
            } else {
                kept.push(epoch);
            }
        }
        self.direct_frozen = kept;
        if self.direct_len() <= cap {
            return dropped;
        }
        // 2. Evict oldest wholly-evictable frozen epochs (`max_gen <= protect_gen_gt`)
        //    in O(1) when dropping the epoch fits within `excess` or under any
        //    production cap (never sort/clone 50k–500k entries under fs.lock()).
        while self.direct_len() > cap {
            let excess = self.direct_len() - cap;
            let victim = self
                .direct_frozen
                .iter()
                .enumerate()
                .filter(|(_, epoch)| epoch.max_gen <= protect_gen_gt)
                .min_by_key(|(_, epoch)| epoch.min_ts)
                .map(|(idx, epoch)| (idx, epoch.entries.len()));
            let Some((idx, len)) = victim else {
                break;
            };
            if len <= excess || cap >= DIRECT_WHOLE_EPOCH_EVICT_MIN_CAP {
                dropped.push(self.direct_frozen.remove(idx));
            } else {
                break;
            }
        }
        if self.direct_len() <= cap {
            return dropped;
        }
        // Under production caps, freeze & evict an evictable `direct_delta` in O(1)
        // and never fall through to an O(N) all-entry scan/clone under `fs.lock()`.
        if cap >= DIRECT_WHOLE_EPOCH_EVICT_MIN_CAP {
            if !self.direct_delta.is_empty() && self.direct_delta_max_gen <= protect_gen_gt {
                let entries =
                    std::mem::replace(&mut self.direct_delta, Arc::new(HashMap::new()));
                let max_gen = std::mem::take(&mut self.direct_delta_max_gen);
                let min_ts = std::mem::take(&mut self.direct_delta_min_ts);
                let max_ts = std::mem::take(&mut self.direct_delta_max_ts);
                dropped.push(DirectEpoch {
                    entries,
                    max_gen,
                    min_ts,
                    max_ts,
                });
            }
            return dropped;
        }
        // 3. Exact oldest-first per-entry eviction for tiny unit-test caps
        //    (`cap < DIRECT_WHOLE_EPOCH_EVICT_MIN_CAP`), strictly preserving
        //    `g > protect_gen_gt`.
        let excess = self.direct_len() - cap;
        let mut evictable: Vec<(u64, Option<usize>, String)> = Vec::new();
        for (idx, epoch) in self.direct_frozen.iter().enumerate() {
            for (k, &(g, ts)) in epoch.entries.iter() {
                if g <= protect_gen_gt {
                    evictable.push((ts, Some(idx), k.clone()));
                }
            }
        }
        for (k, &(g, ts)) in self.direct_delta.iter() {
            if g <= protect_gen_gt {
                evictable.push((ts, None, k.clone()));
            }
        }
        if evictable.is_empty() {
            return dropped;
        }
        if evictable.len() > excess {
            evictable.select_nth_unstable_by_key(excess, |&(ts, _, _)| ts);
            evictable.truncate(excess);
        }
        let mut delta_remove: Vec<String> = Vec::new();
        let mut frozen_remove: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        for (_, slot, key) in evictable {
            match slot {
                Some(idx) => frozen_remove.entry(idx).or_default().push(key),
                None => delta_remove.push(key),
            }
        }
        if !delta_remove.is_empty() {
            let delta = Arc::make_mut(&mut self.direct_delta);
            for key in delta_remove {
                delta.remove(&key);
            }
            let (max_gen, min_ts, max_ts) = map_bounds(delta);
            self.direct_delta_max_gen = max_gen;
            self.direct_delta_min_ts = min_ts;
            self.direct_delta_max_ts = max_ts;
        }
        if !frozen_remove.is_empty() {
            let mut next_frozen = Vec::with_capacity(self.direct_frozen.len());
            for (idx, epoch) in self.direct_frozen.drain(..).enumerate() {
                let Some(keys) = frozen_remove.remove(&idx) else {
                    next_frozen.push(epoch);
                    continue;
                };
                match Arc::try_unwrap(epoch.entries) {
                    Ok(mut map) => {
                        for key in keys {
                            map.remove(&key);
                        }
                        if let Some(updated) = DirectEpoch::from_map(map) {
                            next_frozen.push(updated);
                        }
                    }
                    Err(shared) => {
                        let remove_set: HashMap<&str, ()> =
                            keys.iter().map(|k| (k.as_str(), ())).collect();
                        let mut map = HashMap::with_capacity(shared.len().saturating_sub(keys.len()));
                        for (k, &v) in shared.iter() {
                            if !remove_set.contains_key(k.as_str()) {
                                map.insert(k.clone(), v);
                            }
                        }
                        dropped.push(DirectEpoch {
                            entries: shared,
                            max_gen: epoch.max_gen,
                            min_ts: epoch.min_ts,
                            max_ts: epoch.max_ts,
                        });
                        if let Some(updated) = DirectEpoch::from_map(map) {
                            next_frozen.push(updated);
                        }
                    }
                }
            }
            self.direct_frozen = next_frozen;
        }
        dropped
    }

    fn coalesce_frozen_epochs(&mut self) {
        let mut merges = 0usize;
        while self.direct_frozen.len() > DIRECT_MAX_FROZEN_EPOCHS && merges < 2 {
            let best = (0..self.direct_frozen.len() - 1)
                .filter(|&i| {
                    Arc::strong_count(&self.direct_frozen[i].entries) == 1
                        && Arc::strong_count(&self.direct_frozen[i + 1].entries) == 1
                })
                .map(|i| {
                    let smaller = self.direct_frozen[i]
                        .entries
                        .len()
                        .min(self.direct_frozen[i + 1].entries.len());
                    (smaller, i)
                })
                .filter(|&(smaller, _)| smaller <= DIRECT_COALESCE_MAX_SMALLER)
                .min_by_key(|&(smaller, _)| smaller);
            let Some((_, idx)) = best else {
                break;
            };
            let right = self.direct_frozen.remove(idx + 1);
            let left = &mut self.direct_frozen[idx];
            let merged_max_gen = left.max_gen.max(right.max_gen);
            let merged_min_ts = left.min_ts.min(right.min_ts);
            let merged_max_ts = left.max_ts.max(right.max_ts);
            let left_map = Arc::try_unwrap(std::mem::replace(
                &mut left.entries,
                Arc::new(HashMap::new()),
            ))
            .expect("strong_count == 1 checked above");
            let right_map =
                Arc::try_unwrap(right.entries).expect("strong_count == 1 checked above");
            let (mut big, small) = if left_map.len() >= right_map.len() {
                (left_map, right_map)
            } else {
                (right_map, left_map)
            };
            for (k, (g, ts)) in small {
                big.entry(k)
                    .and_modify(|(eg, ets)| {
                        *eg = (*eg).max(g);
                        *ets = (*ets).max(ts);
                    })
                    .or_insert((g, ts));
            }
            left.entries = Arc::new(big);
            left.max_gen = merged_max_gen;
            left.min_ts = merged_min_ts;
            left.max_ts = merged_max_ts;
            merges += 1;
        }
    }

    /// Replace the durable full-checkpoint base while retaining any direct-BOS
    /// commits whose generation is strictly newer than `checkpoint_generation`
    /// OR whose registration timestamp is still within the bounded 180 s grace
    /// window (capped at `DIRECT_DURABLE_MAX_ENTRIES` = 500,000 entries).
    ///
    /// Runs in O(#epochs) under `fs.lock()` in steady state: wholly expired
    /// epochs are moved into the returned `Self` for off-lock drop, and epochs
    /// strictly inside the grace window keep their immutable `Arc` untouched.
    pub(crate) fn replace_full(
        &mut self,
        full: Arc<BTreeSet<String>>,
        checkpoint_generation: u64,
    ) -> Self {
        self.replace_full_at(full, checkpoint_generation, crate::now_ns())
    }

    pub(crate) fn replace_full_at(
        &mut self,
        full: Arc<BTreeSet<String>>,
        checkpoint_generation: u64,
        now_ns: u64,
    ) -> Self {
        let cap = self.effective_direct_cap();
        self.replace_full_with_bounds(
            full,
            checkpoint_generation,
            now_ns,
            DIRECT_DURABLE_GRACE_NS,
            cap,
        )
    }

    pub(crate) fn replace_full_with_bounds(
        &mut self,
        full: Arc<BTreeSet<String>>,
        checkpoint_generation: u64,
        now_ns: u64,
        grace_ns: u64,
        max_entries: usize,
    ) -> Self {
        let mut dropped_frozen = Vec::new();
        let mut kept_frozen = Vec::with_capacity(self.direct_frozen.len());
        let production_cap = max_entries >= DIRECT_WHOLE_EPOCH_EVICT_MIN_CAP;
        for epoch in self.direct_frozen.drain(..) {
            if epoch.max_gen <= checkpoint_generation
                && now_ns.saturating_sub(epoch.max_ts) >= grace_ns
            {
                dropped_frozen.push(epoch);
            } else if now_ns.saturating_sub(epoch.min_ts) < grace_ns
                || Arc::strong_count(&epoch.entries) > 1
                || (production_cap && epoch.entries.len() > DIRECT_FILTER_INLINE_MAX)
            {
                // Keep untouched in O(1): never clone a shared `Arc` or scan
                // large frozen epochs against `full` while holding `fs.lock()`.
                kept_frozen.push(epoch);
            } else {
                match Arc::try_unwrap(epoch.entries) {
                    Ok(map) => {
                        let (filtered, max_gen, min_ts, max_ts) = Self::filter_direct_map_in_place(
                            map,
                            &full,
                            checkpoint_generation,
                            now_ns,
                            grace_ns,
                        );
                        if !filtered.is_empty() {
                            kept_frozen.push(DirectEpoch {
                                entries: Arc::new(filtered),
                                max_gen,
                                min_ts,
                                max_ts,
                            });
                        }
                    }
                    Err(shared) => {
                        kept_frozen.push(DirectEpoch {
                            entries: shared,
                            max_gen: epoch.max_gen,
                            min_ts: epoch.min_ts,
                            max_ts: epoch.max_ts,
                        });
                    }
                }
            }
        }
        self.direct_frozen = kept_frozen;

        let mut dropped_delta = Arc::new(HashMap::new());
        let mut dropped_delta_max_gen = 0u64;
        let mut dropped_delta_min_ts = 0u64;
        let mut dropped_delta_max_ts = 0u64;
        if !self.direct_delta.is_empty()
            && now_ns.saturating_sub(self.direct_delta_min_ts) >= grace_ns
        {
            if self.direct_delta_max_gen <= checkpoint_generation
                && now_ns.saturating_sub(self.direct_delta_max_ts) >= grace_ns
            {
                dropped_delta = std::mem::replace(&mut self.direct_delta, Arc::new(HashMap::new()));
                dropped_delta_max_gen = std::mem::take(&mut self.direct_delta_max_gen);
                dropped_delta_min_ts = std::mem::take(&mut self.direct_delta_min_ts);
                dropped_delta_max_ts = std::mem::take(&mut self.direct_delta_max_ts);
            } else if Arc::strong_count(&self.direct_delta) > 1
                || (production_cap && self.direct_delta.len() > DIRECT_FILTER_INLINE_MAX)
            {
                // Freeze into an immutable epoch in O(1) rather than cloning
                // or scanning under `fs.lock()`.
                self.freeze_delta();
            } else {
                let old_delta = std::mem::replace(&mut self.direct_delta, Arc::new(HashMap::new()));
                match Arc::try_unwrap(old_delta) {
                    Ok(map) => {
                        let (filtered, max_gen, min_ts, max_ts) = Self::filter_direct_map_in_place(
                            map,
                            &full,
                            checkpoint_generation,
                            now_ns,
                            grace_ns,
                        );
                        if filtered.is_empty() {
                            self.direct_delta = Arc::new(HashMap::new());
                            self.direct_delta_max_gen = 0;
                            self.direct_delta_min_ts = 0;
                            self.direct_delta_max_ts = 0;
                        } else {
                            self.direct_delta = Arc::new(filtered);
                            self.direct_delta_max_gen = max_gen;
                            self.direct_delta_min_ts = min_ts;
                            self.direct_delta_max_ts = max_ts;
                        }
                    }
                    Err(shared) => {
                        let max_gen = std::mem::take(&mut self.direct_delta_max_gen);
                        let min_ts = std::mem::take(&mut self.direct_delta_min_ts);
                        let max_ts = std::mem::take(&mut self.direct_delta_max_ts);
                        self.direct_frozen.push(DirectEpoch {
                            entries: shared,
                            max_gen,
                            min_ts,
                            max_ts,
                        });
                    }
                }
            }
        }

        if self.direct_len() > max_entries {
            dropped_frozen.extend(self.trim_direct_cap_inner(
                checkpoint_generation,
                now_ns,
                grace_ns,
                max_entries,
            ));
        }

        self.coalesce_frozen_epochs();

        let old_full = std::mem::replace(&mut self.full, full);
        let old_recent = std::mem::take(&mut self.recent);
        Self {
            full: old_full,
            recent: old_recent,
            direct_frozen: dropped_frozen,
            direct_delta: dropped_delta,
            direct_delta_max_gen: dropped_delta_max_gen,
            direct_delta_min_ts: dropped_delta_min_ts,
            direct_delta_max_ts: dropped_delta_max_ts,
            dedup_window_max: self.dedup_window_max,
        }
    }

    pub(crate) fn prune_expired_direct(
        &mut self,
        durable_generation: u64,
        now_ns: u64,
    ) -> Vec<Arc<HashMap<String, (u64, u64)>>> {
        let mut dropped = Vec::new();
        if self.direct_frozen.is_empty() && self.direct_delta.is_empty() {
            return dropped;
        }
        let mut kept_frozen = Vec::with_capacity(self.direct_frozen.len());
        for epoch in self.direct_frozen.drain(..) {
            if epoch.max_gen <= durable_generation
                && now_ns.saturating_sub(epoch.max_ts) >= DIRECT_DURABLE_GRACE_NS
            {
                dropped.push(epoch.entries);
            } else if now_ns.saturating_sub(epoch.min_ts) < DIRECT_DURABLE_GRACE_NS
                || Arc::strong_count(&epoch.entries) > 1
                || epoch.entries.len() > DIRECT_FILTER_INLINE_MAX
            {
                kept_frozen.push(epoch);
            } else {
                match Arc::try_unwrap(epoch.entries) {
                    Ok(map) => {
                        let (filtered, max_gen, min_ts, max_ts) = Self::filter_direct_map_in_place(
                            map,
                            &self.full,
                            durable_generation,
                            now_ns,
                            DIRECT_DURABLE_GRACE_NS,
                        );
                        if !filtered.is_empty() {
                            kept_frozen.push(DirectEpoch {
                                entries: Arc::new(filtered),
                                max_gen,
                                min_ts,
                                max_ts,
                            });
                        }
                    }
                    Err(shared) => {
                        kept_frozen.push(DirectEpoch {
                            entries: shared,
                            max_gen: epoch.max_gen,
                            min_ts: epoch.min_ts,
                            max_ts: epoch.max_ts,
                        });
                    }
                }
            }
        }
        self.direct_frozen = kept_frozen;

        if !self.direct_delta.is_empty()
            && now_ns.saturating_sub(self.direct_delta_min_ts) >= DIRECT_DURABLE_GRACE_NS
        {
            if self.direct_delta_max_gen <= durable_generation
                && now_ns.saturating_sub(self.direct_delta_max_ts) >= DIRECT_DURABLE_GRACE_NS
            {
                let old = std::mem::replace(&mut self.direct_delta, Arc::new(HashMap::new()));
                self.direct_delta_max_gen = 0;
                self.direct_delta_min_ts = 0;
                self.direct_delta_max_ts = 0;
                dropped.push(old);
            } else if Arc::strong_count(&self.direct_delta) > 1
                || self.direct_delta.len() > DIRECT_FILTER_INLINE_MAX
            {
                self.freeze_delta();
            } else {
                let old_delta = std::mem::replace(&mut self.direct_delta, Arc::new(HashMap::new()));
                match Arc::try_unwrap(old_delta) {
                    Ok(map) => {
                        let (filtered, max_gen, min_ts, max_ts) = Self::filter_direct_map_in_place(
                            map,
                            &self.full,
                            durable_generation,
                            now_ns,
                            DIRECT_DURABLE_GRACE_NS,
                        );
                        if filtered.is_empty() {
                            self.direct_delta = Arc::new(HashMap::new());
                            self.direct_delta_max_gen = 0;
                            self.direct_delta_min_ts = 0;
                            self.direct_delta_max_ts = 0;
                        } else {
                            self.direct_delta = Arc::new(filtered);
                            self.direct_delta_max_gen = max_gen;
                            self.direct_delta_min_ts = min_ts;
                            self.direct_delta_max_ts = max_ts;
                        }
                    }
                    Err(shared) => {
                        let max_gen = std::mem::take(&mut self.direct_delta_max_gen);
                        let min_ts = std::mem::take(&mut self.direct_delta_min_ts);
                        let max_ts = std::mem::take(&mut self.direct_delta_max_ts);
                        self.direct_frozen.push(DirectEpoch {
                            entries: shared,
                            max_gen,
                            min_ts,
                            max_ts,
                        });
                    }
                }
            }
        }
        dropped
    }

    pub(crate) fn extend_into(&self, out: &mut BTreeSet<String>) {
        out.extend(self.full.iter().cloned());
        out.extend(self.direct_delta.keys().cloned());
        for epoch in &self.direct_frozen {
            out.extend(epoch.entries.keys().cloned());
        }
        for recent in &self.recent {
            out.extend(recent.iter().cloned());
        }
    }

    pub(crate) fn missing_from<'a>(
        &'a self,
        live: &'a BTreeSet<String>,
    ) -> impl Iterator<Item = &'a String> + Clone {
        live.difference(&self.full).filter(move |id| {
            !self.contains_direct(id.as_str())
                && !self
                    .recent
                    .iter()
                    .any(|chunks| chunks.contains(id.as_str()))
        })
    }
}

/// Opaque revision token of one backend object (an S3 `ETag`, or a local
/// content digest). Only equality is meaningful; the token round-trips
/// verbatim into a conditional write's `If-Match` header, so it is stored
/// exactly as the backend returned it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectVersion(String);

impl ObjectVersion {
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Precondition of a conditional PUT.
#[derive(Clone, Copy, Debug)]
pub enum PutPrecondition<'a> {
    /// Create only (`If-None-Match: *`): fail when the object exists.
    Absent,
    /// Replace only while the object still carries this exact version
    /// (`If-Match: <version>`).
    Version(&'a ObjectVersion),
}

/// Outcome of a conditional PUT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConditionalPut {
    /// The precondition held and the write was applied. Carries the new
    /// object version when the backend can report it without another read.
    Stored(Option<ObjectVersion>),
    /// The precondition failed (HTTP 409/412); the object is unchanged.
    Conflict,
    /// This backend has no atomic conditional-write support.
    Unsupported,
}

pub trait Backend: Send + Sync {
    fn get(&self, key: &str, max: usize) -> Result<Vec<u8>>;
    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        let end = range_end(offset, len)?;
        let bytes = self.get(key, DIRECT_MAX_PACK_BYTES)?;
        if bytes.len() > DIRECT_MAX_PACK_BYTES || end > bytes.len() as u64 {
            return Err(Error::new(libc::EIO, "pack range outside object"));
        }
        Ok(bytes[offset as usize..end as usize].to_vec())
    }
    /// First `len` bytes of an object, for format sniffing (a checkpoint
    /// root can be far larger than any read budget). The default derives
    /// from the ranged-read default, so small-object backends work without
    /// an override; backends with real ranged reads override it.
    fn get_prefix(&self, key: &str, len: usize) -> Result<Vec<u8>> {
        self.get_range(key, 0, len)
    }
    fn put(&self, key: &str, value: &[u8]) -> Result<()>;
    fn put_owned(&self, key: &str, value: Vec<u8>) -> Result<()> {
        self.put(key, &value)
    }
    /// Persist under `prefix/<sha256>` and return the digest of the stored bytes.
    fn put_content_addressed(&self, prefix: &str, value: Vec<u8>) -> Result<String> {
        let hash = digest(&value);
        self.put_owned(&format!("{prefix}/{hash}"), value)?;
        Ok(hash)
    }
    fn put_shared(&self, key: &str, value: Arc<Vec<u8>>) -> Result<()> {
        self.put(key, &value)
    }
    /// Flush any batched data-object writes (`chunks/`, `group-packs/`) to
    /// stable media before a checkpoint root/pointer is published.
    fn flush_data_barrier(&self) -> Result<()> {
        Ok(())
    }
    fn name(&self) -> &str;
    fn append_metrics(&self, _out: &mut String) {}
    /// Cheap existence probe used by the global dedup invariant. Default is a
    /// 1-byte ranged read so any backend remains correct; implementations
    /// should override with HEAD/stat when available.
    fn exists(&self, key: &str) -> Result<bool> {
        match self.get_range(key, 0, 1) {
            Ok(_) => Ok(true),
            Err(error) if error.code == libc::ENOENT => Ok(false),
            // Zero-length objects make a 1-byte range invalid; treat the
            // object as absent rather than failing the dedup probe.
            Err(error) if matches!(error.code, libc::EINVAL | libc::EIO) => Ok(false),
            Err(error) => Err(error),
        }
    }
    fn staged_writes(&self) -> bool {
        false
    }
    /// True confirms that the exact content object is durable in this backend.
    /// False asks the caller to persist its verified copy through put.
    fn persist_staged(&self, _key: &str) -> Result<bool> {
        Ok(false)
    }
    /// List object keys under a prefix (UC-031 C5/D10 mark-sweep GC).
    /// Backends that cannot list return ENOSYS; the GC planner treats that as
    /// "no sweep evidence" rather than an empty listing.
    fn list_prefix(&self, _prefix: &str) -> Result<Vec<String>> {
        Err(Error::new(libc::ENOSYS, "list_prefix unsupported"))
    }
    /// List objects under a prefix with size and modification timestamp.
    fn list_prefix_meta(&self, prefix: &str) -> Result<Vec<ListedObject>> {
        Ok(self
            .list_prefix(prefix)?
            .into_iter()
            .map(|key| ListedObject {
                key,
                size: 0,
                mtime_ns: 0,
            })
            .collect())
    }
    /// Delete a batch of exact keys. Deleting an absent key is success.
    fn delete_batch(&self, _keys: &[String]) -> Result<()> {
        Err(Error::new(libc::ENOSYS, "delete_batch unsupported"))
    }
    /// Read an object together with an opaque revision token for a later
    /// [`Backend::put_conditional`]. `None` means the backend cannot serve
    /// the fenced durable-root publication path.
    fn get_versioned(&self, key: &str, max: usize) -> Result<(Vec<u8>, Option<ObjectVersion>)> {
        Ok((self.get(key, max)?, None))
    }
    /// Atomic conditional write used to move the durable root pointer
    /// (`metadata/current`). Only a backend with a real compare-and-swap or a
    /// server-side conditional PUT may return anything but `Unsupported`: the
    /// default refuses so a capability probe can never mistake a best-effort
    /// GET+PUT emulation for a fenced write (two processes would both pass
    /// their optimistic check).
    fn put_conditional(
        &self,
        _key: &str,
        _value: Vec<u8>,
        _precondition: PutPrecondition<'_>,
    ) -> Result<ConditionalPut> {
        Ok(ConditionalPut::Unsupported)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedObject {
    pub key: String,
    pub size: u64,
    pub mtime_ns: u64,
}

/// Convert `YYYY-MM-DDTHH:MM:SS[.fff...]Z` (S3/BOS `<LastModified>`) to Unix ns.
fn parse_iso8601_ns(s: &str) -> u64 {
    let s = s.trim();
    let Some(s) = s.strip_suffix('Z') else {
        return 0;
    };
    let Some((date_part, time_part)) = s.split_once('T') else {
        return 0;
    };
    let mut dp = date_part.split('-');
    let (Some(y), Some(m), Some(d)) = (
        dp.next().and_then(|v| v.parse::<i64>().ok()),
        dp.next().and_then(|v| v.parse::<u32>().ok()),
        dp.next().and_then(|v| v.parse::<u32>().ok()),
    ) else {
        return 0;
    };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || y < 1970 {
        return 0;
    }
    let (hms, frac) = match time_part.split_once('.') {
        Some((a, b)) => (a, b),
        None => (time_part, ""),
    };
    let mut tp = hms.split(':');
    let (Some(hh), Some(mm), Some(ss)) = (
        tp.next().and_then(|v| v.parse::<u64>().ok()),
        tp.next().and_then(|v| v.parse::<u64>().ok()),
        tp.next().and_then(|v| v.parse::<u64>().ok()),
    ) else {
        return 0;
    };
    if hh > 23 || mm > 59 || ss > 60 {
        return 0;
    }
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + (doe as i64) - 719468;
    if days < 0 {
        return 0;
    }
    let secs = (days as u64)
        .saturating_mul(86_400)
        .saturating_add(hh * 3600 + mm * 60 + ss);
    let mut nanos = 0u64;
    let mut scale = 100_000_000u64;
    for ch in frac.bytes().take(9) {
        if !ch.is_ascii_digit() {
            break;
        }
        nanos += ((ch - b'0') as u64) * scale;
        scale /= 10;
    }
    secs.saturating_mul(1_000_000_000).saturating_add(nanos)
}
fn range_end(offset: u64, len: usize) -> Result<u64> {
    offset
        .checked_add(len as u64)
        .filter(|end| len != 0 && *end <= DIRECT_MAX_PACK_BYTES as u64)
        .ok_or_else(|| Error::new(libc::EINVAL, "invalid pack range"))
}
/// Codes minted when the object store transport could not be reached
/// (server unreachable, connect/send timeout, connection reset). These mean
/// "we do not know whether the object exists" — unlike `ENOENT`, they must
/// never be collapsed into "object absent" by existence probes (A05 BOS
/// freeze: a swallowed probe timeout turns one 30 s transport failure into a
/// doomed duplicate PUT). The S3 client maps every `reqwest` send failure to
/// `EHOSTUNREACH` (`S3 transport failure`); `ETIMEDOUT`/`ECONNREFUSED`/
/// `ECONNRESET` appear from peer/staging transports and local sockets.
pub fn is_transport_error(code: i32) -> bool {
    matches!(
        code,
        libc::EHOSTUNREACH
            | libc::ETIMEDOUT
            | libc::ECONNREFUSED
            | libc::ECONNRESET
            | libc::ECONNABORTED
            | libc::EHOSTDOWN
            | libc::ENETUNREACH
            | libc::ENETDOWN
            | libc::EPIPE
    )
}
impl Error {
    /// True when this error is a transport-class failure (see
    /// [`is_transport_error`]): retryable across a BOS/network freeze, and
    /// never evidence that an object is absent.
    pub fn is_transport(&self) -> bool {
        is_transport_error(self.code)
    }
}
fn validate_pack_location(id: &str, location: &PackedLocation) -> Result<()> {
    Chunks::key(id)?;
    Chunks::key(&location.pack)?;
    if location.len == 0 || location.len as usize > CHUNK {
        return Err(Error::new(libc::EINVAL, "invalid pack member length"));
    }
    range_end(location.offset as u64, location.len as usize)?;
    Ok(())
}

fn canonical_digest(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn verify_page_size(bytes: &[u8]) -> Result<()> {
    if bytes.len() != PAGE_BYTES {
        return Err(Error::new(libc::EIO, "invalid peer page size"));
    }
    Ok(())
}

fn page_checksum_error() -> Error {
    Error::new(libc::EIO, "packed peer page checksum mismatch")
}

pub(crate) const MAX_PEER_PAGE_BATCH: usize = 32;

#[derive(Clone, Copy)]
pub(crate) struct PeerPageRequest<'a> {
    pub id: &'a str,
    pub pack: Option<&'a str>,
    pub offset: u32,
}

impl PeerPageRequest<'_> {
    fn validate(&self) -> Result<()> {
        if !canonical_digest(self.id) {
            return Err(Error::new(libc::EINVAL, "invalid peer page digest"));
        }
        match self.pack {
            Some(pack) if canonical_digest(pack) && self.offset as usize % PAGE_BYTES == 0 => {
                range_end(self.offset as u64, PAGE_BYTES)?;
                Ok(())
            }
            None if self.offset == 0 => Ok(()),
            _ => Err(Error::new(libc::EINVAL, "invalid peer page pack location")),
        }
    }
}

struct PendingPeerPage<'a> {
    slot: usize,
    page: PeerPageRequest<'a>,
}

type PeerPageResult = Result<Arc<Vec<u8>>>;

const MAX_PEER_PAGE_FLIGHTS: usize = 16;

#[derive(Debug)]
struct PeerPageRange {
    bytes: Arc<Vec<u8>>,
    start: usize,
    len: usize,
}

impl PeerPageRange {
    fn as_slice(&self) -> &[u8] {
        &self.bytes[self.start..self.start + self.len]
    }
}

struct PeerPageFlight {
    pack: String,
    offset: usize,
    len: usize,
    result: Mutex<Option<PeerPageResult>>,
    changed: Condvar,
}

impl PeerPageFlight {
    fn covers(&self, pack: &str, offset: usize, len: usize) -> bool {
        self.pack == pack && self.offset <= offset && offset + len <= self.offset + self.len
    }

    fn wait(&self, offset: usize, len: usize, deadline: Instant) -> Result<PeerPageRange> {
        let poisoned = || Error::new(libc::EIO, "peer page range flight poisoned");
        let mut result = self.result.lock().map_err(|_| poisoned())?;
        loop {
            check_peer_page_deadline(deadline)?;
            if let Some(result) = result.as_ref() {
                return result.clone().map(|bytes| PeerPageRange {
                    bytes,
                    start: offset - self.offset,
                    len,
                });
            }
            result = self
                .changed
                .wait_timeout(result, deadline.saturating_duration_since(Instant::now()))
                .map_err(|_| poisoned())?
                .0;
        }
    }
}

type PeerPageFlights = Mutex<Vec<Arc<PeerPageFlight>>>;

struct PeerPageOwner<'a> {
    registry: &'a PeerPageFlights,
    flight: Arc<PeerPageFlight>,
    finished: bool,
}

impl PeerPageOwner<'_> {
    fn finish(&mut self, result: PeerPageResult) {
        // Only existing followers may observe a completed result. New requests
        // can find an active flight or begin their own verified range read.
        self.registry
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .retain(|flight| !Arc::ptr_eq(flight, &self.flight));
        *self
            .flight
            .result
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(result);
        self.finished = true;
        self.flight.changed.notify_all();
    }
}

impl Drop for PeerPageOwner<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.finish(Err(Error::new(libc::EIO, "peer page range owner stopped")));
        }
    }
}

fn check_peer_page_deadline(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(Error::new(
            libc::ETIMEDOUT,
            "peer page batch deadline exceeded",
        ));
    }
    Ok(())
}

static TEMP: AtomicU64 = AtomicU64::new(0);
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    write_atomic(path, data, true)
}
fn write_atomic(path: &Path, data: &[u8], durable: bool) -> Result<()> {
    write_atomic_checked(path, data, durable, |_| Ok(()))
}
fn write_atomic_checked(
    path: &Path,
    data: &[u8],
    durable: bool,
    check_staging: impl FnOnce(&fs::File) -> Result<()>,
) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::new(libc::EINVAL, "no parent"))?;
    if durable {
        fs::create_dir_all(parent)?;
    }
    let tmp = parent.join(format!(
        ".dtfs-{}-{}",
        std::process::id(),
        TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
    let result = (|| {
        f.write_all(data)?;
        if durable {
            f.sync_all()?;
        }
        check_staging(&f)?;
        fs::rename(&tmp, path)?;
        if durable {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
fn safe_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.starts_with('/')
        || key
            .split('/')
            .any(|s| s == ".." || s == "." || s.is_empty())
    {
        Err(Error::new(libc::EINVAL, "invalid object key"))
    } else {
        Ok(())
    }
}
/// Read immutable objects without Vec growth beyond the admitted byte bound.
fn read_bounded(mut reader: impl Read, max: usize, length: Option<u64>) -> Result<Vec<u8>> {
    let size = match length {
        Some(n) if n > max as u64 => {
            return Err(Error::new(libc::EFBIG, "object exceeds configured bound"))
        }
        Some(n) => n as usize,
        None => max,
    };
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|_| Error::new(libc::ENOMEM, "object allocation"))?;
    bytes.resize(size, 0);
    let mut used = 0;
    while used < size {
        match reader.read(&mut bytes[used..]) {
            Ok(0) => break,
            Ok(n) => used += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let mut extra = [0u8; 1];
    loop {
        match reader.read(&mut extra) {
            Ok(0) => break,
            Ok(_) => {
                return Err(Error::new(
                    libc::EFBIG,
                    "immutable object exceeded read bound",
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    bytes.truncate(used);
    Ok(bytes)
}

pub struct FileBackend {
    root: PathBuf,
    dirty_data: AtomicBool,
}
impl FileBackend {
    pub fn new(root: PathBuf) -> Result<Self> {
        fs::create_dir_all(&root)?;
        Ok(Self {
            root,
            dirty_data: AtomicBool::new(false),
        })
    }
}
impl Backend for FileBackend {
    fn exists(&self, key: &str) -> Result<bool> {
        safe_key(key)?;
        Ok(self.root.join(key).is_file())
    }

    fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
        safe_key(key)?;
        let f = fs::File::open(self.root.join(key))?;
        if f.metadata()?.len() > max as u64 {
            return Err(Error::new(libc::EFBIG, "object exceeds configured bound"));
        }
        let mut v = Vec::new();
        v.try_reserve(max.min(f.metadata()?.len() as usize))
            .map_err(|_| Error::new(libc::ENOMEM, "object allocation"))?;
        f.take(max as u64 + 1).read_to_end(&mut v)?;
        if v.len() > max {
            return Err(Error::new(libc::EFBIG, "object grew over bound"));
        }
        Ok(v)
    }
    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        safe_key(key)?;
        let end = range_end(offset, len)?;
        let mut file = fs::File::open(self.root.join(key))?;
        let size = file.metadata()?.len();
        if size > DIRECT_MAX_PACK_BYTES as u64 || end > size {
            return Err(Error::new(libc::EIO, "pack range outside file"));
        }
        file.seek(SeekFrom::Start(offset))?;
        let bytes = read_bounded(file.take(len as u64), len, Some(len as u64))?;
        if bytes.len() != len {
            return Err(Error::new(libc::EIO, "short pack range"));
        }
        Ok(bytes)
    }
    fn get_prefix(&self, key: &str, len: usize) -> Result<Vec<u8>> {
        safe_key(key)?;
        let file = fs::File::open(self.root.join(key))?;
        Ok(read_bounded(file.take(len as u64), len, None)?)
    }
    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        safe_key(key)?;
        let path = self.root.join(key);
        if key.starts_with("chunks/") || key.starts_with("group-packs/") {
            // Defer durability of data objects to the single pre-publish
            // `flush_data_barrier` so a 2,000-chunk checkpoint pays 1
            // filesystem barrier instead of 4,000 serialized file+dir fsyncs.
            if let Some(parent) = path.parent() {
                if !parent.is_dir() {
                    fs::create_dir_all(parent)?;
                }
            }
            write_atomic(&path, value, false)?;
            self.dirty_data.store(true, Ordering::Release);
            return Ok(());
        }
        atomic_write(&path, value)
    }
    fn flush_data_barrier(&self) -> Result<()> {
        if !self.dirty_data.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(root) = fs::File::open(&self.root) {
                let rc = unsafe { libc::syncfs(root.as_raw_fd()) };
                if rc == 0 {
                    return Ok(());
                }
            }
        }
        for sub in ["chunks", "group-packs"] {
            let dir = self.root.join(sub);
            if dir.is_dir() {
                let _ = fs::File::open(dir).and_then(|f| f.sync_all());
            }
        }
        Ok(())
    }
    fn get_versioned(&self, key: &str, max: usize) -> Result<(Vec<u8>, Option<ObjectVersion>)> {
        let bytes = self.get(key, max)?;
        let version = ObjectVersion::new(format!("sha256:{}", digest(&bytes)));
        Ok((bytes, Some(version)))
    }
    fn put_conditional(
        &self,
        key: &str,
        value: Vec<u8>,
        precondition: PutPrecondition<'_>,
    ) -> Result<ConditionalPut> {
        safe_key(key)?;
        // FileBackend serves local single-authority deployments and in-process
        // tests. Serializing check+rename inside this process is a real
        // compare-and-swap there; it is not a multi-host protocol (unlike the
        // S3 conditional PUT path), which is exactly what the trait contract
        // documents.
        static LOCAL_CAS: Mutex<()> = Mutex::new(());
        let _guard = LOCAL_CAS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let path = self.root.join(key);
        match precondition {
            PutPrecondition::Absent => {
                if path.is_file() {
                    return Ok(ConditionalPut::Conflict);
                }
            }
            PutPrecondition::Version(expected) => {
                let current = match fs::metadata(&path) {
                    Ok(meta) if meta.len() > (1 << 20) => {
                        return Err(Error::new(
                            libc::EFBIG,
                            "conditional target exceeds local read bound",
                        ))
                    }
                    Ok(_) => fs::read(&path)?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(ConditionalPut::Conflict)
                    }
                    Err(error) => return Err(error.into()),
                };
                if ObjectVersion::new(format!("sha256:{}", digest(&current))) != *expected {
                    return Ok(ConditionalPut::Conflict);
                }
            }
        }
        let version = ObjectVersion::new(format!("sha256:{}", digest(&value)));
        atomic_write(&path, &value)?;
        Ok(ConditionalPut::Stored(Some(version)))
    }
    fn name(&self) -> &str {
        "file"
    }
    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let base = self.root.join(prefix);
        if !base.exists() {
            return Ok(out);
        }
        for entry in walkdir_keys(&base)? {
            let relative = entry
                .strip_prefix(&self.root)
                .map_err(|_| Error::new(libc::EIO, "listing escaped backend root"))?;
            out.push(relative.to_string_lossy().into_owned());
        }
        out.sort();
        Ok(out)
    }
    fn list_prefix_meta(&self, prefix: &str) -> Result<Vec<ListedObject>> {
        let mut out = Vec::new();
        let base = self.root.join(prefix);
        if !base.exists() {
            return Ok(out);
        }
        for entry in walkdir_keys(&base)? {
            let meta = match fs::metadata(&entry) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let relative = entry
                .strip_prefix(&self.root)
                .map_err(|_| Error::new(libc::EIO, "listing escaped backend root"))?;
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
                .unwrap_or(0);
            out.push(ListedObject {
                key: relative.to_string_lossy().into_owned(),
                size: meta.len(),
                mtime_ns,
            });
        }
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }
    fn delete_batch(&self, keys: &[String]) -> Result<()> {
        for key in keys {
            safe_key(key)?;
            match fs::remove_file(self.root.join(key)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}
fn walkdir_keys(dir: &std::path::Path) -> Result<Vec<std::path::PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            files.extend(walkdir_keys(&path)?);
        } else if path.is_file() {
            files.push(path);
        }
    }
    Ok(files)
}
#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub prefix: String,
    pub region: String,
    pub access_key_env: String,
    pub secret_key_env: String,
}
const S3_MAX_TRANSIENT_RETRIES: usize = 3;
const S3_RETRY_BASE_MS: u64 = 50;
const S3_RETRY_MAX_AFTER_SECS: u64 = 2;
const S3_DRAIN_MAX_BYTES: u64 = 64 * 1024;

/// Consume a bounded error/empty HTTP body so reqwest can return the TCP
/// socket to its keep-alive pool instead of closing and re-handshaking TLS.
fn drain_s3_response(mut response: reqwest::blocking::Response) {
    let mut sink = std::io::sink();
    let _ = std::io::copy(&mut response.by_ref().take(S3_DRAIN_MAX_BYTES), &mut sink);
}

fn is_retryable_s3_status(status: u16, has_precondition: bool) -> bool {
    status == 429 || ((500..=599).contains(&status) && !(status == 501 && has_precondition))
}

fn s3_retry_delay(attempt: usize, response: &reqwest::blocking::Response) -> Duration {
    if let Some(secs) = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        return Duration::from_secs(secs.min(S3_RETRY_MAX_AFTER_SECS));
    }
    Duration::from_millis(S3_RETRY_BASE_MS.saturating_mul(1u64 << attempt.min(4)))
}

pub struct S3Backend {
    pub(crate) initializing_layout: bool,
    pub(crate) sharded: bool,
    exact_deletes: AtomicBool,
    put_bytes: AtomicU64,
    puts: AtomicU64,
    max_retries: usize,
    cfg: S3Config,
    access: String,
    secret: String,
    http: reqwest::blocking::Client,
}
struct SharedUpload(Arc<Vec<u8>>);

impl AsRef<[u8]> for SharedUpload {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

fn hmac(key: &[u8], value: &str) -> Vec<u8> {
    let mut h = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts arbitrary key lengths");
    h.update(value.as_bytes());
    h.finalize().into_bytes().to_vec()
}
fn encode(input: &str) -> String {
    let mut out = String::new();
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~/".contains(&b) {
            out.push(b as char)
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
impl S3Backend {
    /// Return a process-shared pooled blocking HTTP client configured for
    /// high-throughput keep-alive BOS I/O across all S3 shard backends.
    pub fn shared_http_client() -> Result<reqwest::blocking::Client> {
        static CLIENT: std::sync::OnceLock<reqwest::blocking::Client> = std::sync::OnceLock::new();
        if let Some(client) = CLIENT.get() {
            return Ok(client.clone());
        }
        let client = reqwest::blocking::Client::builder()
            .pool_max_idle_per_host(64)
            .pool_idle_timeout(std::time::Duration::from_secs(90))
            .tcp_nodelay(true)
            .timeout(std::time::Duration::from_secs(30))
            .connect_timeout(std::time::Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| Error::new(libc::EIO, "S3 HTTP client initialization"))?;
        let _ = CLIENT.set(client.clone());
        Ok(CLIENT.get().cloned().unwrap_or(client))
    }

    fn validate_and_load_creds(cfg: &S3Config) -> Result<(String, String)> {
        if cfg.bucket.is_empty()
            || cfg.bucket.contains('/')
            || cfg.prefix.split('/').any(|x| x == "..")
        {
            return Err(Error::new(libc::EINVAL, "invalid S3 bucket/prefix"));
        }
        let access = std::env::var(&cfg.access_key_env)
            .map_err(|_| Error::new(libc::EACCES, "missing S3 access key environment"))?;
        let secret = std::env::var(&cfg.secret_key_env)
            .map_err(|_| Error::new(libc::EACCES, "missing S3 secret key environment"))?;
        Ok((access, secret))
    }

    pub fn new(cfg: S3Config) -> Result<Self> {
        let (access, secret) = Self::validate_and_load_creds(&cfg)?;
        let http = Self::shared_http_client()?;
        Ok(Self {
            initializing_layout: false,
            sharded: false,
            exact_deletes: AtomicBool::new(false),
            put_bytes: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            max_retries: S3_MAX_TRANSIENT_RETRIES,
            cfg,
            access,
            secret,
            http,
        })
    }

    pub fn new_with_http(cfg: S3Config, http: reqwest::blocking::Client) -> Result<Self> {
        let (access, secret) = Self::validate_and_load_creds(&cfg)?;
        Ok(Self {
            initializing_layout: false,
            sharded: false,
            exact_deletes: AtomicBool::new(false),
            put_bytes: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            max_retries: S3_MAX_TRANSIENT_RETRIES,
            cfg,
            access,
            secret,
            http,
        })
    }

    /// PUT an object using an already-computed SHA-256 hex digest to avoid a
    /// duplicate full-payload hash during SigV4 signing.
    pub fn put_prehashed(&self, key: &str, value: Bytes, sha256_hex: &str) -> Result<()> {
        if !is_valid_digest(sha256_hex) {
            return Err(Error::new(libc::EINVAL, "invalid prehashed SHA-256 digest"));
        }
        let response = self.request("PUT", key, value, None, Some(sha256_hex))?;
        drain_s3_response(response);
        Ok(())
    }
    fn request(
        &self,
        method: &str,
        key: &str,
        body: Bytes,
        range: Option<(u64, usize)>,
        payload_hash: Option<&str>,
    ) -> Result<reqwest::blocking::Response> {
        self.request_with(method, key, body, range, payload_hash, None)
    }
    /// Signed SigV4 request. `precondition` adds a signed `If-Match` /
    /// `If-None-Match` guard used by the durable-root publication fence; the
    /// legacy layout-initialization guard stays in place for its marker
    /// objects.
    fn request_with(
        &self,
        method: &str,
        key: &str,
        body: Bytes,
        range: Option<(u64, usize)>,
        payload_hash: Option<&str>,
        precondition: Option<PutPrecondition<'_>>,
    ) -> Result<reqwest::blocking::Response> {
        safe_key(key)?;
        let suffix = format!(
            "{}/{}/{}",
            self.cfg.bucket,
            self.cfg.prefix.trim_matches('/'),
            key
        )
        .replace("//", "/");
        let url = format!(
            "{}/{}",
            self.cfg.endpoint.trim_end_matches('/'),
            encode(&suffix)
        );
        let parsed = reqwest::Url::parse(&url)
            .map_err(|_| Error::new(libc::EINVAL, "invalid S3 endpoint"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() || parsed.query().is_some()
        {
            return Err(Error::new(
                libc::EINVAL,
                "endpoint cannot contain credentials/query",
            ));
        }
        let host = match parsed.port() {
            Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
            None => parsed.host_str().unwrap_or("").to_owned(),
        };
        let hash = payload_hash
            .map(Cow::Borrowed)
            .unwrap_or_else(|| Cow::Owned(digest(&body)));
        let create_only = precondition.is_none()
            && self.initializing_layout
            && method == "PUT"
            && matches!(
                key,
                crate::bos::layout::LAYOUT_KEY | crate::bos::layout::READY_KEY | "metadata/current"
            );
        // Guard headers must be sorted into the SigV4 canonical header block
        // (`host` < `if-*` < `x-amz-*`) and listed in SignedHeaders.
        let guard = match precondition {
            Some(PutPrecondition::Absent) => Some(("if-none-match", "*".to_string())),
            Some(PutPrecondition::Version(version)) => {
                Some(("if-match", version.as_str().to_string()))
            }
            None if create_only => Some(("if-none-match", "*".to_string())),
            None => None,
        };
        let (guard_block, signed) = match &guard {
            Some((name, value)) => (
                format!("{name}:{value}\n"),
                if *name == "if-match" {
                    "host;if-match;x-amz-content-sha256;x-amz-date"
                } else {
                    "host;if-none-match;x-amz-content-sha256;x-amz-date"
                },
            ),
            None => (String::new(), "host;x-amz-content-sha256;x-amz-date"),
        };
        let range_header = match range {
            Some((offset, len)) => {
                let end = range_end(offset, len)?;
                Some(format!("bytes={offset}-{}", end - 1))
            }
            None => None,
        };
        let m = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|_| Error::new(libc::EINVAL, "method"))?;
        let payload_bytes = body.len() as u64;
        for attempt in 0..=self.max_retries {
            let now = time::OffsetDateTime::now_utc();
            let date = now
                .format(time::macros::format_description!("[year][month][day]"))
                .map_err(|_| Error::new(libc::EIO, "date"))?;
            let stamp = now
                .format(time::macros::format_description!(
                    "[year][month][day]T[hour][minute][second]Z"
                ))
                .map_err(|_| Error::new(libc::EIO, "date"))?;
            let headers = format!(
                "host:{host}\n{guard_block}x-amz-content-sha256:{hash}\nx-amz-date:{stamp}\n"
            );
            let canonical = format!("{method}\n{}\n\n{headers}\n{signed}\n{hash}", parsed.path());
            let scope = format!("{date}/{}/s3/aws4_request", self.cfg.region);
            let text = format!(
                "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
                digest(canonical.as_bytes())
            );
            let kd = hmac(format!("AWS4{}", self.secret).as_bytes(), &date);
            let kr = hmac(&kd, &self.cfg.region);
            let ks = hmac(&kr, "s3");
            let k = hmac(&ks, "aws4_request");
            let signature = hex::encode(hmac(&k, &text));
            let auth = format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
                self.access
            );
            let mut request = self
                .http
                .request(m.clone(), parsed.clone())
                .header("host", &host)
                .header("x-amz-date", &stamp)
                .header("x-amz-content-sha256", hash.as_ref())
                .header("authorization", auth)
                .body(body.clone());
            if let Some((name, value)) = &guard {
                request = request.header(*name, value);
            }
            if let Some(ref range_hdr) = range_header {
                request = request.header("range", range_hdr);
            }
            let response = request
                .send()
                .map_err(|_| Error::new(libc::EHOSTUNREACH, "S3 transport failure"))?;
            let status = response.status().as_u16();
            if precondition.is_some() {
                match status {
                    // Precondition failed: the object is unchanged.
                    409 | 412 => {
                        drain_s3_response(response);
                        return Err(Error::new(libc::EEXIST, "S3 conditional write conflict"));
                    }
                    // Some S3-compatible backends reject the conditional headers
                    // themselves. That is a capability answer, not a transport
                    // fault: the caller falls back to the epoch protocol.
                    400 | 405 | 501 => {
                        drain_s3_response(response);
                        return Err(Error::new(
                            libc::ENOTSUP,
                            "S3 conditional write unsupported",
                        ));
                    }
                    _ => {}
                }
            } else if status == 412 {
                drain_s3_response(response);
                return Err(Error::new(libc::EEXIST, "S3 conditional write conflict"));
            }
            if status == 404 {
                drain_s3_response(response);
                return Err(Error::new(libc::ENOENT, "S3 object missing"));
            }
            if !response.status().is_success() {
                let retryable = is_retryable_s3_status(status, precondition.is_some());
                let delay = if retryable && attempt < self.max_retries {
                    Some(s3_retry_delay(attempt, &response))
                } else {
                    None
                };
                drain_s3_response(response);
                if let Some(wait) = delay {
                    thread::sleep(wait);
                    continue;
                }
                return Err(Error::new(libc::EIO, format!("S3 returned {status}")));
            }
            if method == "PUT" {
                self.put_bytes.fetch_add(payload_bytes, Ordering::Relaxed);
                self.puts.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(response);
        }
        Err(Error::new(libc::EIO, "S3 retry loop exhausted"))
    }
}

fn encode_query(input: &str) -> String {
    // AWS SigV4 canonical query encoding: unreserved except alnum -_.~,
    // '/' must be percent-encoded here (unlike path encoding above).
    let mut out = String::new();
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char)
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
fn canonical_query(pairs: &[(String, String)]) -> String {
    let mut encoded: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| (encode_query(k), encode_query(v)))
        .collect();
    encoded.sort();
    encoded
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
/// Deserialize every Contents/Key and the truncation flag; malformed XML
/// cannot be mistaken for an empty prefix during initialization or GC.
fn parse_list_objects(body: &str) -> Result<(Vec<String>, bool, Option<String>)> {
    let (items, truncated, next) = parse_list_objects_meta(body)?;
    Ok((items.into_iter().map(|obj| obj.key).collect(), truncated, next))
}

fn parse_list_objects_meta(body: &str) -> Result<(Vec<ListedObject>, bool, Option<String>)> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Object {
        key: String,
        #[serde(default)]
        size: u64,
        #[serde(default)]
        last_modified: Option<String>,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Listing {
        is_truncated: bool,
        #[serde(default)]
        contents: Vec<Object>,
        next_continuation_token: Option<String>,
    }
    let page: Listing = quick_xml::de::from_str(body)
        .map_err(|_| Error::new(libc::EIO, "malformed ListObjectsV2 response"))?;
    if page.is_truncated && page.next_continuation_token.as_deref().is_none_or(str::is_empty) {
        return Err(Error::new(libc::EIO, "truncated listing without token"));
    }
    let out = page
        .contents
        .into_iter()
        .map(|obj| ListedObject {
            key: obj.key,
            size: obj.size,
            mtime_ns: obj
                .last_modified
                .as_deref()
                .map(parse_iso8601_ns)
                .unwrap_or(0),
        })
        .collect();
    Ok((out, page.is_truncated, page.next_continuation_token))
}
impl S3Backend {
    /// Bucket-level request (ListObjectsV2 / DeleteObjects) with SigV4
    /// canonical query signing. Returns the bounded response body text.
    fn bucket_request(
        &self,
        method: &str,
        query: &[(String, String)],
        body: Bytes,
    ) -> Result<String> {
        let uri = format!("/{}", self.cfg.bucket);
        let cq = canonical_query(query);
        let endpoint = self.cfg.endpoint.trim_end_matches('/');
        let url = if cq.is_empty() {
            format!("{endpoint}{uri}")
        } else {
            format!("{endpoint}{uri}?{cq}")
        };
        let parsed = reqwest::Url::parse(&url)
            .map_err(|_| Error::new(libc::EINVAL, "invalid S3 endpoint"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(Error::new(
                libc::EINVAL,
                "endpoint cannot contain credentials",
            ));
        }
        let host = match parsed.port() {
            Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
            None => parsed.host_str().unwrap_or("").to_owned(),
        };
        let hash = digest(&body);
        let content_md5 = (method == "POST")
            .then(|| base64::engine::general_purpose::STANDARD.encode(md5::Md5::digest(&body)));
        let m = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|_| Error::new(libc::EINVAL, "method"))?;
        for attempt in 0..=self.max_retries {
            let now = time::OffsetDateTime::now_utc();
            let date = now
                .format(time::macros::format_description!("[year][month][day]"))
                .map_err(|_| Error::new(libc::EIO, "date"))?;
            let stamp = now
                .format(time::macros::format_description!(
                    "[year][month][day]T[hour][minute][second]Z"
                ))
                .map_err(|_| Error::new(libc::EIO, "date"))?;
            let mut headers = format!("host:{host}\nx-amz-content-sha256:{hash}\nx-amz-date:{stamp}\n");
            let mut signed = "host;x-amz-content-sha256;x-amz-date";
            if let Some(checksum) = &content_md5 {
                headers.insert_str(0, &format!("content-md5:{checksum}\n"));
                signed = "content-md5;host;x-amz-content-sha256;x-amz-date";
            }
            let canonical = format!("{method}\n{uri}\n{cq}\n{headers}\n{signed}\n{hash}");
            let scope = format!("{date}/{}/s3/aws4_request", self.cfg.region);
            let text = format!(
                "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
                digest(canonical.as_bytes())
            );
            let kd = hmac(format!("AWS4{}", self.secret).as_bytes(), &date);
            let kr = hmac(&kd, &self.cfg.region);
            let ks = hmac(&kr, "s3");
            let k = hmac(&ks, "aws4_request");
            let signature = hex::encode(hmac(&k, &text));
            let auth = format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
                self.access
            );
            let mut request = self
                .http
                .request(m.clone(), parsed.clone())
                .header("host", &host)
                .header("x-amz-date", &stamp)
                .header("x-amz-content-sha256", &hash)
                .header("authorization", auth)
                .body(body.clone());
            if let Some(checksum) = &content_md5 {
                request = request.header("content-md5", checksum);
            }
            let response = request
                .send()
                .map_err(|_| Error::new(libc::EHOSTUNREACH, "S3 transport failure"))?;
            let status = response.status().as_u16();
            if !response.status().is_success() {
                let retryable = is_retryable_s3_status(status, false);
                let delay = if retryable && attempt < self.max_retries {
                    Some(s3_retry_delay(attempt, &response))
                } else {
                    None
                };
                drain_s3_response(response);
                if let Some(wait) = delay {
                    thread::sleep(wait);
                    continue;
                }
                return Err(Error::new(
                    if status == 403 { libc::EACCES } else { libc::EIO },
                    format!("S3 returned {status}"),
                ));
            }
            let bytes = read_bounded(response, 4 << 20, None)?;
            return String::from_utf8(bytes)
                .map_err(|_| Error::new(libc::EIO, "non-utf8 S3 response"));
        }
        Err(Error::new(libc::EIO, "S3 bucket retry loop exhausted"))
    }
    fn delete_exact(&self, keys: &[String]) -> Result<()> {
        for key in keys {
            match self.request("DELETE", key, Bytes::new(), None, None) {
                Ok(resp) => drain_s3_response(resp),
                Err(e) if e.code == libc::ENOENT => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    /// Probe only the configured physical prefix, including objects of other classes.
    pub(crate) fn prefix_empty(&self) -> Result<bool> {
        let query = [
            ("list-type".into(), "2".into()),
            ("prefix".into(), self.object_prefix()),
            ("max-keys".into(), "1".into()),
        ];
        let body = self.bucket_request("GET", &query, Bytes::new())?;
        let (keys, truncated, _) = parse_list_objects(&body)?;
        Ok(keys.is_empty() && !truncated)
    }
    fn object_prefix(&self) -> String {
        let base = self.cfg.prefix.trim_matches('/');
        if base.is_empty() {
            String::new()
        } else {
            format!("{base}/")
        }
    }
}

/// Bounded S3 GET body read (shared by `get` and `get_versioned`).
fn read_s3_response(response: reqwest::blocking::Response, max: usize) -> Result<Vec<u8>> {
    if let Some(length) = response.content_length() {
        if length > max as u64 {
            return Err(Error::new(libc::EFBIG, "S3 object exceeds budget"));
        }
        return read_bounded(response, max, Some(length));
    }
    let mut out = Vec::new();
    response.take(max as u64 + 1).read_to_end(&mut out)?;
    if out.len() > max {
        return Err(Error::new(libc::EFBIG, "S3 response exceeds budget"));
    }
    Ok(out)
}

impl Backend for S3Backend {
    fn exists(&self, key: &str) -> Result<bool> {
        match self.request("HEAD", key, Bytes::new(), None, None) {
            Ok(_) => Ok(true),
            Err(e) if e.code == libc::ENOENT => Ok(false),
            Err(e) => Err(e),
        }
    }
    fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
        let response = self.request("GET", key, Bytes::new(), None, None)?;
        read_s3_response(response, max)
    }
    fn get_versioned(&self, key: &str, max: usize) -> Result<(Vec<u8>, Option<ObjectVersion>)> {
        let response = self.request("GET", key, Bytes::new(), None, None)?;
        let version = response
            .headers()
            .get("etag")
            .and_then(|value| value.to_str().ok())
            .map(ObjectVersion::new);
        Ok((read_s3_response(response, max)?, version))
    }
    fn put_conditional(
        &self,
        key: &str,
        value: Vec<u8>,
        precondition: PutPrecondition<'_>,
    ) -> Result<ConditionalPut> {
        let response = match self.request_with(
            "PUT",
            key,
            Bytes::from(value),
            None,
            None,
            Some(precondition),
        ) {
            Ok(response) => response,
            Err(error) if error.code == libc::EEXIST => return Ok(ConditionalPut::Conflict),
            Err(error) if error.code == libc::ENOTSUP => return Ok(ConditionalPut::Unsupported),
            Err(error) => return Err(error),
        };
        let version = response
            .headers()
            .get("etag")
            .and_then(|value| value.to_str().ok())
            .map(ObjectVersion::new);
        drain_s3_response(response);
        Ok(ConditionalPut::Stored(version))
    }
    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        let end = range_end(offset, len)?;
        let response = self.request("GET", key, Bytes::new(), Some((offset, len)), None)?;
        let header = response
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| Error::new(libc::EIO, "missing pack Content-Range"))?;
        let prefix = format!("bytes {offset}-{}/", end - 1);
        let total = header
            .strip_prefix(&prefix)
            .and_then(|n| n.parse::<u64>().ok());
        if response.status().as_u16() != 206
            || total.is_none_or(|total| total < end || total > DIRECT_MAX_PACK_BYTES as u64)
            || response.content_length() != Some(len as u64)
        {
            drain_s3_response(response);
            return Err(Error::new(libc::EIO, "invalid pack range response"));
        }
        let bytes = read_bounded(response, len, Some(len as u64))?;
        if bytes.len() != len {
            return Err(Error::new(libc::EIO, "short pack range response"));
        }
        Ok(bytes)
    }
    fn get_prefix(&self, key: &str, len: usize) -> Result<Vec<u8>> {
        let response = self.request("GET", key, Bytes::new(), Some((0, len)), None)?;
        if response.status().as_u16() != 206 {
            drain_s3_response(response);
            return Err(Error::new(libc::EIO, "invalid prefix range response"));
        }
        Ok(read_bounded(response, len, None)?)
    }
    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        let response = self.request("PUT", key, Bytes::copy_from_slice(value), None, None)?;
        drain_s3_response(response);
        Ok(())
    }
    fn put_owned(&self, key: &str, value: Vec<u8>) -> Result<()> {
        let response = self.request("PUT", key, Bytes::from(value), None, None)?;
        drain_s3_response(response);
        Ok(())
    }
    fn put_content_addressed(&self, prefix: &str, value: Vec<u8>) -> Result<String> {
        let hash = digest(&value);
        let response = self.request(
            "PUT",
            &format!("{prefix}/{hash}"),
            Bytes::from(value),
            None,
            Some(&hash),
        )?;
        drain_s3_response(response);
        Ok(hash)
    }
    fn put_shared(&self, key: &str, value: Arc<Vec<u8>>) -> Result<()> {
        let response = self.request(
            "PUT",
            key,
            Bytes::from_owner(SharedUpload(value)),
            None,
            None,
        )?;
        drain_s3_response(response);
        Ok(())
    }
    fn append_metrics(&self, out: &mut String) {
        use std::fmt::Write;
        let label = self.cfg.bucket.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
        let _ = writeln!(out, "dtfs_bos_put_bytes{{bucket=\"{label}\"}} {}", self.put_bytes.load(Ordering::Relaxed));
        let _ = writeln!(out, "dtfs_bos_put_requests_total{{bucket=\"{label}\"}} {}", self.puts.load(Ordering::Relaxed));
    }
    fn name(&self) -> &str {
        "s3"
    }
    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        Ok(self
            .list_prefix_meta(prefix)?
            .into_iter()
            .map(|item| item.key)
            .collect())
    }
    fn list_prefix_meta(&self, prefix: &str) -> Result<Vec<ListedObject>> {
        if prefix.is_empty()
            || prefix.starts_with('/')
            || prefix.split('/').any(|seg| seg == ".." || seg == ".")
            || prefix.contains("//")
        {
            return Err(Error::new(libc::EINVAL, "invalid list prefix"));
        }
        let base = self.object_prefix();
        let full = format!("{base}{prefix}");
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..10_000 {
            let mut query = vec![
                ("list-type".to_string(), "2".to_string()),
                ("prefix".to_string(), full.clone()),
                ("max-keys".to_string(), "1000".to_string()),
            ];
            if let Some(t) = &token {
                query.push(("continuation-token".to_string(), t.clone()));
            }
            let body = self.bucket_request("GET", &query, Bytes::new())?;
            let (items, truncated, next) = parse_list_objects_meta(&body)?;
            for item in items {
                let relative = match item.key.strip_prefix(&base) {
                    Some(rest) if !rest.is_empty() => rest,
                    _ => return Err(Error::new(libc::EIO, "listing escaped configured prefix")),
                };
                if !relative.starts_with(prefix) {
                    return Err(Error::new(libc::EIO, "listing returned key outside requested prefix"));
                }
                out.push(ListedObject {
                    key: relative.to_string(),
                    size: item.size,
                    mtime_ns: item.mtime_ns,
                });
            }
            if !truncated {
                return Ok(out);
            }
            token = next;
        }
        Err(Error::new(libc::EIO, "listing exceeded page budget"))
    }
    fn delete_batch(&self, keys: &[String]) -> Result<()> {
        for key in keys {
            safe_key(key)?;
        }
        let base = self.object_prefix();
        for batch in keys.chunks(1000) {
            if self.exact_deletes.load(Ordering::Relaxed) {
                self.delete_exact(batch)?;
                continue;
            }
            let mut xml = String::from("<Delete><Quiet>true</Quiet>");
            for key in batch {
                xml.push_str("<Object><Key>");
                xml.push_str(&xml_escape(&format!("{base}{key}")));
                xml.push_str("</Key></Object>");
            }
            xml.push_str("</Delete>");
            let result = match self.bucket_request(
                "POST",
                &[("delete".to_string(), String::new())],
                Bytes::from(xml),
            ) {
                Ok(result) => result,
                Err(e) if self.sharded && e.code == libc::EACCES => {
                    // BOS can authorize prefix-scoped DeleteObject while
                    // denying DeleteObjects at the shared bucket root.
                    self.delete_exact(batch)?;
                    self.exact_deletes.store(true, Ordering::Relaxed);
                    continue;
                }
                Err(e) => return Err(e),
            };
            if !result.contains("<DeleteResult") || result.contains("<Error>") || result.contains("<Error ") {
                return Err(Error::new(libc::EIO, "S3 delete batch rejected one or more objects"));
            }
        }
        Ok(())
    }
}
struct Cached {
    bytes: Arc<Vec<u8>>,
    _reservation: Reservation,
    tick: u64,
    volatile: bool,
    /// True only while a verified copy of this digest is known to exist in the
    /// local disk cache (`self.root.join(id)`). Clean RAM-only entries
    /// (loaded from BOS or marked durable after a volatile upload) have
    /// `on_disk == false` and must not bypass disk staging when non-durable.
    on_disk: bool,
    preupload: Option<Arc<Mutex<bool>>>,
}
impl Cached {
    fn extent_upload(&mut self) -> Option<VolatileExtentUpload> {
        if self.bytes.len() != CHUNK || (!self.volatile && self.preupload.is_none()) {
            return None;
        }
        let uploaded = self
            .preupload
            .get_or_insert_with(|| Arc::new(Mutex::new(false)));
        Some(VolatileExtentUpload {
            bytes: self.bytes.clone(),
            uploaded: uploaded.clone(),
        })
    }
}
struct Cache {
    items: BTreeMap<Arc<str>, Cached>,
    clean_by_age: BTreeMap<u64, Arc<str>>,
    tick: u64,
    volatile_bytes: u64,
}
impl Cache {
    fn next_tick(&mut self) -> u64 {
        if self.tick == u64::MAX {
            // Preserve age ordering when compacting the clock.
            let mut entries: Vec<_> = self.items.iter_mut().collect();
            entries.sort_unstable_by_key(|(_, entry)| entry.tick);
            self.clean_by_age.clear();
            self.tick = 0;
            for (id, entry) in entries {
                self.tick += 1;
                entry.tick = self.tick;
                if !entry.volatile {
                    self.clean_by_age.insert(entry.tick, id.clone());
                }
            }
        }
        self.tick += 1;
        self.tick
    }

    fn touch(&mut self, id: &str) -> Option<&Cached> {
        let tick = self.next_tick();
        let entry = self.items.get_mut(id)?;
        if !entry.volatile {
            let key = self
                .clean_by_age
                .remove(&entry.tick)
                .expect("resident clean entry has an eviction key");
            self.clean_by_age.insert(tick, key);
        }
        entry.tick = tick;
        Some(entry)
    }

    fn insert(
        &mut self,
        id: &str,
        bytes: Arc<Vec<u8>>,
        reservation: Reservation,
        volatile: bool,
        on_disk: bool,
    ) {
        let tick = self.next_tick();
        let key = Arc::<str>::from(id);
        if volatile {
            self.volatile_bytes += bytes.capacity() as u64;
        } else {
            self.clean_by_age.insert(tick, key.clone());
        }
        let previous = self.items.insert(
            key,
            Cached {
                bytes,
                _reservation: reservation,
                tick,
                volatile,
                on_disk,
                preupload: None,
            },
        );
        debug_assert!(previous.is_none(), "cache insertion requires a miss");
    }

    /// Re-pin a clean RAM-only entry back to volatile when a non-durable write
    /// matches its digest and it fits within `volatile_cap`. Prevents clean
    /// eviction from losing the only copy of an uncheckpointed chunk.
    fn try_promote_volatile(&mut self, id: &str, volatile_cap: u64) -> bool {
        let Some(entry) = self.items.get_mut(id) else {
            return false;
        };
        if entry.volatile {
            return true;
        }
        let charge = entry.bytes.capacity() as u64;
        if self
            .volatile_bytes
            .checked_add(charge)
            .is_none_or(|total| total > volatile_cap)
        {
            return false;
        }
        self.clean_by_age.remove(&entry.tick);
        self.volatile_bytes += charge;
        entry.volatile = true;
        entry.preupload = None;
        true
    }

    fn remove(&mut self, id: &str) {
        if let Some(entry) = self.items.remove(id) {
            if entry.volatile {
                self.volatile_bytes -= entry.bytes.capacity() as u64;
            } else {
                self.clean_by_age.remove(&entry.tick);
            }
        }
    }

    fn mark_durable(&mut self, id: &str) {
        if let Some((key, entry)) = self
            .items
            .get_key_value(id)
            .filter(|(_, entry)| entry.volatile)
        {
            self.clean_by_age.insert(entry.tick, key.clone());
            self.volatile_bytes -= entry.bytes.capacity() as u64;
            self.items.get_mut(id).expect("same cache entry").volatile = false;
        }
    }

    fn evict_after(&mut self, cursor: &mut Option<u64>) -> bool {
        let start = cursor.map_or(Unbounded, Excluded);
        let mut victim = None;
        for (&tick, id) in self.clean_by_age.range((start, Unbounded)) {
            *cursor = Some(tick);
            // Borrowed bytes retain their reservation and are revisited by
            // the next admission. Volatile bytes never enter this index.
            if Arc::strong_count(&self.items[id.as_ref()].bytes) == 1 {
                victim = Some(id.clone());
                break;
            }
        }
        if let Some(id) = victim {
            self.remove(&id);
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            {
                static EVICT_COUNT: AtomicU64 = AtomicU64::new(0);
                if EVICT_COUNT.fetch_add(1, Ordering::Relaxed) % 8 == 7 {
                    // Return freed arena pages to OS VmRSS under hot-cap churn (A05-C1).
                    unsafe {
                        libc::malloc_trim(0);
                    }
                }
            }
            return true;
        }
        false
    }
}
pub(crate) enum VolatilePut {
    Stored(String),
    Pressure(Vec<u8>),
    Disk(Vec<u8>),
}

/// A full immutable peer extent whose content digest has already been checked.
pub struct VerifiedPeerExtent {
    bytes: Vec<u8>,
    digest: String,
}
impl VerifiedPeerExtent {
    pub fn new(bytes: Vec<u8>, expected: &str) -> Result<Self> {
        if bytes.len() != CHUNK {
            return Err(Error::new(
                libc::EINVAL,
                "peer stage requires one full extent",
            ));
        }
        let digest = digest(&bytes);
        if digest != expected {
            return Err(Error::new(libc::EINVAL, "peer stage digest mismatch"));
        }
        Ok(Self { bytes, digest })
    }
}
enum LocalChunk {
    Missing,
    Oversized(u64),
    Bytes(Vec<u8>),
}

fn read_local_chunk(path: &Path) -> Result<LocalChunk> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LocalChunk::Missing)
        }
        Err(error) => return Err(error.into()),
    };
    let size = file.metadata()?.len();
    if size > CHUNK as u64 {
        return Ok(LocalChunk::Oversized(size));
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size as usize)
        .map_err(|_| Error::new(libc::ENOMEM, "chunk allocation"))?;
    file.take(CHUNK as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > CHUNK {
        return Ok(LocalChunk::Oversized(bytes.len() as u64));
    }
    Ok(LocalChunk::Bytes(bytes))
}

fn read_local_chunk_with_limit(path: &Path, max: usize) -> Result<LocalChunk> {
    if max == CHUNK {
        return read_local_chunk(path);
    }
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LocalChunk::Missing)
        }
        Err(error) => return Err(error.into()),
    };
    let size = file.metadata()?.len();
    if size > max as u64 {
        return Ok(LocalChunk::Oversized(size));
    }
    let bytes = read_bounded(file, max, Some(size))?;
    Ok(LocalChunk::Bytes(bytes))
}

fn local_disk_usage(root: &Path) -> Result<u64> {
    let mut used = 0u64;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            used = used
                .checked_add(entry.metadata()?.len())
                .ok_or_else(|| Error::new(libc::EOVERFLOW, "disk bytes overflow"))?;
        }
    }
    Ok(used)
}

// st_blocks is in 512-byte units on Linux, independently of the FS block size.
const STAT_BLOCK_BYTES: u64 = 512;
const RENAME_HEADROOM_BLOCKS: u64 = 4;

fn allocation_unit(root: &Path) -> Result<u64> {
    let dir = fs::File::open(root)?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // The descriptor is live and fstatvfs initializes the output on success.
    if unsafe { libc::fstatvfs(dir.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let stats = unsafe { stats.assume_init() };
    let block = if stats.f_frsize == 0 {
        stats.f_bsize
    } else {
        stats.f_frsize
    } as u64;
    if block == 0 {
        return Err(Error::new(
            libc::EIO,
            "cache filesystem has no allocation unit",
        ));
    }
    Ok(block)
}

struct PhysicalDisk {
    block: u64,
    limit: u64,
    used: AtomicU64,
    directory: AtomicU64,
    scans: AtomicU64,
    scan_ns: AtomicU64,
}

struct PhysicalStage<'a> {
    disk: &'a PhysicalDisk,
    existing_files: u64,
    replaced_file: u64,
    staged_file: u64,
    directory: u64,
}

impl PhysicalDisk {
    fn new(root: &Path, limit: u64) -> Result<Self> {
        if limit == 0 {
            return Err(Error::new(libc::EINVAL, "zero physical cache limit"));
        }
        let disk = Self {
            block: allocation_unit(root)?,
            limit,
            used: AtomicU64::new(0),
            directory: AtomicU64::new(0),
            scans: AtomicU64::new(0),
            scan_ns: AtomicU64::new(0),
        };
        disk.refresh(root)?;
        if disk.used() > limit {
            return Err(Error::new(
                libc::ENOSPC,
                "existing cache exceeds physical disk budget",
            ));
        }
        Ok(disk)
    }
    fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }
    fn charged(&self, len: u64, allocated_blocks: u64) -> Result<u64> {
        let overflow = || Error::new(libc::EOVERFLOW, "physical cache charge overflow");
        let rounded = len
            .checked_next_multiple_of(self.block)
            .ok_or_else(overflow)?;
        let actual = allocated_blocks
            .checked_mul(STAT_BLOCK_BYTES)
            .ok_or_else(overflow)?;
        // One extra FS block accounts conservatively for inode/extent/dentry overhead.
        rounded
            .max(actual)
            .checked_add(self.block)
            .ok_or_else(overflow)
    }
    fn directory_charge(&self, root: &Path) -> Result<u64> {
        let meta = fs::metadata(root)?;
        self.charged(meta.len(), meta.blocks())
    }
    fn stage_directory_charge(&self, root: &Path) -> Result<u64> {
        let directory = self.directory_charge(root)?;
        self.block
            .checked_mul(RENAME_HEADROOM_BLOCKS)
            .and_then(|headroom| directory.checked_add(headroom))
            .ok_or_else(|| Error::new(libc::ENOSPC, "cache directory staging charge overflow"))
    }
    fn refresh(&self, root: &Path) -> Result<()> {
        let scan = || -> Result<(u64, u64)> {
            let directory = self.directory_charge(root)?;
            let mut used = directory;
            for entry in fs::read_dir(root)? {
                let entry = entry?;
                let ftype = entry.file_type()?;
                if ftype.is_dir()
                    && (entry.file_name() == "metadata" || entry.file_name() == "cold-pages")
                {
                    continue;
                }
                // L1 owns a flat cache. Do not allow untracked subtrees or links.
                if !ftype.is_file() {
                    return Err(Error::new(
                        libc::EINVAL,
                        "physical cache must be a flat directory",
                    ));
                }
                let meta = entry.metadata()?;
                used = used
                    .checked_add(self.charged(meta.len(), meta.blocks())?)
                    .ok_or_else(|| Error::new(libc::EOVERFLOW, "physical cache size overflow"))?;
            }
            Ok((used, directory))
        };
        let started = std::time::Instant::now();
        let result = scan();
        self.scans.fetch_add(1, Ordering::Relaxed);
        self.scan_ns.fetch_add(
            started.elapsed().as_nanos().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
        match result {
            Ok((used, directory)) => {
                self.directory.store(directory, Ordering::Release);
                self.used.store(used, Ordering::Release);
                Ok(())
            }
            Err(error) => {
                // Fail closed until a successful scan can reconstruct the charge.
                self.directory.store(0, Ordering::Release);
                self.used.store(self.limit, Ordering::Release);
                Err(error)
            }
        }
    }
    fn stage(
        &self,
        root: &Path,
        path: &Path,
        len: u64,
        replacing: bool,
    ) -> Result<PhysicalStage<'_>> {
        let replaced_file = if replacing {
            self.refresh(root)?;
            let meta = fs::metadata(path)?;
            self.charged(meta.len(), meta.blocks())?
        } else {
            0
        };
        let existing_files = self
            .used()
            .checked_sub(self.directory.load(Ordering::Acquire))
            .filter(|files| *files >= replaced_file)
            .ok_or_else(|| Error::new(libc::EIO, "physical cache accounting mismatch"))?;
        let stage = PhysicalStage {
            disk: self,
            existing_files,
            replaced_file,
            staged_file: self.charged(len, 0)?,
            directory: self.stage_directory_charge(root)?,
        };
        stage.check()?;
        Ok(stage)
    }
}

impl PhysicalStage<'_> {
    fn check(&self) -> Result<()> {
        self.existing_files
            .checked_add(self.staged_file)
            .and_then(|used| used.checked_add(self.directory))
            .filter(|used| *used <= self.disk.limit)
            .ok_or_else(|| Error::new(libc::ENOSPC, "physical cache capacity exhausted"))?;
        Ok(())
    }
    fn inspect(&mut self, root: &Path, temp: &fs::File) -> Result<()> {
        let meta = temp.metadata()?;
        self.staged_file = self.disk.charged(meta.len(), meta.blocks())?;
        self.directory = self.disk.stage_directory_charge(root)?;
        self.check()
    }
    fn commit(self) {
        // The staging check already counted the replacement's old and new files.
        let used = self.existing_files - self.replaced_file + self.staged_file + self.directory;
        self.disk.directory.store(self.directory, Ordering::Release);
        self.disk.used.store(used, Ordering::Release);
    }
}

/// Default bound for the foreground wait on one local-disk staging write
/// (A05 server dual path). A healthy disk completes the atomic write well
/// inside this bound, so the happy path stays synchronous; a suspended or
/// hung disk makes the foreground fail retryably (EAGAIN) instead of
/// stalling under the global metadata lock.
pub const DEFAULT_STAGE_TIMEOUT_MS: u64 = 2_000;
/// Bounded hand-off queue of the local staging worker. The foreground waits
/// for its own job anyway, so this only absorbs concurrency from callers
/// outside the metadata lock; a full queue is a retryable EAGAIN.
const STAGE_QUEUE_DEPTH: usize = 64;
const STAGE_WORKER_STACK: usize = 256 * 1024;
/// A completed foreground stage wait above this is counted as a stall
/// (`stage_slow_waits`) even though it stayed inside the timeout bound.
const STAGE_SLOW_WAIT: Duration = Duration::from_millis(50);

/// One local-disk staging write handed to the background worker. The
/// reservation accounts the destination bytes against `disk_limit` while the
/// job is queued or in flight, so capacity admission stays exact without any
/// disk I/O on the foreground path.
struct StageJob {
    id: String,
    bytes: Vec<u8>,
    abandoned: Arc<AtomicBool>,
    /// Delivers the outcome (dedup-hit bytes on success) to the foreground.
    done: mpsc::SyncSender<Result<u64>>,
    _reservation: StageReservation,
}

/// Logical `disk_limit` bytes reserved for queued/in-flight stage jobs.
/// Dropping it (job finished, rejected, or worker gone) releases the charge,
/// including on unwind paths.
struct StageReservation {
    reserved: Arc<AtomicU64>,
    bytes: u64,
}

impl Drop for StageReservation {
    fn drop(&mut self) {
        self.reserved.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

struct StageWorker {
    queue: mpsc::SyncSender<StageJob>,
    /// Dropped (detached) with the worker, never joined: a job may be blocked
    /// on a suspended data disk and must not block `Chunks` teardown.
    _worker: thread::JoinHandle<()>,
}

struct MetaStageJob {
    hex64: String,
    bytes: Vec<u8>,
    done: mpsc::SyncSender<()>,
}

struct MetaStageWorker {
    queue: mpsc::SyncSender<MetaStageJob>,
    _worker: thread::JoinHandle<()>,
}

#[derive(Default)]
struct DataGcSync {
    /// Content keys (`chunks/<id>` / `group-packs/<pack>`) with an active
    /// backend PUT (held from before PUT until after local index update).
    inflight_puts: BTreeMap<String, usize>,
    /// Content keys currently reserved for deletion by lock-free data-gc.
    /// Any concurrent PUT for the exact same key waits until deletion finishes.
    inflight_deletes: BTreeSet<String>,
}

struct InflightDataPutGuard<'a> {
    chunks: &'a Chunks,
    key: String,
}

impl Drop for InflightDataPutGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut sync) = self.chunks.data_gc_sync.lock() {
            if let Some(count) = sync.inflight_puts.get_mut(&self.key) {
                if *count <= 1 {
                    sync.inflight_puts.remove(&self.key);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

/// RAII reservation of backend data keys actively being deleted by data-gc.
/// Dropping removes every reserved key from `inflight_deletes` and wakes any
/// writer waiting to re-upload that exact content-addressed key.
pub struct DataGcDeleteGuard<'a> {
    chunks: &'a Chunks,
    keys: Vec<String>,
}

impl DataGcDeleteGuard<'_> {
    pub fn keys(&self) -> &[String] {
        &self.keys
    }

    /// Filter the pre-registered candidate delete keys against the final live
    /// + lease recheck (S-P0-1): any key where `keep(key)` is false is
    /// immediately removed from `inflight_deletes` (waking any waiting
    /// `upload_lease` / `begin_data_put`), while surviving dead keys have
    /// their local `pack_index` and RAM `cache` entries invalidated before
    /// backend deletion runs.
    pub fn retain_and_invalidate(&mut self, keep: impl Fn(&str) -> bool) -> Result<()> {
        let mut kept = Vec::with_capacity(self.keys.len());
        let mut released = Vec::new();
        for key in self.keys.drain(..) {
            if keep(&key) {
                kept.push(key);
            } else {
                released.push(key);
            }
        }
        self.keys = kept;
        if !released.is_empty() {
            let mut sync = self
                .chunks
                .data_gc_sync
                .lock()
                .map_err(|_| Error::new(libc::EIO, "data-gc sync poisoned"))?;
            for key in &released {
                sync.inflight_deletes.remove(key);
            }
            self.chunks.data_gc_done.notify_all();
        }
        self.chunks.invalidate_deleted_keys(&self.keys)
    }
}

impl Drop for DataGcDeleteGuard<'_> {
    fn drop(&mut self) {
        if self.keys.is_empty() {
            return;
        }
        if let Ok(mut sync) = self.chunks.data_gc_sync.lock() {
            for key in &self.keys {
                sync.inflight_deletes.remove(key);
            }
            self.chunks.data_gc_done.notify_all();
        }
    }
}

#[derive(Clone)]
struct PackIndexEntry {
    location: PackedLocation,
    seq: u64,
}

pub struct Chunks {
    root: PathBuf,
    backend: Arc<dyn Backend>,
    cache: Mutex<Cache>,
    data_gc_sync: Mutex<DataGcSync>,
    data_gc_done: Condvar,
    volatile_extent_preupload: AtomicBool,
    metadata_only: AtomicBool,
    /// Read-time chunk verification policy. `true` keeps the historical
    /// full-chunk SHA-256 check on every local-disk read; `false` (performance
    /// profile) trusts already-materialized local objects. Remote (BOS) reads
    /// are always verified when materialized, independent of this flag.
    verify_reads: AtomicBool,
    pack_index: Mutex<BTreeMap<String, PackIndexEntry>>,
    pack_seq: AtomicU64,
    pack_slots_reserved: AtomicUsize,
    pack_read_pool: Mutex<Option<Arc<PackReadPool>>>,
    peer_page_flights: PeerPageFlights,
    budget: Arc<Budget>,
    disk_mutation: Mutex<()>,
    disk_limit: u64,
    disk_used: AtomicU64,
    physical: Option<PhysicalDisk>,
    /// Bounded background lane for local-disk staging. Installed by
    /// `Fs::new`; storage-only users without an owning `Fs` keep the
    /// historical synchronous staging path.
    stage: Mutex<Option<StageWorker>>,
    meta_stage: Mutex<Option<MetaStageWorker>>,
    stage_timeout_ms: AtomicU64,
    /// Bytes admitted for staging but not yet counted in `disk_used`.
    stage_reserved: Arc<AtomicU64>,
    pub hits: AtomicU64,
    pub reads: AtomicU64,
    pub pack_read_requests: AtomicU64,
    pub pack_read_requested_bytes: AtomicU64,
    pub peer_pack_range_joins: AtomicU64,
    pub dedup: AtomicU64,
    pub written: AtomicU64,
    /// Foreground stage waits that completed above `STAGE_SLOW_WAIT`.
    pub stage_slow_waits: AtomicU64,
    /// Foreground stage waits that expired and returned retryable EAGAIN.
    pub stage_timeouts: AtomicU64,
    /// Cumulative nanoseconds spent waiting for local staging to complete.
    pub stage_wait_ns: AtomicU64,
    pub persisted_bytes: AtomicU64,
    pub persisted_chunks: AtomicU64,
    pub metadata_persisted_bytes: AtomicU64,
    pub metadata_persisted_puts: AtomicU64,
    /// Subset of `persisted_bytes`: pack/overlay objects (group batches and bounded objects).
    pub pack_persisted_bytes: AtomicU64,
    pub pack_persisted_puts: AtomicU64,
    /// Objects skipped from a pack because a pack location already exists.
    pub pack_dedup_skips: AtomicU64,
    pub pack_dedup_saved_bytes: AtomicU64,
    /// Pressure eviction passes (not explicit GC), including passes with no eligible victim.
    pub disk_pressure_reclaims: AtomicU64,
    /// Logical payload bytes unlinked by pressure eviction; hot bytes are retained.
    pub disk_pressure_reclaimed_bytes: AtomicU64,
}

pub(crate) struct PackSlots<'a> {
    reserved: &'a AtomicUsize,
    pub(crate) count: usize,
}

impl Drop for PackSlots<'_> {
    fn drop(&mut self) {
        self.reserved.fetch_sub(self.count, Ordering::Relaxed);
    }
}

const MAX_GROUP_READS: usize = 64;
const PACK_READ_WORKERS: usize = 4;
const PACK_READ_STACK: usize = 256 * 1024;

struct PackedGroupRead<'a> {
    group: u64,
    id: &'a str,
    location: PackedLocation,
}

struct VolatileExtentUpload {
    bytes: Arc<Vec<u8>>,
    uploaded: Arc<Mutex<bool>>,
}

struct PackReadSpan {
    members: std::ops::Range<usize>,
    offset: u64,
    len: usize,
}

struct PackReadJob {
    key: String,
    offset: u64,
    len: usize,
    scratch: Reservation,
    done: mpsc::SyncSender<PackReadResponse>,
}

struct PackReadResponse {
    bytes: Result<Vec<u8>>,
    _scratch: Reservation,
}

struct PackReadPool {
    queue: Option<mpsc::SyncSender<PackReadJob>>,
    workers: Vec<thread::JoinHandle<()>>,
    _stacks: Reservation,
}

impl PackReadPool {
    fn start(backend: &Arc<dyn Backend>, stacks: Reservation) -> Option<Self> {
        let (queue, work) = mpsc::sync_channel::<PackReadJob>(PACK_READ_WORKERS);
        let work = Arc::new(Mutex::new(work));
        let mut pool = Self {
            queue: Some(queue),
            workers: Vec::with_capacity(PACK_READ_WORKERS),
            _stacks: stacks,
        };
        for i in 0..PACK_READ_WORKERS {
            let work = work.clone();
            let backend = backend.clone();
            match thread::Builder::new()
                .name(format!("dtfs-pack-read-{i}"))
                .stack_size(PACK_READ_STACK)
                .spawn(move || loop {
                    let job = {
                        let Ok(work) = work.lock() else { return };
                        let Ok(job) = work.recv() else { return };
                        job
                    };
                    let bytes = backend.get_range(&job.key, job.offset, job.len);
                    let _ = job.done.send(PackReadResponse {
                        bytes,
                        _scratch: job.scratch,
                    });
                }) {
                Ok(worker) => pool.workers.push(worker),
                Err(_) => break,
            }
        }
        if pool.workers.is_empty() {
            return None;
        }
        Some(pool)
    }
}

impl Drop for PackReadPool {
    fn drop(&mut self) {
        self.queue.take();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

impl Chunks {
    pub fn new(
        root: PathBuf,
        backend: Arc<dyn Backend>,
        hot: u64,
        disk_limit: u64,
    ) -> Result<Self> {
        Self::new_with_physical_limit(root, backend, hot, disk_limit, None)
    }
    pub fn new_with_physical_limit(
        root: PathBuf,
        backend: Arc<dyn Backend>,
        hot: u64,
        disk_limit: u64,
        physical_limit: Option<u64>,
    ) -> Result<Self> {
        fs::create_dir_all(&root)?;
        let used = local_disk_usage(&root)?;
        if used > disk_limit {
            return Err(Error::new(
                libc::ENOSPC,
                "existing cache exceeds disk budget",
            ));
        }
        let physical = physical_limit
            .map(|limit| PhysicalDisk::new(&root, limit))
            .transpose()?;
        Ok(Self {
            root,
            backend,
            cache: Mutex::new(Cache {
                items: BTreeMap::new(),
                clean_by_age: BTreeMap::new(),
                tick: 0,
                volatile_bytes: 0,
            }),
            data_gc_sync: Mutex::new(DataGcSync::default()),
            data_gc_done: Condvar::new(),
            volatile_extent_preupload: AtomicBool::new(false),
            metadata_only: AtomicBool::new(false),
            verify_reads: AtomicBool::new(true),
            pack_index: Mutex::new(BTreeMap::new()),
            pack_seq: AtomicU64::new(0),
            pack_slots_reserved: AtomicUsize::new(0),
            pack_read_pool: Mutex::new(None),
            peer_page_flights: Mutex::new(Vec::with_capacity(MAX_PEER_PAGE_FLIGHTS)),
            budget: Budget::new(hot),
            disk_mutation: Mutex::new(()),
            disk_limit,
            disk_used: AtomicU64::new(used),
            physical,
            stage: Mutex::new(None),
            meta_stage: Mutex::new(None),
            stage_timeout_ms: AtomicU64::new(DEFAULT_STAGE_TIMEOUT_MS),
            stage_reserved: Arc::new(AtomicU64::new(0)),
            hits: AtomicU64::new(0),
            reads: AtomicU64::new(0),
            pack_read_requests: AtomicU64::new(0),
            pack_read_requested_bytes: AtomicU64::new(0),
            peer_pack_range_joins: AtomicU64::new(0),
            dedup: AtomicU64::new(0),
            written: AtomicU64::new(0),
            stage_slow_waits: AtomicU64::new(0),
            stage_timeouts: AtomicU64::new(0),
            stage_wait_ns: AtomicU64::new(0),
            persisted_bytes: AtomicU64::new(0),
            persisted_chunks: AtomicU64::new(0),
            metadata_persisted_bytes: AtomicU64::new(0),
            metadata_persisted_puts: AtomicU64::new(0),
            pack_persisted_bytes: AtomicU64::new(0),
            pack_persisted_puts: AtomicU64::new(0),
            pack_dedup_skips: AtomicU64::new(0),
            pack_dedup_saved_bytes: AtomicU64::new(0),
            disk_pressure_reclaims: AtomicU64::new(0),
            disk_pressure_reclaimed_bytes: AtomicU64::new(0),
        })
    }
    /// Toggle the read-time local verification policy (see `verify_reads`).
    pub fn set_verify_reads(&self, verify: bool) {
        self.verify_reads.store(verify, Ordering::Relaxed);
    }

    pub fn set_metadata_only(&self, metadata_only: bool) {
        self.metadata_only.store(metadata_only, Ordering::Relaxed);
    }

    pub fn is_metadata_only(&self) -> bool {
        self.metadata_only.load(Ordering::Relaxed)
    }

    /// Returns `true` when any local disk chunk file, in-flight disk staging
    /// write, or volatile/cached RAM chunk entry exists. Returns `false`
    /// immediately (zero syscalls) in pure `metadata_only` Direct-BOS mode
    /// when no local/volatile data is present so `gc_local` skips unnecessary
    /// `fs::read_dir` and live-set scans.
    pub fn has_local_or_volatile_data(&self) -> bool {
        if self.disk_used.load(Ordering::Acquire) > 0
            || self.stage_reserved.load(Ordering::Acquire) > 0
        {
            return true;
        }
        match self.cache.lock() {
            Ok(cache) => cache.volatile_bytes > 0 || !cache.items.is_empty(),
            Err(_) => true,
        }
    }

    fn verify_reads(&self) -> bool {
        self.verify_reads.load(Ordering::Relaxed)
    }

    pub fn backend(&self) -> &Arc<dyn Backend> {
        &self.backend
    }

    fn begin_data_put(&self, key: &str) -> Result<InflightDataPutGuard<'_>> {
        let mut sync = self
            .data_gc_sync
            .lock()
            .map_err(|_| Error::new(libc::EIO, "data-gc sync poisoned"))?;
        while sync.inflight_deletes.contains(key) {
            sync = self
                .data_gc_done
                .wait(sync)
                .map_err(|_| Error::new(libc::EIO, "data-gc sync poisoned"))?;
        }
        *sync.inflight_puts.entry(key.to_owned()).or_insert(0) += 1;
        Ok(InflightDataPutGuard {
            chunks: self,
            key: key.to_owned(),
        })
    }

    /// Block until none of `keys` are currently in `inflight_deletes` (S-P0-1).
    /// Callers MUST insert `keys` into the direct upload lease table FIRST so
    /// any concurrent `data_gc_once` that has not yet entered `inflight_deletes`
    /// observes the lease, while any `data_gc_once` that already entered
    /// `inflight_deletes` finishes deleting from BOS before this returns.
    pub fn wait_inflight_deletes(&self, keys: &[String]) -> Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut sync = self
            .data_gc_sync
            .lock()
            .map_err(|_| Error::new(libc::EIO, "data-gc sync poisoned"))?;
        while keys.iter().any(|key| sync.inflight_deletes.contains(key)) {
            sync = self
                .data_gc_done
                .wait(sync)
                .map_err(|_| Error::new(libc::EIO, "data-gc sync poisoned"))?;
        }
        Ok(())
    }

    /// Phase-1 registration for lock-free data-gc (S-P0-1): insert candidate
    /// delete keys (skipping keys currently in `inflight_puts`) into
    /// `inflight_deletes` BEFORE acquiring `Fs::read()` and re-checking live
    /// keys + direct upload leases. Call [`DataGcDeleteGuard::retain_and_invalidate`]
    /// after the recheck to drop newly-live/leased keys and invalidate caches
    /// for the confirmed dead keys. Dropping the guard on error or completion
    /// always cleans up `inflight_deletes` and notifies all waiters.
    pub fn begin_data_gc_deletes(&self, candidates: Vec<String>) -> Result<DataGcDeleteGuard<'_>> {
        let mut reserved = Vec::with_capacity(candidates.len());
        {
            let mut sync = self
                .data_gc_sync
                .lock()
                .map_err(|_| Error::new(libc::EIO, "data-gc sync poisoned"))?;
            for key in candidates {
                if sync.inflight_puts.contains_key(&key) {
                    continue;
                }
                if sync.inflight_deletes.insert(key.clone()) {
                    reserved.push(key);
                }
            }
        }
        Ok(DataGcDeleteGuard {
            chunks: self,
            keys: reserved,
        })
    }

    fn invalidate_deleted_keys(&self, keys: &[String]) -> Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        // Lock order matches register_durable_page / persist_group_batch:
        // pack_index first (drop), then cache.
        let deleted_packs: BTreeSet<&str> = keys
            .iter()
            .filter_map(|key| key.strip_prefix("group-packs/"))
            .collect();
        if !deleted_packs.is_empty() {
            let mut index = self
                .pack_index
                .lock()
                .map_err(|_| Error::new(libc::EIO, "pack index poisoned"))?;
            index.retain(|_, entry| !deleted_packs.contains(entry.location.pack.as_str()));
        }
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
        for key in keys {
            if let Some(id) = key.strip_prefix("chunks/") {
                let remove_clean = match cache.items.get_mut(id) {
                    Some(entry) if entry.volatile => {
                        entry.preupload = None;
                        false
                    }
                    Some(_) => true,
                    None => false,
                };
                if remove_clean {
                    // A clean RAM entry whose backend object is being deleted
                    // must not remain as a ghost dedup hit for future writes.
                    cache.remove(id);
                }
            }
        }
        Ok(())
    }

    /// Reserve verified-unreachable backend data keys (`chunks/<id>` and
    /// `group-packs/<pack>`) for lock-free deletion by data-gc.
    ///
    /// Callers MUST invoke this while holding `Fs`'s read lock right after
    /// re-checking `Fs::live_backend_data_keys()`:
    /// 1. Any key currently in `inflight_puts` is skipped (not deleted).
    /// 2. Remaining keys enter `inflight_deletes`, serializing any later PUT
    ///    of the exact same content-addressed digest until deletion finishes.
    /// 3. Any cached orphan `preupload` flag for a reserved `chunks/<id>` is
    ///    cleared so a subsequent re-write cannot skip re-uploading.
    pub fn reserve_data_gc_deletes(&self, candidates: Vec<String>) -> Result<DataGcDeleteGuard<'_>> {
        let guard = self.begin_data_gc_deletes(candidates)?;
        self.invalidate_deleted_keys(&guard.keys)?;
        Ok(guard)
    }
    pub fn hot_used(&self) -> u64 {
        self.budget.used()
    }
    pub fn volatile_used(&self) -> Result<u64> {
        let cache = self
            .cache
            .lock()
            .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
        Ok(cache.volatile_bytes)
    }
    pub fn disk_used(&self) -> u64 {
        self.disk_used.load(Ordering::Acquire)
    }
    #[cfg(test)]
    pub(crate) fn lock_disk_for_test(&self) -> std::sync::MutexGuard<'_, ()> {
        self.disk_mutation.lock().unwrap()
    }
    pub fn disk_physical_used(&self) -> Option<u64> {
        self.physical.as_ref().map(PhysicalDisk::used)
    }
    /// Full physical accounting scans, including failed scans and startup.
    pub fn disk_physical_scan_count(&self) -> u64 {
        self.physical
            .as_ref()
            .map_or(0, |disk| disk.scans.load(Ordering::Relaxed))
    }
    pub fn disk_physical_scan_ns(&self) -> u64 {
        self.physical
            .as_ref()
            .map_or(0, |disk| disk.scan_ns.load(Ordering::Relaxed))
    }
    fn key(id: &str) -> Result<String> {
        if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::new(libc::EINVAL, "invalid chunk digest"));
        }
        Ok(format!("chunks/{id}"))
    }
    fn cache(&self, id: &str, bytes: Vec<u8>) -> Result<Arc<Vec<u8>>> {
        self.cache_with_backing(id, bytes, false)
    }

    fn cache_on_disk(&self, id: &str, bytes: Vec<u8>) -> Result<Arc<Vec<u8>>> {
        self.cache_with_backing(id, bytes, true)
    }

    fn cache_with_backing(&self, id: &str, bytes: Vec<u8>, on_disk: bool) -> Result<Arc<Vec<u8>>> {
        let mut c = self
            .cache
            .lock()
            .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
        if c.touch(id).is_some() {
            let entry = c.items.get_mut(id).expect("touched cache entry");
            if on_disk {
                entry.on_disk = true;
            }
            return Ok(entry.bytes.clone());
        }
        let reservation = self.reserve_cache(&mut c, bytes.capacity() as u64)?;
        let bytes = Arc::new(bytes);
        c.insert(id, bytes.clone(), reservation, false, on_disk);
        Ok(bytes)
    }
    fn reserve_cache(&self, cache: &mut Cache, bytes: u64) -> Result<Reservation> {
        if bytes > self.budget.limit() {
            return self.budget.reserve(bytes);
        }
        let mut cursor = None;
        loop {
            match self.budget.reserve(bytes) {
                Ok(reservation) => return Ok(reservation),
                Err(error) => {
                    if !cache.evict_after(&mut cursor) {
                        return Err(error);
                    }
                }
            }
        }
    }
    fn volatile_cap(&self) -> u64 {
        // Preserve room for regular reads even if all volatile entries are live.
        let hot = self.budget.limit();
        hot.saturating_sub(CHUNK as u64).min(hot / 2)
    }
    pub(crate) fn volatile_page_full(&self) -> Result<bool> {
        self.volatile_payload_full(PAGE_BYTES)
    }

    /// Inspect the stored length without borrowing the payload or changing its age.
    pub(crate) fn resident_volatile_len(&self, id: &str) -> Result<Option<usize>> {
        let cache = self
            .cache
            .lock()
            .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
        Ok(cache
            .items
            .get(id)
            .filter(|entry| entry.volatile)
            .map(|entry| entry.bytes.len()))
    }

    // A hint before allocating a copy. Admission rechecks the actual capacity
    // with the cache locked in put_volatile_hashed.
    pub(crate) fn volatile_payload_full(&self, size: usize) -> Result<bool> {
        Ok(self
            .volatile_used()?
            .checked_add(size as u64)
            .is_none_or(|total| total > self.volatile_cap()))
    }
    pub(crate) fn put_volatile(&self, bytes: Vec<u8>) -> Result<VolatilePut> {
        if bytes.len() > CHUNK {
            return Err(Error::new(libc::EFBIG, "chunk too large"));
        }
        let id = digest(&bytes);
        self.put_volatile_hashed(bytes, id)
    }
    /// Admit one immutable, verified peer extent. The peer's uploader must
    /// retain it until persist succeeds, using the existing volatile budget.
    pub fn stage_verified_peer_write(&self, extent: VerifiedPeerExtent) -> Result<String> {
        match self.put_volatile_hashed(extent.bytes, extent.digest)? {
            VolatilePut::Stored(id) => Ok(id),
            VolatilePut::Pressure(_) | VolatilePut::Disk(_) => {
                Err(Error::new(libc::EAGAIN, "peer staging budget exhausted"))
            }
        }
    }
    pub(crate) fn try_reuse_volatile(&self, id: &str, bytes: &[u8]) -> Result<bool> {
        Ok(self.volatile_miss(id, bytes)?.is_none())
    }

    // A hit is accounted here. Return a locked cache on misses so admission
    // can proceed without losing the lookup to a concurrent insertion.
    fn volatile_miss(&self, id: &str, bytes: &[u8]) -> Result<Option<MutexGuard<'_, Cache>>> {
        // This id was derived from these bytes before entry. A successful pack
        // PUT is immutable proof; do not pin a second volatile copy after eviction.
        if !self.has_pack_location(id)? {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
            let (matched, needs_promote) = match cache.touch(id) {
                None => return Ok(Some(cache)),
                Some(entry) => {
                    if entry.bytes.as_slice() != bytes {
                        return Err(Error::new(libc::EIO, "digest collision"));
                    }
                    (true, !entry.volatile && !entry.on_disk)
                }
            };
            debug_assert!(matched);
            if needs_promote {
                // Clean RAM-only entry for a non-durable write: re-pin volatile
                // so hot-cache eviction cannot lose the chunk before checkpoint.
                // If volatile budget is full, drop the clean RAM-only entry so
                // the caller falls through to local disk staging.
                if !cache.try_promote_volatile(id, self.volatile_cap()) {
                    cache.remove(id);
                    return Ok(Some(cache));
                }
            }
        }
        let bytes = bytes.len() as u64;
        self.dedup.fetch_add(bytes, Ordering::Relaxed);
        record_dedup_hit(bytes);
        Ok(None)
    }

    /// The caller may hold a shared namespace window across several writes.
    /// Admit a new page only from free budget, leaving eviction to the ordinary writer.
    pub(crate) fn try_put_hot_volatile(&self, bytes: &[u8], id: String) -> Result<Option<String>> {
        let Some(mut cache) = self.volatile_miss(&id, bytes)? else {
            return Ok(Some(id));
        };
        let free_volatile = self.volatile_cap().saturating_sub(cache.volatile_bytes);
        if bytes.len() as u64 > free_volatile {
            return Ok(None);
        }
        let mut copy = Vec::new();
        copy.try_reserve_exact(bytes.len())
            .map_err(|_| Error::new(libc::ENOMEM, "raw page staging buffer"))?;
        let charge = copy.capacity() as u64;
        if charge > free_volatile {
            return Ok(None);
        }
        let Ok(reservation) = self.budget.reserve(charge) else {
            return Ok(None);
        };
        copy.extend_from_slice(bytes);
        cache.insert(&id, Arc::new(copy), reservation, true, false);
        Ok(Some(id))
    }

    pub(crate) fn put_volatile_hashed(&self, bytes: Vec<u8>, id: String) -> Result<VolatilePut> {
        self.admit_owned_volatile(bytes, id, true)
    }

    /// Admit an owned buffer from free hot budget, or return it for a disk write.
    pub(crate) fn try_put_owned_volatile(&self, bytes: Vec<u8>, id: String) -> Result<VolatilePut> {
        self.admit_owned_volatile(bytes, id, false)
    }

    /// Retain an immutable request buffer in the same volatile budget as
    /// ordinary extent staging.
    pub(crate) fn try_put_shared_volatile(&self, bytes: &Arc<Vec<u8>>, id: &str) -> Result<bool> {
        let Some(mut cache) = self.volatile_miss(id, bytes)? else {
            return Ok(true);
        };
        let Some(reservation) = self.reserve_volatile(&mut cache, bytes.capacity() as u64, true)?
        else {
            return Ok(false);
        };
        cache.insert(id, bytes.clone(), reservation, true, false);
        Ok(true)
    }

    fn admit_owned_volatile(
        &self,
        bytes: Vec<u8>,
        id: String,
        evict_clean: bool,
    ) -> Result<VolatilePut> {
        let Some(mut cache) = self.volatile_miss(&id, &bytes)? else {
            return Ok(VolatilePut::Stored(id));
        };
        let charge = bytes.capacity() as u64;
        let Some(reservation) = self.reserve_volatile(&mut cache, charge, evict_clean)? else {
            return Ok(
                if charge > self.volatile_cap() || cache.volatile_bytes == 0 {
                    VolatilePut::Disk(bytes)
                } else {
                    VolatilePut::Pressure(bytes)
                },
            );
        };
        cache.insert(&id, Arc::new(bytes), reservation, true, false);
        Ok(VolatilePut::Stored(id))
    }

    fn reserve_volatile(
        &self,
        cache: &mut Cache,
        charge: u64,
        evict_clean: bool,
    ) -> Result<Option<Reservation>> {
        if cache
            .volatile_bytes
            .checked_add(charge)
            .is_none_or(|total| total > self.volatile_cap())
        {
            return Ok(None);
        }
        let admission = if evict_clean {
            self.reserve_cache(cache, charge)
        } else {
            self.budget.reserve(charge)
        };
        match admission {
            Ok(reservation) => Ok(Some(reservation)),
            Err(error) if error.code == libc::ENOMEM => Ok(None),
            Err(error) => Err(error),
        }
    }
    pub(crate) fn prune_volatile(&self, is_live: impl Fn(&str) -> bool) -> Result<()> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
        if cache.volatile_bytes == 0 {
            return Ok(());
        }
        let mut reclaimed = 0;
        cache.items.retain(|id, entry| {
            if !entry.volatile || is_live(id) || Arc::strong_count(&entry.bytes) > 1 {
                true
            } else {
                reclaimed += entry.bytes.capacity() as u64;
                false
            }
        });
        cache.volatile_bytes -= reclaimed;
        Ok(())
    }
    /// Range read used by the legacy extent copy path. Performance policy
    /// reads only the requested slice from the local object (no full-chunk
    /// read, no SHA-256); hot memory hits slice the cached Arc. Verify mode and
    /// remote materialization fall back to the whole-object verified read.
    pub(crate) fn get_slice_with_location(
        &self,
        id: &str,
        offset: usize,
        len: usize,
        location: Option<&PackedLocation>,
    ) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        self.reads.fetch_add(1, Ordering::Relaxed);
        if let Some(bytes) = self.get_hot(id)? {
            let start = offset.min(bytes.len());
            let end = offset.saturating_add(len).min(bytes.len());
            return Ok(bytes[start..end].to_vec());
        }
        if !self.verify_reads() {
            let path = self.root.join(id);
            if let Ok(mut file) = fs::File::open(&path) {
                let size = file.metadata()?.len() as usize;
                if size <= CHUNK {
                    let start = offset.min(size);
                    let take = len.min(size - start);
                    if take == 0 {
                        return Ok(Vec::new());
                    }
                    file.seek(std::io::SeekFrom::Start(start as u64))?;
                    let mut out = Vec::new();
                    out.try_reserve_exact(take)
                        .map_err(|_| Error::new(libc::ENOMEM, "chunk slice allocation"))?;
                    out.resize(take, 0);
                    crate::bw::HostBwLimiter::global().pace_disk(take);
                    file.read_exact(&mut out)?;
                    return Ok(out);
                }
            }
        }
        let key = Self::key(id)?;
        let raw = self.read_verified_with_location(id, &key, CHUNK, location)?;
        let bytes = self.cache(id, raw)?;
        let start = offset.min(bytes.len());
        let end = offset.saturating_add(len).min(bytes.len());
        Ok(bytes[start..end].to_vec())
    }

    pub fn get(&self, id: &str) -> Result<Arc<Vec<u8>>> {
        self.get_with_location(id, None)
    }

    pub(crate) fn get_with_location(
        &self,
        id: &str,
        location: Option<&PackedLocation>,
    ) -> Result<Arc<Vec<u8>>> {
        let key = Self::key(id)?;
        self.reads.fetch_add(1, Ordering::Relaxed);
        if let Some(bytes) = self.get_hot(id)? {
            return Ok(bytes);
        }
        let raw = self.read_verified_with_location(id, &key, CHUNK, location)?;
        self.cache(id, raw)
    }

    pub fn is_local_fast(&self, id: &str) -> bool {
        self.get_hot(id).ok().flatten().is_some() || self.root.join(id).is_file()
    }

    pub fn backend_is_remote(&self) -> bool {
        let bname = self.backend.name();
        bname == "s3" || bname == "sharded" || bname.starts_with("multi-bucket[")
    }

    pub fn warm_remote(&self, id: &str) -> Result<()> {
        if self.is_local_fast(id) {
            return Ok(());
        }
        let key = Self::key(id)?;
        let bytes = self.read_verified(id, &key)?;
        let _ = self.cache(id, bytes)?;
        Ok(())
    }

    /// Cheap existence probe for pending-snapshot commit verification: hot
    /// cache, local disk object, pack index (with the pack object checked on
    /// the backend), then a backend HEAD-style probe. Never materializes the
    /// object into the hot cache.
    pub fn exists(&self, id: &str) -> Result<bool> {
        if self.get_hot(id)?.is_some() {
            return Ok(true);
        }
        if self.root.join(id).is_file() {
            return Ok(true);
        }
        if let Some(location) = self.pack_location(id)? {
            return self
                .backend
                .exists(&format!("group-packs/{}", location.pack));
        }
        let key = Self::key(id)?;
        self.backend.exists(&key)
    }

    /// Read an immutable raw page using only the supplied pack location.
    pub(crate) fn get_peer_page(
        &self,
        id: &str,
        location: Option<&PackedLocation>,
    ) -> Result<Arc<Vec<u8>>> {
        if location.is_some_and(|location| location.len as usize != PAGE_BYTES) {
            return Err(Error::new(libc::EINVAL, "invalid peer page pack location"));
        }
        PeerPageRequest {
            id,
            pack: location.map(|location| location.pack.as_str()),
            offset: location.map_or(0, |location| location.offset),
        }
        .validate()?;
        if let Some(bytes) = self.get_cached_peer_page(id)? {
            return Ok(bytes);
        }
        let bytes = self.read_remote_verified(id, &format!("chunks/{id}"), PAGE_BYTES, location)?;
        verify_page_size(&bytes)?;
        self.cache(id, bytes)
    }

    /// Return results in request order, sharing only contiguous cold pack ranges.
    pub(crate) fn get_peer_pages(
        &self,
        requests: &[PeerPageRequest<'_>],
        deadline: Instant,
    ) -> Result<Vec<PeerPageResult>> {
        if requests.len() > MAX_PEER_PAGE_BATCH {
            return Err(Error::new(
                libc::EFBIG,
                "peer page batch exceeds item bound",
            ));
        }
        let mut results = Vec::new();
        let mut misses = Vec::new();
        results
            .try_reserve_exact(requests.len())
            .map_err(|_| Error::new(libc::ENOMEM, "peer page results"))?;
        misses
            .try_reserve_exact(requests.len())
            .map_err(|_| Error::new(libc::ENOMEM, "peer page misses"))?;
        for (slot, &page) in requests.iter().enumerate() {
            let cached = page
                .validate()
                .and_then(|()| check_peer_page_deadline(deadline))
                .and_then(|()| self.get_cached_peer_page(page.id));
            results.push(match cached {
                Ok(Some(bytes)) => Some(Ok(bytes)),
                Err(error) => Some(Err(error)),
                Ok(None) => {
                    misses.push(PendingPeerPage { slot, page });
                    None
                }
            });
        }
        // Serve packed groups before standalone objects so one slow standalone
        // request cannot use the execution window before a merged range starts.
        misses.sort_unstable_by_key(|item| {
            (
                item.page.pack.is_none(),
                item.page.pack,
                item.page.offset,
                item.page.id,
            )
        });
        let mut remaining = misses.as_slice();
        while let Some(first) = remaining.first() {
            let Some(pack) = first.page.pack else {
                for duplicates in remaining.chunk_by(|left, right| left.page.id == right.page.id) {
                    let result =
                        self.read_peer_page_standalone(duplicates[0].page.id, deadline, None);
                    for item in duplicates {
                        results[item.slot] = Some(result.clone());
                    }
                }
                break;
            };
            let start = first.page.offset as usize;
            let mut end = start + PAGE_BYTES;
            let mut count = 1;
            for next in &remaining[1..] {
                let offset = next.page.offset as usize;
                if next.page.pack != Some(pack)
                    || offset > end
                    || offset + PAGE_BYTES - start > MAX_PEER_PAGE_BATCH * PAGE_BYTES
                {
                    break;
                }
                end = end.max(offset + PAGE_BYTES);
                count += 1;
            }
            let (span, rest) = remaining.split_at(count);
            self.resolve_peer_page_span(pack, start, end - start, span, deadline, &mut results);
            remaining = rest;
        }
        Ok(results
            .into_iter()
            .map(|result| result.expect("resolved peer page slot"))
            .collect())
    }

    fn get_cached_peer_page(&self, id: &str) -> Result<Option<Arc<Vec<u8>>>> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        if let Some(bytes) = self.get_hot(id)? {
            verify_page_size(&bytes)?;
            return Ok(Some(bytes));
        }
        if let Some(bytes) = self.read_local_verified(id, PAGE_BYTES)? {
            verify_page_size(&bytes)?;
            return self.cache(id, bytes).map(Some);
        }
        Ok(None)
    }

    fn resolve_peer_page_span(
        &self,
        pack: &str,
        start: usize,
        len: usize,
        span: &[PendingPeerPage<'_>],
        deadline: Instant,
        results: &mut [Option<PeerPageResult>],
    ) {
        let bytes = self.read_peer_page_range(pack, start, len, deadline);
        for duplicates in span.chunk_by(|left, right| {
            left.page.offset == right.page.offset && left.page.id == right.page.id
        }) {
            let page = duplicates[0].page;
            let result = match &bytes {
                Ok(bytes) => {
                    let offset = page.offset as usize - start;
                    let data = &bytes.as_slice()[offset..offset + PAGE_BYTES];
                    if digest(data) == page.id {
                        self.cache(page.id, data.to_vec())
                    } else {
                        self.read_peer_page_standalone(
                            page.id,
                            deadline,
                            Some(page_checksum_error()),
                        )
                    }
                }
                Err(error) if len == PAGE_BYTES => {
                    self.read_peer_page_standalone(page.id, deadline, Some(error.clone()))
                }
                Err(_) => {
                    let exact =
                        self.read_peer_page_range(pack, page.offset as usize, PAGE_BYTES, deadline);
                    match exact {
                        Ok(data) if digest(data.as_slice()) == page.id => {
                            self.cache(page.id, data.as_slice().to_vec())
                        }
                        Ok(_) => self.read_peer_page_standalone(
                            page.id,
                            deadline,
                            Some(page_checksum_error()),
                        ),
                        Err(error) => {
                            self.read_peer_page_standalone(page.id, deadline, Some(error))
                        }
                    }
                }
            };
            for item in duplicates {
                results[item.slot] = Some(result.clone());
            }
        }
    }

    fn read_peer_page_range(
        &self,
        pack: &str,
        offset: usize,
        len: usize,
        deadline: Instant,
    ) -> Result<PeerPageRange> {
        check_peer_page_deadline(deadline)?;
        let mut owner = {
            let mut registry = self
                .peer_page_flights
                .lock()
                .map_err(|_| Error::new(libc::EIO, "peer page range registry poisoned"))?;
            if let Some(flight) = registry
                .iter()
                .find(|flight| flight.covers(pack, offset, len))
                .cloned()
            {
                drop(registry);
                self.peer_pack_range_joins.fetch_add(1, Ordering::Relaxed);
                return flight.wait(offset, len, deadline);
            }
            if registry.len() == MAX_PEER_PAGE_FLIGHTS {
                None
            } else {
                let flight = Arc::new(PeerPageFlight {
                    pack: pack.to_owned(),
                    offset,
                    len,
                    result: Mutex::new(None),
                    changed: Condvar::new(),
                });
                registry.push(flight.clone());
                Some(PeerPageOwner {
                    registry: &self.peer_page_flights,
                    flight,
                    finished: false,
                })
            }
        };
        let result = self
            .fetch_peer_page_range(pack, offset, len, deadline)
            .map(Arc::new);
        if let Some(owner) = owner.as_mut() {
            owner.finish(result.clone());
        }
        result.map(|bytes| PeerPageRange {
            bytes,
            start: 0,
            len,
        })
    }

    fn fetch_peer_page_range(
        &self,
        pack: &str,
        offset: usize,
        len: usize,
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        let key = format!("group-packs/{pack}");
        check_peer_page_deadline(deadline)?;
        self.record_pack_read(len);
        let bytes = self
            .backend
            .get_range(&key, offset as u64, len)
            .map_err(Self::pack_read_error)?;
        if bytes.len() != len {
            return Err(Error::new(libc::EIO, "invalid peer page range length"));
        }
        Ok(bytes)
    }

    fn read_peer_page_standalone(
        &self,
        id: &str,
        deadline: Instant,
        pack_error: Option<Error>,
    ) -> PeerPageResult {
        let key = format!("chunks/{id}");
        check_peer_page_deadline(deadline)?;
        let bytes = self.read_standalone(id, &key, PAGE_BYTES, pack_error)?;
        verify_page_size(&bytes)?;
        self.cache(id, bytes)
    }

    fn get_hot(&self, id: &str) -> Result<Option<Arc<Vec<u8>>>> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
        Ok(cache.touch(id).map(|entry| {
            self.hits.fetch_add(1, Ordering::Relaxed);
            entry.bytes.clone()
        }))
    }

    /// Read one extent's immutable overlay groups. The callback receives groups
    /// in storage order and must apply each to its own disjoint file range.
    pub(crate) fn read_group_ranges<'a>(
        &self,
        groups: impl IntoIterator<Item = (u64, &'a str)>,
        mut consume: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let groups: Vec<_> = groups.into_iter().take(MAX_GROUP_READS + 1).collect();
        if groups.len() > MAX_GROUP_READS {
            return Err(Error::new(libc::EINVAL, "too many groups in one extent"));
        }
        if groups.len() <= 1 {
            for (group, id) in groups {
                consume(group, &self.get(id)?)?;
            }
            return Ok(());
        }

        let mut misses = Vec::with_capacity(groups.len());
        for (group, id) in groups {
            let key = Self::key(id)?;
            self.reads.fetch_add(1, Ordering::Relaxed);
            if let Some(bytes) = self.get_hot(id)? {
                consume(group, &bytes)?;
            } else {
                misses.push((group, id, key));
            }
        }
        if misses.is_empty() {
            return Ok(());
        }
        let locations: Vec<_> = {
            let index = self
                .pack_index
                .lock()
                .map_err(|_| Error::new(libc::EIO, "pack index poisoned"))?;
            misses
                .iter()
                .map(|(_, id, _)| index.get(*id).map(|entry| entry.location.clone()))
                .collect()
        };
        let mut packed = Vec::new();
        for ((group, id, key), location) in misses.into_iter().zip(locations) {
            let Some(location) = location else {
                consume(group, &self.cache(id, self.read_verified(id, &key)?)?)?;
                continue;
            };
            if let LocalChunk::Bytes(bytes) = read_local_chunk(&self.root.join(id))? {
                if !self.verify_reads() || digest(&bytes) == id {
                    consume(group, &self.cache(id, bytes)?)?;
                    continue;
                }
            }
            packed.push(PackedGroupRead {
                group,
                id,
                location,
            });
        }
        packed.sort_unstable_by(|a, b| {
            (&a.location.pack, a.location.offset).cmp(&(&b.location.pack, b.location.offset))
        });

        let mut spans = Vec::new();
        let mut i = 0;
        while i < packed.len() {
            let first = &packed[i].location;
            let offset = first.offset as u64;
            let mut covered = first.len as u64;
            let mut end = offset + covered;
            let mut last = i + 1;
            while let Some(group) = packed.get(last) {
                let location = &group.location;
                let next_offset = location.offset as u64;
                let next_end = next_offset + location.len as u64;
                let new_covered = covered + next_end.saturating_sub(end.max(next_offset));
                let new_end = end.max(next_end);
                if location.pack != first.pack
                    || new_end - offset > 2 * new_covered
                    || new_end - offset > CHUNK as u64
                {
                    break;
                }
                end = new_end;
                covered = new_covered;
                last += 1;
            }
            spans.push(PackReadSpan {
                members: i..last,
                offset,
                len: (end - offset) as usize,
            });
            i = last;
        }

        let pool = if spans.len() > 1 {
            self.pack_read_pool()
        } else {
            None
        };
        let wave_width = if pool.is_some() { PACK_READ_WORKERS } else { 1 };
        let mut remaining = spans.as_slice();
        while !remaining.is_empty() {
            let mut wave_len = 0;
            let mut wave_bytes = 0;
            for span in remaining.iter().take(wave_width) {
                if wave_bytes + span.len > CHUNK {
                    break;
                }
                wave_len += 1;
                wave_bytes += span.len;
            }
            if wave_len == 0 {
                return Err(Error::new(
                    libc::EIO,
                    "packed read span exceeds extent budget",
                ));
            }
            let (wave, rest) = remaining.split_at(wave_len);
            let mut pending: [Option<mpsc::Receiver<PackReadResponse>>; PACK_READ_WORKERS] =
                std::array::from_fn(|_| None);
            if let Some(pool) = &pool {
                for (slot, span) in pending.iter_mut().zip(wave).skip(1) {
                    *slot = self.submit_pack_span(
                        pool,
                        &packed[span.members.start].location.pack,
                        span,
                    );
                }
            }

            let mut retry = Vec::new();
            for (span, pending) in wave.iter().zip(pending) {
                let members = &packed[span.members.clone()];
                let response = match pending {
                    Some(receiver) => receiver.recv().ok(),
                    None => self.fetch_pack_span(&members[0].location.pack, span),
                };
                let Some(response) = response else {
                    retry.extend(members.iter().map(|group| (group, None)));
                    continue;
                };
                for group in members {
                    let position = (group.location.offset as u64 - span.offset) as usize;
                    let len = group.location.len as usize;
                    if let Ok(data) = &response.bytes {
                        if data.len() == span.len {
                            let slice = &data[position..position + len];
                            if digest(slice) == group.id {
                                consume(group.group, slice)?;
                                continue;
                            }
                        }
                    }
                    // A range covering neighbors can fail independently of the exact
                    // chunk. An exact range already tried should go straight to fallback.
                    let error = (span.len == len).then(|| match &response.bytes {
                        Err(error) => Self::pack_read_error(error.clone()),
                        Ok(_) => Error::new(libc::EIO, "packed object checksum mismatch"),
                    });
                    retry.push((group, error));
                }
            }
            for (group, pack_error) in retry {
                let key = Self::key(group.id)?;
                let bytes = match pack_error {
                    Some(error) => self.read_standalone(group.id, &key, CHUNK, Some(error))?,
                    None => self.read_verified(group.id, &key)?,
                };
                consume(group.group, &self.cache(group.id, bytes)?)?;
            }
            remaining = rest;
        }
        Ok(())
    }

    fn pack_read_pool(&self) -> Option<Arc<PackReadPool>> {
        if self.budget.limit() < 4 * CHUNK as u64 {
            return None;
        }
        let mut pool = self.pack_read_pool.lock().ok()?;
        if pool.is_none() {
            let stacks = self.reserve_pack_scratch(PACK_READ_WORKERS * PACK_READ_STACK)?;
            *pool = PackReadPool::start(&self.backend, stacks).map(Arc::new);
        }
        pool.clone()
    }

    fn reserve_pack_scratch(&self, size: usize) -> Option<Reservation> {
        let mut cache = self.cache.lock().ok()?;
        self.reserve_cache(&mut cache, size as u64).ok()
    }

    fn record_pack_read(&self, len: usize) {
        self.pack_read_requests.fetch_add(1, Ordering::Relaxed);
        self.pack_read_requested_bytes
            .fetch_add(len as u64, Ordering::Relaxed);
    }

    fn submit_pack_span(
        &self,
        pool: &PackReadPool,
        pack: &str,
        span: &PackReadSpan,
    ) -> Option<mpsc::Receiver<PackReadResponse>> {
        let scratch = self.reserve_pack_scratch(span.len)?;
        let (done, receiver) = mpsc::sync_channel(1);
        pool.queue
            .as_ref()?
            .try_send(PackReadJob {
                key: format!("group-packs/{pack}"),
                offset: span.offset,
                len: span.len,
                scratch,
                done,
            })
            .ok()?;
        self.record_pack_read(span.len);
        Some(receiver)
    }

    fn fetch_pack_span(&self, pack: &str, span: &PackReadSpan) -> Option<PackReadResponse> {
        let scratch = self.reserve_pack_scratch(span.len)?;
        self.record_pack_read(span.len);
        let bytes = self
            .backend
            .get_range(&format!("group-packs/{pack}"), span.offset, span.len);
        Some(PackReadResponse {
            bytes,
            _scratch: scratch,
        })
    }

    fn read_verified(&self, id: &str, key: &str) -> Result<Vec<u8>> {
        self.read_verified_with_limit(id, key, CHUNK)
    }
    fn read_verified_with_limit(&self, id: &str, key: &str, max: usize) -> Result<Vec<u8>> {
        self.read_verified_with_location(id, key, max, None)
    }

    fn read_verified_with_location(
        &self,
        id: &str,
        key: &str,
        max: usize,
        location: Option<&PackedLocation>,
    ) -> Result<Vec<u8>> {
        if let Some(bytes) = self.read_local_verified(id, max)? {
            return Ok(bytes);
        }
        let fallback = if location.is_none() {
            self.pack_location(id)?
        } else {
            None
        };
        let resolved = location.or(fallback.as_ref());
        self.read_remote_verified(id, key, max, resolved)
    }

    fn read_local_verified(&self, id: &str, max: usize) -> Result<Option<Vec<u8>>> {
        let path = self.root.join(id);
        if let LocalChunk::Bytes(bytes) = read_local_chunk_with_limit(&path, max)? {
            // Performance policy: local objects were digest-verified when they
            // were materialized; skip the per-read full-chunk SHA-256. Verify
            // mode keeps the historical check.
            if !self.verify_reads() || digest(&bytes) == id {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    fn read_remote_verified(
        &self,
        id: &str,
        key: &str,
        max: usize,
        location: Option<&PackedLocation>,
    ) -> Result<Vec<u8>> {
        let mut pack_error = None;
        if let Some(location) = location {
            if location.len as usize > max {
                return Err(Error::new(libc::EFBIG, "packed object exceeds bound"));
            }
            self.record_pack_read(location.len as usize);
            match self.backend.get_range(
                &format!("group-packs/{}", location.pack),
                location.offset as u64,
                location.len as usize,
            ) {
                Ok(bytes) if bytes.len() == location.len as usize && digest(&bytes) == id => {
                    return Ok(bytes);
                }
                Ok(_) => {
                    pack_error = Some(Error::new(libc::EIO, "packed object checksum mismatch"));
                }
                Err(error) => pack_error = Some(Self::pack_read_error(error)),
            }
        }
        self.read_standalone(id, key, max, pack_error)
    }
    fn pack_read_error(error: Error) -> Error {
        if error.code == libc::ENOENT {
            Error::new(libc::EIO, "referenced pack is unavailable")
        } else {
            error
        }
    }
    fn read_standalone(
        &self,
        id: &str,
        key: &str,
        max: usize,
        pack_error: Option<Error>,
    ) -> Result<Vec<u8>> {
        // Missing or invalid volatile data must never hide a durable copy.
        let data = self.backend.get(key, max).map_err(|error| {
            if let Some(error) = &pack_error {
                return error.clone();
            }
            if error.code == libc::ENOENT {
                Error::new(
                    libc::EIO,
                    format!("referenced chunk {} is unavailable", &id[..id.len().min(16)]),
                )
            } else {
                error
            }
        })?;
        if data.len() > max || digest(&data) != id {
            return Err(
                pack_error.unwrap_or_else(|| Error::new(libc::EIO, "chunk checksum mismatch"))
            );
        }
        Ok(data)
    }
    pub fn put(&self, bytes: &[u8]) -> Result<String> {
        if bytes.len() > CHUNK {
            return Err(Error::new(libc::EFBIG, "chunk too large"));
        }
        self.put_hashed(bytes, digest(bytes))
    }
    /// Only Fs's successfully published root may supply the durable proof.
    /// The hash is computed once by Fs and reused across admission retries.
    pub(crate) fn put_for_write(
        &self,
        bytes: &[u8],
        id: &str,
        durable: &DurableChunks,
    ) -> Result<String> {
        self.put_for_write_known_durable(bytes, id, self.physical.is_some() && durable.contains(id))
    }

    /// Reuse an individual proof captured by Fs without retaining its durable root set.
    pub(crate) fn put_for_write_known_durable(
        &self,
        bytes: &[u8],
        id: &str,
        durable: bool,
    ) -> Result<String> {
        if bytes.len() > CHUNK {
            return Err(Error::new(libc::EFBIG, "chunk too large"));
        }
        if self.physical.is_some() && durable {
            // Best-effort warm fill, without displacing useful hot entries.
            // The existing request scratch envelope bounds the temporary copy.
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
            if let Some(entry) = cache.touch(id) {
                if entry.bytes.as_slice() != bytes {
                    return Err(Error::new(libc::EIO, "digest collision"));
                }
            } else if self.budget.limit().saturating_sub(self.budget.used()) >= bytes.len() as u64 {
                let mut copy = Vec::new();
                if copy.try_reserve_exact(bytes.len()).is_ok() {
                    if let Ok(reservation) = self.budget.reserve(copy.capacity() as u64) {
                        copy.extend_from_slice(bytes);
                        cache.insert(id, Arc::new(copy), reservation, false, false);
                    }
                }
            }
            let bytes = bytes.len() as u64;
            self.dedup.fetch_add(bytes, Ordering::Relaxed);
            record_dedup_hit(bytes);
            return Ok(id.to_owned());
        }
        self.put_hashed(bytes, id.to_owned())
    }
    /// Stage one immutable chunk on local disk. With an installed stage
    /// worker the disk I/O runs on the worker lane and the caller waits at
    /// most `stage_timeout_ms`; without one (storage-only users) the write is
    /// performed synchronously, preserving the historical contract.
    fn put_hashed(&self, bytes: &[u8], id: String) -> Result<String> {
        if bytes.len() > CHUNK {
            return Err(Error::new(libc::EFBIG, "chunk too large"));
        }
        let sender = self
            .stage
            .lock()
            .map_err(|_| Error::new(libc::EIO, "disk stage lock poisoned"))?
            .as_ref()
            .map(|worker| worker.queue.clone());
        match sender {
            Some(sender) => self.put_hashed_staged(bytes, id, &sender),
            None => self.put_hashed_blocking(bytes, id),
        }
    }

    /// Foreground half of the A05 dual path: performs no data-disk I/O. The
    /// bytes go to the stage worker and the caller waits for that one job at
    /// most `stage_timeout_ms`. A resident clean cache entry is already backed
    /// by local disk or the durable backend, so repeats short-circuit in RAM.
    fn put_hashed_staged(
        &self,
        bytes: &[u8],
        id: String,
        sender: &mpsc::SyncSender<StageJob>,
    ) -> Result<String> {
        if let Some(equal) = self.staged_cache_hit(&id, bytes)? {
            if !equal {
                return Err(Error::new(libc::EIO, "digest collision"));
            }
            let n = bytes.len() as u64;
            self.dedup.fetch_add(n, Ordering::Relaxed);
            record_dedup_hit(n);
            return Ok(id);
        }
        let reservation = self.reserve_stage_capacity(bytes.len() as u64)?;
        let mut owned = Vec::new();
        owned
            .try_reserve_exact(bytes.len())
            .map_err(|_| Error::new(libc::ENOMEM, "stage buffer allocation"))?;
        owned.extend_from_slice(bytes);
        let abandoned = Arc::new(AtomicBool::new(false));
        let (done, receiver) = mpsc::sync_channel(1);
        let job = StageJob {
            id: id.clone(),
            bytes: owned,
            abandoned: abandoned.clone(),
            done,
            _reservation: reservation,
        };
        match sender.try_send(job) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(job)) => {
                drop(job);
                self.stage_timeouts.fetch_add(1, Ordering::Relaxed);
                return Err(Error::new(libc::EAGAIN, "local disk stage queue full"));
            }
            Err(mpsc::TrySendError::Disconnected(job)) => {
                // The worker is gone (spawn failure or a panic); correctness
                // first, so fall back to synchronous staging.
                drop(job);
                return self.put_hashed_blocking(bytes, id);
            }
        }
        let started = Instant::now();
        let outcome = receiver.recv_timeout(self.stage_timeout());
        let waited = started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.stage_wait_ns.fetch_add(waited, Ordering::Relaxed);
        if Duration::from_nanos(waited) >= STAGE_SLOW_WAIT {
            self.stage_slow_waits.fetch_add(1, Ordering::Relaxed);
        }
        match outcome {
            Ok(Ok(dedup)) => {
                if dedup != 0 {
                    record_dedup_hit(dedup);
                }
                Ok(id)
            }
            Ok(Err(error)) => Err(error),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // The job may still be queued or in flight; it owns the
                // capacity reservation and marks its own completion. The
                // foreground answers retryably instead of stalling further.
                abandoned.store(true, Ordering::Release);
                self.stage_timeouts.fetch_add(1, Ordering::Relaxed);
                Err(Error::new(libc::EAGAIN, "local disk staging timed out"))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(Error::new(libc::EIO, "local disk stage worker stopped"))
            }
        }
    }

    /// Memory-only dedup probe for the staged path. Only clean entries backed
    /// by local disk (`on_disk == true`) can stand in for the disk dedup read
    /// without foreground disk I/O; clean RAM-only entries (loaded from BOS or
    /// previously marked durable) must not skip disk staging for non-durable
    /// writes because they may be evicted before checkpoint or deleted by GC.
    fn staged_cache_hit(&self, id: &str, bytes: &[u8]) -> Result<Option<bool>> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
        Ok(match cache.touch(id) {
            Some(entry) if !entry.volatile && entry.on_disk => Some(entry.bytes.as_slice() == bytes),
            _ => None,
        })
    }

    /// Admission for one staged write: the destination bytes stay reserved
    /// (against `disk_limit`, on top of the committed `disk_used`) until the
    /// worker reports the exact charge. No disk I/O on this path.
    fn reserve_stage_capacity(&self, n: u64) -> Result<StageReservation> {
        let mut reserved_now = self.stage_reserved.load(Ordering::Acquire);
        loop {
            self.disk_used()
                .checked_add(reserved_now)
                .and_then(|used| used.checked_add(n))
                .filter(|total| *total <= self.disk_limit)
                .ok_or_else(|| Error::new(libc::ENOSPC, "local chunk capacity exhausted"))?;
            match self.stage_reserved.compare_exchange_weak(
                reserved_now,
                reserved_now + n,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(StageReservation {
                        reserved: self.stage_reserved.clone(),
                        bytes: n,
                    })
                }
                Err(current) => reserved_now = current,
            }
        }
    }

    /// The historical synchronous body. Storage-only users without an owning
    /// `Fs` keep this exact behavior.
    fn put_hashed_blocking(&self, bytes: &[u8], id: String) -> Result<String> {
        self.stage_disk_write(&id, bytes)?;
        Ok(id)
    }

    /// The worker half of the staging write: the historical `put_hashed`
    /// disk body, executed on the stage lane, never under the metadata lock.
    fn stage_disk_write(&self, id: &str, bytes: &[u8]) -> Result<()> {
        crate::bw::HostBwLimiter::global().pace_disk(bytes.len());
        let path = self.root.join(id);
        let _disk = self
            .disk_mutation
            .lock()
            .map_err(|_| Error::new(libc::EIO, "disk cache lock poisoned"))?;
        let replaced = match read_local_chunk(&path)? {
            LocalChunk::Missing => None,
            LocalChunk::Oversized(size) => Some(size),
            LocalChunk::Bytes(existing) => {
                if existing == bytes {
                    let n = bytes.len() as u64;
                    self.dedup.fetch_add(n, Ordering::Relaxed);
                    record_dedup_hit(n);
                    let _ = self.cache_on_disk(id, existing);
                    return Ok(());
                }
                if digest(&existing) == id {
                    return Err(Error::new(libc::EIO, "digest collision"));
                }
                Some(existing.len() as u64)
            }
        };
        let used = if replaced.is_some() {
            // A crash or corruption can change the existing file length.
            let actual = local_disk_usage(&self.root)?;
            self.disk_used.store(actual, Ordering::Release);
            actual
        } else {
            self.disk_used()
        };
        let n = bytes.len() as u64;
        let staged = used
            .checked_add(n)
            .filter(|x| *x <= self.disk_limit)
            .ok_or_else(|| Error::new(libc::ENOSPC, "local chunk capacity exhausted"))?;
        let committed = staged
            .checked_sub(replaced.unwrap_or(0))
            .ok_or_else(|| Error::new(libc::EIO, "local chunk accounting mismatch"))?;
        let mut physical_stage = self
            .physical
            .as_ref()
            .map(|disk| disk.stage(&self.root, &path, n, replaced.is_some()))
            .transpose()?;
        // Namespace durability is supplied by checkpoint publication to the backend.
        if let Err(error) = write_atomic_checked(&path, bytes, false, |temp| {
            if let Some(stage) = &mut physical_stage {
                stage.inspect(&self.root, temp)?;
            }
            Ok(())
        }) {
            // Keep any failed-to-remove staging file accounted for.
            let remaining = local_disk_usage(&self.root).unwrap_or(self.disk_limit);
            self.disk_used.store(remaining, Ordering::Release);
            if let Some(disk) = &self.physical {
                let _ = disk.refresh(&self.root);
            }
            return Err(error);
        }
        if let Some(stage) = physical_stage {
            stage.commit();
        }
        self.disk_used.store(committed, Ordering::Release);
        self.written.fetch_add(n, Ordering::Relaxed);
        let _ = self.cache_on_disk(id, bytes.to_vec());
        Ok(())
    }

    /// Configure the foreground bound for one staged write (milliseconds).
    pub fn set_stage_timeout_ms(&self, ms: u64) {
        self.stage_timeout_ms.store(ms.max(1), Ordering::Relaxed);
    }

    fn stage_timeout(&self) -> Duration {
        Duration::from_millis(self.stage_timeout_ms.load(Ordering::Relaxed))
    }

    /// Install the bounded local-disk stage lane. Idempotent; `Fs::new` calls
    /// it once the owning `Arc<Chunks>` exists. A worker that is blocked on a
    /// suspended disk is detached on teardown, never joined.
    pub fn start_stage_worker(self: &Arc<Self>) -> Result<()> {
        let mut slot = self
            .stage
            .lock()
            .map_err(|_| Error::new(libc::EIO, "disk stage lock poisoned"))?;
        if slot.is_some() {
            return Ok(());
        }
        let (queue, jobs) = mpsc::sync_channel::<StageJob>(STAGE_QUEUE_DEPTH);
        let owner = Arc::downgrade(self);
        let worker = thread::Builder::new()
            .name("dtfs-disk-stage".into())
            .stack_size(STAGE_WORKER_STACK)
            .spawn(move || {
                while let Ok(job) = jobs.recv() {
                    let Some(chunks) = owner.upgrade() else { break };
                    let StageJob {
                        id,
                        bytes,
                        abandoned,
                        done,
                        _reservation: reservation,
                    } = job;
                    // The worker never serves a request: drop any thread-local
                    // dedup bytes and report this job's own count back.
                    let _ = take_dedup_hit_bytes();
                    let outcome = if abandoned.load(Ordering::Acquire) {
                        Ok(0)
                    } else {
                        chunks
                            .stage_disk_write(&id, &bytes)
                            .map(|()| take_dedup_hit_bytes())
                    };
                    // Release the capacity charge before waking the
                    // foreground: a retry at an exact `used + n == limit`
                    // boundary must not see this job's charge twice.
                    drop(reservation);
                    let _ = done.send(outcome);
                }
            })
            .map_err(|_| Error::new(libc::EAGAIN, "local disk stage worker"))?;
        *slot = Some(StageWorker {
            queue,
            _worker: worker,
        });
        drop(slot);
        self.start_meta_stage_worker()
    }

    fn start_meta_stage_worker(self: &Arc<Self>) -> Result<()> {
        let mut slot = self
            .meta_stage
            .lock()
            .map_err(|_| Error::new(libc::EIO, "meta stage lock poisoned"))?;
        if slot.is_some() {
            return Ok(());
        }
        let (queue, jobs) = mpsc::sync_channel::<MetaStageJob>(STAGE_QUEUE_DEPTH);
        let owner = Arc::downgrade(self);
        let worker = thread::Builder::new()
            .name("dtfs-meta-stage".into())
            .stack_size(STAGE_WORKER_STACK)
            .spawn(move || {
                while let Ok(job) = jobs.recv() {
                    let Some(chunks) = owner.upgrade() else { break };
                    let _ = chunks.write_metadata_stage_file(&job.hex64, &job.bytes);
                    let _ = job.done.send(());
                }
            })
            .map_err(|_| Error::new(libc::EAGAIN, "local metadata stage worker"))?;
        *slot = Some(MetaStageWorker {
            queue,
            _worker: worker,
        });
        Ok(())
    }

    fn write_metadata_stage_file(&self, hex64: &str, bytes: &[u8]) -> Result<()> {
        if hex64.len() != 64 || !hex64.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::new(libc::EINVAL, "metadata stage requires 64-hex id"));
        }
        // Only stage metadata increments onto cache_dir when backed by a remote
        // S3/BOS object store (single-bucket "s3" or MultiBucketBackend
        // "multi-bucket[...]"). Local/mock backends keep their exact chunk-only
        // physical quota surface.
        let bname = self.backend.name();
        if !(bname == "s3" || bname == "sharded" || bname.starts_with("multi-bucket[")) {
            return Ok(());
        }
        let meta_dir = self.root.join("metadata");
        fs::create_dir_all(&meta_dir)?;
        let dst = meta_dir.join(hex64);
        if dst.is_file() {
            return Ok(());
        }
        crate::bw::HostBwLimiter::global().pace_disk(bytes.len());
        #[cfg(target_os = "linux")]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::io::FromRawFd;
            if let Ok(dir_c) = CString::new(meta_dir.as_os_str().as_bytes()) {
                let fd = unsafe {
                    libc::open(
                        dir_c.as_ptr(),
                        libc::O_WRONLY | libc::O_TMPFILE | libc::O_CLOEXEC,
                        0o600,
                    )
                };
                if fd >= 0 {
                    let mut tmp_file = unsafe { fs::File::from_raw_fd(fd) };
                    tmp_file.write_all(bytes)?;
                    if let (Ok(proc_c), Ok(dst_c)) = (
                        CString::new(format!("/proc/self/fd/{}", tmp_file.as_raw_fd())),
                        CString::new(dst.as_os_str().as_bytes()),
                    ) {
                        let rc = unsafe {
                            libc::linkat(
                                libc::AT_FDCWD,
                                proc_c.as_ptr(),
                                libc::AT_FDCWD,
                                dst_c.as_ptr(),
                                libc::AT_SYMLINK_FOLLOW,
                            )
                        };
                        if rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
                            return Ok(());
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Best-effort bounded staging of a content-addressed metadata object
    /// (`cache_dir/metadata/<64hex>`) for A05-C1 (carries metadata increments &
    /// snapshot references on the server data disk while BOS is frozen/slow),
    /// without blocking BOS publication when the server data disk is suspended
    /// (A05-C2).
    pub fn stage_metadata_blob(&self, hex64: &str, bytes: &[u8]) {
        let bname = self.backend.name();
        if !(bname == "s3" || bname == "sharded" || bname.starts_with("multi-bucket[")) {
            return;
        }
        if hex64.len() != 64 || !hex64.bytes().all(|b| b.is_ascii_hexdigit()) {
            return;
        }
        let sender = self
            .meta_stage
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|w| w.queue.clone()));
        let Some(sender) = sender else {
            return;
        };
        let (done, rx) = mpsc::sync_channel(1);
        let job = MetaStageJob {
            hex64: hex64.to_owned(),
            bytes: bytes.to_vec(),
            done,
        };
        if sender.try_send(job).is_ok() {
            let _ = rx.recv_timeout(Duration::from_millis(150));
        }
    }

    pub fn remove_staged_metadata(&self, hex64: &str) {
        if hex64.len() != 64 || !hex64.bytes().all(|b| b.is_ascii_hexdigit()) {
            return;
        }
        let path = self.root.join("metadata").join(hex64);
        let _ = fs::remove_file(path);
    }

    /// Read a previously staged content-addressed metadata blob
    /// (`cache_dir/metadata/<64hex>`) from local NVMe/disk if present and
    /// within `PAGE_DECODE_MAX_BYTES`. Returns `None` on miss or local I/O
    /// error so callers cleanly fall back to the authoritative object backend.
    pub fn read_staged_metadata(&self, hex64: &str) -> Option<Vec<u8>> {
        if hex64.len() != 64 || !hex64.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let path = self.root.join("metadata").join(hex64);
        let meta = fs::metadata(&path).ok()?;
        if !meta.is_file() || meta.len() > crate::page_codec::PAGE_DECODE_MAX_BYTES as u64 {
            return None;
        }
        fs::read(&path).ok()
    }

    /// Reclaim obsolete staged metadata blobs (`cache_dir/metadata/<64hex>`)
    /// older than `grace_secs` whose digest is not referenced by `live_keys`.
    /// Runs lock-free outside `state.publish` during metadata-gc to keep local
    /// disk usage bounded even across days of continuous checkpoints.
    pub fn prune_staged_metadata(
        &self,
        live_keys: &std::collections::BTreeSet<String>,
        grace_secs: u64,
    ) -> u64 {
        let meta_dir = self.root.join("metadata");
        let Ok(entries) = fs::read_dir(&meta_dir) else {
            return 0;
        };
        let live_digests: std::collections::BTreeSet<&str> = live_keys
            .iter()
            .filter_map(|key| key.rsplit('/').next())
            .filter(|name| name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()))
            .collect();
        let cutoff = std::time::SystemTime::now()
            .checked_sub(Duration::from_secs(grace_secs))
            .unwrap_or(std::time::UNIX_EPOCH);
        let mut reclaimed = 0u64;
        for entry in entries.flatten() {
            let Ok(ftype) = entry.file_type() else {
                continue;
            };
            if !ftype.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(hex) = name.to_str() else {
                continue;
            };
            if hex.len() != 64
                || !hex.bytes().all(|b| b.is_ascii_hexdigit())
                || live_digests.contains(hex)
            {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let Ok(modified) = meta.modified() else {
                continue;
            };
            if modified > cutoff {
                continue;
            }
            if fs::remove_file(entry.path()).is_ok() {
                reclaimed = reclaimed.saturating_add(meta.len());
            }
        }
        reclaimed
    }
    pub(crate) fn has_pack_locations(&self) -> Result<bool> {
        Ok(self.pack_location_count()? != 0)
    }
    pub(crate) fn pack_location_count(&self) -> Result<usize> {
        Ok(self
            .pack_index
            .lock()
            .map_err(|_| Error::new(libc::EIO, "pack index poisoned"))?
            .len())
    }
    pub(crate) fn reserve_pack_slots(
        &self,
        limit: usize,
        requested: usize,
    ) -> Result<PackSlots<'_>> {
        if limit == 0 || requested == 0 {
            return Ok(PackSlots {
                reserved: &self.pack_slots_reserved,
                count: 0,
            });
        }
        let index = self
            .pack_index
            .lock()
            .map_err(|_| Error::new(libc::EIO, "pack index poisoned"))?;
        let occupied = index
            .len()
            .saturating_add(self.pack_slots_reserved.load(Ordering::Relaxed));
        let count = requested.min(limit.saturating_sub(occupied));
        self.pack_slots_reserved.fetch_add(count, Ordering::Relaxed);
        Ok(PackSlots {
            reserved: &self.pack_slots_reserved,
            count,
        })
    }

    pub(crate) fn register_durable_page(
        &self,
        id: &str,
        location: PackedLocation,
        limit: usize,
    ) -> Result<bool> {
        validate_pack_location(id, &location)?;
        let mut index = self
            .pack_index
            .lock()
            .map_err(|_| Error::new(libc::EIO, "pack index poisoned"))?;
        let next_seq = self.pack_seq.load(Ordering::Relaxed).saturating_add(1);
        if let Some(existing) = index.get_mut(id) {
            // Refresh sequence stamp so a concurrently running deferred pack
            // prune with `cutoff_seq < next_seq` never evicts a re-registered page.
            existing.seq = next_seq;
            self.pack_seq.store(next_seq, Ordering::Release);
        } else {
            // Checkpoint workers reserve their maximum additions before uploading.
            let occupied = index
                .len()
                .saturating_add(self.pack_slots_reserved.load(Ordering::Relaxed));
            if occupied >= limit {
                return Ok(false);
            }
            index.insert(
                id.to_owned(),
                PackIndexEntry {
                    location,
                    seq: next_seq,
                },
            );
            self.pack_seq.store(next_seq, Ordering::Release);
        }
        drop(index);
        self.cache
            .lock()
            .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?
            .mark_durable(id);
        Ok(true)
    }
    /// Register all chunk members of a client-uploaded immutable pack blob
    /// (`group-packs/<pack>`) into `pack_index` without moving chunk bytes
    /// through the server. Existing valid entries are preserved. Returns the
    /// number of newly registered member digests.
    pub fn register_direct_pack(&self, pack: &DirectPackCommit) -> Result<usize> {
        self.register_direct_pack_bounded(pack, usize::MAX)
    }

    /// Bounded variant enforcing `pack_index.len() + reserved + new_members <= limit`
    /// atomically (all-or-nothing) so direct packs cannot grow `pack_index`
    /// beyond the checkpoint metadata budget and cause an OOM / recovery loop
    /// (S-P0-5).
    pub fn register_direct_pack_bounded(
        &self,
        pack: &DirectPackCommit,
        limit: usize,
    ) -> Result<usize> {
        pack.validate()?;
        self.register_direct_pack_bounded_validated(pack, limit)
    }

    /// Variant of `register_direct_pack_bounded` for callers that have already
    /// run `pack.validate()` outside `fs.lock()`.
    pub fn register_direct_pack_bounded_validated(
        &self,
        pack: &DirectPackCommit,
        limit: usize,
    ) -> Result<usize> {
        let mut added = 0usize;
        if !pack.members.is_empty() {
            let mut index = self
                .pack_index
                .lock()
                .map_err(|_| Error::new(libc::EIO, "pack index poisoned"))?;
            let mut pending_new = BTreeSet::new();
            for member in &pack.members {
                if !index.contains_key(&member.id) {
                    pending_new.insert(member.id.as_str());
                }
            }
            let occupied = index
                .len()
                .saturating_add(self.pack_slots_reserved.load(Ordering::Relaxed));
            if occupied.saturating_add(pending_new.len()) > limit {
                return Err(Error::new(
                    libc::ENOSPC,
                    "pack location index exceeds metadata budget",
                ));
            }
            let next_seq = self.pack_seq.load(Ordering::Relaxed).saturating_add(1);
            for member in &pack.members {
                if let Some(existing) = index.get_mut(&member.id) {
                    // Refresh seq on existing entries too so a concurrent
                    // deferred checkpoint prune with `cutoff_seq < next_seq`
                    // cannot evict a chunk re-referenced after capture.
                    existing.seq = next_seq;
                } else {
                    index.insert(
                        member.id.clone(),
                        PackIndexEntry {
                            location: PackedLocation {
                                pack: pack.pack.clone(),
                                offset: member.offset,
                                len: member.len,
                            },
                            seq: next_seq,
                        },
                    );
                    added += 1;
                }
            }
            self.pack_seq.store(next_seq, Ordering::Release);
        }
        {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
            for member in &pack.members {
                cache.mark_durable(&member.id);
            }
        }
        Ok(added)
    }

    /// Cold-metadata non-authoritative dedup LRU variant of
    /// [`Self::register_direct_pack_bounded`]: never returns `ENOSPC` when
    /// `pack_index` reaches `limit`; instead evicts oldest-`seq` entries so
    /// RAM stays strictly bounded while authoritative locations live inline on
    /// `Inode::packed_chunks`.
    pub fn register_direct_pack_lru(
        &self,
        pack: &DirectPackCommit,
        limit: usize,
    ) -> Result<usize> {
        pack.validate()?;
        self.register_direct_pack_lru_validated(pack, limit)
    }

    /// Pre-validated cold-metadata non-authoritative dedup LRU pack registration.
    pub fn register_direct_pack_lru_validated(
        &self,
        pack: &DirectPackCommit,
        limit: usize,
    ) -> Result<usize> {
        let mut added = 0usize;
        if !pack.members.is_empty() && limit > 0 {
            let mut index = self
                .pack_index
                .lock()
                .map_err(|_| Error::new(libc::EIO, "pack index poisoned"))?;
            let mut pending_new = BTreeSet::new();
            for member in &pack.members {
                if !index.contains_key(&member.id) {
                    pending_new.insert(member.id.as_str());
                }
            }
            let new_count = pending_new.len();
            if index.len().saturating_add(new_count) > limit {
                if new_count >= limit {
                    index.clear();
                } else {
                    let excess = index.len() + new_count - limit;
                    let evict_target = excess.max(limit / 8).min(index.len());
                    if evict_target >= index.len() {
                        index.clear();
                    } else if evict_target > 0 {
                        let mut seqs: Vec<u64> = index.values().map(|e| e.seq).collect();
                        let (_, cutoff_ref, _) = seqs.select_nth_unstable(evict_target);
                        let cutoff_seq = *cutoff_ref;
                        index.retain(|_, entry| entry.seq > cutoff_seq);
                        // If ties at `cutoff_seq` evicted fewer than `excess`, trim oldest remaining.
                        if index.len().saturating_add(new_count) > limit {
                            let still_excess = index.len() + new_count - limit;
                            let keys: Vec<String> =
                                index.keys().take(still_excess).cloned().collect();
                            for k in keys {
                                index.remove(&k);
                            }
                        }
                    }
                }
            }
            let next_seq = self.pack_seq.load(Ordering::Relaxed).saturating_add(1);
            for member in &pack.members {
                if let Some(existing) = index.get_mut(&member.id) {
                    existing.seq = next_seq;
                } else if index.len() < limit {
                    index.insert(
                        member.id.clone(),
                        PackIndexEntry {
                            location: PackedLocation {
                                pack: pack.pack.clone(),
                                offset: member.offset,
                                len: member.len,
                            },
                            seq: next_seq,
                        },
                    );
                    added += 1;
                }
            }
            self.pack_seq.store(next_seq, Ordering::Release);
        }
        {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
            for member in &pack.members {
                cache.mark_durable(&member.id);
            }
        }
        Ok(added)
    }
    pub(crate) fn has_pack_location(&self, id: &str) -> Result<bool> {
        Ok(self
            .pack_index
            .lock()
            .map_err(|_| Error::new(libc::EIO, "pack index poisoned"))?
            .contains_key(id))
    }
    /// Backend key whose presence backs `id`: the shared pack object for
    /// packed chunks, else the whole-chunk object. Batch verification (H10)
    /// probes each physical object once instead of once per member.
    pub fn existence_key(&self, id: &str) -> Result<String> {
        Ok(match self.pack_location(id)? {
            Some(location) => format!("group-packs/{}", location.pack),
            None => format!("chunks/{id}"),
        })
    }
    pub(crate) fn pack_location(&self, id: &str) -> Result<Option<PackedLocation>> {
        Ok(self
            .pack_index
            .lock()
            .map_err(|_| Error::new(libc::EIO, "pack index poisoned"))?
            .get(id)
            .map(|entry| entry.location.clone()))
    }
    pub(crate) fn pack_locations(
        &self,
        live: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, PackedLocation>> {
        let index = self
            .pack_index
            .lock()
            .map_err(|_| Error::new(libc::EIO, "pack index poisoned"))?;
        Ok(index
            .iter()
            .filter(|(id, _)| live.contains(*id))
            .map(|(id, entry)| (id.clone(), entry.location.clone()))
            .collect())
    }
    pub(crate) fn extend_pack_keys_for_live(
        &self,
        live: &BTreeSet<String>,
        out: &mut BTreeSet<String>,
    ) {
        let index = self
            .pack_index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut seen_packs: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (id, entry) in index.iter() {
            if live.contains(id) && seen_packs.insert(entry.location.pack.as_str()) {
                out.insert(format!("group-packs/{}", entry.location.pack));
            }
        }
    }
    pub(crate) fn current_pack_seq(&self) -> u64 {
        self.pack_seq.load(Ordering::Acquire)
    }
    pub(crate) fn retain_pack_locations(&self, keep: impl Fn(&str) -> bool) -> Result<()> {
        self.pack_index
            .lock()
            .map_err(|_| Error::new(libc::EIO, "pack index poisoned"))?
            .retain(|id, _| keep(id));
        Ok(())
    }
    /// Remove pack-index entries whose digest is not in `live` AND whose
    /// registration sequence is `<= cutoff_seq`. Entries registered or refreshed
    /// concurrently after `cutoff_seq` are never evicted, making this safe to
    /// execute completely outside `Fs`'s exclusive write lock.
    #[allow(dead_code)]
    pub(crate) fn retain_pack_locations_before_seq(
        &self,
        live: &BTreeSet<String>,
        cutoff_seq: u64,
    ) -> Result<usize> {
        self.retain_pack_locations_before_seq_with(cutoff_seq, |id| live.contains(id))
    }
    /// Closure variant of `retain_pack_locations_before_seq` that avoids
    /// cloning multi-million-entry `live` sets when callers combine `live`,
    /// `durable`, and snapshot pins.
    pub(crate) fn retain_pack_locations_before_seq_with(
        &self,
        cutoff_seq: u64,
        keep: impl Fn(&str) -> bool,
    ) -> Result<usize> {
        let mut index = self
            .pack_index
            .lock()
            .map_err(|_| Error::new(libc::EIO, "pack index poisoned"))?;
        let before = index.len();
        index.retain(|id, entry| entry.seq > cutoff_seq || keep(id));
        Ok(before - index.len())
    }
    pub(crate) fn restore_pack_locations(
        &self,
        index: BTreeMap<String, PackedLocation>,
    ) -> Result<()> {
        for (id, location) in &index {
            validate_pack_location(id, location)?;
        }
        let mut guard = self
            .pack_index
            .lock()
            .map_err(|_| Error::new(libc::EIO, "pack index poisoned"))?;
        let next_seq = self.pack_seq.load(Ordering::Relaxed).saturating_add(1);
        *guard = index
            .into_iter()
            .map(|(id, location)| {
                (
                    id,
                    PackIndexEntry {
                        location,
                        seq: next_seq,
                    },
                )
            })
            .collect();
        self.pack_seq.store(next_seq, Ordering::Release);
        Ok(())
    }
    pub(crate) fn persist_group_batch(&self, ids: &[&str], max_object_bytes: usize) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        if max_object_bytes == 0 || max_object_bytes > CHUNK || ids.len() > 256 {
            return Err(Error::new(libc::EINVAL, "invalid group batch bounds"));
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(CHUNK)
            .map_err(|_| Error::new(libc::ENOMEM, "pack buffer allocation"))?;
        let mut entries = BTreeMap::new();
        for id in ids {
            let key = Self::key(id)?;
            if entries.contains_key(*id) {
                continue;
            }
            if let Some(location) = self.pack_location(id)? {
                self.pack_dedup_skips.fetch_add(1, Ordering::Relaxed);
                self.pack_dedup_saved_bytes
                    .fetch_add(location.len as u64, Ordering::Relaxed);
                continue;
            }
            let hot = self
                .cache
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?
                .items
                .get(*id)
                .map(|entry| entry.bytes.clone());
            let data = if let Some(data) = hot {
                if data.len() > max_object_bytes {
                    return Err(Error::new(libc::EFBIG, "group exceeds object bound"));
                }
                data.as_ref().clone()
            } else {
                self.read_verified_with_limit(id, &key, max_object_bytes)?
            };
            if data.is_empty()
                || data.len() > max_object_bytes
                || bytes
                    .len()
                    .checked_add(data.len())
                    .is_none_or(|n| n > CHUNK)
            {
                return Err(Error::new(libc::EFBIG, "group batch exceeds pack bound"));
            }
            if digest(&data) != *id {
                return Err(Error::new(libc::EIO, "group pack input checksum mismatch"));
            }
            entries.insert(
                (*id).to_owned(),
                PackedLocation {
                    pack: String::new(),
                    offset: bytes.len() as u32,
                    len: data.len() as u32,
                },
            );
            bytes.extend_from_slice(&data);
        }
        if entries.is_empty() {
            return Ok(());
        }
        let len = bytes.len() as u64;
        let expected_pack = digest(&bytes);
        let pack_key = format!("group-packs/{expected_pack}");
        let _put_guard = self.begin_data_put(&pack_key)?;
        let pack = self.backend.put_content_addressed("group-packs", bytes)?;
        debug_assert_eq!(pack, expected_pack);
        self.persisted_bytes.fetch_add(len, Ordering::Relaxed);
        self.persisted_chunks.fetch_add(1, Ordering::Relaxed);
        self.pack_persisted_bytes.fetch_add(len, Ordering::Relaxed);
        self.pack_persisted_puts.fetch_add(1, Ordering::Relaxed);
        {
            let mut index = self
                .pack_index
                .lock()
                .map_err(|_| Error::new(libc::EIO, "pack index poisoned"))?;
            let next_seq = self.pack_seq.load(Ordering::Relaxed).saturating_add(1);
            for (id, location) in &mut entries {
                location.pack = pack.clone();
                index.insert(
                    id.clone(),
                    PackIndexEntry {
                        location: location.clone(),
                        seq: next_seq,
                    },
                );
            }
            self.pack_seq.store(next_seq, Ordering::Release);
        }
        drop(_put_guard);
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
        for id in entries.keys() {
            cache.mark_durable(id);
        }
        Ok(())
    }
    pub fn persist(&self, id: &str) -> Result<()> {
        self.persist_with_limit(id, CHUNK)
    }
    /// Enable before accepting requests so checkpoint and background uploads
    /// agree on how to serialize persistence of resident volatile extents.
    pub fn enable_volatile_extent_preupload(&self) {
        self.volatile_extent_preupload
            .store(true, Ordering::Release);
    }

    /// Upload a resident full volatile extent without publishing a checkpoint.
    /// Returns true only for a new successful object PUT.
    pub fn preupload_volatile_extent(&self, id: &str) -> Result<bool> {
        let key = Self::key(id)?;
        if !self.volatile_extent_preupload.load(Ordering::Acquire) {
            return Ok(false);
        }
        let upload = self
            .cache
            .lock()
            .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?
            .items
            .get_mut(id)
            .filter(|entry| entry.volatile)
            .and_then(Cached::extent_upload);
        let Some(upload) = upload else {
            return Ok(false);
        };
        self.upload_volatile_extent(id, &key, upload, false)
    }

    fn upload_volatile_extent(
        &self,
        id: &str,
        key: &str,
        upload: VolatileExtentUpload,
        checkpoint: bool,
    ) -> Result<bool> {
        // Keep the resident buffer borrowed until the PUT finishes. This
        // prevents GC from replacing its fence while another worker waits.
        let mut uploaded = upload
            .uploaded
            .lock()
            .map_err(|_| Error::new(libc::EIO, "extent upload fence poisoned"))?;
        let new_put = !*uploaded;
        if new_put {
            let _put_guard = self.begin_data_put(key)?;
            self.backend.put_shared(key, upload.bytes.clone())?;
            self.persisted_bytes
                .fetch_add(CHUNK as u64, Ordering::Relaxed);
            self.persisted_chunks.fetch_add(1, Ordering::Relaxed);
            *uploaded = true;
        }
        if checkpoint {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
            cache.mark_durable(id);
        }
        Ok(new_put)
    }

    pub(crate) fn put_checkpoint_root(&self, data: Vec<u8>) -> Result<String> {
        let len = data.len() as u64;
        let hash = self.backend.put_content_addressed("metadata", data)?;
        self.record_metadata_put(len);
        Ok(hash)
    }

    /// Direct checkpoint-object PUT (tests and explicit callers; publication
    /// goes through `Backend::put_conditional` via the durable-root fence).
    #[allow(dead_code)]
    pub(crate) fn put_checkpoint_object(&self, key: &str, data: Vec<u8>) -> Result<()> {
        let len = data.len() as u64;
        self.backend.put_owned(key, data)?;
        self.record_metadata_put(len);
        Ok(())
    }

    pub(crate) fn record_metadata_put(&self, len: u64) {
        self.metadata_persisted_bytes
            .fetch_add(len, Ordering::Relaxed);
        self.metadata_persisted_puts.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn persist_with_limit(&self, id: &str, max: usize) -> Result<()> {
        if max == 0 || max > CHUNK {
            return Err(Error::new(libc::EINVAL, "invalid persistence object bound"));
        }
        let key = Self::key(id)?;
        let cached = {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
            match cache.items.get_mut(id) {
                Some(entry) => {
                    if max == CHUNK && self.volatile_extent_preupload.load(Ordering::Acquire) {
                        if let Some(upload) = entry.extent_upload() {
                            drop(cache);
                            return self
                                .upload_volatile_extent(id, &key, upload, true)
                                .map(|_| ());
                        }
                    }
                    Some((entry.bytes.clone(), entry.volatile))
                }
                None => None,
            }
        };
        if cached.as_ref().is_some_and(|(bytes, _)| bytes.len() > max) {
            return Err(Error::new(
                libc::EFBIG,
                "cached object exceeds persistence bound",
            ));
        }
        let _put_guard = self.begin_data_put(&key)?;
        if max == CHUNK
            && self.backend.staged_writes()
            && cached.as_ref().is_none_or(|(_, volatile)| !volatile)
            && !self.root.join(id).try_exists()?
            && self.backend.persist_staged(&key)?
        {
            return Ok(());
        }
        let (len, volatile) = match cached {
            Some((bytes, true)) => {
                let len = bytes.len() as u64;
                // The pending checkpoint retains this volatile object until
                // upload succeeds. The request can share its allocation.
                self.backend.put_shared(&key, bytes)?;
                (len, true)
            }
            cached => {
                // Release any clean-cache borrow before slow backend I/O.
                let data = match cached {
                    Some((bytes, _)) => bytes.as_ref().clone(),
                    None => self.read_verified_with_limit(id, &key, max)?,
                };
                let len = data.len() as u64;
                self.backend.put_owned(&key, data)?;
                (len, false)
            }
        };
        drop(_put_guard);
        self.persisted_bytes.fetch_add(len, Ordering::Relaxed);
        self.persisted_chunks.fetch_add(1, Ordering::Relaxed);
        if max < CHUNK {
            self.pack_persisted_bytes.fetch_add(len, Ordering::Relaxed);
            self.pack_persisted_puts.fetch_add(1, Ordering::Relaxed);
        }
        if volatile {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cache poisoned"))?;
            cache.mark_durable(id);
        }
        Ok(())
    }
    /// Pressure-only eviction of backend-confirmed local copies. The caller
    /// supplies only hashes from a successfully published checkpoint, never
    /// the pending checkpoint or merely completed individual uploads.
    pub(crate) fn evict_durable_for(&self, incoming: u64, durable: &DurableChunks) -> Result<bool> {
        let Some(physical) = &self.physical else {
            return Ok(false);
        };
        if durable.is_empty() {
            return Ok(false);
        }
        let _disk = self
            .disk_mutation
            .lock()
            .map_err(|_| Error::new(libc::EIO, "disk cache lock poisoned"))?;
        let directory_staging = physical.stage_directory_charge(&self.root)?;
        let staged = physical
            .charged(incoming, 0)?
            .checked_add(directory_staging)
            .ok_or_else(|| Error::new(libc::EOVERFLOW, "eviction headroom overflow"))?;
        // An impossible request must not empty the cache pointlessly.
        if incoming > self.disk_limit || staged > physical.limit {
            return Ok(false);
        }
        // Bound hysteresis to 1/16 of each capacity, at most 256MiB. Taking
        // max rather than adding the request preserves small-cache behavior.
        let physical_headroom = (physical.limit / 16).min(256 << 20);
        let logical_headroom = incoming.max((self.disk_limit / 16).min(256 << 20));
        let staged_target = staged.max(
            directory_staging
                .saturating_add(physical_headroom)
                .min(physical.limit),
        );
        let fits = |logical: u64, physical_used: u64, directory: u64| {
            logical <= self.disk_limit - logical_headroom
                && physical_used.saturating_sub(directory) <= physical.limit - staged_target
        };
        // GC may already have refreshed accounting and freed the watermark.
        // Do not rescan or delete copies just because this method was reached.
        if fits(
            self.disk_used(),
            physical.used(),
            physical.directory.load(Ordering::Acquire),
        ) {
            return Ok(false);
        }
        physical.refresh(&self.root)?;
        let directory = physical.directory.load(Ordering::Acquire);
        let mut physical_files = physical.used().saturating_sub(directory);
        let mut logical = self.disk_used();
        if fits(logical, physical.used(), directory) {
            return Ok(false);
        }
        self.disk_pressure_reclaims.fetch_add(1, Ordering::Relaxed);
        let mut removed = false;
        let mut evicted_ids: Vec<String> = Vec::new();
        let result = (|| -> Result<()> {
            for entry in fs::read_dir(&self.root)? {
                if logical <= self.disk_limit - logical_headroom
                    && physical_files <= physical.limit - staged_target
                {
                    break;
                }
                let entry = entry?;
                let id = entry.file_name().to_string_lossy().into_owned();
                if !durable.contains(&id) || !entry.file_type()?.is_file() {
                    continue;
                }
                let meta = entry.metadata()?;
                let charge = physical.charged(meta.len(), meta.blocks())?;
                fs::remove_file(entry.path())?;
                logical = logical.saturating_sub(meta.len());
                physical_files = physical_files.saturating_sub(charge);
                removed = true;
                self.disk_pressure_reclaimed_bytes
                    .fetch_add(meta.len(), Ordering::Relaxed);
                self.disk_used.store(logical, Ordering::Release);
                evicted_ids.push(id);
                // Preserve RAM copies and reservations, including borrowed reads.
                // Missing local copies reload through read_verified's backend path.
            }
            Ok(())
        })();
        if !evicted_ids.is_empty() {
            if let Ok(mut cache) = self.cache.lock() {
                for id in &evicted_ids {
                    if let Some(entry) = cache.items.get_mut(id.as_str()) {
                        entry.on_disk = false;
                    }
                }
            }
        }
        // Account actual directory allocation even after a partial unlink error.
        let refreshed = physical.refresh(&self.root);
        result.and(refreshed).map(|()| removed)
    }
    pub fn gc_local(&self, live: &std::collections::BTreeSet<String>) -> Result<u64> {
        if !self.has_local_or_volatile_data() {
            return Ok(0);
        }
        let _disk = self
            .disk_mutation
            .lock()
            .map_err(|_| Error::new(libc::EIO, "disk cache lock poisoned"))?;
        let reclaimed = self.reclaim_files(live);
        // Current st_blocks can differ from the original charge after writeback.
        let accounted = self
            .physical
            .as_ref()
            .map(|disk| disk.refresh(&self.root))
            .transpose();
        reclaimed.and_then(|bytes| accounted.map(|_| bytes))
    }
    fn reclaim_files(&self, live: &std::collections::BTreeSet<String>) -> Result<u64> {
        let mut reclaimed = 0;
        for e in fs::read_dir(&self.root)? {
            let e = e?;
            let id = e.file_name().to_string_lossy().into_owned();
            if id.len() == 64 && !live.contains(&id) && e.file_type()?.is_file() {
                let mut cache = self
                    .cache
                    .lock()
                    .map_err(|_| Error::new(libc::EIO, "cache lock"))?;
                if cache
                    .items
                    .get(id.as_str())
                    .is_some_and(|v| Arc::strong_count(&v.bytes) > 1)
                {
                    continue;
                }
                let size = e.metadata()?.len();
                fs::remove_file(e.path())?;
                reclaimed += size;
                let remaining = match self.disk_used().checked_sub(size) {
                    Some(remaining) => remaining,
                    None => local_disk_usage(&self.root)?,
                };
                self.disk_used.store(remaining, Ordering::Release);
                cache.remove(&id);
            }
        }
        // Also prune dead clean RAM-only entries (no local disk file, not live,
        // unborrowed) so obsolete chunks uploaded from RAM or evicted from disk
        // never remain as ghost dedup entries after backend data-gc.
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| Error::new(libc::EIO, "cache lock"))?;
        let stale: Vec<Arc<str>> = cache
            .items
            .iter()
            .filter(|(id, entry)| {
                !entry.volatile
                    && !entry.on_disk
                    && Arc::strong_count(&entry.bytes) == 1
                    && !live.contains(id.as_ref())
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in stale {
            cache.remove(id.as_ref());
        }
        Ok(reclaimed)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "dtfs-storage-{}-{}-{}",
                std::process::id(),
                crate::now_ns(),
                TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn exists_probe_never_reports_transport_errors_as_absent() {
        struct FailingBackend(i32);
        impl Backend for FailingBackend {
            fn get(&self, _: &str, _: usize) -> Result<Vec<u8>> {
                Err(Error::new(self.0, "injected read failure"))
            }
            fn put(&self, _: &str, _: &[u8]) -> Result<()> {
                unreachable!("existence probes never write")
            }
            fn name(&self) -> &str {
                "failing-probe"
            }
        }
        // Absence stays an answer; transport-class failures stay errors
        // (A05: the fs dedup probe must be able to tell them apart).
        assert!(!Backend::exists(&FailingBackend(libc::ENOENT), "chunks/x").unwrap());
        for code in [
            libc::EHOSTUNREACH,
            libc::ETIMEDOUT,
            libc::ECONNREFUSED,
            libc::ECONNRESET,
        ] {
            let error = Backend::exists(&FailingBackend(code), "chunks/x").unwrap_err();
            assert_eq!(error.code, code);
            assert!(error.is_transport(), "code {code} must classify as transport");
        }
        assert!(!Error::new(libc::ENOENT, "missing").is_transport());
        assert!(!Error::new(libc::EACCES, "denied").is_transport());
    }

    #[test]
    fn checkpoint_put_passes_the_original_buffer_to_the_backend() {
        struct OwnedProbe(usize);
        impl Backend for OwnedProbe {
            fn get(&self, _: &str, _: usize) -> Result<Vec<u8>> {
                unreachable!("checkpoint publication only puts objects")
            }
            fn put(&self, _: &str, _: &[u8]) -> Result<()> {
                unreachable!("checkpoint publication transfers the buffer")
            }
            fn put_owned(&self, key: &str, value: Vec<u8>) -> Result<()> {
                assert_eq!(key, "metadata/current");
                assert_eq!(value.as_ptr() as usize, self.0);
                assert_eq!(value, vec![7; 64]);
                Ok(())
            }
            fn name(&self) -> &str {
                "owned-put-probe"
            }
        }

        let root = TempDir::new();
        let bytes = vec![7; 64];
        let backend = Arc::new(OwnedProbe(bytes.as_ptr() as usize));
        let chunks =
            Chunks::new(root.0.join("cache"), backend, CHUNK as u64, CHUNK as u64).unwrap();
        chunks
            .put_checkpoint_object("metadata/current", bytes)
            .unwrap();
        assert_eq!(chunks.metadata_persisted_bytes.load(Ordering::Relaxed), 64);
        assert_eq!(chunks.metadata_persisted_puts.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn pack_puts_are_classified_apart_from_chunks_and_metadata() {
        let root = TempDir::new();
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let chunks = Chunks::new(
            root.0.join("cache"),
            backend,
            8 * CHUNK as u64,
            64 * CHUNK as u64,
        )
        .unwrap();
        let id = chunks.put(&vec![0x5a; 4096]).unwrap();
        chunks.persist_group_batch(&[id.as_str()], CHUNK).unwrap();
        assert_eq!(chunks.persisted_bytes.load(Ordering::Relaxed), 4096);
        assert_eq!(chunks.persisted_chunks.load(Ordering::Relaxed), 1);
        assert_eq!(chunks.pack_persisted_bytes.load(Ordering::Relaxed), 4096);
        assert_eq!(chunks.pack_persisted_puts.load(Ordering::Relaxed), 1);

        let small = chunks.put(&vec![0x3c; 1024]).unwrap();
        chunks.persist_with_limit(&small, 4096).unwrap();
        assert_eq!(
            chunks.pack_persisted_bytes.load(Ordering::Relaxed),
            4096 + 1024
        );
        assert_eq!(chunks.pack_persisted_puts.load(Ordering::Relaxed), 2);

        chunks.persist(&id).unwrap();
        assert_eq!(
            chunks.persisted_bytes.load(Ordering::Relaxed),
            4096 + 1024 + 4096
        );
        assert_eq!(
            chunks.pack_persisted_bytes.load(Ordering::Relaxed),
            4096 + 1024
        );

        chunks
            .put_checkpoint_object("metadata/current", vec![7; 64])
            .unwrap();
        assert_eq!(chunks.metadata_persisted_bytes.load(Ordering::Relaxed), 64);
        assert_eq!(chunks.metadata_persisted_puts.load(Ordering::Relaxed), 1);
    }

    #[derive(Default)]
    struct RangeProbeState {
        ranges: Vec<(u64, usize)>,
        gets: Vec<(String, usize)>,
        in_flight: usize,
        peak: usize,
        reject_merged: bool,
        gate: Option<RangeGate>,
    }

    struct RangeGate {
        entered: mpsc::SyncSender<()>,
        release: mpsc::Receiver<RangeGateOutcome>,
    }

    #[derive(Clone, Copy)]
    enum RangeGateOutcome {
        Proceed,
        Fail,
        Panic,
    }

    struct RangeProbe {
        inner: FileBackend,
        state: Mutex<RangeProbeState>,
        ready: std::sync::Condvar,
        require_parallel: bool,
    }

    impl RangeProbe {
        fn new(root: PathBuf, require_parallel: bool) -> Arc<Self> {
            Arc::new(Self {
                inner: FileBackend::new(root).unwrap(),
                state: Mutex::new(RangeProbeState::default()),
                ready: std::sync::Condvar::new(),
                require_parallel,
            })
        }

        fn block_next(&self) -> (mpsc::Receiver<()>, mpsc::SyncSender<RangeGateOutcome>) {
            let (entered, wait_entered) = mpsc::sync_channel(1);
            let (unblock, release) = mpsc::sync_channel(1);
            let mut state = self.state.lock().unwrap();
            assert!(state.gate.is_none());
            state.gate = Some(RangeGate { entered, release });
            (wait_entered, unblock)
        }

        fn pack(&self, len: usize, members: &[(usize, &[u8])]) -> BTreeMap<String, PackedLocation> {
            let mut bytes = vec![0; len];
            for (offset, data) in members {
                bytes[*offset..offset + data.len()].copy_from_slice(data);
            }
            let pack = digest(&bytes);
            self.inner
                .put(&format!("group-packs/{pack}"), &bytes)
                .unwrap();
            members
                .iter()
                .map(|(offset, data)| {
                    (
                        digest(data),
                        PackedLocation {
                            pack: pack.clone(),
                            offset: *offset as u32,
                            len: data.len() as u32,
                        },
                    )
                })
                .collect()
        }
    }

    impl Backend for RangeProbe {
        fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
            self.state.lock().unwrap().gets.push((key.to_owned(), max));
            self.inner.get(key, max)
        }
        fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
            let gate = {
                let mut state = self.state.lock().unwrap();
                state.ranges.push((offset, len));
                if len > PAGE_BYTES && state.reject_merged {
                    return Err(Error::new(libc::EIO, "test merged range rejected"));
                }
                state.in_flight += 1;
                state.peak = state.peak.max(state.in_flight);
                self.ready.notify_all();
                if self.require_parallel {
                    state = self
                        .ready
                        .wait_timeout_while(state, std::time::Duration::from_secs(2), |state| {
                            state.peak < 2
                        })
                        .unwrap()
                        .0;
                    if state.peak < 2 {
                        state.in_flight -= 1;
                        return Err(Error::new(
                            libc::ETIMEDOUT,
                            "expected overlapping range reads",
                        ));
                    }
                }
                state.gate.take()
            };
            if let Some(gate) = gate {
                gate.entered.send(()).unwrap();
                match gate
                    .release
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap()
                {
                    RangeGateOutcome::Proceed => {}
                    RangeGateOutcome::Fail => {
                        self.state.lock().unwrap().in_flight -= 1;
                        return Err(Error::new(libc::EIO, "test range transport failure"));
                    }
                    RangeGateOutcome::Panic => {
                        self.state.lock().unwrap().in_flight -= 1;
                        panic!("test range owner panic");
                    }
                }
            }
            let bytes = self.inner.get_range(key, offset, len);
            self.state.lock().unwrap().in_flight -= 1;
            bytes
        }
        fn put(&self, key: &str, bytes: &[u8]) -> Result<()> {
            self.inner.put(key, bytes)
        }
        fn name(&self) -> &str {
            "range-probe"
        }
    }

    fn await_range_joins(chunks: &Chunks, expected: u64) {
        let deadline = Instant::now() + std::time::Duration::from_secs(3);
        while chunks.peer_pack_range_joins.load(Ordering::Relaxed) < expected {
            assert!(
                Instant::now() < deadline,
                "peer range follower did not join"
            );
            thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[test]
    fn active_peer_range_serves_exact_and_covering_followers_with_independent_deadlines() {
        let root = TempDir::new();
        let backend = RangeProbe::new(root.0.join("objects"), false);
        let mut data = vec![0; 4 * PAGE_BYTES];
        for (index, page) in data.chunks_exact_mut(PAGE_BYTES).enumerate() {
            page.fill((index + 1) as u8);
        }
        let index = backend.pack(data.len(), &[(0, &data)]);
        let pack = index.values().next().unwrap().pack.as_str();
        let chunks = Chunks::new(
            root.0.join("peer"),
            backend.clone(),
            CHUNK as u64,
            CHUNK as u64,
        )
        .unwrap();
        let (entered, release) = backend.block_next();
        // Positive requests have independent windows even on a mounted backend.
        let deadline = || Instant::now() + std::time::Duration::from_secs(30);

        thread::scope(|scope| {
            let owner =
                scope.spawn(|| chunks.read_peer_page_range(pack, 0, 3 * PAGE_BYTES, deadline()));
            entered
                .recv_timeout(std::time::Duration::from_secs(2))
                .unwrap();
            let exact =
                scope.spawn(|| chunks.read_peer_page_range(pack, 0, 3 * PAGE_BYTES, deadline()));
            let covered = scope
                .spawn(|| chunks.read_peer_page_range(pack, PAGE_BYTES, PAGE_BYTES, deadline()));
            await_range_joins(&chunks, 2);
            let timed_out = chunks
                .read_peer_page_range(
                    pack,
                    PAGE_BYTES,
                    PAGE_BYTES,
                    Instant::now() + std::time::Duration::from_millis(15),
                )
                .unwrap_err();
            assert_eq!(timed_out.code, libc::ETIMEDOUT);
            assert_eq!(chunks.peer_pack_range_joins.load(Ordering::Relaxed), 3);
            assert_eq!(chunks.pack_read_requests.load(Ordering::Relaxed), 1);

            // A partial overlap cannot borrow the missing tail from the owner.
            let partial = chunks
                .read_peer_page_range(pack, 2 * PAGE_BYTES, 2 * PAGE_BYTES, deadline())
                .unwrap();
            assert_eq!(partial.as_slice(), &data[2 * PAGE_BYTES..]);
            assert_eq!(chunks.pack_read_requests.load(Ordering::Relaxed), 2);
            release.send(RangeGateOutcome::Proceed).unwrap();
            let owner = owner.join().unwrap().unwrap();
            let exact = exact.join().unwrap().unwrap();
            let covered = covered.join().unwrap().unwrap();
            assert!(Arc::ptr_eq(&owner.bytes, &exact.bytes));
            assert!(Arc::ptr_eq(&owner.bytes, &covered.bytes));
            assert_eq!(owner.as_slice(), &data[..3 * PAGE_BYTES]);
            assert_eq!(covered.as_slice(), &data[PAGE_BYTES..2 * PAGE_BYTES]);
            assert_eq!(
                backend.state.lock().unwrap().ranges,
                [(0, 3 * PAGE_BYTES), (2 * PAGE_BYTES as u64, 2 * PAGE_BYTES)]
            );
            assert_eq!(
                chunks.pack_read_requested_bytes.load(Ordering::Relaxed),
                5 * PAGE_BYTES as u64
            );
            assert!(chunks.peer_page_flights.lock().unwrap().is_empty());
        });
        // Completed range bodies never remain discoverable to a new caller.
        let fresh = chunks
            .read_peer_page_range(pack, 0, PAGE_BYTES, deadline())
            .unwrap();
        assert_eq!(fresh.as_slice(), &data[..PAGE_BYTES]);
        assert_eq!(chunks.pack_read_requests.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn failed_or_panicking_peer_range_owner_releases_waiters_and_allows_retry() {
        let root = TempDir::new();
        let backend = RangeProbe::new(root.0.join("objects"), false);
        let data = [11; PAGE_BYTES];
        let index = backend.pack(PAGE_BYTES, &[(0, &data)]);
        let pack = index.values().next().unwrap().pack.as_str();
        let chunks = Chunks::new(
            root.0.join("peer"),
            backend.clone(),
            CHUNK as u64,
            CHUNK as u64,
        )
        .unwrap();
        for (attempt, outcome) in [RangeGateOutcome::Fail, RangeGateOutcome::Panic]
            .into_iter()
            .enumerate()
        {
            let (entered, release) = backend.block_next();
            let deadline = Instant::now() + std::time::Duration::from_secs(5);
            thread::scope(|scope| {
                let owner =
                    scope.spawn(|| chunks.read_peer_page_range(pack, 0, PAGE_BYTES, deadline));
                entered
                    .recv_timeout(std::time::Duration::from_secs(2))
                    .unwrap();
                let follower =
                    scope.spawn(|| chunks.read_peer_page_range(pack, 0, PAGE_BYTES, deadline));
                await_range_joins(&chunks, attempt as u64 + 1);
                release.send(outcome).unwrap();
                if matches!(outcome, RangeGateOutcome::Panic) {
                    assert!(owner.join().is_err());
                } else {
                    assert_eq!(owner.join().unwrap().unwrap_err().code, libc::EIO);
                }
                assert_eq!(follower.join().unwrap().unwrap_err().code, libc::EIO);
            });
            assert!(chunks.peer_page_flights.lock().unwrap().is_empty());
            assert_eq!(
                chunks.pack_read_requests.load(Ordering::Relaxed),
                attempt as u64 * 2 + 1
            );
            let retried = chunks
                .read_peer_page_range(pack, 0, PAGE_BYTES, deadline)
                .unwrap();
            assert_eq!(retried.as_slice(), data);
            assert_eq!(
                chunks.pack_read_requests.load(Ordering::Relaxed),
                attempt as u64 * 2 + 2
            );
        }
    }

    #[test]
    fn peer_page_batch_merges_only_contiguous_cold_ranges_in_request_order() {
        let root = TempDir::new();
        let backend = RangeProbe::new(root.0.join("objects"), false);
        let data = [
            [51; PAGE_BYTES],
            [52; PAGE_BYTES],
            [53; PAGE_BYTES],
            [54; PAGE_BYTES],
        ];
        let ids = data.each_ref().map(|bytes| digest(bytes));
        let index = backend.pack(
            5 * PAGE_BYTES,
            &[
                (0, &data[0]),
                (PAGE_BYTES, &data[1]),
                (3 * PAGE_BYTES, &data[2]),
                (4 * PAGE_BYTES, &data[3]),
            ],
        );
        let chunks = Chunks::new(
            root.0.join("peer"),
            backend.clone(),
            CHUNK as u64,
            CHUNK as u64,
        )
        .unwrap();
        let hot = chunks
            .get_peer_page(&ids[3], Some(&index[&ids[3]]))
            .unwrap();
        let read = |item: usize| PeerPageRequest {
            id: &ids[item],
            pack: Some(&index[&ids[item]].pack),
            offset: index[&ids[item]].offset,
        };
        let order = [2, 1, 0, 1, 3];
        let mut requests = order.map(read).to_vec();
        requests.push(PeerPageRequest {
            offset: 1,
            ..read(3)
        });
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let result = chunks.get_peer_pages(&requests, deadline).unwrap();
        for (answer, item) in result.iter().zip(order) {
            assert_eq!(answer.as_ref().unwrap().as_slice(), data[item]);
        }
        assert_eq!(result[5].as_ref().unwrap_err().code, libc::EINVAL);
        assert!(Arc::ptr_eq(
            result[1].as_ref().unwrap(),
            result[3].as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(result[4].as_ref().unwrap(), &hot));
        let expected = [
            (4 * PAGE_BYTES as u64, PAGE_BYTES),
            (0, 2 * PAGE_BYTES),
            (3 * PAGE_BYTES as u64, PAGE_BYTES),
        ];
        assert_eq!(backend.state.lock().unwrap().ranges, expected);
        assert_eq!(
            chunks.pack_read_requested_bytes.load(Ordering::Relaxed),
            4 * PAGE_BYTES as u64
        );
        assert_eq!(chunks.pack_location_count().unwrap(), 0);
        assert_eq!(chunks.disk_used(), 0);
        let reread = chunks.get_peer_pages(&requests[..5], deadline).unwrap();
        assert!(reread.iter().all(Result::is_ok));
        assert_eq!(backend.state.lock().unwrap().ranges, expected);
    }

    #[test]
    fn peer_page_batch_recovers_bad_items_without_repeating_healthy_ranges() {
        let root = TempDir::new();
        let backend = RangeProbe::new(root.0.join("objects"), false);
        let data = [[61; PAGE_BYTES], [62; PAGE_BYTES], [63; PAGE_BYTES]];
        let ids = data.each_ref().map(|bytes| digest(bytes));
        let corrupted = [71; PAGE_BYTES];
        let index = backend.pack(
            3 * PAGE_BYTES,
            &[
                (0, &data[0]),
                (PAGE_BYTES, &corrupted),
                (2 * PAGE_BYTES, &data[2]),
            ],
        );
        let pack = index[&ids[0]].pack.as_str();
        let read = |item: usize| PeerPageRequest {
            id: &ids[item],
            pack: Some(pack),
            offset: (item * PAGE_BYTES) as u32,
        };
        let order = [2, 0, 1, 0];
        let requests = order.map(read);
        let missing = "a".repeat(64);
        let alternate = format!("chunks/{}", ids[1]);
        backend.put(&alternate, &data[1]).unwrap();
        // Each successful case has its own window after filesystem setup.
        let deadline = || Instant::now() + std::time::Duration::from_secs(30);
        for rejected in [false, true] {
            {
                let mut probe = backend.state.lock().unwrap();
                probe.ranges.clear();
                probe.gets.clear();
                probe.reject_merged = rejected;
            }
            let chunks = Chunks::new(
                root.0.join(format!("peer-{rejected}")),
                backend.clone(),
                CHUNK as u64,
                CHUNK as u64,
            )
            .unwrap();
            let result = chunks.get_peer_pages(&requests, deadline()).unwrap();
            for (answer, item) in result.iter().zip(order) {
                assert_eq!(answer.as_ref().unwrap().as_slice(), data[item]);
            }
            let state = backend.state.lock().unwrap();
            let mut expected = vec![(0, 3 * PAGE_BYTES)];
            if rejected {
                expected.extend((0..3).map(|item| ((item * PAGE_BYTES) as u64, PAGE_BYTES)));
            }
            assert_eq!(state.ranges, expected);
            assert_eq!(state.gets, [(alternate.clone(), PAGE_BYTES)]);
        }
        let chunks = Chunks::new(
            root.0.join("missing-pack"),
            backend.clone(),
            CHUNK as u64,
            CHUNK as u64,
        )
        .unwrap();
        let missing_request = PeerPageRequest {
            pack: Some(&missing),
            ..read(1)
        };
        let before = backend.state.lock().unwrap().ranges.len();
        let result = chunks
            .get_peer_pages(&[missing_request; 2], deadline())
            .unwrap();
        assert_eq!(result[0].as_ref().unwrap().as_slice(), data[1]);
        assert!(Arc::ptr_eq(
            result[0].as_ref().unwrap(),
            result[1].as_ref().unwrap()
        ));
        assert_eq!(backend.state.lock().unwrap().ranges.len() - before, 1);

        assert!(chunks.get_peer_pages(&[], deadline()).unwrap().is_empty());
        assert_eq!(
            chunks
                .get_peer_pages(&[missing_request; MAX_PEER_PAGE_BATCH + 1], deadline())
                .unwrap_err()
                .code,
            libc::EFBIG
        );
        let cold = chunks
            .get_peer_pages(
                &[
                    read(0),
                    PeerPageRequest {
                        pack: None,
                        offset: 0,
                        ..read(2)
                    },
                ],
                Instant::now(),
            )
            .unwrap();
        assert!(cold
            .iter()
            .all(|item| item.as_ref().unwrap_err().code == libc::ETIMEDOUT));
        assert_eq!(backend.state.lock().unwrap().ranges.len() - before, 1);
    }

    #[test]
    fn peer_page_checks_location_before_hot_hits_without_retaining_remote_index() {
        let root = TempDir::new();
        let backend = RangeProbe::new(root.0.join("objects"), false);
        let data = [31; PAGE_BYTES];
        let id = digest(&data);
        let index = backend.pack(CHUNK, &[(CHUNK - PAGE_BYTES, &data)]);
        let location = &index[&id];
        let chunks = Chunks::new(
            root.0.join("peer"),
            backend.clone(),
            CHUNK as u64,
            CHUNK as u64,
        )
        .unwrap();

        let cold = chunks.get_peer_page(&id, Some(location)).unwrap();
        assert_eq!(cold.as_slice(), data);
        let hot = chunks.get_peer_page(&id, Some(location)).unwrap();
        assert!(Arc::ptr_eq(&cold, &hot));
        assert_eq!(chunks.pack_location(&id).unwrap(), None);
        assert_eq!(chunks.pack_location_count().unwrap(), 0);
        assert_eq!(chunks.disk_used(), 0);
        assert_eq!(chunks.written.load(Ordering::Relaxed), 0);
        assert_eq!(chunks.reads.load(Ordering::Relaxed), 2);
        assert_eq!(chunks.hits.load(Ordering::Relaxed), 1);
        assert_eq!(chunks.pack_read_requests.load(Ordering::Relaxed), 1);
        assert_eq!(
            chunks.pack_read_requested_bytes.load(Ordering::Relaxed),
            PAGE_BYTES as u64
        );
        assert_eq!(
            backend.state.lock().unwrap().ranges,
            [(location.offset as u64, PAGE_BYTES)]
        );

        for malformed in [
            PackedLocation {
                pack: "../outside".into(),
                ..location.clone()
            },
            PackedLocation {
                pack: "A".repeat(64),
                ..location.clone()
            },
            PackedLocation {
                len: (PAGE_BYTES - 1) as u32,
                ..location.clone()
            },
            PackedLocation {
                offset: 1,
                ..location.clone()
            },
            PackedLocation {
                offset: DIRECT_MAX_PACK_BYTES as u32,
                ..location.clone()
            },
        ] {
            assert_eq!(
                chunks
                    .get_peer_page(&id, Some(&malformed))
                    .unwrap_err()
                    .code,
                libc::EINVAL
            );
        }
        assert_eq!(
            chunks
                .get_peer_page(&"A".repeat(64), None)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        assert_eq!(
            chunks.get_peer_page("../outside", None).unwrap_err().code,
            libc::EINVAL
        );
        assert_eq!(chunks.reads.load(Ordering::Relaxed), 2);
        assert_eq!(chunks.pack_read_requests.load(Ordering::Relaxed), 1);

        chunks.restore_pack_locations(index.clone()).unwrap();
        assert_eq!(chunks.pack_location(&id).unwrap(), index.get(&id).cloned());
    }

    #[test]
    fn group_pack_membership_is_canonical_and_reused() {
        let root = TempDir::new();
        let a = vec![1u8; PAGE_BYTES];
        let b = vec![2u8; PAGE_BYTES];
        let ia = digest(&a);
        let ib = digest(&b);
        let make = |cache: &str, objects: &str| {
            let backend = Arc::new(FileBackend::new(root.0.join(objects)).unwrap());
            let chunks =
                Chunks::new(root.0.join(cache), backend, 4 * CHUNK as u64, CHUNK as u64).unwrap();
            chunks.put(&a).unwrap();
            chunks.put(&b).unwrap();
            chunks
        };
        let first = make("cache-a", "objects-a");
        first
            .persist_group_batch(&[ia.as_str(), ib.as_str()], PAGE_BYTES)
            .unwrap();
        let pack = first.pack_location(&ia).unwrap().unwrap().pack.clone();
        assert_eq!(first.pack_location(&ib).unwrap().unwrap().pack, pack);

        // The same logical member sequence (pack locality order) produces the
        // same content-addressed pack key on an independent store.
        let second = make("cache-b", "objects-b");
        second
            .persist_group_batch(&[ia.as_str(), ib.as_str()], PAGE_BYTES)
            .unwrap();
        assert_eq!(second.pack_location(&ia).unwrap().unwrap().pack, pack);
        let mut canonical = Vec::new();
        canonical.extend_from_slice(&a);
        canonical.extend_from_slice(&b);
        assert_eq!(
            pack,
            digest(&canonical),
            "pack key must be the digest of the pack bytes"
        );

        // Re-persisting the same members skips objects that already have pack
        // locations: no second pack object and the saved bytes are counted.
        let before = second.pack_dedup_saved_bytes.load(Ordering::Relaxed);
        second
            .persist_group_batch(&[ia.as_str(), ib.as_str()], PAGE_BYTES)
            .unwrap();
        assert_eq!(
            second.pack_dedup_saved_bytes.load(Ordering::Relaxed),
            before + (2 * PAGE_BYTES) as u64
        );
        let objects = root.0.join("objects-b/group-packs");
        assert_eq!(std::fs::read_dir(objects).unwrap().count(), 1);
    }

    #[test]
    fn read_verification_policy_controls_local_digest_but_keeps_remote_checks() {
        let root = TempDir::new();
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let data = vec![7u8; PAGE_BYTES];
        let chunks = Chunks::new(
            root.0.join("cache"),
            backend.clone(),
            CHUNK as u64,
            CHUNK as u64,
        )
        .unwrap();
        let id = chunks.put(&data).unwrap();

        // Corrupt the local object and remove the durable copy: verify mode
        // rejects it, performance mode trusts the already-materialized object.
        let corrupt = vec![9u8; PAGE_BYTES];
        std::fs::write(root.0.join("cache").join(&id), &corrupt).unwrap();
        // `put` materializes only the local object; the backend copy appears at
        // checkpoint time, so the verify-mode fallback finds nothing durable.
        let _ = std::fs::remove_file(root.0.join("objects").join("chunks").join(&id));
        let reopen = |verify: bool| {
            let chunks = Chunks::new(
                root.0.join("cache"),
                backend.clone(),
                CHUNK as u64,
                CHUNK as u64,
            )
            .unwrap();
            chunks.set_verify_reads(verify);
            chunks
        };
        // Performance policy trusts the already-materialized local object.
        assert_eq!(
            reopen(false).get(&id).unwrap().as_slice(),
            corrupt.as_slice()
        );
        // Verify policy (fresh instance, empty hot cache) rejects it.
        assert!(
            reopen(true).get(&id).is_err(),
            "verify mode must reject corruption"
        );

        // Remote materialization is always digest-verified, even with the
        // performance read policy: a corrupt backend object is rejected once.
        let remote_root = root.0.join("remote");
        let remote_backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let expected = vec![5u8; PAGE_BYTES];
        let remote_id = digest(&expected);
        std::fs::create_dir_all(root.0.join("objects/chunks")).unwrap();
        std::fs::write(root.0.join("objects/chunks").join(&remote_id), &corrupt).unwrap();
        let remote = Chunks::new(remote_root, remote_backend, CHUNK as u64, CHUNK as u64).unwrap();
        remote.set_verify_reads(false);
        assert!(
            remote.get(&remote_id).is_err(),
            "backend materialization must be verified regardless of read policy"
        );
    }

    #[test]
    fn peer_page_verifies_cold_sources_and_limits_standalone_fallback() {
        let root = TempDir::new();
        let backend = RangeProbe::new(root.0.join("objects"), false);
        let data = [41; PAGE_BYTES];
        let wrong = [42; PAGE_BYTES];
        let id = digest(&data);
        let location = backend
            .pack(PAGE_BYTES, &[(0, &wrong)])
            .into_values()
            .next()
            .unwrap();
        let chunks = Chunks::new(
            root.0.join("peer"),
            backend.clone(),
            CHUNK as u64,
            CHUNK as u64,
        )
        .unwrap();
        // Neither the corrupt local copy nor the mismatched pack can populate hot cache.
        fs::write(chunks.root.join(&id), wrong).unwrap();
        assert_eq!(
            chunks.get_peer_page(&id, Some(&location)).unwrap_err().code,
            libc::EIO
        );
        assert_eq!(chunks.hot_used(), 0);
        backend.put(&format!("chunks/{id}"), &data).unwrap();
        assert_eq!(
            chunks
                .get_peer_page(&id, Some(&location))
                .unwrap()
                .as_slice(),
            data
        );
        assert_eq!(chunks.pack_read_requests.load(Ordering::Relaxed), 2);
        assert_eq!(chunks.pack_location_count().unwrap(), 0);
        assert_eq!(fs::read(chunks.root.join(&id)).unwrap(), wrong);

        let local = [43; PAGE_BYTES];
        let local_id = digest(&local);
        fs::write(chunks.root.join(&local_id), local).unwrap();
        assert_eq!(
            chunks.get_peer_page(&local_id, None).unwrap().as_slice(),
            local
        );
        assert_eq!(chunks.pack_read_requests.load(Ordering::Relaxed), 2);

        let short = b"not a page";
        let short_id = digest(short);
        backend.put(&format!("chunks/{short_id}"), short).unwrap();
        assert_eq!(
            chunks.get_peer_page(&short_id, None).unwrap_err().code,
            libc::EIO
        );
        assert_eq!(chunks.get(&short_id).unwrap().as_slice(), short);
        assert_eq!(
            chunks.get_peer_page(&short_id, None).unwrap_err().code,
            libc::EIO
        );

        let oversized = [51; PAGE_BYTES + 1];
        let oversized_id = digest(&oversized);
        backend
            .put(&format!("chunks/{oversized_id}"), &oversized)
            .unwrap();
        assert_eq!(
            chunks.get_peer_page(&oversized_id, None).unwrap_err().code,
            libc::EFBIG
        );
        assert_eq!(chunks.written.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn grouped_reads_coalesce_nearby_ranges_without_counting_duplicates_as_coverage() {
        let root = TempDir::new();
        let backend = RangeProbe::new(root.0.join("objects"), false);
        let a = vec![1; 4096];
        let b = vec![2; 4096];
        let c = vec![3; 4096];
        let ids = [digest(&a), digest(&b), digest(&c)];
        let chunks = Chunks::new(
            root.0.join("cache"),
            backend.clone(),
            CHUNK as u64,
            CHUNK as u64,
        )
        .unwrap();
        chunks
            .restore_pack_locations(backend.pack(36864, &[(0, &a), (8192, &b), (32768, &c)]))
            .unwrap();
        let groups = [
            (7, ids[2].as_str()),
            (4, ids[0].as_str()),
            (5, ids[0].as_str()),
            (6, ids[0].as_str()),
            (0, ids[1].as_str()),
            (3, ids[0].as_str()),
        ];
        let expected = BTreeMap::from([(0, &b), (3, &a), (4, &a), (5, &a), (6, &a), (7, &c)]);
        let mut seen = BTreeSet::new();
        chunks
            .read_group_ranges(groups, |group, bytes| {
                assert!(seen.insert(group));
                assert_eq!(bytes, expected[&group]);
                Ok(())
            })
            .unwrap();
        assert_eq!(seen.len(), groups.len());
        assert_eq!(
            backend.state.lock().unwrap().ranges,
            [(0, 12288), (32768, 4096)]
        );
        assert_eq!(chunks.pack_read_requests.load(Ordering::Relaxed), 2);
        assert_eq!(
            chunks.pack_read_requested_bytes.load(Ordering::Relaxed),
            16384
        );
        assert_eq!(chunks.reads.load(Ordering::Relaxed), groups.len() as u64);
        assert_eq!(chunks.hot_used(), 0);
        assert_eq!(&**chunks.get(&ids[1]).unwrap(), &b);
        assert_eq!(backend.state.lock().unwrap().ranges[2], (8192, 4096));
    }

    #[test]
    fn grouped_reads_verify_each_slice_and_preserve_standalone_fallback() {
        let root = TempDir::new();
        let backend = RangeProbe::new(root.0.join("objects"), false);
        let a = vec![1; 4096];
        let b = vec![2; 4096];
        let c = vec![3; 4096];
        let ids = [digest(&a), digest(&b), digest(&c)];
        let chunks = Chunks::new(
            root.0.join("cache"),
            backend.clone(),
            CHUNK as u64,
            CHUNK as u64,
        )
        .unwrap();
        let locations = backend.pack(8192, &[(0, &a), (4096, &b)]);
        let key = format!("group-packs/{}", locations[&ids[0]].pack);
        chunks.restore_pack_locations(locations).unwrap();
        backend.put(&key, &[&c[..], &b[..]].concat()).unwrap();
        backend.put(&format!("chunks/{}", ids[0]), &a).unwrap();
        let groups = [(1, ids[0].as_str()), (2, ids[1].as_str())];
        let mut seen = BTreeSet::new();
        chunks
            .read_group_ranges(groups, |group, bytes| {
                assert!(seen.insert(group));
                assert_eq!(bytes, if group == 1 { &a } else { &b });
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, BTreeSet::from([1, 2]));
        assert_eq!(backend.state.lock().unwrap().ranges, [(0, 8192), (0, 4096)]);
    }

    #[test]
    fn distinct_cold_spans_overlap_on_bounded_workers_and_release_scratch() {
        let root = TempDir::new();
        let backend = RangeProbe::new(root.0.join("objects"), true);
        let a = vec![1; 4096];
        let b = vec![2; 4096];
        let ids = [digest(&a), digest(&b)];
        let chunks = Chunks::new(
            root.0.join("cache"),
            backend.clone(),
            4 * CHUNK as u64,
            CHUNK as u64,
        )
        .unwrap();
        let mut locations = backend.pack(4096, &[(0, &a)]);
        locations.extend(backend.pack(4096, &[(0, &b)]));
        chunks.restore_pack_locations(locations).unwrap();
        let mut seen = BTreeSet::new();
        chunks
            .read_group_ranges(
                [(1, ids[0].as_str()), (2, ids[1].as_str())],
                |group, bytes| {
                    assert!(seen.insert(group));
                    assert_eq!(bytes, if group == 1 { &a } else { &b });
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(seen, BTreeSet::from([1, 2]));
        let state = backend.state.lock().unwrap();
        assert_eq!(state.ranges, [(0, 4096), (0, 4096)]);
        assert_eq!(state.peak, 2);
        assert_eq!(
            chunks.hot_used(),
            (PACK_READ_WORKERS * PACK_READ_STACK) as u64
        );
    }

    #[test]
    fn group_pack_one_put_restores_verified_ranges_and_rejects_corruption() {
        let root = TempDir::new();
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let chunks = Chunks::new(
            root.0.join("cache"),
            backend.clone(),
            4 * CHUNK as u64,
            16 * CHUNK as u64,
        )
        .unwrap();
        let first = vec![41; 4096];
        let second = vec![93; 8192];
        let a = chunks.put(&first).unwrap();
        let b = chunks.put(&second).unwrap();
        chunks.persist_group_batch(&[&a, &b, &a], 8192).unwrap();
        assert_eq!(chunks.persisted_chunks.load(Ordering::Relaxed), 1);
        assert_eq!(chunks.persisted_bytes.load(Ordering::Relaxed), 12288);
        assert!(!root.0.join("objects/chunks").exists());
        let live = BTreeSet::from([a.clone(), b.clone()]);
        let locations = chunks.pack_locations(&live).unwrap();
        assert_eq!(locations.len(), 2);
        assert_eq!(locations[&a].offset, 0);
        assert_eq!(locations[&b].offset, 4096);
        assert_eq!(locations[&a].pack, locations[&b].pack);
        chunks.persist_group_batch(&[&a, &b], 8192).unwrap();
        assert_eq!(chunks.persisted_chunks.load(Ordering::Relaxed), 1);
        let before = chunks.cache.lock().unwrap().volatile_bytes;
        assert!(
            matches!(chunks.put_volatile(first.clone()).unwrap(),VolatilePut::Stored(id) if id==a)
        );
        assert_eq!(chunks.cache.lock().unwrap().volatile_bytes, before);
        let cold = Chunks::new(
            root.0.join("cold"),
            backend.clone(),
            CHUNK as u64,
            16 * CHUNK as u64,
        )
        .unwrap();
        cold.restore_pack_locations(locations.clone()).unwrap();
        assert_eq!(&**cold.get(&a).unwrap(), &first);
        assert_eq!(&**cold.get(&b).unwrap(), &second);
        let key = format!("group-packs/{}", locations[&a].pack);
        assert_eq!(backend.get_range(&key, 4096, 8192).unwrap(), second);
        assert!(backend.get_range(&key, 12000, 1000).is_err());
        let mut invalid = locations.clone();
        invalid.get_mut(&a).unwrap().offset = DIRECT_MAX_PACK_BYTES as u32;
        assert!(cold.restore_pack_locations(invalid).is_err());
        assert_eq!(cold.pack_locations(&live).unwrap(), locations);
        cold.retain_pack_locations(|id| id == a).unwrap();
        assert!(cold.has_pack_locations().unwrap());
        assert!(!cold.has_pack_location(&b).unwrap());
        // Fresh cache ensures checksum validation executes against the mapped range.
        let corrupt = Chunks::new(
            root.0.join("corrupt"),
            backend.clone(),
            CHUNK as u64,
            16 * CHUNK as u64,
        )
        .unwrap();
        corrupt.restore_pack_locations(locations).unwrap();
        fs::write(root.0.join("objects").join(&key), vec![0; 12288]).unwrap();
        assert_eq!(corrupt.get(&a).unwrap_err().code, libc::EIO);
        backend.put(&format!("chunks/{a}"), &first).unwrap();
        assert_eq!(&**corrupt.get(&a).unwrap(), &first);
    }
    #[test]
    fn group_pack_failure_does_not_install_locations_or_clear_volatile() {
        struct Failing;
        impl Backend for Failing {
            fn name(&self) -> &str {
                "failure-fixture"
            }
            fn get(&self, _: &str, _: usize) -> Result<Vec<u8>> {
                Err(Error::new(libc::ENOENT, "absent"))
            }
            fn put(&self, _: &str, _: &[u8]) -> Result<()> {
                Err(Error::new(libc::EIO, "injected PUT failure"))
            }
        }
        let root = TempDir::new();
        let chunks = Chunks::new(
            root.0.join("cache"),
            Arc::new(Failing),
            4 * CHUNK as u64,
            16 * CHUNK as u64,
        )
        .unwrap();
        let bytes = vec![7; 4096];
        let id = match chunks.put_volatile(bytes.clone()).unwrap() {
            VolatilePut::Stored(id) => id,
            _ => panic!("expected bounded volatile staging"),
        };
        assert_eq!(
            chunks.persist_group_batch(&[&id], 4096).unwrap_err().code,
            libc::EIO
        );
        assert!(!chunks.has_pack_locations().unwrap());
        assert!(chunks.cache.lock().unwrap().items[id.as_str()].volatile);
        assert_eq!(chunks.persisted_chunks.load(Ordering::Relaxed), 0);
        assert_eq!(&**chunks.get(&id).unwrap(), &bytes);
        assert_eq!(
            chunks.persist_group_batch(&[&id], 4095).unwrap_err().code,
            libc::EFBIG
        );
    }

    #[test]
    fn persistence_limit_checks_cache_local_and_backend_objects() {
        let root = TempDir::new();
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let chunks = Chunks::new(
            root.0.join("cache"),
            backend.clone(),
            CHUNK as u64,
            16 * CHUNK as u64,
        )
        .unwrap();
        let data = vec![91; 4096];
        let hash = chunks.put(&data).unwrap();
        assert_eq!(
            chunks.persist_with_limit(&hash, 4095).unwrap_err().code,
            libc::EFBIG
        );
        chunks.persist_with_limit(&hash, 4096).unwrap();
        assert_eq!(backend.get(&format!("chunks/{hash}"), 4096).unwrap(), data);
        // A reopened cache exercises local disk rather than the hot copy.
        let local = Chunks::new(
            root.0.join("cache"),
            backend.clone(),
            CHUNK as u64,
            16 * CHUNK as u64,
        )
        .unwrap();
        assert_eq!(
            local.persist_with_limit(&hash, 4095).unwrap_err().code,
            libc::EFBIG
        );
        local.persist_with_limit(&hash, 4096).unwrap();
        let remote = Chunks::new(
            root.0.join("empty-cache"),
            backend.clone(),
            CHUNK as u64,
            16 * CHUNK as u64,
        )
        .unwrap();
        assert_eq!(
            remote.persist_with_limit(&hash, 4095).unwrap_err().code,
            libc::EFBIG
        );
        remote.persist_with_limit(&hash, 4096).unwrap();
        fs::write(
            root.0.join("objects").join(format!("chunks/{hash}")),
            vec![90; 4096],
        )
        .unwrap();
        assert_eq!(
            remote.persist_with_limit(&hash, 4096).unwrap_err().code,
            libc::EIO
        );
    }

    #[test]
    fn extent_preupload_serializes_checkpoint_and_preserves_failed_volatile_data() {
        struct GatedBackend {
            inner: FileBackend,
            first: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
            attempts: AtomicU64,
            fail_first: bool,
        }
        impl Backend for GatedBackend {
            fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
                self.inner.get(key, max)
            }
            fn put(&self, key: &str, value: &[u8]) -> Result<()> {
                self.attempts.fetch_add(1, Ordering::Relaxed);
                let first = self.first.lock().unwrap().take();
                if let Some((started, resume)) = first {
                    started.send(()).unwrap();
                    resume
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                    if self.fail_first {
                        return Err(Error::new(libc::EIO, "injected preupload failure"));
                    }
                }
                self.inner.put(key, value)
            }
            fn name(&self) -> &str {
                "gated-file"
            }
        }

        for fail_first in [false, true] {
            let root = TempDir::new();
            let (started, entered) = mpsc::channel();
            let (release, resume) = mpsc::channel();
            let backend = Arc::new(GatedBackend {
                inner: FileBackend::new(root.0.join("objects")).unwrap(),
                first: Mutex::new(Some((started, resume))),
                attempts: AtomicU64::new(0),
                fail_first,
            });
            let chunks = Chunks::new(
                root.0.join("cache"),
                backend.clone(),
                2 * CHUNK as u64,
                8 * CHUNK as u64,
            )
            .unwrap();
            let bytes = vec![71; CHUNK];
            let VolatilePut::Stored(hash) = chunks.put_volatile(bytes.clone()).unwrap() else {
                panic!("expected resident volatile extent");
            };
            assert!(!chunks.preupload_volatile_extent(&hash).unwrap());
            chunks.enable_volatile_extent_preupload();
            thread::scope(|scope| {
                let worker = scope.spawn(|| chunks.preupload_volatile_extent(&hash));
                entered
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
                let pending = chunks
                    .cache
                    .lock()
                    .unwrap()
                    .items
                    .get_mut(hash.as_str())
                    .unwrap()
                    .extent_upload()
                    .unwrap();
                assert!(pending.uploaded.try_lock().is_err());
                drop(pending);
                chunks.prune_volatile(|_| false).unwrap();
                assert_eq!(chunks.volatile_used().unwrap(), CHUNK as u64);
                let checkpoint = scope.spawn(|| chunks.persist(&hash));
                release.send(()).unwrap();
                let result = worker.join().unwrap();
                if fail_first {
                    assert_eq!(result.unwrap_err().code, libc::EIO);
                } else {
                    assert!(result.unwrap());
                }
                checkpoint.join().unwrap().unwrap();
            });
            chunks.persist(&hash).unwrap();
            assert!(!chunks.preupload_volatile_extent(&hash).unwrap());
            assert_eq!(
                backend.attempts.load(Ordering::Relaxed),
                1 + u64::from(fail_first)
            );
            assert_eq!(chunks.persisted_chunks.load(Ordering::Relaxed), 1);
            assert_eq!(chunks.volatile_used().unwrap(), 0);
            // Clean cache eviction drops the proof and leaves a verifiable
            // durable object for a later cache miss.
            assert!(chunks.cache.lock().unwrap().evict_after(&mut None));
            assert_eq!(chunks.get(&hash).unwrap().as_ref(), &bytes);
        }
    }
    #[test]
    fn bounded_local_reader_never_expands_past_admitted_size() {
        let data = vec![3; 4097];
        assert_eq!(
            read_bounded(&data[..], 4096, None).unwrap_err().code,
            libc::EFBIG
        );
        assert_eq!(
            read_bounded(&data[..], 4096, Some(4097)).unwrap_err().code,
            libc::EFBIG
        );
        assert_eq!(
            read_bounded(&data[..4096], 4096, Some(4096)).unwrap(),
            data[..4096]
        );
    }

    fn loopback_s3<T>(
        serve: impl FnOnce(std::net::TcpStream) + Send,
        run: impl FnOnce(S3Backend) -> T,
    ) -> T {
        use std::{net::TcpListener, time::Duration};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let backend = S3Backend {
            initializing_layout: false,
            sharded: false,
            exact_deletes: AtomicBool::new(false),
            put_bytes: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            max_retries: 0,
            cfg: S3Config {
                endpoint: format!("http://{}", listener.local_addr().unwrap()),
                bucket: "test".into(),
                prefix: "objects".into(),
                region: "us-east-1".into(),
                access_key_env: String::new(),
                secret_key_env: String::new(),
            },
            access: "test-access".into(),
            secret: "test-secret".into(),
            http: reqwest::blocking::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
        };
        thread::scope(|scope| {
            let server = scope.spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                serve(stream);
            });
            let result = run(backend);
            server.join().unwrap();
            result
        })
    }

    fn loopback_headers(stream: &mut std::net::TcpStream) -> String {
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            headers.push(byte[0]);
            assert!(headers.len() < 8192);
        }
        String::from_utf8(headers).unwrap()
    }

    fn loopback_s3_get(length: Option<usize>, body: &[u8], max: usize) -> Result<Vec<u8>> {
        loopback_s3(
            |mut stream| {
                let headers = loopback_headers(&mut stream);
                assert!(headers.starts_with("GET /test/objects/object HTTP/1.1\r\n"));
                write!(stream, "HTTP/1.1 200 OK\r\nConnection: close\r\n").unwrap();
                if let Some(length) = length {
                    write!(stream, "Content-Length: {length}\r\n").unwrap();
                }
                stream.write_all(b"\r\n").unwrap();
                stream.write_all(body).unwrap();
            },
            |backend| backend.get("object", max),
        )
    }

    #[test]
    fn content_addressed_s3_put_binds_object_key_and_signed_payload() {
        let body = vec![9; 65537];
        let hash = digest(&body);
        for (prefix, status) in [("metadata", "200 OK"), ("group-packs", "503 Slow Down")] {
            let result = loopback_s3(
                |mut stream| {
                    let headers = loopback_headers(&mut stream);
                    assert!(headers
                        .starts_with(&format!("PUT /test/objects/{prefix}/{hash} HTTP/1.1\r\n")));
                    assert!(headers
                        .lines()
                        .any(|line| line == format!("x-amz-content-sha256: {hash}")));
                    assert!(headers
                        .lines()
                        .any(|line| line.starts_with("authorization: AWS4-HMAC-SHA256 ")));
                    let mut received = vec![0; body.len()];
                    stream.read_exact(&mut received).unwrap();
                    assert_eq!(received, body);
                    write!(
                        stream,
                        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .unwrap();
                },
                |backend| backend.put_content_addressed(prefix, body.clone()),
            );
            if status.starts_with("200") {
                assert_eq!(result.unwrap(), hash);
            } else {
                assert_eq!(result.unwrap_err().code, libc::EIO);
            }
        }
    }

    #[test]
    fn s3_get_keeps_known_length_capacity_within_budget() {
        let body = vec![41; CHUNK];
        for expected in [&body[..], &body[..CHUNK - 17]] {
            let bytes = loopback_s3_get(Some(expected.len()), expected, CHUNK).unwrap();
            assert_eq!(bytes, expected);
            assert_eq!(bytes.capacity(), expected.len());
        }
    }

    #[test]
    fn s3_get_preserves_unframed_bounds_and_truncated_body_errors() {
        let body = [17; 4097];
        assert_eq!(
            loopback_s3_get(None, &body[..4096], 4096).unwrap(),
            body[..4096]
        );
        assert_eq!(
            loopback_s3_get(None, &body, 4096).unwrap_err().code,
            libc::EFBIG
        );
        assert_eq!(
            loopback_s3_get(Some(4097), &[], 4096).unwrap_err().code,
            libc::EFBIG
        );
        assert_eq!(
            loopback_s3_get(Some(4096), &body[..4095], 4096)
                .unwrap_err()
                .code,
            libc::EIO
        );
    }

    #[test]
    fn peer_page_registration_respects_checkpoint_pack_slot_reservations() {
        let temp = TempDir::new();
        let backend = Arc::new(FileBackend::new(temp.0.join("backend")).unwrap());
        let chunks = Chunks::new(temp.0.join("cache"), backend, 1 << 20, 1 << 20).unwrap();
        let first = "a".repeat(64);
        let second = "b".repeat(64);
        let location = PackedLocation {
            pack: "c".repeat(64),
            offset: 0,
            len: PAGE_BYTES as u32,
        };
        let slots = chunks.reserve_pack_slots(2, 1).unwrap();
        assert_eq!(slots.count, 1);
        assert!(chunks
            .register_durable_page(&first, location.clone(), 2)
            .unwrap());
        assert!(chunks
            .register_durable_page(&first, location.clone(), 2)
            .unwrap());
        assert!(!chunks
            .register_durable_page(&second, location.clone(), 2)
            .unwrap());
        drop(slots);
        assert!(chunks.register_durable_page(&second, location, 2).unwrap());
        assert_eq!(chunks.pack_location_count().unwrap(), 2);
    }

    #[test]
    fn keys_reject_traversal() {
        for k in ["../secret", "/absolute", "a//b", ""] {
            assert!(safe_key(k).is_err());
        }
        assert!(safe_key("chunks/abc").is_ok());
    }
    #[test]
    fn digest_known_vector() {
        assert_eq!(
            digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn physical_limit_counts_small_and_unaligned_files_then_recovers_after_gc() {
        let root = TempDir::new();
        let cache = root.0.join("cache");
        fs::create_dir(&cache).unwrap();
        let block = allocation_unit(&cache).unwrap();
        let limit = 18 * block;
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let chunks = Chunks::new_with_physical_limit(
            cache.clone(),
            backend,
            CHUNK as u64,
            1 << 30,
            Some(limit),
        )
        .unwrap();
        let retained = chunks.put(b"x").unwrap();
        chunks.put(&vec![2; (block - 1) as usize]).unwrap();
        chunks.put(&vec![3; (block + 1) as usize]).unwrap();
        let mut blocked = None;
        for byte in 4..32 {
            let data = [byte, byte];
            match chunks.put(&data) {
                Ok(_) => {}
                Err(error) => {
                    assert_eq!(error.code, libc::ENOSPC);
                    blocked = Some(data);
                    break;
                }
            }
        }
        let blocked =
            blocked.expect("small payloads exhausted physical budget before logical limit");
        let mut allocated = fs::metadata(&cache).unwrap().blocks() * 512;
        for entry in fs::read_dir(&cache).unwrap() {
            let entry = entry.unwrap();
            assert_eq!(entry.file_name().to_string_lossy().len(), 64);
            allocated += entry.metadata().unwrap().blocks() * 512;
        }
        let charged = chunks.disk_physical_used().unwrap();
        assert!(charged >= allocated && charged <= limit);
        let logical = chunks.disk_used();
        assert!(logical < 3 * block);
        assert_eq!(
            chunks
                .gc_local(&std::collections::BTreeSet::from([retained.clone()]))
                .unwrap(),
            logical - 1
        );
        assert_eq!(chunks.disk_used(), 1);
        assert!(chunks.disk_physical_used().unwrap() < charged);
        chunks.put(&blocked).unwrap();
        assert_eq!(chunks.get(&retained).unwrap().as_slice(), b"x");
    }

    #[test]
    fn physical_charge_includes_preallocated_blocks_without_host_syscalls() {
        let disk = PhysicalDisk {
            block: 4096,
            limit: 1 << 20,
            used: AtomicU64::new(0),
            directory: AtomicU64::new(0),
            scans: AtomicU64::new(0),
            scan_ns: AtomicU64::new(0),
        };
        assert_eq!(disk.charged(0, 128).unwrap(), 65536 + 4096);
        assert_eq!(disk.charged(4097, 0).unwrap(), 8192 + 4096);
        assert_eq!(disk.charged(1, 32).unwrap(), 16384 + 4096);
        assert_eq!(disk.charged(u64::MAX, 0).unwrap_err().code, libc::EOVERFLOW);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires an ext4 cache filesystem; exercised by the ext4 selfhost lane"]
    fn existing_preallocation_is_charged_even_when_logical_size_is_zero() {
        let root = TempDir::new();
        let cache = root.0.join("cache");
        fs::create_dir(&cache).unwrap();
        let block = allocation_unit(&cache).unwrap();
        let file = fs::File::create(cache.join("a".repeat(64))).unwrap();
        // KEEP_SIZE reserves ext4 blocks without extending the logical length.
        assert_eq!(
            unsafe {
                libc::fallocate(
                    file.as_raw_fd(),
                    libc::FALLOC_FL_KEEP_SIZE,
                    0,
                    (8 * block) as i64,
                )
            },
            0
        );
        let metadata = file.metadata().unwrap();
        assert_eq!(metadata.len(), 0);
        let allocated = metadata.blocks() * 512;
        assert!(allocated >= 8 * block);
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let open = |limit| {
            Chunks::new_with_physical_limit(
                cache.clone(),
                backend.clone(),
                CHUNK as u64,
                1 << 30,
                Some(limit),
            )
        };
        assert_eq!(open(allocated - 1).err().unwrap().code, libc::ENOSPC);
        let chunks = open(allocated + 16 * block).unwrap();
        assert_eq!(chunks.disk_used(), 0);
        assert!(chunks.disk_physical_used().unwrap() >= allocated);
    }

    #[test]
    fn physical_repair_reserves_the_old_object_and_atomic_staging_together() {
        let root = TempDir::new();
        let cache = root.0.join("cache");
        fs::create_dir(&cache).unwrap();
        let block = allocation_unit(&cache).unwrap();
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let open = |limit| {
            Chunks::new_with_physical_limit(
                cache.clone(),
                backend.clone(),
                CHUNK as u64,
                1 << 30,
                Some(limit),
            )
            .unwrap()
        };
        let initial = (RENAME_HEADROOM_BLOCKS + 4) * block;
        let chunks = open(initial);
        let data = vec![7; block as usize];
        let id = chunks.put(&data).unwrap();
        let corrupt = vec![9; block as usize];
        fs::write(cache.join(&id), &corrupt).unwrap();
        assert_eq!(chunks.put(&data).unwrap_err().code, libc::ENOSPC);
        assert_eq!(fs::read(cache.join(&id)).unwrap(), corrupt);
        assert_eq!(chunks.disk_used(), block);
        drop(chunks);

        let limit = initial + 2 * block;
        let chunks = open(limit);
        assert_eq!(chunks.put(&data).unwrap(), id);
        assert_eq!(fs::read(cache.join(&id)).unwrap(), data);
        assert_eq!(chunks.disk_used(), block);
        assert_eq!(chunks.written.load(Ordering::Relaxed), block);
        assert!(chunks.disk_physical_used().unwrap() <= limit);
        assert_eq!(fs::read_dir(&cache).unwrap().count(), 1);
    }

    #[test]
    fn volatile_cache_recovers_from_backend_and_repairs_with_bounded_staging() {
        let root = TempDir::new();
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let cache = root.0.join("cache");
        let open =
            |limit| Chunks::new(cache.clone(), backend.clone(), CHUNK as u64, limit).unwrap();
        let value = b"previously durable data";
        let chunks = open(CHUNK as u64);
        let id = chunks.put(value).unwrap();
        let key = Chunks::key(&id).unwrap();
        assert_eq!(backend.get(&key, CHUNK).unwrap_err().code, libc::ENOENT);
        chunks.persist(&id).unwrap();
        drop(chunks);
        fs::write(cache.join(&id), b"x").unwrap();

        let tight = open(value.len() as u64);
        assert_eq!(tight.get(&id).unwrap().as_slice(), value);
        assert_eq!(tight.put(value).unwrap_err().code, libc::ENOSPC);
        assert_eq!(tight.disk_used(), 1);
        assert_eq!(fs::read(cache.join(&id)).unwrap(), b"x");
        drop(tight);

        let repaired = open(CHUNK as u64);
        assert_eq!(repaired.put(value).unwrap(), id);
        assert_eq!(fs::read(cache.join(&id)).unwrap(), value);
        assert_eq!(repaired.disk_used(), value.len() as u64);
        assert_eq!(
            repaired.gc_local(&Default::default()).unwrap(),
            value.len() as u64
        );
        assert_eq!(repaired.disk_used(), 0);
    }

    #[test]
    fn local_io_errors_and_invalid_backend_bytes_are_not_accepted() {
        let root = TempDir::new();
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let cache = root.0.join("cache");
        let chunks = Chunks::new(
            cache.clone(),
            backend.clone(),
            CHUNK as u64,
            2 * CHUNK as u64,
        )
        .unwrap();
        let value = b"verified bytes";
        let id = digest(value);
        let key = Chunks::key(&id).unwrap();
        let local = cache.join(&id);
        backend.put(&key, value).unwrap();

        fs::create_dir(&local).unwrap();
        assert_eq!(chunks.get(&id).unwrap_err().code, libc::EISDIR);
        assert_eq!(chunks.put(value).unwrap_err().code, libc::EISDIR);
        fs::remove_dir(&local).unwrap();
        fs::write(&local, vec![0; CHUNK + 1]).unwrap();
        backend.put(&key, b"bad bytes").unwrap();
        assert_eq!(chunks.get(&id).unwrap_err().code, libc::EIO);
        backend.put(&key, value).unwrap();
        assert_eq!(chunks.get(&id).unwrap().as_slice(), value);
    }

    #[test]
    fn duplicate_cache_puts_only_reserve_one_object() {
        let root = TempDir::new();
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let value = b"duplicate bytes";
        let chunks = Chunks::new(
            root.0.join("cache"),
            backend,
            CHUNK as u64,
            value.len() as u64,
        )
        .unwrap();
        let start = std::sync::Barrier::new(2);
        let put = || {
            start.wait();
            chunks.put(value).unwrap()
        };
        std::thread::scope(|scope| {
            let peer = scope.spawn(&put);
            assert_eq!(put(), peer.join().unwrap());
        });
        assert_eq!(chunks.disk_used(), value.len() as u64);
        assert_eq!(chunks.written.load(Ordering::Relaxed), value.len() as u64);
        assert_eq!(chunks.dedup.load(Ordering::Relaxed), value.len() as u64);
    }

    #[test]
    fn hot_eviction_skips_borrowed_and_volatile_chunks_and_uses_latest_access_order() {
        let root = TempDir::new();
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let chunks = Chunks::new(
            root.0.join("cache"),
            backend,
            (3 * CHUNK) as u64,
            CHUNK as u64,
        )
        .unwrap();
        let pinned = chunks.cache("pinned", vec![0; CHUNK]).unwrap();
        let VolatilePut::Stored(dirty) = chunks.put_volatile(vec![1; CHUNK / 2]).unwrap() else {
            panic!("volatile chunk must fit");
        };
        for id in ["touched", "oldest", "next"] {
            chunks.cache(id, vec![2; CHUNK / 2]).unwrap();
        }
        assert_eq!(chunks.hot_used(), (3 * CHUNK) as u64);
        for _ in 0..128 {
            chunks.get_hot("touched").unwrap().unwrap();
        }
        chunks.cache("new", vec![3; CHUNK]).unwrap();
        {
            let cache = chunks.cache.lock().unwrap();
            assert_eq!(cache.clean_by_age.len(), 3);
            assert_eq!(
                cache
                    .clean_by_age
                    .values()
                    .map(AsRef::as_ref)
                    .collect::<Vec<&str>>(),
                ["pinned", "touched", "new"]
            );
            assert!(!cache.items.contains_key("oldest"));
            assert!(!cache.items.contains_key("next"));
            assert!(cache.items[dirty.as_str()].volatile);
        }
        assert_eq!(chunks.hot_used(), (3 * CHUNK) as u64);
        chunks.persist(&dirty).unwrap();
        {
            let cache = chunks.cache.lock().unwrap();
            assert_eq!(cache.volatile_bytes, 0);
            assert_eq!(
                cache
                    .clean_by_age
                    .values()
                    .map(AsRef::as_ref)
                    .collect::<Vec<&str>>(),
                ["pinned", dirty.as_str(), "touched", "new"]
            );
        }
        drop(pinned);
        chunks.cache("later", vec![4; CHUNK]).unwrap();
        let cache = chunks.cache.lock().unwrap();
        assert!(!cache.items.contains_key("pinned"));
        assert!(cache.items.contains_key(dirty.as_str()));
        assert_eq!(chunks.hot_used(), (3 * CHUNK) as u64);
    }

    #[test]
    fn hot_eviction_keeps_index_in_sync_through_pruning_removal_and_clock_compaction() {
        let root = TempDir::new();
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let chunks = Chunks::new(
            root.0.join("cache"),
            backend,
            (2 * CHUNK) as u64,
            CHUNK as u64,
        )
        .unwrap();
        chunks.cache("first", vec![1; 4096]).unwrap();
        let VolatilePut::Stored(dirty) = chunks.put_volatile(vec![2; 4096]).unwrap() else {
            panic!("volatile chunk must fit");
        };
        let pinned = chunks.get_hot(&dirty).unwrap().unwrap();
        chunks.cache("second", vec![3; 4096]).unwrap();
        chunks.cache.lock().unwrap().tick = u64::MAX;
        chunks.get_hot("first").unwrap().unwrap();
        chunks.prune_volatile(|_| false).unwrap();
        {
            let mut cache = chunks.cache.lock().unwrap();
            assert_eq!(cache.volatile_bytes, 4096);
            assert_eq!(
                cache
                    .clean_by_age
                    .values()
                    .map(AsRef::as_ref)
                    .collect::<Vec<&str>>(),
                ["second", "first"]
            );
            assert_eq!(
                chunks
                    .reserve_cache(&mut cache, (2 * CHUNK + 1) as u64)
                    .unwrap_err()
                    .code,
                libc::ENOMEM
            );
            assert_eq!(cache.clean_by_age.len(), 2);
            cache.remove("second");
        }
        drop(pinned);
        chunks.prune_volatile(|_| false).unwrap();
        let cache = chunks.cache.lock().unwrap();
        assert_eq!(cache.volatile_bytes, 0);
        assert_eq!(cache.items.len(), 1);
        assert_eq!(
            cache.clean_by_age.first_key_value().unwrap().1.as_ref(),
            "first"
        );
        assert_eq!(cache.clean_by_age.len(), 1);
        assert_eq!(chunks.hot_used(), 4096);
    }

    #[test]
    fn conditional_s3_puts_sign_their_preconditions_and_map_conflicts() {
        let version = ObjectVersion::new("\"etag-1\"");
        for status in ["412 Precondition Failed", "409 Conflict"] {
            let outcome = loopback_s3(
                |mut stream| {
                    let headers = loopback_headers(&mut stream);
                    assert!(headers
                        .starts_with("PUT /test/objects/metadata/current HTTP/1.1\r\n"));
                    assert!(headers.lines().any(|line| line == "if-match: \"etag-1\""));
                    assert!(headers.lines().any(|line| line.contains(
                        "SignedHeaders=host;if-match;x-amz-content-sha256;x-amz-date"
                    )));
                    let mut body = vec![0; 64];
                    stream.read_exact(&mut body).unwrap();
                    write!(
                        stream,
                        "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    )
                    .unwrap();
                },
                |backend| {
                    backend.put_conditional(
                        "metadata/current",
                        vec![b'a'; 64],
                        PutPrecondition::Version(&version),
                    )
                },
            )
            .unwrap();
            assert_eq!(outcome, ConditionalPut::Conflict, "{status}");
        }
    }

    #[test]
    fn conditional_s3_create_reports_success_etag_and_unsupported_headers() {
        let outcome = loopback_s3(
            |mut stream| {
                let headers = loopback_headers(&mut stream);
                assert!(headers.lines().any(|line| line == "if-none-match: *"));
                assert!(headers.lines().any(|line| line.contains(
                    "SignedHeaders=host;if-none-match;x-amz-content-sha256;x-amz-date"
                )));
                let mut body = vec![0; 64];
                stream.read_exact(&mut body).unwrap();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-length: 0\r\netag: \"new-etag\"\r\nconnection: close\r\n\r\n"
                )
                .unwrap();
            },
            |backend| {
                backend.put_conditional(
                    "metadata/current",
                    vec![b'b'; 64],
                    PutPrecondition::Absent,
                )
            },
        )
        .unwrap();
        assert_eq!(
            outcome,
            ConditionalPut::Stored(Some(ObjectVersion::new("\"new-etag\"")))
        );

        // A backend that rejects the conditional header itself answers
        // "unsupported" rather than a transport fault.
        let outcome = loopback_s3(
            |mut stream| {
                let headers = loopback_headers(&mut stream);
                assert!(headers.lines().any(|line| line == "if-none-match: *"));
                let mut body = vec![0; 64];
                stream.read_exact(&mut body).unwrap();
                write!(
                    stream,
                    "HTTP/1.1 501 Not Implemented\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                )
                .unwrap();
            },
            |backend| {
                backend.put_conditional(
                    "metadata/current",
                    vec![b'c'; 64],
                    PutPrecondition::Absent,
                )
            },
        )
        .unwrap();
        assert_eq!(outcome, ConditionalPut::Unsupported);
    }

    #[test]
    fn versioned_s3_get_captures_the_etag() {
        let (bytes, version) = loopback_s3(
            |mut stream| {
                let headers = loopback_headers(&mut stream);
                assert!(headers.starts_with("GET /test/objects/metadata/current HTTP/1.1\r\n"));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-length: 3\r\netag: \"abc\"\r\nconnection: close\r\n\r\nabc"
                )
                .unwrap();
            },
            |backend| backend.get_versioned("metadata/current", 64),
        )
        .unwrap();
        assert_eq!(bytes, b"abc");
        assert_eq!(version, Some(ObjectVersion::new("\"abc\"")));
    }

    #[test]
    fn data_gc_skips_inflight_put_and_clears_stale_preupload() {
        let root = TempDir::new();
        let backend: Arc<dyn Backend> = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let chunks = Chunks::new(
            root.0.join("cache"),
            backend.clone(),
            (4 * CHUNK) as u64,
            (4 * CHUNK) as u64,
        )
        .unwrap();
        chunks.enable_volatile_extent_preupload();

        let payload = vec![0x5Au8; CHUNK];
        let hash = digest(&payload);
        let key = format!("chunks/{hash}");

        // 1. An active begin_data_put protects the key from data-gc reservation.
        let put_guard = chunks.begin_data_put(&key).unwrap();
        let gc_guard = chunks.reserve_data_gc_deletes(vec![key.clone()]).unwrap();
        assert!(
            gc_guard.keys().is_empty(),
            "in-flight PUT must not be reserved for deletion"
        );
        drop(gc_guard);
        drop(put_guard);

        // 2. Preuploaded volatile extent whose preupload flag is cleared on
        //    data-gc reservation must re-upload on a subsequent persist().
        let VolatilePut::Stored(stored_hash) = chunks.put_volatile(payload).unwrap() else {
            panic!("volatile extent must fit");
        };
        assert_eq!(stored_hash, hash);
        assert!(chunks.preupload_volatile_extent(&hash).unwrap());
        assert!(backend.exists(&key).unwrap());

        let gc_guard = chunks.reserve_data_gc_deletes(vec![key.clone()]).unwrap();
        assert_eq!(gc_guard.keys(), std::slice::from_ref(&key));
        backend.delete_batch(gc_guard.keys()).unwrap();
        drop(gc_guard);
        assert!(!backend.exists(&key).unwrap());

        chunks.persist(&hash).unwrap();
        assert!(
            backend.exists(&key).unwrap(),
            "re-persist after data-gc must re-upload cleared preupload extent"
        );
    }

    #[test]
    fn data_gc_evicts_clean_ghost_ram_entry_and_stale_pack_index_so_rewrite_survives_eviction() {
        let root = TempDir::new();
        let backend: Arc<dyn Backend> = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                root.0.join("cache"),
                backend.clone(),
                (2 * CHUNK) as u64,
                (4 * CHUNK) as u64,
            )
            .unwrap(),
        );
        chunks.start_stage_worker().unwrap();

        // 1. Write a volatile extent (RAM-only, no local disk file), persist it
        //    so it becomes clean (!volatile, !on_disk), then simulate data-gc
        //    deleting chunks/<hash> from the backend.
        let payload = vec![0xA5u8; CHUNK];
        let hash = digest(&payload);
        let key = format!("chunks/{hash}");
        let VolatilePut::Stored(_) = chunks.put_volatile(payload.clone()).unwrap() else {
            panic!("volatile extent must fit");
        };
        chunks.persist(&hash).unwrap();
        assert!(backend.exists(&key).unwrap());
        assert!(!root.0.join("cache").join(&hash).exists());

        let gc_guard = chunks.reserve_data_gc_deletes(vec![key.clone()]).unwrap();
        backend.delete_batch(gc_guard.keys()).unwrap();
        drop(gc_guard);
        assert!(!backend.exists(&key).unwrap());

        // 2. Re-write the exact same non-durable payload through the staged
        //    disk path, then churn the hot RAM cache so any clean RAM entry is
        //    evicted. Because reserve_data_gc_deletes + on_disk gating never
        //    leave a ghost dedup hit, local disk must hold the chunk and a
        //    subsequent persist() must succeed (not EIO).
        chunks
            .put_for_write_known_durable(&payload, &hash, false)
            .unwrap();
        assert!(
            root.0.join("cache").join(&hash).is_file(),
            "non-durable rewrite after data-gc must materialize on local disk"
        );
        for fill in 0u8..4 {
            let other = vec![fill.wrapping_add(1); CHUNK];
            let other_id = digest(&other);
            let _ = chunks.cache(&other_id, other);
        }
        chunks.persist(&hash).unwrap();
        assert!(
            backend.exists(&key).unwrap(),
            "persist after RAM eviction must recover from local disk"
        );

        // 3. Stale group-pack index entries are purged when data-gc reserves
        //    group-packs/<pack> for deletion.
        let page = vec![0x3Cu8; 4096];
        let page_id = digest(&page);
        let VolatilePut::Stored(_) = chunks.put_volatile(page.clone()).unwrap() else {
            panic!("page must fit");
        };
        chunks.persist_group_batch(&[page_id.as_str()], 4096).unwrap();
        let loc = chunks.pack_location(&page_id).unwrap().expect("packed");
        let pack_key = format!("group-packs/{}", loc.pack);
        let gc_guard = chunks
            .reserve_data_gc_deletes(vec![pack_key.clone()])
            .unwrap();
        backend.delete_batch(gc_guard.keys()).unwrap();
        drop(gc_guard);
        assert!(
            !chunks.has_pack_location(&page_id).unwrap(),
            "deleted pack must be removed from pack_index"
        );
    }

    #[test]
    fn clean_ram_only_entry_does_not_bypass_disk_staging_or_evict_before_checkpoint() {
        let root = TempDir::new();
        let backend: Arc<dyn Backend> = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                root.0.join("cache"),
                backend.clone(),
                (2 * CHUNK) as u64,
                (4 * CHUNK) as u64,
            )
            .unwrap(),
        );
        chunks.start_stage_worker().unwrap();

        // Populate a clean RAM-only entry (!volatile, !on_disk) with no disk
        // file and no backend object (simulating worst-case stale RAM state).
        let payload = vec![0x77u8; CHUNK];
        let hash = digest(&payload);
        let _ = chunks.cache(&hash, payload.clone()).unwrap();
        assert!(!root.0.join("cache").join(&hash).exists());

        // Staged non-durable write must NOT skip disk staging on !on_disk hit.
        chunks
            .put_for_write_known_durable(&payload, &hash, false)
            .unwrap();
        assert!(root.0.join("cache").join(&hash).is_file());

        // Volatile write path must re-pin a clean RAM-only entry to volatile so
        // hot-cache eviction cannot drop it before persist().
        let small = vec![0x88u8; 4096];
        let small_id = digest(&small);
        let _ = chunks.cache(&small_id, small.clone()).unwrap();
        let VolatilePut::Stored(_) = chunks.put_volatile(small.clone()).unwrap() else {
            panic!("small volatile promotion must succeed");
        };
        for fill in 0u8..4 {
            let other = vec![fill.wrapping_add(10); CHUNK];
            let other_id = digest(&other);
            let _ = chunks.cache(&other_id, other);
        }
        chunks.persist(&small_id).unwrap();
        assert!(backend.exists(&format!("chunks/{small_id}")).unwrap());
    }

    #[test]
    fn prune_staged_metadata_reclaims_obsolete_blobs_only() {
        let root = TempDir::new();
        let backend: Arc<dyn Backend> = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let chunks = Chunks::new(
            root.0.join("cache"),
            backend,
            (2 * CHUNK) as u64,
            (2 * CHUNK) as u64,
        )
        .unwrap();
        let meta_dir = root.0.join("cache").join("metadata");
        fs::create_dir_all(&meta_dir).unwrap();
        let live_hex = "a".repeat(64);
        let dead_hex = "b".repeat(64);
        fs::write(meta_dir.join(&live_hex), b"live-blob").unwrap();
        fs::write(meta_dir.join(&dead_hex), b"dead-blob-payload").unwrap();

        let live = std::collections::BTreeSet::from([format!("tree/segments/{live_hex}")]);
        // Grace window protects freshly staged files.
        assert_eq!(chunks.prune_staged_metadata(&live, 300), 0);
        assert!(meta_dir.join(&dead_hex).is_file());

        // With 0s grace, obsolete blob is reclaimed while live blob stays.
        let reclaimed = chunks.prune_staged_metadata(&live, 0);
        assert_eq!(reclaimed, b"dead-blob-payload".len() as u64);
        assert!(meta_dir.join(&live_hex).is_file());
        assert!(!meta_dir.join(&dead_hex).exists());
    }

    #[test]
    fn physical_cache_refresh_allows_cold_pages_subdir_on_restart() {
        let root = TempDir::new();
        let cache = root.0.join("cache");
        let cold_shard = cache.join("cold-pages").join("ab");
        fs::create_dir_all(&cold_shard).unwrap();
        fs::write(cold_shard.join("deadbeef.lz4"), b"lz4-cold-page").unwrap();
        fs::create_dir_all(cache.join("metadata")).unwrap();

        let backend: Arc<dyn Backend> = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let chunks = Chunks::new_with_physical_limit(
            cache.clone(),
            backend.clone(),
            (2 * CHUNK) as u64,
            (2 * CHUNK) as u64,
            Some((4 * CHUNK) as u64),
        )
        .expect("physical cache must tolerate managed metadata and cold-pages subdirs on restart");
        let id = chunks.put(b"hello-restart").unwrap();
        assert_eq!(chunks.get(&id).unwrap().as_ref(), b"hello-restart");

        // Unexpected third-party subdirs must still be rejected fail-closed.
        fs::create_dir_all(cache.join("unexpected-subdir")).unwrap();
        let err = match Chunks::new_with_physical_limit(
            cache,
            backend,
            (2 * CHUNK) as u64,
            (2 * CHUNK) as u64,
            Some((4 * CHUNK) as u64),
        ) {
            Ok(_) => panic!("unexpected subdir must fail closed"),
            Err(err) => err,
        };
        assert_eq!(err.code, libc::EINVAL);
    }

    #[test]
    fn direct_pack_range_end_and_validate_pack_location_support_16mib() {
        let id = "a".repeat(64);
        let pack = "b".repeat(64);
        // Up to 16 MiB total pack size is valid.
        assert_eq!(
            range_end((DIRECT_MAX_PACK_BYTES - CHUNK) as u64, CHUNK).unwrap(),
            DIRECT_MAX_PACK_BYTES as u64
        );
        assert_eq!(
            range_end(0, DIRECT_MAX_PACK_BYTES).unwrap(),
            DIRECT_MAX_PACK_BYTES as u64
        );
        // Beyond 16 MiB or zero len is rejected.
        assert_eq!(
            range_end((DIRECT_MAX_PACK_BYTES - CHUNK + 1) as u64, CHUNK)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        assert_eq!(range_end(0, 0).unwrap_err().code, libc::EINVAL);

        // Valid 1 MiB member at 15 MiB offset inside a 16 MiB pack.
        let at_tail = PackedLocation {
            pack: pack.clone(),
            offset: (DIRECT_MAX_PACK_BYTES - CHUNK) as u32,
            len: CHUNK as u32,
        };
        validate_pack_location(&id, &at_tail).unwrap();

        // Member length > CHUNK (1 MiB) is rejected even within 16 MiB total.
        let oversized_member = PackedLocation {
            pack: pack.clone(),
            offset: 0,
            len: (CHUNK + 1) as u32,
        };
        assert_eq!(
            validate_pack_location(&id, &oversized_member)
                .unwrap_err()
                .code,
            libc::EINVAL
        );

        // Member crossing 16 MiB boundary is rejected.
        let past_pack = PackedLocation {
            pack,
            offset: (DIRECT_MAX_PACK_BYTES - 4096) as u32,
            len: 8192,
        };
        assert_eq!(
            validate_pack_location(&id, &past_pack).unwrap_err().code,
            libc::EINVAL
        );
    }

    #[test]
    fn direct_register_pack_and_multi_mib_range_reads_roundtrip() {
        use crate::direct::DirectPackMember;

        let root = TempDir::new();
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let chunks = Chunks::new(
            root.0.join("cache"),
            backend.clone(),
            4 * CHUNK as u64,
            16 * CHUNK as u64,
        )
        .unwrap();

        // Build a 3 MiB pack containing three full 1 MiB chunks at offsets 0, 1 MiB, 2 MiB.
        let c0 = vec![0x11u8; CHUNK];
        let c1 = vec![0x22u8; CHUNK];
        let c2 = vec![0x33u8; CHUNK];
        let id0 = digest(&c0);
        let id1 = digest(&c1);
        let id2 = digest(&c2);

        let mut pack_bytes = Vec::with_capacity(3 * CHUNK);
        pack_bytes.extend_from_slice(&c0);
        pack_bytes.extend_from_slice(&c1);
        pack_bytes.extend_from_slice(&c2);
        let pack_digest = digest(&pack_bytes);
        let pack_key = format!("group-packs/{pack_digest}");
        backend.put(&pack_key, &pack_bytes).unwrap();

        // Put c1 into volatile RAM cache first so register_direct_pack must mark it durable.
        let VolatilePut::Stored(vol_id) = chunks.put_volatile(c1.clone()).unwrap() else {
            panic!("volatile insert should succeed");
        };
        assert_eq!(vol_id, id1);
        assert_eq!(chunks.volatile_used().unwrap(), CHUNK as u64);

        let commit = DirectPackCommit {
            pack: pack_digest.clone(),
            members: vec![
                DirectPackMember {
                    id: id0.clone(),
                    offset: 0,
                    len: CHUNK as u32,
                },
                DirectPackMember {
                    id: id1.clone(),
                    offset: CHUNK as u32,
                    len: CHUNK as u32,
                },
                DirectPackMember {
                    id: id2.clone(),
                    offset: (2 * CHUNK) as u32,
                    len: CHUNK as u32,
                },
            ],
        };
        assert_eq!(chunks.register_direct_pack(&commit).unwrap(), 3);
        // Second registration is idempotent and does not overwrite existing entries.
        assert_eq!(chunks.register_direct_pack(&commit).unwrap(), 0);
        assert_eq!(chunks.volatile_used().unwrap(), 0);

        // Cold Chunks instance recovers pack_locations with >1 MiB offsets and reads c2 via Range GET.
        let live = BTreeSet::from([id0.clone(), id1.clone(), id2.clone()]);
        let locs = chunks.pack_locations(&live).unwrap();
        assert_eq!(locs.len(), 3);
        assert_eq!(locs[&id2].offset, (2 * CHUNK) as u32);
        assert_eq!(locs[&id2].len, CHUNK as u32);

        let cold = Chunks::new(
            root.0.join("cold"),
            backend.clone(),
            4 * CHUNK as u64,
            16 * CHUNK as u64,
        )
        .unwrap();
        cold.restore_pack_locations(locs).unwrap();
        assert_eq!(cold.get(&id0).unwrap().as_slice(), c0.as_slice());
        assert_eq!(cold.get(&id2).unwrap().as_slice(), c2.as_slice());
        // Direct backend get_range across >1 MiB offset also succeeds.
        assert_eq!(backend.get_range(&pack_key, (2 * CHUNK) as u64, CHUNK).unwrap(), c2);
    }

    #[test]
    fn s3_direct_range_get_supports_multi_mib_pack_and_put_prehashed() {
        let slice = vec![0x7au8; 8192];
        let offset = (4 * CHUNK) as u64;
        let total = DIRECT_MAX_PACK_BYTES as u64;
        let got = loopback_s3(
            |mut stream| {
                let headers = loopback_headers(&mut stream);
                let expected_range = format!("range: bytes={offset}-{}", offset + slice.len() as u64 - 1);
                assert!(
                    headers
                        .lines()
                        .any(|line| line.eq_ignore_ascii_case(&expected_range)),
                    "{headers}"
                );
                write!(
                    stream,
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {offset}-{}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    offset + slice.len() as u64 - 1,
                    slice.len()
                )
                .unwrap();
                stream.write_all(&slice).unwrap();
            },
            |backend| backend.get_range("group-packs/testpack", offset, slice.len()),
        )
        .unwrap();
        assert_eq!(got, slice);

        // Prehashed PUT signs the supplied digest and rejects invalid hex.
        let body = vec![0x42u8; 4096];
        let hash = digest(&body);
        loopback_s3(
            |mut stream| {
                let headers = loopback_headers(&mut stream);
                assert!(headers
                    .lines()
                    .any(|line| line == format!("x-amz-content-sha256: {hash}")));
                let mut received = vec![0u8; body.len()];
                stream.read_exact(&mut received).unwrap();
                assert_eq!(received, body);
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
            },
            |backend| {
                assert_eq!(
                    backend
                        .put_prehashed("chunks/bad", Bytes::from_static(b"x"), "not-hex")
                        .unwrap_err()
                        .code,
                    libc::EINVAL
                );
                backend.put_prehashed(
                    &format!("chunks/{hash}"),
                    Bytes::from(body.clone()),
                    &hash,
                )
            },
        )
        .unwrap();

        // shared_http_client succeeds and can be passed into S3Backend::new_with_http.
        let http = S3Backend::shared_http_client().unwrap();
        std::env::set_var("DTFS_LANE_A_TEST_AK", "ak");
        std::env::set_var("DTFS_LANE_A_TEST_SK", "sk");
        let s3 = S3Backend::new_with_http(
            S3Config {
                endpoint: "http://127.0.0.1:9".into(),
                bucket: "b".into(),
                prefix: "dtfs/test".into(),
                region: "bj".into(),
                access_key_env: "DTFS_LANE_A_TEST_AK".into(),
                secret_key_env: "DTFS_LANE_A_TEST_SK".into(),
            },
            http,
        )
        .unwrap();
        assert_eq!(s3.name(), "s3");
    }

    #[test]
    fn s_p1_1_durable_chunks_replace_full_retains_grace_and_enforces_cap() {
        let mut dc = DurableChunks::default();
        let t0 = 1_000_000_000_000u64;
        let grace_ns = 180 * 1_000_000_000u64;
        dc.insert_direct_at(
            BTreeSet::from(["d_old_1".into(), "d_old_2".into()]),
            1,
            t0,
        );
        dc.insert_direct_at(BTreeSet::from(["d_newer_gen".into()]), 5, t0);

        // At t0 + 60s (within 180s grace), replace_full(gen=2) retains d_old_* AND d_newer_gen!
        let _old = dc.replace_full_with_bounds(
            Arc::new(BTreeSet::from(["in_full".into()])),
            2,
            t0 + 60 * 1_000_000_000,
            grace_ns,
            100,
        );
        assert!(dc.contains("in_full"));
        assert!(dc.contains("d_old_1"));
        assert!(dc.contains("d_old_2"));
        assert!(dc.contains("d_newer_gen"));

        // Cap enforcement evicts oldest grace entries (g <= checkpoint_gen) first while keeping newer-gen entries.
        dc.insert_direct_at(BTreeSet::from(["d_mid".into()]), 2, t0 + 10_000);
        dc.insert_direct_at(BTreeSet::from(["d_fresh".into()]), 2, t0 + 20_000);
        let _old2 = dc.replace_full_with_bounds(
            Arc::new(BTreeSet::from(["in_full".into()])),
            2,
            t0 + 60 * 1_000_000_000,
            grace_ns,
            3, // cap=3: d_newer_gen (protected) + d_fresh + d_mid survive; oldest d_old_* evicted
        );
        assert!(dc.contains("d_newer_gen"));
        assert!(dc.contains("d_fresh"));
        assert_eq!(dc.direct_len(), 3);

        // After 180s grace expires, g <= checkpoint_gen entries drop while g > checkpoint_gen survives.
        let _old3 = dc.replace_full_with_bounds(
            Arc::new(BTreeSet::from(["in_full".into()])),
            2,
            t0 + 200 * 1_000_000_000,
            grace_ns,
            100,
        );
        assert!(!dc.contains("d_fresh"));
        assert!(!dc.contains("d_mid"));
        assert!(dc.contains("d_newer_gen"));
    }

    #[test]
    fn s_p0_5_register_direct_pack_bounded_rejects_over_limit_atomically() {
        use crate::direct::DirectPackMember;
        let dir = std::env::temp_dir().join(format!(
            "dtfs-pack-bounded-{}-{}",
            std::process::id(),
            crate::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend: Arc<dyn Backend> = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Chunks::new(dir.join("cache"), backend, 8 << 20, 16 << 20).unwrap();
        let pack_id = digest(b"bounded-pack");
        let m1 = digest(b"member-1");
        let m2 = digest(b"member-2");
        let m3 = digest(b"member-3");
        let commit = DirectPackCommit {
            pack: pack_id.clone(),
            members: vec![
                DirectPackMember { id: m1.clone(), offset: 0, len: 100 },
                DirectPackMember { id: m2.clone(), offset: 100, len: 100 },
                DirectPackMember { id: m3.clone(), offset: 200, len: 100 },
            ],
        };
        // Limit 2 rejects a 3-member pack atomically with ENOSPC, registering 0 members.
        assert_eq!(
            chunks.register_direct_pack_bounded(&commit, 2).unwrap_err().code,
            libc::ENOSPC
        );
        assert!(chunks.pack_location(&m1).unwrap().is_none());
        assert!(chunks.pack_location(&m2).unwrap().is_none());
        // Limit 3 accepts all 3 members.
        assert_eq!(chunks.register_direct_pack_bounded(&commit, 3).unwrap(), 3);
        assert!(chunks.pack_location(&m1).unwrap().is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn s_p1_3_s3_backend_retries_transient_5xx_429_and_drains_keepalive_body() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::AtomicUsize;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);
        let requests_srv = Arc::clone(&requests);

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            accepts_srv.fetch_add(1, Ordering::Relaxed);
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            // Handle 3 sequential requests on ONE keep-alive TCP connection:
            // 1) 503 with error XML body
            // 2) 429 with error XML body
            // 3) 200 OK with payload
            for attempt in 0..3 {
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while !buf.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        return;
                    }
                    buf.push(byte[0]);
                }
                requests_srv.fetch_add(1, Ordering::Relaxed);
                match attempt {
                    0 => {
                        let body = b"<Error><Code>ServiceUnavailable</Code></Error>";
                        write!(
                            stream,
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            body.len()
                        )
                        .unwrap();
                        stream.write_all(body).unwrap();
                    }
                    1 => {
                        let body = b"<Error><Code>SlowDown</Code></Error>";
                        write!(
                            stream,
                            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            body.len()
                        )
                        .unwrap();
                        stream.write_all(body).unwrap();
                    }
                    _ => {
                        let body = b"recovered-payload";
                        write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .unwrap();
                        stream.write_all(body).unwrap();
                    }
                }
                stream.flush().unwrap();
            }
        });

        std::env::set_var("DTFS_RETRY_TEST_AK", "ak");
        std::env::set_var("DTFS_RETRY_TEST_SK", "sk");
        let s3 = S3Backend::new(S3Config {
            endpoint: format!("http://{addr}"),
            bucket: "b".into(),
            prefix: "p".into(),
            region: "r".into(),
            access_key_env: "DTFS_RETRY_TEST_AK".into(),
            secret_key_env: "DTFS_RETRY_TEST_SK".into(),
        })
        .unwrap();

        let got = s3.get("chunks/retrykey", 1024).unwrap();
        server.join().unwrap();
        assert_eq!(got, b"recovered-payload");
        assert_eq!(requests.load(Ordering::Relaxed), 3);
        assert_eq!(
            accepts.load(Ordering::Relaxed),
            1,
            "drained error bodies must keep HTTP/1.1 keep-alive connection reusable"
        );
    }

    #[test]
    fn retain_pack_locations_before_seq_prunes_stale_and_preserves_concurrent_and_refreshed() {
        use crate::direct::DirectPackMember;
        let dir = std::env::temp_dir().join(format!(
            "dtfs-pack-seq-prune-{}-{}",
            std::process::id(),
            crate::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend: Arc<dyn Backend> = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Chunks::new(dir.join("cache"), backend, 8 << 20, 16 << 20).unwrap();

        assert_eq!(chunks.current_pack_seq(), 0);
        let pack1 = digest(b"pack-1");
        let m_live = digest(b"live-member");
        let m_stale = digest(b"stale-member");
        let m_refreshed = digest(b"refreshed-member");
        let commit1 = DirectPackCommit {
            pack: pack1.clone(),
            members: vec![
                DirectPackMember {
                    id: m_live.clone(),
                    offset: 0,
                    len: 64,
                },
                DirectPackMember {
                    id: m_stale.clone(),
                    offset: 64,
                    len: 64,
                },
                DirectPackMember {
                    id: m_refreshed.clone(),
                    offset: 128,
                    len: 64,
                },
            ],
        };
        assert_eq!(chunks.register_direct_pack(&commit1).unwrap(), 3);
        let cutoff = chunks.current_pack_seq();
        assert!(cutoff > 0);

        // Concurrent post-cutoff registration: one brand-new digest plus one
        // pre-cutoff digest re-referenced by a new upload (must refresh seq).
        let pack2 = digest(b"pack-2");
        let m_concurrent = digest(b"concurrent-member");
        let commit2 = DirectPackCommit {
            pack: pack2.clone(),
            members: vec![
                DirectPackMember {
                    id: m_concurrent.clone(),
                    offset: 0,
                    len: 64,
                },
                DirectPackMember {
                    id: m_refreshed.clone(),
                    offset: 64,
                    len: 64,
                },
            ],
        };
        assert_eq!(chunks.register_direct_pack(&commit2).unwrap(), 1);
        assert!(chunks.current_pack_seq() > cutoff);

        let live = BTreeSet::from([m_live.clone()]);
        let removed = chunks
            .retain_pack_locations_before_seq(&live, cutoff)
            .unwrap();
        assert_eq!(removed, 1, "only stale pre-cutoff digest should be pruned");
        assert!(chunks.has_pack_location(&m_live).unwrap());
        assert!(!chunks.has_pack_location(&m_stale).unwrap());
        assert!(
            chunks.has_pack_location(&m_concurrent).unwrap(),
            "post-cutoff registration must never be evicted"
        );
        assert!(
            chunks.has_pack_location(&m_refreshed).unwrap(),
            "existing entry refreshed after cutoff must not be evicted"
        );
        // Existing location for `m_refreshed` stays pointing at its original pack1.
        assert_eq!(
            chunks.pack_location(&m_refreshed).unwrap().unwrap().pack,
            pack1
        );

        // Verify `register_durable_page` also advances pack_seq and protects post-cutoff pages.
        let cutoff2 = chunks.current_pack_seq();
        let p_new = digest(b"durable-page-post-cutoff");
        assert!(chunks
            .register_durable_page(
                &p_new,
                PackedLocation {
                    pack: pack2.clone(),
                    offset: 0,
                    len: 64,
                },
                100,
            )
            .unwrap());
        assert!(chunks.current_pack_seq() > cutoff2);
        let removed2 = chunks
            .retain_pack_locations_before_seq(&BTreeSet::new(), cutoff2)
            .unwrap();
        assert_eq!(removed2, 3);
        assert!(chunks.has_pack_location(&p_new).unwrap());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn durable_chunks_snapshot_avoids_base_clone_and_replace_full_preserves_post_snapshot() {
        let mut dc = DurableChunks::default();
        let t0 = 1_000_000_000_000u64;
        let grace_ns = DIRECT_DURABLE_GRACE_NS;

        let base_keys: Vec<String> = (0..1_024).map(|i| format!("base-{i:04}")).collect();
        assert_eq!(dc.insert_direct_at(base_keys.clone(), 1, t0), 1_024);

        // Snapshot freezes base into an immutable Arc epoch and resets active delta.
        let snap = dc.snapshot_for_checkpoint();
        let ptrs_after_snap = dc.frozen_ptrs();
        assert_eq!(ptrs_after_snap.len(), 1);
        assert_eq!(snap.frozen_ptrs(), ptrs_after_snap);
        assert_eq!(dc.direct_delta.len(), 0);

        // Concurrent insert during checkpoint upload must NOT clone the frozen base map.
        let post_keys = vec!["post-1".to_string(), "post-2".to_string()];
        assert_eq!(
            dc.insert_direct_at(post_keys.clone(), 2, t0 + 10 * 1_000_000_000),
            2
        );
        assert_eq!(
            dc.frozen_ptrs(),
            ptrs_after_snap,
            "insert_direct during in-flight checkpoint must not clone frozen base"
        );
        assert!(dc.contains("base-0000"));
        assert!(dc.contains("post-1"));
        assert!(!snap.contains("post-1"));
        drop(snap);

        // Within grace window: replace_full keeps frozen base Arc untouched in O(1).
        let _old_within_grace = dc.replace_full_with_bounds(
            Arc::new(BTreeSet::from(["in-full".into()])),
            1,
            t0 + 60 * 1_000_000_000,
            grace_ns,
            100_000,
        );
        assert_eq!(
            dc.frozen_ptrs(),
            ptrs_after_snap,
            "replace_full inside grace window must retain frozen Arc without cloning"
        );
        assert!(dc.contains("in-full"));
        assert!(dc.contains("base-0512"));
        assert!(dc.contains("post-1"));
        assert!(dc.contains("post-2"));

        // Past grace window for gen=1: base epoch drops in O(1) (returned in old),
        // while gen=2 post-snapshot entries survive.
        let old_expired = dc.replace_full_with_bounds(
            Arc::new(BTreeSet::from(["in-full".into()])),
            1,
            t0 + 200 * 1_000_000_000,
            grace_ns,
            100_000,
        );
        assert_eq!(old_expired.frozen_ptrs(), ptrs_after_snap);
        assert!(dc.frozen_ptrs().is_empty());
        assert!(!dc.contains("base-0000"));
        assert!(!dc.contains("base-1023"));
        assert!(dc.contains("in-full"));
        assert!(dc.contains("post-1"));
        assert!(dc.contains("post-2"));

        // Verify O(1) whole-epoch eviction under large cap drops oldest covered
        // epoch while preserving newer-gen epochs.
        let mut cap_dc = DurableChunks::default();
        let epoch1: Vec<String> = (0..3_000).map(|i| format!("e1-{i:04}")).collect();
        let epoch2: Vec<String> = (0..3_000).map(|i| format!("e2-{i:04}")).collect();
        cap_dc.insert_direct_at(epoch1, 1, t0);
        let _snap1 = cap_dc.snapshot_for_checkpoint();
        cap_dc.insert_direct_at(epoch2, 2, t0 + 1_000_000_000);
        let _snap2 = cap_dc.snapshot_for_checkpoint();
        let e2_ptr = cap_dc.frozen_ptrs()[1];
        drop(_snap1);
        drop(_snap2);
        let evicted = cap_dc.replace_full_with_bounds(
            Arc::new(BTreeSet::new()),
            1,
            t0 + 10 * 1_000_000_000,
            grace_ns,
            4_500,
        );
        assert_eq!(evicted.frozen_ptrs().len(), 1);
        assert_eq!(cap_dc.frozen_ptrs(), vec![e2_ptr]);
        assert!(!cap_dc.contains("e1-0000"));
        assert!(cap_dc.contains("e2-0000"));
        assert_eq!(cap_dc.direct_len(), 3_000);
    }

    #[test]
    fn wave4_durable_chunks_shared_arc_50k_no_clone_and_o1_epoch_eviction() {
        let mut dc = DurableChunks::default();
        let t0 = 1_000_000_000_000u64;
        let grace_ns = DIRECT_DURABLE_GRACE_NS;

        // Seed 50,000 entries spanning t0..t0+10s; auto-rotation creates bounded frozen epochs.
        let batch_a: Vec<String> = (0..25_000).map(|i| format!("a-{i:06}")).collect();
        let batch_b: Vec<String> = (0..25_000).map(|i| format!("b-{i:06}")).collect();
        dc.insert_direct_at(batch_a, 1, t0);
        dc.insert_direct_at(batch_b, 5, t0 + 10 * 1_000_000_000);

        // Concurrent GC / checkpoint snapshot holds a second `Arc` ref to every frozen epoch.
        let gc_snap = dc.snapshot_for_checkpoint();
        let ptrs_before = dc.frozen_ptrs();
        assert!(ptrs_before.len() >= 2);
        assert_eq!(gc_snap.frozen_ptrs(), ptrs_before);

        // Advance time so the epochs are past grace (`t0 + 200s`), while `checkpoint_gen = 2`:
        // - batch_a (max_gen = 1 <= 2, max_ts expired) drops in O(1) into `old`!
        // - batch_b (max_gen = 5 > 2, shared Arc strong_count == 2) MUST NOT clone its 25k HashMap!
        let old = dc.replace_full_with_bounds(
            Arc::new(BTreeSet::from(["in-full".into()])),
            2,
            t0 + 200 * 1_000_000_000,
            grace_ns,
            DIRECT_DURABLE_MAX_ENTRIES,
        );
        assert!(
            !old.frozen_ptrs().is_empty(),
            "wholly-expired shared epoch must move into deferred_drop in O(1)"
        );
        assert!(!dc.contains("a-000000"));
        assert!(dc.contains("b-000000"));
        assert!(dc.contains("b-024999"));
        assert!(dc.contains("in-full"));
        // Surviving shared epoch pointer MUST be identical (zero clone under fs.lock()!).
        for ptr in dc.frozen_ptrs() {
            assert!(
                ptrs_before.contains(&ptr),
                "shared frozen epoch must keep its original Arc without cloning"
            );
        }
        // Snapshot still sees all 50,000 entries cleanly while alive.
        assert!(gc_snap.contains("a-000000"));
        assert!(gc_snap.contains("b-024999"));

        // Now once checkpoint_gen reaches 5 and grace is expired (even with gc_snap STILL held!),
        // batch_b moves wholly into `old2` in O(1) without cloning.
        let ptrs_b = dc.frozen_ptrs();
        let old2 = dc.replace_full_with_bounds(
            Arc::new(BTreeSet::from(["in-full".into()])),
            5,
            t0 + 220 * 1_000_000_000,
            grace_ns,
            DIRECT_DURABLE_MAX_ENTRIES,
        );
        assert_eq!(old2.frozen_ptrs(), ptrs_b);
        assert!(dc.frozen_ptrs().is_empty());
        assert!(!dc.contains("b-000000"));
        drop(gc_snap);
        drop(old);
        drop(old2);

        // Verify O(1) whole-epoch eviction under production cap even when oldest epoch is <= 1024.
        let mut cap_dc = DurableChunks::default();
        let tiny_old: Vec<String> = (0..500).map(|i| format!("tiny-{i:04}")).collect();
        let big_mid: Vec<String> = (0..4_500).map(|i| format!("mid-{i:04}")).collect();
        let big_new: Vec<String> = (0..2_000).map(|i| format!("new-{i:04}")).collect();
        cap_dc.insert_direct_at(tiny_old, 1, t0);
        let _s1 = cap_dc.snapshot_for_checkpoint();
        cap_dc.insert_direct_at(big_mid, 2, t0 + 1_000_000_000);
        let _s2 = cap_dc.snapshot_for_checkpoint();
        cap_dc.insert_direct_at(big_new, 10, t0 + 2_000_000_000);
        let _s3 = cap_dc.snapshot_for_checkpoint();
        let new_ptr = *cap_dc.frozen_ptrs().last().unwrap();
        // Production cap 5_000: must evict `tiny_old` (500) AND `big_mid` (4_500) whole-epoch in O(1),
        // never falling through to O(N) scan/clone even though `tiny_old.len() <= 1024`.
        let evicted = cap_dc.replace_full_with_bounds(
            Arc::new(BTreeSet::new()),
            2,
            t0 + 5 * 1_000_000_000,
            grace_ns,
            5_000,
        );
        assert_eq!(evicted.frozen_ptrs().len(), 2);
        assert_eq!(cap_dc.frozen_ptrs(), vec![new_ptr]);
        assert!(!cap_dc.contains("tiny-0000"));
        assert!(!cap_dc.contains("mid-0000"));
        assert!(cap_dc.contains("new-0000"));
        assert_eq!(cap_dc.direct_len(), 2_000);
    }
}
