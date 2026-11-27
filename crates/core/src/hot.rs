//! Bounded approximate per-inode read counting for mount-time hot-blob push.
//!
//! User directive 2026-11-16 (12:00 addendum item 2) constrains this
//! structure:
//!
//! - counting is triggered only by an actual client read (the read terminates
//!   at this authority for the user-space line, so the "report" is the local
//!   counter update; there is no timer, background scan or client RPC);
//! - the same file on the same node is counted at most once per minute
//!   (per-file × per-node 1-minute dedup window) — repeated reads in the same
//!   minute cost one atomic mark plus one probe and change nothing;
//! - hotness only decides LRU/prefetch, so the count is approximate: a fixed
//!   sharded open-addressing table (default 1,048,576 slots, 24 B per slot =
//!   ~24 MiB) with deterministic sampled Space-Saving admission; a full table
//!   replaces the minimum-recent slot of an 8-slot sample and the new key
//!   inherits `victim_recent + 1`, so counts may **overestimate** by at most
//!   that bound but never grow memory;
//! - hot path: O(1) probe window, zero allocation, one shard lock (8 shards),
//!   one relaxed atomic mark counter.
//!
//! Recency uses two sliding epochs (`epoch_ms`, default 10 minutes): a file is
//! "recently hot" when its per-minute counts in the current plus the previous
//! epoch reach the threshold. With the default threshold 2 that means the file
//! was read in at least two distinct minutes within roughly the last 20.
//!
//! The clock is injectable (`note_read_at`, `select_at`, `new_at`) so the
//! minute dedup and epoch decay are tested deterministically.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Resident bytes per slot (u64 ino + three u32 counters, 8-byte aligned).
pub const SLOT_BYTES: u64 = 24;
/// Per-file counting dedup window (user ruling 2026-11-16: one minute).
const DEDUP_MS: u128 = 60_000;
/// Slots inspected when a shard is full before one is replaced.
const EVICT_SAMPLE: usize = 8;
/// Initial linear-probe window before the eviction sample is considered.
const PROBE_WINDOW: usize = 8;
const SHARDS: usize = 8;

#[derive(Debug, Clone, Copy, Default)]
struct Slot {
    /// 0 marks an empty slot; inode numbers start at 1.
    ino: u64,
    /// Counted reads (one per dedup minute) in the slot's last epoch.
    count: u32,
    /// Counted reads in the epoch before the slot's last one.
    prev: u32,
    /// Minute index of the last counted read (dedup key).
    minute: u32,
}

impl Slot {
    fn epoch(&self, epoch_minutes: u32) -> u32 {
        self.minute / epoch_minutes.max(1)
    }

    fn recent(&self, current_epoch: u32, epoch_minutes: u32) -> u32 {
        if self.ino == 0 {
            return 0;
        }
        let slot_epoch = self.epoch(epoch_minutes);
        if slot_epoch == current_epoch {
            self.count.saturating_add(self.prev)
        } else if slot_epoch.saturating_add(1) == current_epoch {
            self.count
        } else {
            0
        }
    }

    /// Count one read at `minute`. Returns false when the same file was
    /// already counted in this minute (the dedup window) — no state changes.
    fn note(&mut self, ino: u64, minute: u32, current_epoch: u32, epoch_minutes: u32) -> bool {
        if self.ino == ino && self.minute == minute {
            return false;
        }
        if self.ino != ino {
            *self = Slot {
                ino,
                count: 0,
                prev: 0,
                minute,
            };
        }
        let slot_epoch = self.epoch(epoch_minutes);
        if slot_epoch == current_epoch {
            self.count = self.count.saturating_add(1);
        } else if slot_epoch.saturating_add(1) == current_epoch {
            self.prev = self.count;
            self.count = 1;
        } else {
            self.prev = 0;
            self.count = 1;
        }
        self.minute = minute;
        true
    }

    /// Space-Saving admission: replace the slot with a new key whose count
    /// inherits the victim's recent count plus one (bounded overestimate).
    fn replace(&mut self, ino: u64, minute: u32, inherited: u32) {
        *self = Slot {
            ino,
            count: inherited.max(1),
            prev: 0,
            minute,
        };
    }
}

struct Shard {
    slots: Vec<Slot>,
    mask: usize,
    used: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotEntry {
    pub ino: u64,
    pub recent: u32,
}

/// Top-k candidate ordering: higher recent is better; ties go to the lower
/// inode. `BinaryHeap` therefore keeps the worst retained candidate at its
/// root when used as a bounded min-heap substitute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cand {
    recent: u32,
    ino: u64,
}

impl Ord for Cand {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.recent
            .cmp(&other.recent)
            .then_with(|| other.ino.cmp(&self.ino))
    }
}

impl PartialOrd for Cand {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct Counters {
    /// Raw read marks (every call, before the minute dedup).
    reads: AtomicU64,
    /// Reads that actually changed a counter (dedup miss / admission).
    counted: AtomicU64,
    evictions: AtomicU64,
}

/// One bounded hot-file counter. `HotCounts::new(0, ..)` is disabled.
pub struct HotCounts {
    /// Allocated on the first read mark: with no client reads there is no
    /// counting work *and* no table memory.
    shards: OnceLock<Vec<Mutex<Shard>>>,
    counters: Counters,
    entries_limit: usize,
    per_shard: usize,
    epoch_minutes: u32,
    started: Instant,
}

fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^= x >> 33;
    x
}

fn shard_for(ino: u64) -> usize {
    (mix(ino) as usize) & (SHARDS - 1)
}

impl HotCounts {
    /// `entries` total slots (rounded down to a power of two per shard, minimum
    /// 8 per shard). `epoch` is the recency window; it is quantized to whole
    /// minutes (zero disables rotation, tests only).
    pub fn new(entries: usize, epoch: Duration) -> Self {
        Self::new_at(entries, epoch, Instant::now())
    }

    /// Same as [`HotCounts::new`] with an explicit start instant, so tests can
    /// inject reads in past minutes without sleeping.
    pub fn new_at(entries: usize, epoch: Duration, started: Instant) -> Self {
        let entries = if entries < SHARDS * 8 {
            0
        } else {
            entries.next_power_of_two().min(1 << 24)
        };
        let per_shard = (entries / SHARDS).next_power_of_two().max(8);
        let epoch_minutes = if epoch.is_zero() {
            u32::MAX
        } else {
            let minutes = epoch.as_millis().div_ceil(DEDUP_MS).max(1);
            minutes.min(u32::MAX as u128) as u32
        };
        Self {
            shards: OnceLock::new(),
            counters: Counters {
                reads: AtomicU64::new(0),
                counted: AtomicU64::new(0),
                evictions: AtomicU64::new(0),
            },
            entries_limit: if entries == 0 { 0 } else { per_shard * SHARDS },
            per_shard,
            epoch_minutes,
            started,
        }
    }

    /// Build the lazy slot tables. Allocation is fallible (`try_reserve`):
    /// on failure this returns an empty vector and the counter degrades to
    /// "counts nothing" instead of aborting the process or failing a read.
    fn build_shards(&self) -> Vec<Mutex<Shard>> {
        let mut shards = Vec::with_capacity(SHARDS);
        for _ in 0..SHARDS {
            let mut slots = Vec::new();
            if slots.try_reserve_exact(self.per_shard).is_err() {
                return Vec::new();
            }
            slots.resize(self.per_shard, Slot::default());
            shards.push(Mutex::new(Shard {
                slots,
                mask: self.per_shard - 1,
                used: 0,
            }));
        }
        shards
    }

    pub fn enabled(&self) -> bool {
        self.entries_limit != 0
    }

    /// Configured slot capacity (0 when disabled).
    pub fn entries_limit(&self) -> usize {
        self.entries_limit
    }

    /// Hard memory bound of the slot tables (`entries_limit * SLOT_BYTES`).
    pub fn memory_bytes(&self) -> u64 {
        self.entries_limit as u64 * SLOT_BYTES
    }

    /// Raw read marks; increments even when the minute dedup drops the count.
    pub fn reads(&self) -> u64 {
        self.counters.reads.load(Ordering::Relaxed)
    }

    /// Reads that changed a counter (dedup misses and Space-Saving admissions).
    pub fn counted(&self) -> u64 {
        self.counters.counted.load(Ordering::Relaxed)
    }

    pub fn evictions(&self) -> u64 {
        self.counters.evictions.load(Ordering::Relaxed)
    }

    pub fn entries(&self) -> usize {
        self.shards
            .get()
            .map(|shards| {
                shards
                    .iter()
                    .map(|shard| {
                        shard
                            .lock()
                            .unwrap_or_else(|poison| poison.into_inner())
                            .used
                    })
                    .sum()
            })
            .unwrap_or(0)
    }

    fn minute_at(&self, now: Instant) -> u32 {
        let minute = now.saturating_duration_since(self.started).as_millis() / DEDUP_MS;
        minute.min(u32::MAX as u128) as u32
    }

    fn epoch_of(&self, minute: u32) -> u32 {
        minute / self.epoch_minutes.max(1)
    }

    /// Record one data read of `ino`. No-op when disabled or `ino == 0`.
    pub fn note_read(&self, ino: u64) {
        self.note_read_at(ino, Instant::now());
    }

    pub fn note_read_at(&self, ino: u64, now: Instant) {
        if !self.enabled() || ino == 0 {
            return;
        }
        // One relaxed atomic per read mark, before any lock: this is the only
        // unconditional hot-path cost besides the probe.
        self.counters.reads.fetch_add(1, Ordering::Relaxed);
        let minute = self.minute_at(now);
        let epoch = self.epoch_of(minute);
        let shards = self.shards.get_or_init(|| self.build_shards());
        if shards.len() != SHARDS {
            return; // allocation failed: degrade to counting nothing
        }
        let mut shard = shards[shard_for(ino)]
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let mask = shard.mask;
        let mut hash = mix(ino) as usize;
        let start = hash & mask;
        let mut empty = None;
        for probe in 0..PROBE_WINDOW {
            hash = start.wrapping_add(probe) & mask;
            let slot = &mut shard.slots[hash];
            if slot.ino == ino {
                if slot.note(ino, minute, epoch, self.epoch_minutes) {
                    self.counters.counted.fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
            if slot.ino == 0 && empty.is_none() {
                empty = Some(hash);
            }
        }
        if let Some(index) = empty {
            shard.slots[index].note(ino, minute, epoch, self.epoch_minutes);
            shard.used += 1;
            self.counters.counted.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Full: deterministic sampled Space-Saving over the key's own probe
        // window. Sampling inside the probe path keeps every admitted key
        // findable by the same bounded probe that dedups and reads it (an
        // out-of-path victim slot would make point queries and the minute
        // dedup miss the key). The admitted key inherits the victim's recent
        // count + 1 (documented overestimate).
        let mut victim = start;
        let mut victim_recent = u32::MAX;
        for probe in 0..EVICT_SAMPLE {
            let index = start.wrapping_add(probe) & mask;
            let recent = shard.slots[index].recent(epoch, self.epoch_minutes);
            if recent < victim_recent {
                victim_recent = recent;
                victim = index;
            }
        }
        let inherited = victim_recent.saturating_add(1);
        shard.slots[victim].replace(ino, minute, inherited);
        self.counters.evictions.fetch_add(1, Ordering::Relaxed);
        self.counters.counted.fetch_add(1, Ordering::Relaxed);
    }

    /// Top-`limit` files whose recent count reaches `threshold`, ordered by
    /// recent count (descending) then inode (ascending) for determinism.
    pub fn select(&self, threshold: u32, limit: usize) -> Vec<HotEntry> {
        self.select_at(threshold, limit, Instant::now())
    }

    pub fn select_at(&self, threshold: u32, limit: usize, now: Instant) -> Vec<HotEntry> {
        if !self.enabled() || limit == 0 {
            return Vec::new();
        }
        // "No reads, no reporting/work": never scan a table nothing filled.
        if self.counters.reads.load(Ordering::Relaxed) == 0 {
            return Vec::new();
        }
        let Some(shards) = self.shards.get() else {
            return Vec::new();
        };
        if shards.len() != SHARDS {
            return Vec::new();
        }
        let epoch = self.epoch_of(self.minute_at(now));
        // Bounded top-k: the heap root is the worst kept candidate (lowest
        // recent count, then highest ino), so a 1M-slot scan stays O(n log k).
        let mut best: std::collections::BinaryHeap<Cand> = std::collections::BinaryHeap::new();
        let threshold = threshold.max(1);
        for shard in shards {
            let shard = shard
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            for slot in &shard.slots {
                let recent = slot.recent(epoch, self.epoch_minutes);
                if recent < threshold {
                    continue;
                }
                let entry = Cand {
                    recent,
                    ino: slot.ino,
                };
                if best.len() < limit {
                    best.push(entry);
                } else if best.peek().is_some_and(|worst| entry.cmp(worst).is_gt()) {
                    best.pop();
                    best.push(entry);
                }
            }
        }
        let mut out: Vec<HotEntry> = best
            .into_sorted_vec()
            .into_iter()
            .map(|cand| HotEntry {
                ino: cand.ino,
                recent: cand.recent,
            })
            .collect();
        out.reverse();
        out
    }

    /// Recent count of one inode (0 when absent).
    pub fn recent(&self, ino: u64) -> u32 {
        if !self.enabled() || ino == 0 {
            return 0;
        }
        self.recent_at(ino, Instant::now())
    }

    pub fn recent_at(&self, ino: u64, now: Instant) -> u32 {
        let Some(shards) = self.shards.get() else {
            return 0;
        };
        if shards.len() != SHARDS {
            return 0;
        }
        let epoch = self.epoch_of(self.minute_at(now));
        let shard = shards[shard_for(ino)]
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let mask = shard.mask;
        let start = mix(ino) as usize & mask;
        for probe in 0..PROBE_WINDOW {
            let index = start.wrapping_add(probe) & mask;
            let slot = &shard.slots[index];
            if slot.ino == ino {
                return slot.recent(epoch, self.epoch_minutes);
            }
            if slot.ino == 0 {
                return 0;
            }
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(entries: usize) -> HotCounts {
        HotCounts::new(entries, Duration::from_secs(600))
    }

    /// Past-anchored counter so tests can inject reads at past minutes
    /// without sleeping or stepping into the future.
    fn hot_with_history(entries: usize, epoch: Duration) -> (HotCounts, Instant) {
        let started = Instant::now()
            .checked_sub(Duration::from_secs(3600))
            .expect("monotonic clock has an hour of history");
        (HotCounts::new_at(entries, epoch, started), started)
    }

    fn at_minutes(started: Instant, minute: u64) -> Instant {
        started + Duration::from_secs(minute * 60)
    }

    #[test]
    fn disabled_table_counts_nothing() {
        let hot = HotCounts::new(0, Duration::from_secs(600));
        assert!(!hot.enabled());
        hot.note_read(7);
        assert_eq!(hot.reads(), 0);
        assert_eq!(hot.recent(7), 0);
        assert!(hot.select(1, 8).is_empty());
        assert_eq!(hot.memory_bytes(), 0);
    }

    #[test]
    fn per_file_per_node_minute_dedup() {
        let (hot, started) = hot_with_history(4096, Duration::from_secs(600));
        let minute0 = at_minutes(started, 0) + Duration::from_secs(10);
        for _ in 0..100 {
            hot.note_read_at(7, minute0);
        }
        assert_eq!(hot.reads(), 100, "every mark is visible as raw pressure");
        assert_eq!(hot.counted(), 1, "one count for the whole minute");
        assert_eq!(hot.recent_at(7, minute0), 1);
        // Next minute counts again; further reads in it are deduped.
        let minute1 = at_minutes(started, 1);
        hot.note_read_at(7, minute1);
        hot.note_read_at(7, minute1 + Duration::from_secs(30));
        assert_eq!(hot.counted(), 2);
        assert_eq!(hot.recent_at(7, minute1), 2);
        // Another file in the same minute counts independently.
        hot.note_read_at(8, minute1);
        assert_eq!(hot.counted(), 3);
        assert_eq!(hot.recent_at(8, minute1), 1);
    }

    #[test]
    fn no_reads_means_no_counting_and_no_selection_work() {
        let hot = counts(4096);
        assert_eq!(hot.reads(), 0);
        assert_eq!(hot.counted(), 0);
        assert_eq!(hot.entries(), 0);
        assert_eq!(hot.evictions(), 0);
        // Selection short-circuits before scanning a table nothing filled.
        assert!(hot.select(1, 64).is_empty());
        assert!(hot.select(2, 64).is_empty());
        assert_eq!(hot.recent(42), 0);
    }

    #[test]
    fn counts_and_selection_are_deterministic_and_bounded() {
        let (hot, started) = hot_with_history(4096, Duration::from_secs(600));
        // Distinct minutes: the dedup window counts each file once per minute.
        for minute in 1..=3 {
            hot.note_read_at(11, at_minutes(started, minute));
        }
        hot.note_read_at(12, at_minutes(started, 1));
        hot.note_read_at(13, at_minutes(started, 1));
        hot.note_read_at(13, at_minutes(started, 2));
        let now = at_minutes(started, 4);
        let top = hot.select_at(2, 8, now);
        assert_eq!(
            top,
            vec![
                HotEntry { ino: 11, recent: 3 },
                HotEntry { ino: 13, recent: 2 }
            ]
        );
        assert_eq!(hot.recent_at(12, now), 1);
        assert_eq!(hot.reads(), 6);
        assert_eq!(hot.counted(), 6);
        assert_eq!(hot.memory_bytes(), hot.entries_limit() as u64 * SLOT_BYTES);
    }

    #[test]
    fn table_capacity_is_hard_and_eviction_is_counted() {
        let hot = counts(64); // 8 shards x 8 slots
        assert_eq!(hot.entries_limit(), 64);
        let now = Instant::now();
        for ino in 1..=4096u64 {
            hot.note_read_at(ino, now);
        }
        // Never exceeds the configured slot count.
        assert!(hot.entries() <= 64, "entries={}", hot.entries());
        assert!(hot.evictions() > 0);
        // Reads are never rejected, even when every slot is occupied.
        assert_eq!(hot.reads(), 4096);
    }

    #[test]
    fn sampled_eviction_admission_overestimates_by_the_victim_count() {
        let hot = counts(64); // 8 slots per shard
        let now = Instant::now();
        // Fill shard 0 exactly with eight distinct files counted this minute.
        let mut same_shard = Vec::new();
        let mut ino = 1u64;
        while same_shard.len() < 9 {
            if shard_for(ino) == 0 {
                same_shard.push(ino);
            }
            ino += 1;
        }
        for &fill in &same_shard[..8] {
            hot.note_read_at(fill, now);
        }
        assert_eq!(hot.evictions(), 0);
        // The ninth file evicts one victim with recent == 1 and inherits 1+1.
        let admitted = same_shard[8];
        hot.note_read_at(admitted, now);
        assert_eq!(hot.evictions(), 1);
        assert_eq!(
            hot.recent_at(admitted, now),
            2,
            "sampled Space-Saving admits with victim recent + 1 (bounded overcount)"
        );
        assert!(hot.entries() <= 64);
    }

    #[test]
    fn recent_window_decays_after_two_epochs() {
        // 120 s epochs = two minutes per epoch.
        let (hot, started) = hot_with_history(4096, Duration::from_secs(120));
        let m0 = at_minutes(started, 0) + Duration::from_secs(10);
        // Two reads in the same minute: one counted read.
        hot.note_read_at(5, m0);
        hot.note_read_at(5, m0 + Duration::from_secs(20));
        assert_eq!(hot.recent_at(5, m0), 1);
        // Minute 1 (same epoch) counts again: 2.
        let m1 = at_minutes(started, 1);
        hot.note_read_at(5, m1);
        assert_eq!(hot.recent_at(5, m1), 2);
        // Minute 2 (next epoch) keeps the previous epoch as `prev`: 3.
        let m2 = at_minutes(started, 2);
        hot.note_read_at(5, m2);
        assert_eq!(hot.recent_at(5, m2), 3);
        // Minute 4 (epoch 2) sees only the current epoch's count: 1.
        let m4 = at_minutes(started, 4);
        assert_eq!(hot.recent_at(5, m4), 1);
        // Minute 6 (epoch 3) has fallen out of the two-epoch window.
        let m6 = at_minutes(started, 6);
        assert_eq!(hot.recent_at(5, m6), 0);
        assert!(hot.select_at(2, 8, m6).is_empty());
        hot.note_read_at(5, m6);
        assert_eq!(hot.recent_at(5, m6), 1);
    }

    #[test]
    fn zero_epoch_keeps_one_window() {
        let hot = HotCounts::new(64, Duration::ZERO);
        let t0 = Instant::now();
        hot.note_read_at(9, t0);
        assert_eq!(
            hot.recent_at(9, t0 + Duration::from_secs(86_400)),
            1,
            "zero epoch never rotates; the minute dedup still applies"
        );
        hot.note_read_at(9, t0 + Duration::from_secs(86_400));
        assert_eq!(hot.recent_at(9, t0 + Duration::from_secs(86_400)), 2);
    }

    #[test]
    fn shard_assignment_is_stable_and_spread() {
        let a = shard_for(1);
        assert_eq!(a, shard_for(1));
        let spread: std::collections::HashSet<_> = (1..=64).map(shard_for).collect();
        assert!(spread.len() > 1);
        assert!(spread.iter().all(|slot| *slot < SHARDS));
    }
}
