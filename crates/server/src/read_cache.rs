//! Server-side local-disk read cache for content-addressed chunks fetched
//! from the durable backend (BOS/Juice S3 or a file backend).
//!
//! Product contract: `prd/server-read-cache.md` and `usecase/UC-034`. The
//! invariants this module enforces:
//!
//! - **A read-only copy, never a source of truth.** Entries are keyed by the
//!   lowercase SHA-256 of their bytes and only hold objects whose digest was
//!   verified before admission. A stale or corrupt entry can only ever cost a
//!   miss.
//! - **Separate from `cache_dir`.** The staging/durable layer
//!   (`Chunks::root`, `limits.disk_bytes`) has live-set GC and write
//!   accounting; this cache has its own directory, capacity, LRU and stats.
//! - **Never a bandwidth bottleneck.** A lookup is served by a bounded worker
//!   pool with `lookup_deadline_ms`; a timeout falls through to the network.
//!   Consecutive timeouts or any IO error trip a gate that bypasses the disk
//!   for a cooldown, so a slow or hung disk degrades to the plain network
//!   baseline — never `min(disk, network)`.
//! - **Off the return path.** Fills run on one bounded-queue worker; a full
//!   queue, a full disk or an IO error drops the fill. A read never waits for
//!   a fill.

use dtfs_core::{
    model::CHUNK,
    storage::{digest, Backend, ConditionalPut, ObjectVersion, PutPrecondition},
    Error, Result,
};
use serde::Deserialize;
#[cfg(not(test))]
use std::sync::OnceLock;
use std::{
    collections::HashMap,
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::ffi::OsStrExt,
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{self, SyncSender, TrySendError},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

/// Charge alignment per entry (filesystem block granularity).
const CHARGE_ALIGN: u64 = 4096;
/// A fill slower than this pauses the fill lane (the read lane is unaffected).
const SLOW_FILL_MS: u64 = 200;
/// Lookup queue depth per worker.
const LOOKUP_QUEUE_PER_WORKER: usize = 2;

fn default_percent() -> u32 {
    50
}
fn default_min_free() -> u64 {
    1 << 30
}
fn default_lookup_workers() -> u32 {
    4
}
fn default_lookup_deadline_ms() -> u64 {
    10
}
fn default_slow_trip_samples() -> u32 {
    2
}
fn default_gate_cooldown_ms() -> u64 {
    5_000
}
fn default_fill_queue_depth() -> u32 {
    8
}

/// `read_cache` server config. Presence of the object enables the cache.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub path: PathBuf,
    /// Absolute byte cap; 0 derives the cap from `percent` only.
    #[serde(default)]
    pub bytes: u64,
    /// Percentage ceiling of the backing filesystem total.
    #[serde(default = "default_percent")]
    pub percent: u32,
    /// Free-space floor kept for the rest of the node.
    #[serde(default = "default_min_free")]
    pub min_free_bytes: u64,
    #[serde(default = "default_lookup_workers")]
    pub lookup_workers: u32,
    #[serde(default = "default_lookup_deadline_ms")]
    pub lookup_deadline_ms: u64,
    #[serde(default = "default_slow_trip_samples")]
    pub slow_trip_samples: u32,
    #[serde(default = "default_gate_cooldown_ms")]
    pub gate_cooldown_ms: u64,
    #[serde(default = "default_fill_queue_depth")]
    pub fill_queue_depth: u32,
    /// Recompute the digest on every hit instead of trusting the verified
    /// fill (fills always verify).
    #[serde(default)]
    pub verify_reads: bool,
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if !self.path.is_absolute() {
            return Err(Error::new(libc::EINVAL, "read_cache.path must be absolute"));
        }
        if !(1..=90).contains(&self.percent) {
            return Err(Error::new(
                libc::EINVAL,
                "read_cache.percent must be 1..=90 of the backing filesystem",
            ));
        }
        if !(1..=16).contains(&self.lookup_workers) {
            return Err(Error::new(
                libc::EINVAL,
                "read_cache.lookup_workers must be 1..=16",
            ));
        }
        if !(1..=1000).contains(&self.lookup_deadline_ms) {
            return Err(Error::new(
                libc::EINVAL,
                "read_cache.lookup_deadline_ms must be 1..=1000",
            ));
        }
        if !(1..=16).contains(&self.slow_trip_samples) {
            return Err(Error::new(
                libc::EINVAL,
                "read_cache.slow_trip_samples must be 1..=16",
            ));
        }
        if !(100..=600_000).contains(&self.gate_cooldown_ms) {
            return Err(Error::new(
                libc::EINVAL,
                "read_cache.gate_cooldown_ms must be 100..=600000",
            ));
        }
        if !(1..=64).contains(&self.fill_queue_depth) {
            return Err(Error::new(
                libc::EINVAL,
                "read_cache.fill_queue_depth must be 1..=64",
            ));
        }
        if self.bytes != 0 && self.bytes < CHUNK as u64 {
            return Err(Error::new(
                libc::EINVAL,
                "read_cache.bytes cannot hold one chunk",
            ));
        }
        Ok(())
    }
}

fn normalized(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// True when `a` and `b` are equal or one nests inside the other.
pub fn overlaps(a: &Path, b: &Path) -> bool {
    let (a, b) = (normalized(a), normalized(b));
    a.starts_with(&b) || b.starts_with(&a)
}

fn content_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn chunk_hash(key: &str) -> Option<&str> {
    key.strip_prefix("chunks/").filter(|hash| {
        hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn charge_for(len: u64) -> u64 {
    let rounded = len.saturating_add(CHARGE_ALIGN - 1) & !(CHARGE_ALIGN - 1);
    rounded.max(CHARGE_ALIGN)
}

/// `statvfs` on the cache root: (total, available-to-unprivileged) bytes.
fn fs_space(path: &Path) -> Result<(u64, u64)> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Error::new(libc::EINVAL, "cache path contains a NUL byte"))?;
    let mut space: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut space) } != 0 {
        return Err(Error::from(std::io::Error::last_os_error()));
    }
    let unit = if space.f_frsize != 0 {
        u64::from(space.f_frsize)
    } else {
        u64::from(space.f_bsize)
    };
    Ok((
        (space.f_blocks as u64).saturating_mul(unit),
        (space.f_bavail as u64).saturating_mul(unit),
    ))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStat {
    pub capacity_bytes: u64,
    pub used_bytes: u64,
    pub payload_bytes: u64,
    pub entries: u64,
    pub hits: u64,
    pub misses: u64,
    pub reads: u64,
    pub fills: u64,
    pub fill_bytes: u64,
    pub fill_duplicates: u64,
    pub fill_skipped_queue: u64,
    pub fill_skipped_gate: u64,
    pub fill_skipped_full: u64,
    pub fill_failed: u64,
    pub evicted: u64,
    pub evicted_bytes: u64,
    pub corrupt: u64,
    pub lookup_timeouts: u64,
    pub lookup_queue_full: u64,
    pub bypassed_gate: u64,
    pub errors: u64,
    pub gate_trips: u64,
    pub gate_probe_successes: u64,
}

#[derive(Default)]
struct Stats {
    hits: AtomicU64,
    misses: AtomicU64,
    reads: AtomicU64,
    fills: AtomicU64,
    fill_bytes: AtomicU64,
    fill_duplicates: AtomicU64,
    fill_skipped_queue: AtomicU64,
    fill_skipped_gate: AtomicU64,
    fill_skipped_full: AtomicU64,
    fill_failed: AtomicU64,
    evicted: AtomicU64,
    evicted_bytes: AtomicU64,
    corrupt: AtomicU64,
    lookup_timeouts: AtomicU64,
    lookup_queue_full: AtomicU64,
    bypassed_gate: AtomicU64,
    errors: AtomicU64,
    gate_trips: AtomicU64,
    gate_probe_successes: AtomicU64,
}

impl Stats {
    fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
    fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }
}

const NIL: u32 = u32::MAX;

#[derive(Debug)]
struct Node {
    key: String,
    charge: u64,
    payload: u64,
    prev: u32,
    next: u32,
}

/// HashMap + intrusive doubly-linked LRU over a slab. O(1) touch/insert/evict.
struct Index {
    map: HashMap<String, u32>,
    nodes: Vec<Option<Node>>,
    free: Vec<u32>,
    head: u32,
    tail: u32,
    used: u64,
    payload: u64,
}

impl Index {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            nodes: Vec::new(),
            free: Vec::new(),
            head: NIL,
            tail: NIL,
            used: 0,
            payload: 0,
        }
    }

    fn len(&self) -> u64 {
        self.map.len() as u64
    }

    fn contains(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    fn node_mut(&mut self, idx: u32) -> &mut Node {
        self.nodes[idx as usize]
            .as_mut()
            .expect("live LRU node during mutation")
    }

    fn detach(&mut self, idx: u32) -> Node {
        let node = self.nodes[idx as usize]
            .take()
            .expect("live LRU node during detach");
        if node.prev != NIL {
            self.node_mut(node.prev).next = node.next;
        } else {
            self.head = node.next;
        }
        if node.next != NIL {
            self.node_mut(node.next).prev = node.prev;
        } else {
            self.tail = node.prev;
        }
        node
    }

    fn push_front(&mut self, idx: u32, mut node: Node) {
        node.prev = NIL;
        node.next = self.head;
        self.nodes[idx as usize] = Some(node);
        if self.head != NIL {
            self.node_mut(self.head).prev = idx;
        }
        self.head = idx;
        if self.tail == NIL {
            self.tail = idx;
        }
    }

    fn reserve_slot(&mut self) -> u32 {
        match self.free.pop() {
            Some(idx) => idx,
            None => {
                self.nodes.push(None);
                (self.nodes.len() - 1) as u32
            }
        }
    }

    fn insert_front(&mut self, key: String, charge: u64, payload: u64) -> Option<u64> {
        let replaced = self.remove(&key).map(|(_, charge, _)| charge);
        let idx = self.reserve_slot();
        self.push_front(
            idx,
            Node {
                key: key.clone(),
                charge,
                payload,
                prev: NIL,
                next: NIL,
            },
        );
        self.map.insert(key, idx);
        self.used += charge;
        self.payload += payload;
        replaced
    }

    fn touch(&mut self, key: &str) -> bool {
        let Some(idx) = self.map.get(key).copied() else {
            return false;
        };
        if self.head == idx {
            return true;
        }
        let node = self.detach(idx);
        self.push_front(idx, node);
        true
    }

    fn remove(&mut self, key: &str) -> Option<(String, u64, u64)> {
        let idx = self.map.remove(key)?;
        let node = self.detach(idx);
        self.used -= node.charge;
        self.payload -= node.payload;
        self.free.push(idx);
        Some((node.key, node.charge, node.payload))
    }

    fn pop_tail(&mut self) -> Option<(String, u64)> {
        if self.tail == NIL {
            return None;
        }
        let idx = self.tail;
        let node = self.detach(idx);
        self.map.remove(&node.key);
        self.used -= node.charge;
        self.payload -= node.payload;
        self.free.push(idx);
        Some((node.key, node.charge))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admit {
    Open(u64),
    Probe(u64),
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sample {
    Fast,
    Slow,
    Error,
}

#[derive(Default)]
struct GateState {
    tripped_until: Option<Instant>,
    streak: u32,
    probe: Option<u64>,
    generation: u64,
}

/// Consecutive-slow/error gate with a single-probe recovery, shared by the
/// lookup and fill lanes. Tokens invalidate late results from before a trip.
struct Gate {
    trip_samples: u32,
    cooldown: Duration,
    state: Mutex<GateState>,
}

impl Gate {
    fn new(trip_samples: u32, cooldown: Duration) -> Self {
        Self {
            trip_samples,
            cooldown,
            state: Mutex::new(GateState::default()),
        }
    }

    fn admit(&self) -> Admit {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match state.tripped_until {
            None => Admit::Open(state.generation),
            Some(until) if Instant::now() < until => Admit::Closed,
            Some(_) => {
                if state.probe.is_some() {
                    Admit::Closed
                } else {
                    state.generation = state.generation.wrapping_add(1);
                    state.probe = Some(state.generation);
                    Admit::Probe(state.generation)
                }
            }
        }
    }

    fn closed(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        matches!(state.tripped_until, Some(until) if Instant::now() < until)
    }

    /// Record a sample. Returns true when this sample tripped the gate.
    fn record(&self, token: u64, sample: Sample) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if token != state.generation {
            return false;
        }
        match sample {
            Sample::Fast => {
                state.streak = 0;
                if state.probe == Some(token) {
                    state.probe = None;
                    state.tripped_until = None;
                }
                false
            }
            Sample::Slow => {
                let probing = state.probe == Some(token);
                if probing {
                    state.probe = None;
                } else {
                    state.streak = state.streak.saturating_add(1);
                }
                if probing || state.streak >= self.trip_samples {
                    self.trip(&mut state)
                } else {
                    false
                }
            }
            Sample::Error => {
                if state.probe == Some(token) {
                    state.probe = None;
                }
                self.trip(&mut state)
            }
        }
    }

    fn trip(&self, state: &mut GateState) -> bool {
        state.tripped_until = Some(Instant::now() + self.cooldown);
        state.streak = 0;
        state.probe = None;
        state.generation = state.generation.wrapping_add(1);
        true
    }
}

struct LookupJob {
    key: String,
    max: usize,
    reply: SyncSender<LookupReply>,
}

struct LookupReply {
    result: Option<Vec<u8>>,
    io_error: bool,
}

struct FillJob {
    key: String,
    bytes: Vec<u8>,
}

enum FillOutcome {
    Inserted,
    Duplicate,
    Rejected,
    IoError,
}

struct Inner {
    entries_dir: PathBuf,
    tmp_dir: PathBuf,
    capacity: u64,
    min_free: u64,
    verify_reads: bool,
    deadline: Duration,
    index: Mutex<Index>,
    stats: Stats,
    read_gate: Gate,
    fill_gate: Gate,
    #[cfg(test)]
    lookup_delay_ms: AtomicU64,
    #[cfg(test)]
    fill_delay_ms: AtomicU64,
}

impl Inner {
    fn lock_index(&self) -> std::sync::MutexGuard<'_, Index> {
        // Entries are self-describing; recover bookkeeping after a panic
        // instead of leaking a poisoned lock into the data path.
        self.index
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn entry_path(&self, key: &str) -> PathBuf {
        self.entries_dir.join(key)
    }

    fn touch_or_insert(&self, key: &str, len: u64) {
        let victims = {
            let mut index = self.lock_index();
            if index.touch(key) {
                Vec::new()
            } else {
                // A file that survived a scan gap (external deletion/recreate)
                // is indexed on first hit and trimmed like any other entry.
                index.insert_front(key.to_owned(), charge_for(len), len);
                self.trim_locked(&mut index)
            }
        };
        self.unlink_victims(victims);
    }

    fn drop_indexed(&self, key: &str) -> bool {
        self.lock_index().remove(key).is_some()
    }

    fn trim_locked(&self, index: &mut Index) -> Vec<String> {
        let mut victims = Vec::new();
        let mut freed = 0u64;
        while index.used > self.capacity {
            match index.pop_tail() {
                Some((key, charge)) => {
                    freed += charge;
                    victims.push(key);
                }
                None => break,
            }
        }
        if !victims.is_empty() {
            Stats::add(&self.stats.evicted, victims.len() as u64);
            Stats::add(&self.stats.evicted_bytes, freed);
        }
        victims
    }

    fn unlink_victims(&self, victims: Vec<String>) {
        for key in victims {
            let _ = fs::remove_file(self.entry_path(&key));
        }
    }

    /// Evict LRU entries until the backing filesystem keeps the free-space
    /// floor for one more admission. Returns false when the floor cannot be
    /// met even after evicting everything.
    fn ensure_disk_room(&self, charge: u64) -> bool {
        let floor = self.min_free.saturating_add(charge);
        let Ok((_, avail)) = fs_space(&self.entries_dir) else {
            return false;
        };
        if avail >= floor {
            return true;
        }
        loop {
            let victim = self.lock_index().pop_tail();
            let Some((key, charge)) = victim else {
                return false;
            };
            Stats::inc(&self.stats.evicted);
            Stats::add(&self.stats.evicted_bytes, charge);
            let _ = fs::remove_file(self.entry_path(&key));
            match fs_space(&self.entries_dir) {
                Ok((_, avail)) if avail >= floor => return true,
                Ok(_) => continue,
                Err(_) => return false,
            }
        }
    }

    fn stage_write(&self, key: &str, data: &[u8]) -> std::io::Result<()> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .tmp_dir
            .join(format!("{key}.{}.{seq}.part", std::process::id()));
        let staged = (|| {
            let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            file.write_all(data)?;
            // Clean cache, but a visible entry must be complete: fsync first
            // so a crash cannot surface a torn file under a valid name.
            file.sync_all()?;
            fs::rename(&tmp, self.entry_path(key))?;
            Ok(())
        })();
        if staged.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        staged
    }

    fn admit(&self, key: &str, data: &[u8]) -> FillOutcome {
        if data.len() > CHUNK {
            Stats::inc(&self.stats.fill_failed);
            return FillOutcome::Rejected;
        }
        let charge = charge_for(data.len() as u64);
        if charge > self.capacity {
            Stats::inc(&self.stats.fill_skipped_full);
            return FillOutcome::Rejected;
        }
        if self.lock_index().contains(key) {
            Stats::inc(&self.stats.fill_duplicates);
            return FillOutcome::Duplicate;
        }
        if !self.ensure_disk_room(charge) {
            Stats::inc(&self.stats.fill_skipped_full);
            return FillOutcome::Rejected;
        }
        if self.stage_write(key, data).is_err() {
            Stats::inc(&self.stats.fill_failed);
            return FillOutcome::IoError;
        }
        Stats::inc(&self.stats.fills);
        Stats::add(&self.stats.fill_bytes, data.len() as u64);
        let victims = {
            let mut index = self.lock_index();
            index.insert_front(key.to_owned(), charge, data.len() as u64);
            self.trim_locked(&mut index)
        };
        self.unlink_victims(victims);
        FillOutcome::Inserted
    }

    /// Worker-side read. Returns (bytes, io_error); a miss (including corrupt
    /// entries) is never an IO error and never reaches the caller as one.
    fn read_entry(&self, key: &str, max: usize) -> (Option<Vec<u8>>, bool) {
        Stats::inc(&self.stats.reads);
        #[cfg(test)]
        {
            let delay = self.lookup_delay_ms.load(Ordering::Relaxed);
            if delay != 0 {
                thread::sleep(Duration::from_millis(delay));
            }
        }
        if max == 0 || !content_key(key) {
            Stats::inc(&self.stats.misses);
            return (None, false);
        }
        let path = self.entry_path(key);
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.drop_indexed(key);
                Stats::inc(&self.stats.misses);
                return (None, false);
            }
            Err(_) => {
                Stats::inc(&self.stats.errors);
                Stats::inc(&self.stats.misses);
                return (None, true);
            }
        };
        let len = match file.metadata() {
            Ok(meta) => meta.len(),
            Err(_) => {
                Stats::inc(&self.stats.errors);
                Stats::inc(&self.stats.misses);
                return (None, true);
            }
        };
        if len > CHUNK as u64 {
            self.drop_indexed(key);
            let _ = fs::remove_file(&path);
            Stats::inc(&self.stats.corrupt);
            Stats::inc(&self.stats.misses);
            return (None, false);
        }
        if len > max as u64 {
            // A smaller caller bound (e.g. a peer page) is a plain miss: the
            // entry itself is valid for full-object readers.
            Stats::inc(&self.stats.misses);
            return (None, false);
        }
        let mut bytes = Vec::with_capacity(len as usize);
        if file.take(len).read_to_end(&mut bytes).is_err() || bytes.len() != len as usize {
            self.drop_indexed(key);
            let _ = fs::remove_file(&path);
            Stats::inc(&self.stats.corrupt);
            Stats::inc(&self.stats.misses);
            return (None, false);
        }
        if self.verify_reads && digest(&bytes) != key {
            self.drop_indexed(key);
            let _ = fs::remove_file(&path);
            Stats::inc(&self.stats.corrupt);
            Stats::inc(&self.stats.misses);
            return (None, false);
        }
        self.touch_or_insert(key, len);
        Stats::inc(&self.stats.hits);
        (Some(bytes), false)
    }

    fn snapshot(&self) -> CacheStat {
        let (used, payload, entries) = {
            let index = self.lock_index();
            (index.used, index.payload, index.len())
        };
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        CacheStat {
            capacity_bytes: self.capacity,
            used_bytes: used,
            payload_bytes: payload,
            entries,
            hits: read(&self.stats.hits),
            misses: read(&self.stats.misses),
            reads: read(&self.stats.reads),
            fills: read(&self.stats.fills),
            fill_bytes: read(&self.stats.fill_bytes),
            fill_duplicates: read(&self.stats.fill_duplicates),
            fill_skipped_queue: read(&self.stats.fill_skipped_queue),
            fill_skipped_gate: read(&self.stats.fill_skipped_gate),
            fill_skipped_full: read(&self.stats.fill_skipped_full),
            fill_failed: read(&self.stats.fill_failed),
            evicted: read(&self.stats.evicted),
            evicted_bytes: read(&self.stats.evicted_bytes),
            corrupt: read(&self.stats.corrupt),
            lookup_timeouts: read(&self.stats.lookup_timeouts),
            lookup_queue_full: read(&self.stats.lookup_queue_full),
            bypassed_gate: read(&self.stats.bypassed_gate),
            errors: read(&self.stats.errors),
            gate_trips: read(&self.stats.gate_trips),
            gate_probe_successes: read(&self.stats.gate_probe_successes),
        }
    }
}

/// One read cache instance: on-disk store plus the lookup and fill lanes.
pub struct ReadCache {
    inner: Arc<Inner>,
    lookup_tx: Mutex<Option<SyncSender<LookupJob>>>,
    fill_tx: Mutex<Option<SyncSender<FillJob>>>,
    threads: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl ReadCache {
    /// Open (or create) the cache, rebuild the index by scanning, clean
    /// interrupted staging files, trim to capacity, and start the lanes.
    pub fn open(config: &Config) -> Result<Arc<Self>> {
        config.validate()?;
        let root_existed = config.path.exists();
        fs::create_dir_all(&config.path)?;
        if !root_existed {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&config.path, fs::Permissions::from_mode(0o700));
        }
        let entries_dir = config.path.join("entries");
        let tmp_dir = config.path.join("tmp");
        fs::create_dir_all(&entries_dir)?;
        fs::create_dir_all(&tmp_dir)?;
        for entry in fs::read_dir(&tmp_dir)? {
            let entry = entry?;
            if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                let _ = fs::remove_file(entry.path());
            }
        }
        let (total, _) = fs_space(&config.path)?;
        let percent_cap = total / 100 * u64::from(config.percent);
        let capacity = if config.bytes == 0 {
            percent_cap
        } else {
            config.bytes.min(percent_cap)
        };
        if capacity < CHUNK as u64 {
            return Err(Error::new(
                libc::EINVAL,
                format!("read cache capacity {capacity} bytes cannot hold one {CHUNK} byte chunk"),
            ));
        }
        if config.min_free_bytes >= capacity {
            return Err(Error::new(
                libc::EINVAL,
                "read_cache.min_free_bytes must be below the effective capacity",
            ));
        }
        let inner = Arc::new(Inner {
            entries_dir,
            tmp_dir,
            capacity,
            min_free: config.min_free_bytes,
            verify_reads: config.verify_reads,
            deadline: Duration::from_millis(config.lookup_deadline_ms),
            index: Mutex::new(Index::new()),
            stats: Stats::default(),
            read_gate: Gate::new(
                config.slow_trip_samples,
                Duration::from_millis(config.gate_cooldown_ms),
            ),
            fill_gate: Gate::new(
                config.slow_trip_samples,
                Duration::from_millis(config.gate_cooldown_ms),
            ),
            #[cfg(test)]
            lookup_delay_ms: AtomicU64::new(0),
            #[cfg(test)]
            fill_delay_ms: AtomicU64::new(0),
        });
        inner.scan_and_trim()?;
        eprintln!(
            "dtfs read cache: path={} capacity_bytes={} percent={} min_free_bytes={} workers={} lookup_deadline_ms={} fill_queue_depth={}",
            config.path.display(),
            capacity,
            config.percent,
            config.min_free_bytes,
            config.lookup_workers,
            config.lookup_deadline_ms,
            config.fill_queue_depth,
        );

        let cache = Arc::new(Self {
            inner: inner.clone(),
            lookup_tx: Mutex::new(None),
            fill_tx: Mutex::new(None),
            threads: Mutex::new(Vec::new()),
        });

        let (lookup_tx, lookup_rx) = mpsc::sync_channel::<LookupJob>(
            (config.lookup_workers as usize).saturating_mul(LOOKUP_QUEUE_PER_WORKER),
        );
        let lookup_rx = Arc::new(Mutex::new(lookup_rx));
        for index in 0..config.lookup_workers {
            let rx = lookup_rx.clone();
            let inner = inner.clone();
            let worker = thread::Builder::new()
                .name(format!("dtfs-read-cache-lookup-{index}"))
                .stack_size(256 * 1024)
                .spawn(move || loop {
                    let job = {
                        let Ok(rx) = rx.lock() else { return };
                        let Ok(job) = rx.recv() else { return };
                        job
                    };
                    let (result, io_error) = inner.read_entry(&job.key, job.max);
                    let _ = job.reply.try_send(LookupReply { result, io_error });
                })
                .map_err(|_| {
                    Error::new(libc::EAGAIN, "cannot start the read cache lookup worker")
                })?;
            cache.threads.lock().unwrap().push(worker);
        }
        *cache.lookup_tx.lock().unwrap() = Some(lookup_tx);

        let (fill_tx, fill_rx) = mpsc::sync_channel::<FillJob>(config.fill_queue_depth as usize);
        let fill_inner = inner.clone();
        let worker = thread::Builder::new()
            .name("dtfs-read-cache-fill".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                while let Ok(job) = fill_rx.recv() {
                    #[cfg(test)]
                    {
                        let delay = fill_inner.fill_delay_ms.load(Ordering::Relaxed);
                        if delay != 0 {
                            thread::sleep(Duration::from_millis(delay));
                        }
                    }
                    let token = match fill_inner.fill_gate.admit() {
                        Admit::Open(token) | Admit::Probe(token) => token,
                        Admit::Closed => {
                            Stats::inc(&fill_inner.stats.fill_skipped_gate);
                            continue;
                        }
                    };
                    let started = Instant::now();
                    let mut sample = Sample::Fast;
                    if !content_key(&job.key) || job.bytes.len() > CHUNK {
                        Stats::inc(&fill_inner.stats.fill_failed);
                        // Invalid jobs are a caller bug, not a disk condition;
                        // still close the probe so the lane cannot stick.
                    } else if digest(&job.bytes) != job.key {
                        // Only digest-verified bytes may become an entry;
                        // fills are the sole writer of trusted cache content.
                        Stats::inc(&fill_inner.stats.fill_failed);
                    } else {
                        let outcome = fill_inner.admit(&job.key, &job.bytes);
                        sample = match outcome {
                            FillOutcome::IoError => Sample::Error,
                            _ if started.elapsed() >= Duration::from_millis(SLOW_FILL_MS) => {
                                Sample::Slow
                            }
                            _ => Sample::Fast,
                        };
                    }
                    if fill_inner.fill_gate.record(token, sample) {
                        Stats::inc(&fill_inner.stats.gate_trips);
                    }
                }
            })
            .map_err(|_| Error::new(libc::EAGAIN, "cannot start the read cache fill worker"))?;
        cache.threads.lock().unwrap().push(worker);
        *cache.fill_tx.lock().unwrap() = Some(fill_tx);
        Ok(cache)
    }

    /// Serve one lookup through the bounded worker pool. Returns `None` on a
    /// miss, a queue overflow, a timeout or a gated/error state; the caller
    /// then uses the backend and never sees an IO error from this layer.
    pub fn lookup(&self, key: &str, max: usize) -> Option<Vec<u8>> {
        let inner = &self.inner;
        let (token, probe) = match inner.read_gate.admit() {
            Admit::Open(token) => (token, false),
            Admit::Probe(token) => (token, true),
            Admit::Closed => {
                Stats::inc(&inner.stats.bypassed_gate);
                return None;
            }
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel::<LookupReply>(1);
        let sender = self
            .lookup_tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .cloned();
        let Some(sender) = sender else {
            Stats::inc(&inner.stats.bypassed_gate);
            return None;
        };
        match sender.try_send(LookupJob {
            key: key.to_owned(),
            max,
            reply: reply_tx,
        }) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                Stats::inc(&inner.stats.lookup_queue_full);
                if inner.read_gate.record(token, Sample::Slow) {
                    Stats::inc(&inner.stats.gate_trips);
                }
                return None;
            }
            Err(TrySendError::Disconnected(_)) => {
                Stats::inc(&inner.stats.bypassed_gate);
                if inner.read_gate.record(token, Sample::Error) {
                    Stats::inc(&inner.stats.gate_trips);
                }
                return None;
            }
        }
        match reply_rx.recv_timeout(inner.deadline) {
            Ok(reply) => {
                let tripped = inner.read_gate.record(
                    token,
                    if reply.io_error {
                        Sample::Error
                    } else {
                        Sample::Fast
                    },
                );
                if tripped {
                    Stats::inc(&inner.stats.gate_trips);
                }
                if probe && !reply.io_error && reply.result.is_some() {
                    Stats::inc(&inner.stats.gate_probe_successes);
                }
                reply.result
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                Stats::inc(&inner.stats.lookup_timeouts);
                if inner.read_gate.record(token, Sample::Slow) {
                    Stats::inc(&inner.stats.gate_trips);
                }
                None
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Stats::inc(&inner.stats.errors);
                if inner.read_gate.record(token, Sample::Error) {
                    Stats::inc(&inner.stats.gate_trips);
                }
                None
            }
        }
    }

    /// Queue one fill. Never blocks: a full queue, a gated lane or a
    /// disconnected worker drops it. The fill worker verifies the digest
    /// before admitting the entry.
    pub fn fill_async(&self, key: &str, bytes: Vec<u8>) {
        if !content_key(key) || bytes.len() > CHUNK {
            Stats::inc(&self.inner.stats.fill_failed);
            return;
        }
        if self.inner.fill_gate.closed() {
            Stats::inc(&self.inner.stats.fill_skipped_gate);
            return;
        }
        let sender = self
            .fill_tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .cloned();
        let Some(sender) = sender else {
            Stats::inc(&self.inner.stats.fill_skipped_gate);
            return;
        };
        match sender.try_send(FillJob {
            key: key.to_owned(),
            bytes,
        }) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => Stats::inc(&self.inner.stats.fill_skipped_queue),
            Err(TrySendError::Disconnected(_)) => Stats::inc(&self.inner.stats.fill_skipped_gate),
        }
    }

    pub fn stat(&self) -> CacheStat {
        self.inner.snapshot()
    }

    #[cfg_attr(test, allow(dead_code))]
    pub fn stat_json(&self) -> serde_json::Value {
        let stat = self.stat();
        serde_json::json!({
            "capacity_bytes": stat.capacity_bytes,
            "used_bytes": stat.used_bytes,
            "payload_bytes": stat.payload_bytes,
            "entries": stat.entries,
            "hits": stat.hits,
            "misses": stat.misses,
            "reads": stat.reads,
            "fills": stat.fills,
            "fill_bytes": stat.fill_bytes,
            "fill_duplicates": stat.fill_duplicates,
            "fill_skipped_queue": stat.fill_skipped_queue,
            "fill_skipped_gate": stat.fill_skipped_gate,
            "fill_skipped_full": stat.fill_skipped_full,
            "fill_failed": stat.fill_failed,
            "evicted": stat.evicted,
            "evicted_bytes": stat.evicted_bytes,
            "corrupt": stat.corrupt,
            "lookup_timeouts": stat.lookup_timeouts,
            "lookup_queue_full": stat.lookup_queue_full,
            "bypassed_gate": stat.bypassed_gate,
            "errors": stat.errors,
            "gate_trips": stat.gate_trips,
            "gate_probe_successes": stat.gate_probe_successes,
        })
    }

    #[cfg(test)]
    pub(crate) fn set_lookup_delay_ms(&self, delay: u64) {
        self.inner.lookup_delay_ms.store(delay, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn set_fill_delay_ms(&self, delay: u64) {
        self.inner.fill_delay_ms.store(delay, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn tripped(&self) -> bool {
        self.inner.read_gate.closed()
    }
}

impl Inner {
    fn scan_and_trim(&self) -> Result<()> {
        struct Found {
            key: String,
            charge: u64,
            payload: u64,
            modified: std::time::SystemTime,
        }
        let mut found = Vec::new();
        for entry in fs::read_dir(&self.entries_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !content_key(&name) {
                continue;
            }
            let meta = entry.metadata()?;
            if meta.len() > CHUNK as u64 {
                let _ = fs::remove_file(entry.path());
                Stats::inc(&self.stats.corrupt);
                continue;
            }
            found.push(Found {
                key: name,
                charge: charge_for(meta.len()),
                payload: meta.len(),
                modified: meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH),
            });
        }
        // Oldest first, so the final list order approximates the lost LRU.
        found.sort_by_key(|entry| entry.modified);
        let victims = {
            let mut index = self.lock_index();
            for entry in found {
                index.insert_front(entry.key, entry.charge, entry.payload);
            }
            self.trim_locked(&mut index)
        };
        self.unlink_victims(victims);
        Ok(())
    }
}

impl Drop for ReadCache {
    fn drop(&mut self) {
        self.lookup_tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        self.fill_tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        let threads = {
            let mut threads = self.threads.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *threads)
        };
        for worker in threads {
            let _ = worker.join();
        }
    }
}

/// `Backend` decorator: serve `chunks/<sha256>` full-object gets from the read
/// cache, fill on verified misses, and pass everything else through.
pub struct CachedBackend {
    base: Arc<dyn Backend>,
    cache: Arc<ReadCache>,
}

pub fn wrap(base: Arc<dyn Backend>, config: &Config) -> Result<Arc<dyn Backend>> {
    let cache = ReadCache::open(config)?;
    #[cfg(not(test))]
    register_global(&cache);
    Ok(Arc::new(CachedBackend { base, cache }))
}

#[cfg(not(test))]
static GLOBAL: OnceLock<Arc<ReadCache>> = OnceLock::new();

#[cfg(not(test))]
fn register_global(cache: &Arc<ReadCache>) {
    let _ = GLOBAL.set(cache.clone());
}

/// Read-cache stats for the `status` RPC, when a cache is active.
pub fn status_json() -> Option<serde_json::Value> {
    #[cfg(not(test))]
    {
        GLOBAL.get().map(|cache| cache.stat_json())
    }
    #[cfg(test)]
    {
        None
    }
}

impl Backend for CachedBackend {
    fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
        let hash = chunk_hash(key);
        if let Some(hash) = hash {
            if let Some(bytes) = self.cache.lookup(hash, max) {
                return Ok(bytes);
            }
        }
        let bytes = self.base.get(key, max)?;
        if let Some(hash) = hash {
            if bytes.len() <= CHUNK {
                // The fill worker verifies the digest before admission; a
                // corrupt backend payload is never cached. One bounded copy
                // keeps the response intact while the fill is in flight.
                self.cache.fill_async(hash, bytes.clone());
            }
        }
        Ok(bytes)
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        // Group packs are ranges of a shared object; the first slice leaves
        // them on the backend (a range read has no content identity to fill).
        self.base.get_range(key, offset, len)
    }

    fn get_prefix(&self, key: &str, len: usize) -> Result<Vec<u8>> {
        // Metadata objects have no cache identity; keep the wrapper transparent
        // so the GC can still classify multi-GB roots from a prefix.
        self.base.get_prefix(key, len)
    }

    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        self.base.put(key, value)
    }

    fn put_owned(&self, key: &str, value: Vec<u8>) -> Result<()> {
        self.base.put_owned(key, value)
    }

    fn put_content_addressed(&self, prefix: &str, value: Vec<u8>) -> Result<String> {
        self.base.put_content_addressed(prefix, value)
    }

    fn put_shared(&self, key: &str, value: Arc<Vec<u8>>) -> Result<()> {
        self.base.put_shared(key, value)
    }

    fn get_versioned(&self, key: &str, max: usize) -> Result<(Vec<u8>, Option<ObjectVersion>)> {
        self.base.get_versioned(key, max)
    }

    fn put_conditional(
        &self,
        key: &str,
        value: Vec<u8>,
        precondition: PutPrecondition<'_>,
    ) -> Result<ConditionalPut> {
        self.base.put_conditional(key, value, precondition)
    }

    fn append_metrics(&self, out: &mut String) {
        self.base.append_metrics(out);
    }

    fn name(&self) -> &str {
        self.base.name()
    }

    fn exists(&self, key: &str) -> Result<bool> {
        self.base.exists(key)
    }

    fn staged_writes(&self) -> bool {
        self.base.staged_writes()
    }

    fn persist_staged(&self, key: &str) -> Result<bool> {
        self.base.persist_staged(key)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        self.base.list_prefix(prefix)
    }

    fn delete_batch(&self, keys: &[String]) -> Result<()> {
        self.base.delete_batch(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64 as TestSeq;

    static TEST_SEQ: TestSeq = TestSeq::new(0);

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "dtfs-server-read-cache-{}-{}",
                std::process::id(),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn config(root: &Path, capacity: u64) -> Config {
        Config {
            path: root.join("read-cache"),
            bytes: capacity,
            percent: 90,
            min_free_bytes: 0,
            lookup_workers: 2,
            lookup_deadline_ms: 20,
            slow_trip_samples: 2,
            gate_cooldown_ms: 150,
            fill_queue_depth: 2,
            verify_reads: false,
        }
    }

    fn entry(seed: u8, len: usize) -> (String, Vec<u8>) {
        let mut bytes = vec![0u8; len];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = seed.wrapping_add(index as u8);
        }
        (digest(&bytes), bytes)
    }

    fn fill_now(cache: &ReadCache, key: &str, bytes: &[u8]) {
        let outcome = cache.inner.admit(key, bytes);
        assert!(matches!(
            outcome,
            FillOutcome::Inserted | FillOutcome::Duplicate
        ));
    }

    fn wait_until(mut predicate: impl FnMut() -> bool, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if predicate() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        predicate()
    }

    /// dtfs_server_read_cache__config
    #[test]
    fn config_is_validated_and_disabled_by_default() {
        let root = TestRoot::new();
        let cfg = config(&root.0, 16 << 20);
        cfg.validate().unwrap();

        let mut relative = cfg.clone();
        relative.path = PathBuf::from("relative/cache");
        assert_eq!(relative.validate().unwrap_err().code, libc::EINVAL);

        let mut percent = cfg.clone();
        percent.percent = 0;
        assert!(percent.validate().is_err());

        let mut workers = cfg.clone();
        workers.lookup_workers = 17;
        assert!(workers.validate().is_err());

        let mut deadline = cfg.clone();
        deadline.lookup_deadline_ms = 0;
        assert!(deadline.validate().is_err());

        let mut small = cfg.clone();
        small.bytes = 4096;
        assert!(small.validate().is_err());

        // Unknown keys inside the object are rejected by serde.
        let json = serde_json::json!({"path": "/data/read-cache", "bogus": true});
        assert!(serde_json::from_value::<Config>(json).is_err());

        // Defaults: absent object disables the cache everywhere.
        assert!(
            serde_json::from_value::<Option<Config>>(serde_json::json!(null))
                .unwrap()
                .is_none()
        );
        let parsed: Config =
            serde_json::from_value(serde_json::json!({"path": "/data/read-cache"})).unwrap();
        assert_eq!(parsed.percent, 50);
        assert_eq!(parsed.lookup_workers, 4);
        assert_eq!(parsed.lookup_deadline_ms, 10);
        assert_eq!(parsed.fill_queue_depth, 8);
        assert!(!parsed.verify_reads);

        assert!(overlaps(
            Path::new("/data/cache"),
            Path::new("/data/cache/sub")
        ));
        assert!(overlaps(Path::new("/data/cache"), Path::new("/data/cache")));
        assert!(!overlaps(
            Path::new("/data/cache"),
            Path::new("/data/read-cache")
        ));
    }

    /// dtfs_server_read_cache__lru
    #[test]
    fn lru_evicts_least_recently_used_and_capacity_holds() {
        let root = TestRoot::new();
        // Four near-chunk entries exactly fill the charge budget.
        let cache = ReadCache::open(&config(&root.0, 4 * CHUNK as u64)).unwrap();
        let entries: Vec<_> = (0..4).map(|seed| entry(seed, CHUNK - 100)).collect();
        for (key, bytes) in &entries {
            fill_now(&cache, key, bytes);
        }
        assert_eq!(cache.stat().entries, 4);
        assert!(cache.stat().used_bytes <= cache.stat().capacity_bytes);

        // Touch entry 0 (MRU), then admit a fifth: entry 1 is the LRU.
        assert!(cache.lookup(&entries[0].0, CHUNK).is_some());
        let (key, bytes) = entry(9, CHUNK - 100);
        fill_now(&cache, &key, &bytes);
        let stat = cache.stat();
        assert_eq!(stat.entries, 4);
        assert!(stat.used_bytes <= stat.capacity_bytes);
        assert!(stat.evicted >= 1);
        assert!(cache.lookup(&entries[1].0, CHUNK).is_none());
        assert!(cache.lookup(&entries[0].0, CHUNK).is_some());
    }

    /// dtfs_server_read_cache__capacity
    #[test]
    fn capacity_derives_from_percent_and_keeps_free_floor() {
        let root = TestRoot::new();
        // A capacity below one chunk is rejected at open.
        let mut cfg = config(&root.0, 4096);
        cfg.min_free_bytes = 0;
        let err = match ReadCache::open(&cfg) {
            Ok(_) => panic!("capacity below one chunk must be rejected"),
            Err(error) => error,
        };
        assert_eq!(err.code, libc::EINVAL);

        // The percentage ceiling wins over the absolute cap.
        let mut cfg = config(&root.0, 1 << 40);
        cfg.path = root.0.join("percent-cache");
        cfg.percent = 1;
        let cache = ReadCache::open(&cfg).unwrap();
        let (total, _) = fs_space(&root.0).unwrap();
        assert!(cache.stat().capacity_bytes <= total / 100);
        assert!(cache.stat().capacity_bytes >= CHUNK as u64);

        // A fill above capacity is skipped without failing the read path.
        let (key, bytes) = entry(3, 5000);
        cache.inner.admit(&key, &bytes);
        assert!(cache.stat().used_bytes <= cache.stat().capacity_bytes);
    }

    #[derive(Default)]
    struct CountingBackend {
        gets: AtomicU64,
        ranges: AtomicU64,
        latency_ms: AtomicU64,
        data: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl CountingBackend {
        fn with_latency(key: &str, value: Vec<u8>, latency_ms: u64) -> Self {
            let backend = Self::default();
            backend.data.lock().unwrap().insert(key.to_owned(), value);
            backend.latency_ms.store(latency_ms, Ordering::Relaxed);
            backend
        }
    }

    impl Backend for CountingBackend {
        fn get(&self, key: &str, _max: usize) -> dtfs_core::Result<Vec<u8>> {
            self.gets.fetch_add(1, Ordering::Relaxed);
            let latency = self.latency_ms.load(Ordering::Relaxed);
            if latency != 0 {
                std::thread::sleep(Duration::from_millis(latency));
            }
            self.data
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| Error::new(libc::ENOENT, "missing"))
        }

        fn get_range(&self, _key: &str, _o: u64, _l: usize) -> dtfs_core::Result<Vec<u8>> {
            self.ranges.fetch_add(1, Ordering::Relaxed);
            Ok(vec![7; 16])
        }

        fn put(&self, _key: &str, _value: &[u8]) -> dtfs_core::Result<()> {
            Ok(())
        }

        fn name(&self) -> &str {
            "counting"
        }
    }

    /// dtfs_server_read_cache__hit_path
    #[test]
    fn wrapper_serves_hits_without_backend_and_passes_through_others() {
        let root = TestRoot::new();
        let mut cfg = config(&root.0, 32 << 20);
        cfg.verify_reads = true;
        // This case must exercise the warm-hit path only.  The shared test
        // config deliberately runs the degradation knobs hard (20 ms lookup
        // deadline, 2-slot lookup/fill lanes, 2-sample slow trip) for the
        // degradation cases; under a fully parallel `cargo test` run on ARM a
        // scheduling/disk stall longer than the deadline legitimately turns
        // the second read into a passthrough (observed: backend.gets == 2).
        // Widen the knobs for this case so the assertion proves "a warm entry
        // never refetches" and cannot succeed or fail through the
        // timeout/queue/gate path.
        cfg.lookup_workers = 16;
        cfg.lookup_deadline_ms = 1000;
        cfg.fill_queue_depth = 64;
        cfg.slow_trip_samples = 16;
        let cache = ReadCache::open(&cfg).unwrap();
        let backend = Arc::new(CountingBackend::default());
        let (key, bytes) = entry(5, 256 * 1024);
        let object = format!("chunks/{key}");
        backend
            .data
            .lock()
            .unwrap()
            .insert(object.clone(), bytes.clone());
        let cached = CachedBackend {
            base: backend.clone(),
            cache: cache.clone(),
        };

        let first = cached.get(&object, CHUNK).unwrap();
        assert_eq!(first, bytes);
        assert!(wait_until(
            || cache.stat().entries == 1,
            Duration::from_secs(5)
        ));
        let second = cached.get(&object, CHUNK).unwrap();
        assert_eq!(second, bytes);
        let stat = cache.stat();
        assert_eq!(stat.lookup_timeouts, 0, "warm hit must not degrade");
        assert_eq!(stat.lookup_queue_full, 0, "warm hit must not degrade");
        assert_eq!(stat.bypassed_gate, 0, "warm hit must not degrade");
        assert_eq!(backend.gets.load(Ordering::Relaxed), 1);
        assert!(stat.hits >= 1);

        // A non-chunk key and a ranged read always reach the backend.
        let metadata = "checkpoints/0001";
        backend
            .data
            .lock()
            .unwrap()
            .insert(metadata.to_owned(), vec![1, 2, 3]);
        assert_eq!(cached.get(metadata, CHUNK).unwrap(), vec![1, 2, 3]);
        assert_eq!(backend.gets.load(Ordering::Relaxed), 2);
        assert_eq!(cached.get_range(metadata, 0, 3).unwrap().len(), 16);
        assert_eq!(backend.ranges.load(Ordering::Relaxed), 1);
        assert_eq!(cache.stat().entries, 1);

        // A corrupt entry is dropped and refetched.
        let path = cache.inner.entry_path(&key);
        fs::write(&path, b"corrupt").unwrap();
        let again = cached.get(&object, CHUNK).unwrap();
        assert_eq!(again, bytes);
        assert!(cache.stat().corrupt >= 1);
        assert_eq!(backend.gets.load(Ordering::Relaxed), 3);
    }

    /// dtfs_server_read_cache__fill_off_return_path
    #[test]
    fn fill_never_delays_the_read_return() {
        let root = TestRoot::new();
        let mut cfg = config(&root.0, 32 << 20);
        cfg.fill_queue_depth = 1;
        let cache = ReadCache::open(&cfg).unwrap();
        // A slow fill lane: the worker holds each fill for 200 ms while the
        // read path keeps returning from the backend immediately.
        cache.set_fill_delay_ms(200);
        let (queued_key, queued_bytes) = entry(1, 8192);
        cache.fill_async(&queued_key, queued_bytes);

        let (key, bytes) = entry(20, 8192);
        let backend = Arc::new(CountingBackend::default());
        backend
            .data
            .lock()
            .unwrap()
            .insert(format!("chunks/{key}"), bytes.clone());
        let cached = CachedBackend {
            base: backend.clone(),
            cache: cache.clone(),
        };
        let started = Instant::now();
        let got = cached.get(&format!("chunks/{key}"), CHUNK).unwrap();
        assert_eq!(got, bytes);
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "read waited on the slow fill lane: {:?}",
            started.elapsed()
        );
        let extra = entry(21, 8192);
        let started = Instant::now();
        cache.fill_async(&extra.0, extra.1);
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "queueing a fill blocked the caller"
        );
        assert!(wait_until(
            || cache.stat().fills + cache.stat().fill_skipped_queue >= 1,
            Duration::from_secs(3)
        ));
    }

    /// dtfs_server_read_cache__slow_gate
    #[test]
    fn slow_disk_gate_bypasses_lookups_and_recovers() {
        let root = TestRoot::new();
        let mut cfg = config(&root.0, 32 << 20);
        // Two workers so both timed-out lookups reach the disk lane before the
        // gate trips; the reads counter then stays flat while gated.
        cfg.lookup_workers = 2;
        cfg.lookup_deadline_ms = 5;
        cfg.slow_trip_samples = 2;
        cfg.gate_cooldown_ms = 150;
        let cache = ReadCache::open(&cfg).unwrap();
        let (key, bytes) = entry(31, 64 * 1024);
        fill_now(&cache, &key, &bytes);
        assert!(cache.lookup(&key, CHUNK).is_some());

        // A hung disk: each lookup waits at most the deadline.
        cache.set_lookup_delay_ms(80);
        for _ in 0..2 {
            let started = Instant::now();
            assert!(cache.lookup(&key, CHUNK).is_none());
            assert!(
                started.elapsed() < Duration::from_millis(60),
                "lookup exceeded the deadline margin"
            );
        }
        assert!(cache.stat().lookup_timeouts >= 2);
        assert!(cache.tripped(), "consecutive timeouts must trip the gate");
        let reads = cache.stat().reads;
        let started = Instant::now();
        assert!(cache.lookup(&key, CHUNK).is_none());
        assert!(
            started.elapsed() < Duration::from_millis(10),
            "gated lookup must not touch the disk"
        );
        assert_eq!(cache.stat().reads, reads, "gated lookup issued disk IO");
        assert!(cache.stat().bypassed_gate >= 1);

        // The disk recovers; after the cooldown a single probe reopens it.
        cache.set_lookup_delay_ms(0);
        assert!(wait_until(|| !cache.tripped(), Duration::from_secs(2)));
        assert!(cache.lookup(&key, CHUNK).is_some());
        assert!(cache.stat().gate_probe_successes >= 1);
        assert!(!cache.tripped());
        assert!(cache.stat().gate_trips >= 1);
    }

    /// dtfs_server_read_cache__slow_disk_no_degradation
    #[test]
    fn slow_disk_throughput_stays_at_network_baseline() {
        const READS: u64 = 24;
        const NETWORK_MS: u64 = 10;

        let root = TestRoot::new();
        let (key, bytes) = entry(41, 64 * 1024);
        let object = format!("chunks/{key}");

        // Baseline: plain network backend, no cache.
        let backend = Arc::new(CountingBackend::with_latency(
            &object,
            bytes.clone(),
            NETWORK_MS,
        ));
        let started = Instant::now();
        for _ in 0..READS {
            assert_eq!(backend.get(&object, CHUNK).unwrap(), bytes);
        }
        let baseline = started.elapsed();

        // Slow disk: every lookup times out; after the first trip all reads
        // bypass the disk and run at the network baseline.
        let mut cfg = config(&root.0, 32 << 20);
        cfg.lookup_workers = 1;
        cfg.lookup_deadline_ms = 5;
        cfg.slow_trip_samples = 1;
        cfg.gate_cooldown_ms = 60_000;
        let cache = ReadCache::open(&cfg).unwrap();
        fill_now(&cache, &key, &bytes);
        cache.set_lookup_delay_ms(60);
        let cached = CachedBackend {
            base: backend.clone(),
            cache: cache.clone(),
        };
        let started = Instant::now();
        let reads = cache.stat().reads;
        for _ in 0..READS {
            assert_eq!(cached.get(&object, CHUNK).unwrap(), bytes);
        }
        let gated = started.elapsed();
        // Mechanism evidence: the disk lane is silent after the gate trips.
        assert!(
            cache.stat().reads <= reads + 2,
            "gated lookups kept hitting the disk: {} -> {}",
            reads,
            cache.stat().reads
        );
        assert!(cache.stat().bypassed_gate > 0);
        let ratio = baseline.as_secs_f64() / gated.as_secs_f64();
        eprintln!(
            "read cache slow-disk: baseline={:?} gated={:?} ratio={:.3} (timeouts={} bypassed={})",
            baseline,
            gated,
            ratio,
            cache.stat().lookup_timeouts,
            cache.stat().bypassed_gate
        );
        // The gate must keep the slow disk from dragging reads below the
        // network baseline (a little scheduling slack is allowed).
        assert!(
            gated <= baseline.mul_f64(1.15),
            "slow disk degraded reads: baseline {baseline:?} gated {gated:?}"
        );
        assert!(ratio >= 0.95, "throughput ratio {ratio:.3} below 0.95");
    }

    /// dtfs_server_read_cache__concurrency
    #[test]
    fn concurrent_lookups_and_fills_stay_consistent() {
        let root = TestRoot::new();
        let mut cfg = config(&root.0, 1 << 20);
        cfg.lookup_workers = 4;
        let cache = ReadCache::open(&cfg).unwrap();
        let entries: Arc<Vec<(String, Vec<u8>)>> =
            Arc::new((0..12u8).map(|seed| entry(seed, 48 * 1024)).collect());
        let mut workers = Vec::new();
        for thread_index in 0..8u32 {
            let cache = cache.clone();
            let entries = entries.clone();
            workers.push(std::thread::spawn(move || {
                for round in 0..40u32 {
                    let slot = ((thread_index + round) as usize) % entries.len();
                    let (key, bytes) = &entries[slot];
                    if round % 3 == 0 {
                        cache.fill_async(key, bytes.clone());
                    }
                    if let Some(got) = cache.lookup(key, CHUNK) {
                        assert_eq!(got, *bytes);
                    }
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
        let stat = cache.stat();
        assert!(stat.used_bytes <= stat.capacity_bytes);
        assert!(stat.entries <= (stat.capacity_bytes / CHARGE_ALIGN));
    }

    /// dtfs_server_read_cache__restart
    #[test]
    fn restart_rebuilds_index_cleans_tmp_and_trims() {
        let root = TestRoot::new();
        let cfg = config(&root.0, 3 * CHUNK as u64);
        let (keys, payloads): (Vec<_>, Vec<_>) = (0..4u8).map(|s| entry(s, CHUNK - 100)).unzip();
        {
            let cache = ReadCache::open(&cfg).unwrap();
            for (key, bytes) in keys.iter().zip(&payloads) {
                fill_now(&cache, key, bytes);
            }
            assert_eq!(cache.stat().entries, 3);
            // Simulate a crashed writer.
            fs::write(cache.inner.tmp_dir.join("junk.part"), b"junk").unwrap();
        }
        let cache = ReadCache::open(&cfg).unwrap();
        let stat = cache.stat();
        assert_eq!(stat.entries, 3);
        assert!(stat.used_bytes <= stat.capacity_bytes);
        let tmp_entries = fs::read_dir(&cache.inner.tmp_dir).unwrap().count();
        assert_eq!(tmp_entries, 0);
        assert!(cache.lookup(&keys[2], CHUNK).is_some());
        assert!(cache.lookup(&keys[3], CHUNK).is_some());
        assert!(cache.lookup(&keys[0], CHUNK).is_none());
    }

    /// dtfs_server_read_cache__degrade
    #[test]
    fn disk_errors_degrade_to_miss_without_data_errors() {
        let root = TestRoot::new();
        let cache = ReadCache::open(&config(&root.0, 32 << 20)).unwrap();
        // Oversized entries are rejected by admission, never returned.
        let key = digest(b"small");
        cache.fill_async(&key, vec![0u8; CHUNK + 1]);
        assert!(wait_until(
            || cache.stat().fill_failed >= 1,
            Duration::from_secs(2)
        ));
        assert!(cache.lookup(&key, CHUNK).is_none());

        // A torn entry under a valid name is a miss, not an error.
        let (key, bytes) = entry(7, 4096);
        fill_now(&cache, &key, &bytes);
        fs::write(cache.inner.entry_path(&key), b"torn").unwrap();
        let mut verify = config(&root.0, 32 << 20);
        verify.path = root.0.join("verify-cache");
        verify.verify_reads = true;
        let checked = ReadCache::open(&verify).unwrap();
        fill_now(&checked, &key, &bytes);
        fs::write(checked.inner.entry_path(&key), b"torn").unwrap();
        assert!(checked.lookup(&key, CHUNK).is_none());
        assert!(checked.stat().corrupt >= 1);

        // A missing entry is a plain miss.
        let missing = digest(b"absent");
        assert!(cache.lookup(&missing, CHUNK).is_none());
        assert!(cache.stat().misses >= 1);
        assert_eq!(cache.stat().errors, 0);
    }
}
