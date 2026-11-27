//! Focused scaling harness for single-directory metadata operations at the
//! server layer.
//!
//! The B14 gate window measured one flat 1,000,000-entry directory: create
//! decelerated as the directory grew (600k->700k 42 s, 700k->800k 359 s,
//! 800k->900k 722 s, 900k->1M 1080 s) and the unlink pass ran 95+ minutes.
//! This harness reproduces the cost shape in-process at the exact layer the
//! server uses — `Fs` under its single write lock, the production checkpoint
//! loop running beside it, and the FUSE `List` pagination handler — so a fix
//! is proven to flatten the per-100k wall time before a node window.
//!
//! Run:
//!   cargo test -p dtfs-server --bins -- --ignored --nocapture meta_scale
//!
//! Environment (all optional):
//!   META_BENCH_N          comma list of directory sizes (default 25000,50000,100000)
//!   META_BENCH_CKPT       "0", "1" or "both" (default both)
//!   META_BENCH_OPS        comma list of create,lookup,readdir,unlink (default all)
//!   META_BENCH_INTERVAL_MS checkpoint interval emulating the server (default 1000)
//!   META_BENCH_CHUNK      progress chunk for the per-chunk table (default 10000)

use crate::meta_cache::{Config as MetaCacheConfig, MetaCache};
use dtfs_core::{
    fs::Fs,
    model::{Identity, Kind, Limits, Stat},
    storage::{Backend, Chunks, FileBackend},
};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

fn env_list(name: &str, default: &str) -> Vec<String> {
    std::env::var(name)
        .unwrap_or_else(|_| default.to_owned())
        .split(',')
        .map(|part| part.trim().to_owned())
        .filter(|part| !part.is_empty())
        .collect()
}

/// Production-shaped limits: the gate server ran the performance profile with
/// the inode/listing caps raised for the million-entry legs.
fn bench_limits() -> Limits {
    Limits {
        memory_bytes: 1 << 30,
        hot_bytes: 256 << 20,
        inflight_bytes: 256 << 20,
        metadata_bytes: 256 << 20,
        logical_bytes: 1 << 40,
        max_inodes: 8_000_000,
        max_handles: 262_144,
        list_entries: 4_000_000,
        packed_overwrites: true,
        grouped_overwrites: true,
        page_overwrites: true,
        checkpoint_group_packs: true,
        checkpoint_compression: true,
        checkpoint_page_deltas: true,
        volatile_packed_writes: true,
        volatile_raw_extents: true,
        verify_reads: false,
        zombie_grace_ms: 0,
        ..Limits::default()
    }
}

#[derive(Default, Clone, Copy)]
struct CheckpointStats {
    runs: u64,
    capture_ns: u128,
    persist_ns: u128,
}

struct Rig {
    dir: PathBuf,
    fs: Arc<Mutex<Fs>>,
    halt: Arc<AtomicBool>,
    checkpoint: Option<std::thread::JoinHandle<()>>,
    stats: Arc<Mutex<CheckpointStats>>,
}

fn lock(fs: &Arc<Mutex<Fs>>) -> MutexGuard<'_, Fs> {
    fs.lock().unwrap_or_else(|poison| poison.into_inner())
}

impl Rig {
    /// `checkpoint_interval` emulates the server's dedicated checkpoint
    /// thread (`flush_state`): capture under the fs write lock, persist with
    /// the lock released, finish under the lock. `None` disables it.
    fn new(tag: &str, checkpoint_interval: Option<Duration>) -> Self {
        static RUN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "dtfs-meta-bench-{}-{}-{}",
            std::process::id(),
            RUN.fetch_add(1, Ordering::Relaxed),
            tag
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let limits = bench_limits();
        let backend: Arc<dyn Backend> = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new_with_physical_limit(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
                limits.disk_physical_bytes,
            )
            .unwrap(),
        );
        let fs = Arc::new(Mutex::new(Fs::new(chunks, limits).unwrap()));
        {
            let mut guard = lock(&fs);
            guard
                .create("/bench", Kind::Dir, 0o755, &Identity::root(), None)
                .unwrap();
        }
        let halt = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(Mutex::new(CheckpointStats::default()));
        let checkpoint = checkpoint_interval.map(|interval| {
            let fs = fs.clone();
            let halt = halt.clone();
            let stats = stats.clone();
            std::thread::Builder::new()
                .name("bench-checkpoint".into())
                .spawn(move || {
                    let mut next = Instant::now() + interval;
                    loop {
                        let now = Instant::now();
                        if next > now {
                            std::thread::sleep(next - now);
                        }
                        if halt.load(Ordering::Acquire) {
                            return;
                        }
                        let capture_started = Instant::now();
                        let prepared = { lock(&fs).prepare_checkpoint().ok().flatten() };
                        let capture_ns = capture_started.elapsed().as_nanos();
                        let Some(mut prepared) = prepared else {
                            next = Instant::now() + interval;
                            continue;
                        };
                        let generation = prepared.generation();
                        let persist_started = Instant::now();
                        let success = prepared.persist().is_ok();
                        let persist_ns = persist_started.elapsed().as_nanos();
                        lock(&fs).finish_checkpoint(generation, success);
                        {
                            let mut stats = stats.lock().unwrap();
                            stats.runs += 1;
                            stats.capture_ns += capture_ns;
                            stats.persist_ns += persist_ns;
                        }
                        next = Instant::now() + interval;
                    }
                })
                .unwrap()
        });
        Self {
            dir,
            fs,
            halt,
            checkpoint,
            stats,
        }
    }

    fn create_open(&self, path: &str) -> dtfs_core::Result<u64> {
        let root = Identity::root();
        let mut fs = lock(&self.fs);
        let (ino, fh) = fs.create_stage(path, &root)?;
        let stat = fs.publish_stage(ino, path, &root)?;
        // The gate driver closes each created file immediately; keep the
        // handle table flat so the inode-leg workload is what is measured.
        fs.close(fh, &root)?;
        Ok(stat.ino)
    }

    fn checkpoint_stats(&self) -> CheckpointStats {
        *self.stats.lock().unwrap()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.halt.store(true, Ordering::Release);
        if let Some(handle) = self.checkpoint.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1e3
}

/// Create `n` entries in one directory, printing one row per `chunk` entries
/// with the wall time of the chunk. Returns the same rows.
fn bench_create(n: usize, chunk: usize, interval: Option<Duration>) -> Vec<(usize, f64)> {
    let rig = Rig::new("create", interval);
    let mut rows = Vec::new();
    let started = Instant::now();
    let mut last = started;
    for index in 0..n {
        rig.create_open(&format!("/bench/e{index:07}")).unwrap();
        if (index + 1) % chunk == 0 {
            let now = Instant::now();
            rows.push((index + 1, ms(now - last)));
            last = now;
        }
    }
    if n % chunk != 0 {
        rows.push((n, ms(Instant::now() - last)));
    }
    let total = started.elapsed();
    let stats = rig.checkpoint_stats();
    println!(
        "create n={n} checkpoints={} total={:.0}ms rate={:.0}/s ckpt_runs={} ckpt_capture_ms={:.0} ckpt_persist_ms={:.0}",
        if interval.is_some() { "on" } else { "off" },
        ms(total),
        n as f64 / total.as_secs_f64(),
        stats.runs,
        stats.capture_ns as f64 / 1e6,
        stats.persist_ns as f64 / 1e6,
    );
    rows
}

/// Look up every name once against a fully populated directory.
fn bench_lookup(n: usize, interval: Option<Duration>) -> f64 {
    let rig = Rig::new("lookup", interval);
    for index in 0..n {
        rig.create_open(&format!("/bench/e{index:07}")).unwrap();
    }
    let root = Identity::root();
    let started = Instant::now();
    {
        let fs = lock(&rig.fs);
        for index in 0..n {
            fs.lookup_child(2, &format!("e{index:07}"), &root).unwrap();
        }
    }
    let elapsed = ms(started.elapsed());
    println!(
        "lookup n={n} total={elapsed:.0}ms per_op={:.1}us",
        elapsed * 1e3 / n as f64
    );
    elapsed
}

/// Paginate a full directory exactly like the FUSE `List` handler.
///
/// `legacy` replays the pre-fix handler shape (full listing per RPC through
/// `MetaCache::list` + `page_listing`) so the harness can quote before/after
/// numbers from one binary; the default path is the production
/// `MetaCache::list_page`.
fn bench_list(
    n: usize,
    page_bytes: usize,
    interval: Option<Duration>,
    legacy: bool,
) -> (f64, usize) {
    let rig = Rig::new("list", interval);
    for index in 0..n {
        rig.create_open(&format!("/bench/e{index:07}")).unwrap();
    }
    let root = Identity::root();
    let cache = MetaCache::new(MetaCacheConfig {
        entries: 4096,
        bytes: 32 << 20,
        max_listing_entries: 65_536,
    })
    .unwrap();
    let started = Instant::now();
    let mut offset = 0u64;
    let mut pages = 0usize;
    let mut seen = 0usize;
    loop {
        let page: Vec<(String, Stat)> = {
            let fs = lock(&rig.fs);
            if legacy {
                let listing = cache.list(&fs, 2, &root).unwrap();
                crate::meta_cache::page_listing(&listing, offset, page_bytes).unwrap()
            } else {
                cache
                    .list_page(&fs, 2, offset, page_bytes, &root)
                    .unwrap()
            }
        };
        if page.is_empty() {
            break;
        }
        pages += 1;
        seen += page.len();
        offset += page.len() as u64;
    }
    let elapsed = ms(started.elapsed());
    println!(
        "list{} n={n} page_bytes={page_bytes} pages={pages} seen={seen} total={elapsed:.0}ms per_page={:.3}ms",
        if legacy { " legacy" } else { "" },
        elapsed / pages.max(1) as f64
    );
    assert_eq!(seen, n);
    (elapsed, pages)
}

/// Unlink every entry of the directory once.
fn bench_unlink(n: usize, interval: Option<Duration>) -> f64 {
    let rig = Rig::new("unlink", interval);
    for index in 0..n {
        rig.create_open(&format!("/bench/e{index:07}")).unwrap();
    }
    let root = Identity::root();
    let started = Instant::now();
    for index in 0..n {
        let mut fs = lock(&rig.fs);
        fs.unlink(&format!("/bench/e{index:07}"), false, &root)
            .unwrap();
    }
    let elapsed = ms(started.elapsed());
    println!(
        "unlink n={n} total={elapsed:.0}ms per_op={:.1}us",
        elapsed * 1e3 / n as f64
    );
    elapsed
}

#[test]
#[ignore = "metadata scaling benchmark; run with --ignored --nocapture meta_scale"]
fn meta_scale_single_dir_bench() {
    let sizes: Vec<usize> = env_list("META_BENCH_N", "25000,50000,100000")
        .iter()
        .map(|value| value.parse().unwrap())
        .collect();
    let checkpoint_modes = env_list("META_BENCH_CKPT", "both");
    let checkpoint_modes: Vec<bool> = match checkpoint_modes.first().map(String::as_str) {
        Some("both") => vec![false, true],
        Some("0") => vec![false],
        Some("1") => vec![true],
        other => panic!("META_BENCH_CKPT must be 0, 1 or both, got {other:?}"),
    };
    let ops = env_list("META_BENCH_OPS", "create,lookup,readdir,unlink");
    let interval = Duration::from_millis(
        std::env::var("META_BENCH_INTERVAL_MS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1000),
    );
    let chunk = std::env::var("META_BENCH_CHUNK")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(10_000usize);

    println!(
        "meta_scale sizes={sizes:?} checkpoint_modes={checkpoint_modes:?} ops={ops:?} interval_ms={} chunk={chunk}",
        interval.as_millis()
    );
    let mut tables: BTreeMap<(String, bool), Vec<(usize, f64)>> = BTreeMap::new();
    for &ckpt in &checkpoint_modes {
        let mode = if ckpt { Some(interval) } else { None };
        if ops.iter().any(|op| op == "create") {
            for &n in &sizes {
                let rows = bench_create(n, chunk, mode);
                tables.insert((format!("create-{n}"), ckpt), rows);
            }
        }
        if ops.iter().any(|op| op == "lookup") {
            for &n in &sizes {
                bench_lookup(n, mode);
            }
        }
        if ops.iter().any(|op| op == "readdir") {
            let legacy = std::env::var("META_BENCH_LEGACY")
                .ok()
                .is_some_and(|value| value == "1");
            for &n in &sizes {
                // 64 KiB pages: the server's default List reply bound.
                bench_list(n, 64 * 1024, mode, legacy);
                // 1 MiB pages: the FUSE client's `list_all` page size.
                bench_list(n, 1 << 20, mode, legacy);
            }
        }
        if ops.iter().any(|op| op == "unlink") {
            for &n in &sizes {
                bench_unlink(n, mode);
            }
        }
    }
    for ((label, ckpt), rows) in &tables {
        println!(
            "table {label} checkpoints={} : {:?}",
            if *ckpt { "on" } else { "off" },
            rows.iter()
                .map(|(at, took)| format!("{at}:{took:.0}ms"))
                .collect::<Vec<_>>()
        );
    }
}

// ===========================================================================
// Segmented checkpoint v2 (prd/checkpoint-segmented-v2.md) at million scale
// ===========================================================================
//
// Measures the production checkpoint loop (capture under the fs lock, persist
// off-lock, finish under the lock) beside a single-directory create storm:
// per-round wall/lock time, PUT bytes by object class, segment reuse, and the
// create-throughput impact. It also proves restore correctness (inode count,
// sample lookups, data read-back, read-format tag) and the v1<->v2 switch
// paths from the PRD compatibility matrix.
//
// Run:
//   cargo test -p dtfs-server --bins -- --ignored --nocapture meta_checkpoint
//
// Environment (all optional):
//   CKPT_N                    directory size (default 1000000)
//   CKPT_MODES                comma list of v1,v2-default,v2-tuned (default all)
//   CKPT_INTERVAL_MS          checkpoint interval (default 1000)
//   CKPT_SEG_INODES_TUNED     v2-tuned segment width (default 65536)
//   CKPT_SEG_PARALLEL_TUNED   v2-tuned worker count (default 8)
//   CKPT_VERIFY               1/0: reopen and verify after each mode (default 1)
//   CKPT_CHUNK                create progress chunk (default 100000)

/// PUT bytes per object class. `root` is any `metadata/` object that is not
/// the pointer and not a `metadata/seg/<sha>` segment (a v1 root object, a v2
/// manifest, or a delta frame).
#[derive(Clone, Copy, Default)]
struct PutBytes {
    total: u64,
    seg: u64,
    root: u64,
    pointer: u64,
    puts: u64,
}

impl std::ops::Sub for PutBytes {
    type Output = PutBytes;
    fn sub(self, other: PutBytes) -> PutBytes {
        PutBytes {
            total: self.total - other.total,
            seg: self.seg - other.seg,
            root: self.root - other.root,
            pointer: self.pointer - other.pointer,
            puts: self.puts - other.puts,
        }
    }
}

/// Backend wrapper that counts every PUT (bytes and count) by key class, so a
/// checkpoint round's persisted bytes are measured at the storage boundary.
struct CountingBackend {
    inner: FileBackend,
    total: AtomicU64,
    seg: AtomicU64,
    root: AtomicU64,
    pointer: AtomicU64,
    puts: AtomicU64,
}

impl CountingBackend {
    fn account(&self, key: &str, len: usize) {
        self.total.fetch_add(len as u64, Ordering::Relaxed);
        self.puts.fetch_add(1, Ordering::Relaxed);
        if key == "metadata/current" {
            self.pointer.fetch_add(len as u64, Ordering::Relaxed);
        } else if key.starts_with("metadata/seg/") {
            self.seg.fetch_add(len as u64, Ordering::Relaxed);
        } else if key.starts_with("metadata/") {
            self.root.fetch_add(len as u64, Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> PutBytes {
        PutBytes {
            total: self.total.load(Ordering::Relaxed),
            seg: self.seg.load(Ordering::Relaxed),
            root: self.root.load(Ordering::Relaxed),
            pointer: self.pointer.load(Ordering::Relaxed),
            puts: self.puts.load(Ordering::Relaxed),
        }
    }
}

impl Backend for CountingBackend {
    fn get(&self, key: &str, max: usize) -> dtfs_core::Result<Vec<u8>> {
        self.inner.get(key, max)
    }
    fn get_range(&self, key: &str, offset: u64, len: usize) -> dtfs_core::Result<Vec<u8>> {
        self.inner.get_range(key, offset, len)
    }
    fn get_prefix(&self, key: &str, len: usize) -> dtfs_core::Result<Vec<u8>> {
        self.inner.get_prefix(key, len)
    }
    fn put(&self, key: &str, value: &[u8]) -> dtfs_core::Result<()> {
        self.account(key, value.len());
        self.inner.put(key, value)
    }
    fn name(&self) -> &str {
        "counting-file"
    }
    fn exists(&self, key: &str) -> dtfs_core::Result<bool> {
        self.inner.exists(key)
    }
    fn list_prefix(&self, prefix: &str) -> dtfs_core::Result<Vec<String>> {
        self.inner.list_prefix(prefix)
    }
    fn delete_batch(&self, keys: &[String]) -> dtfs_core::Result<()> {
        self.inner.delete_batch(keys)
    }
}

/// One on-disk object store usable across reopen cycles (same backend for the
/// live Fs and every restored Fs).
struct Store {
    dir: PathBuf,
    backend: Arc<CountingBackend>,
}

impl Store {
    fn new(tag: &str) -> Self {
        static RUN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "dtfs-ckpt-bench-{}-{}-{}",
            std::process::id(),
            RUN.fetch_add(1, Ordering::Relaxed),
            tag
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(CountingBackend {
            inner: FileBackend::new(dir.join("objects")).unwrap(),
            total: AtomicU64::new(0),
            seg: AtomicU64::new(0),
            root: AtomicU64::new(0),
            pointer: AtomicU64::new(0),
            puts: AtomicU64::new(0),
        });
        Self { dir, backend }
    }

    fn open(&self, limits: &Limits, cache_tag: &str) -> dtfs_core::Result<Fs> {
        let chunks = Arc::new(
            Chunks::new_with_physical_limit(
                self.dir.join(format!("cache-{cache_tag}")),
                self.backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
                limits.disk_physical_bytes,
            )?,
        );
        Fs::new(chunks, limits.clone())
    }

    fn object_bytes(&self) -> u64 {
        fn walk(path: &std::path::Path) -> u64 {
            let Ok(entries) = std::fs::read_dir(path) else {
                return 0;
            };
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| match entry.metadata() {
                    Ok(meta) if meta.is_dir() => walk(&entry.path()),
                    Ok(meta) => meta.len(),
                    Err(_) => 0,
                })
                .sum()
        }
        walk(&self.dir.join("objects"))
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Default, Clone)]
struct RoundStat {
    label: String,
    ok: bool,
    skipped: bool,
    errno: i32,
    wait_ms: f64,
    capture_ms: f64,
    persist_ms: f64,
    bytes: PutBytes,
    segments_put: u64,
    segments_dedup: u64,
    segments_reused: u64,
    encode_ms: f64,
    segment_encode_ms: f64,
    segment_put_ms: f64,
    root_put_ms: f64,
    pointer_put_ms: f64,
}

impl RoundStat {
    fn print(&self) {
        println!(
            "round {:<24} ok={} skip={} errno={} wait={:7.1}ms capture={:7.1}ms persist={:8.1}ms bytes={:>10} (seg={:>10} root={:>9} ptr={:>6} puts={:>4}) seg_put/dedup/reused={}/{}/{} encode={:6.1} seg_encode={:6.1} seg_put={:6.1} root_put={:6.1} ptr_put={:5.1}ms",
            self.label,
            self.ok,
            self.skipped,
            self.errno,
            self.wait_ms,
            self.capture_ms,
            self.persist_ms,
            self.bytes.total,
            self.bytes.seg,
            self.bytes.root,
            self.bytes.pointer,
            self.bytes.puts,
            self.segments_put,
            self.segments_dedup,
            self.segments_reused,
            self.encode_ms,
            self.segment_encode_ms,
            self.segment_put_ms,
            self.root_put_ms,
            self.pointer_put_ms,
        );
    }
}

/// One production-shaped checkpoint round: capture under the write lock,
/// persist with the lock released, finish under the lock.
fn checkpoint_round(fs: &Arc<Mutex<Fs>>, backend: &CountingBackend, label: &str) -> RoundStat {
    let mut stat = RoundStat {
        label: label.to_owned(),
        ..RoundStat::default()
    };
    let wait_started = Instant::now();
    let mut guard = lock(fs);
    stat.wait_ms = ms(wait_started.elapsed());
    let capture_started = Instant::now();
    let prepared = match guard.prepare_checkpoint() {
        Ok(prepared) => prepared,
        Err(error) => {
            stat.capture_ms = ms(capture_started.elapsed());
            eprintln!("checkpoint round {label}: prepare failed errno={}", error.code);
            return stat;
        }
    };
    stat.capture_ms = ms(capture_started.elapsed());
    drop(guard);
    let Some(mut prepared) = prepared else {
        stat.ok = true;
        stat.skipped = true;
        return stat;
    };
    let generation = prepared.generation();
    let before = backend.snapshot();
    let persist_started = Instant::now();
    let (result, timings) = prepared.persist_timed();
    stat.persist_ms = ms(persist_started.elapsed());
    let after = backend.snapshot();
    drop(prepared);
    stat.ok = result.is_ok();
    if let Err(error) = &result {
        stat.errno = error.code;
        eprintln!("checkpoint round {label}: persist failed errno={}", error.code);
    }
    stat.bytes = after - before;
    stat.segments_put = timings.segments_put;
    stat.segments_dedup = timings.segments_dedup;
    stat.segments_reused = timings.segments_reused;
    stat.encode_ms = ms(timings.encode);
    stat.segment_encode_ms = ms(timings.segment_encode);
    stat.segment_put_ms = ms(timings.segment_put);
    stat.root_put_ms = ms(timings.root_put);
    stat.pointer_put_ms = ms(timings.pointer_put);
    {
        let mut guard = lock(fs);
        guard.finish_checkpoint(generation, result.is_ok());
    }
    stat
}

/// The server's checkpoint loop (`flush_state` cadence): a dedicated thread
/// runs rounds every `interval` while the main thread keeps creating.
struct CheckpointRunner {
    halt: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
    rounds: Arc<Mutex<Vec<RoundStat>>>,
}

impl CheckpointRunner {
    /// `fail_backoff` mirrors the server policy: a failed round is retried
    /// after [`crate::checkpoint_retry_delay`] instead of the base interval
    /// (the pre-fix window behaviour retried at 1 Hz forever).
    fn start(
        fs: Arc<Mutex<Fs>>,
        backend: Arc<CountingBackend>,
        interval: Duration,
        fail_backoff: bool,
    ) -> Self {
        let halt = Arc::new(AtomicBool::new(false));
        let rounds = Arc::new(Mutex::new(Vec::new()));
        let handle = {
            let halt = halt.clone();
            let rounds = rounds.clone();
            std::thread::Builder::new()
                .name("bench-checkpoint".into())
                .spawn(move || {
                    let mut index = 0u32;
                    let mut consecutive: u32 = 0;
                    let mut delay = interval;
                    // Deterministic-failure memo (the server's
                    // `checkpoint_failed_generation`): a budget failure on an
                    // unchanged tree cannot succeed on retry, so no further
                    // encode is attempted until the namespace changes.
                    let mut memo: Option<u64> = None;
                    loop {
                        std::thread::sleep(delay);
                        if halt.load(Ordering::Acquire) {
                            return;
                        }
                        if let Some(failed_generation) = memo {
                            if lock(&fs).tree().generation == failed_generation {
                                delay = interval;
                                continue;
                            }
                            memo = None;
                        }
                        index += 1;
                        let stat = checkpoint_round(&fs, &backend, &format!("live-{index}"));
                        if stat.ok {
                            consecutive = 0;
                            delay = interval;
                        } else {
                            consecutive = consecutive.saturating_add(1);
                            delay = if fail_backoff {
                                crate::checkpoint_retry_delay(interval, consecutive)
                            } else {
                                interval
                            };
                            if fail_backoff
                                && matches!(stat.errno, libc::ENOMEM | libc::EFBIG)
                            {
                                memo = Some(lock(&fs).tree().generation);
                            }
                        }
                        rounds.lock().unwrap().push(stat);
                    }
                })
                .unwrap()
        };
        Self {
            halt,
            handle: Some(handle),
            rounds,
        }
    }

    fn stop(mut self) -> Vec<RoundStat> {
        self.halt.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        std::mem::take(&mut *self.rounds.lock().unwrap())
    }

    /// (rounds so far, failures so far) without stopping the loop.
    fn snapshot(&self) -> (usize, usize) {
        let rounds = self.rounds.lock().unwrap();
        (
            rounds.len(),
            rounds.iter().filter(|round| !round.ok).count(),
        )
    }
}

fn checkpoint_limits(mode: &str, tuned_inodes: u64, tuned_parallel: u64) -> Limits {
    let mut limits = bench_limits();
    match mode {
        "off" => {
            limits.checkpoint_segmented = false;
        }
        "v1" => {
            limits.checkpoint_segmented = false;
        }
        // The v1 baseline shape the gate config ran: metadata budget raised so
        // a full-tree object fits and a fair before-number exists. At the
        // production 256 MiB the v1 encode of 1M inodes exceeds the logical
        // metadata budget (ENOMEM) — measured separately by mode `v1`.
        "v1-2g" => {
            limits.checkpoint_segmented = false;
            limits.memory_bytes = 4 << 30;
            limits.hot_bytes = 256 << 20;
            limits.inflight_bytes = 256 << 20;
            limits.metadata_bytes = 2 << 30;
        }
        "v2-default" => {
            limits.checkpoint_segmented = true;
            // The server's shipped default width and parallel (= min(8,
            // upload lanes)); what a window config gets from
            // `"checkpoint_segmented": true` alone.
            limits.checkpoint_segment_inodes = crate::default_checkpoint_segment_inodes();
        }
        "v2-262k" => {
            // The previous 262,144-inode default (core Limits / PRD fixture).
            limits.checkpoint_segmented = true;
            limits.checkpoint_segment_inodes = 262_144;
        }
        "v2-tuned" => {
            limits.checkpoint_segmented = true;
            limits.checkpoint_segment_inodes = tuned_inodes;
            limits.checkpoint_segment_parallel = tuned_parallel;
        }
        // The performance profile budget from config/server.performance.json
        // (metadata_bytes = 112 MiB) is where the default 262,144-inode
        // segment sits closest to the logical metadata budget: 262,144 x
        // 408 B/inode ~= 102 MiB, a ~9% margin.
        "v2-perf" => {
            limits.checkpoint_segmented = true;
            limits.checkpoint_segment_inodes = crate::default_checkpoint_segment_inodes();
            limits.memory_bytes = 768 << 20;
            limits.hot_bytes = 128 << 20;
            limits.inflight_bytes = 256 << 20;
            limits.metadata_bytes = 112 << 20;
        }
        "v2-perf-tuned" => {
            limits.checkpoint_segmented = true;
            limits.memory_bytes = 768 << 20;
            limits.hot_bytes = 128 << 20;
            limits.inflight_bytes = 256 << 20;
            limits.metadata_bytes = 112 << 20;
            limits.checkpoint_segment_inodes = tuned_inodes;
            limits.checkpoint_segment_parallel = tuned_parallel;
        }
        other => panic!("unknown CKPT_MODES entry {other:?}"),
    }
    limits
}

fn create_file(fs: &Arc<Mutex<Fs>>, path: &str) -> dtfs_core::Result<u64> {
    let root = Identity::root();
    let mut guard = lock(fs);
    let (ino, fh) = guard.create_stage(path, &root)?;
    let stat = guard.publish_stage(ino, path, &root)?;
    guard.close(fh, &root)?;
    Ok(stat.ino)
}

const CKPT_DATA_FILE_BYTES: usize = 8 * 1024;

/// Seed a million-directory shape: one flat directory, three small data files
/// (chunk-store integrity witness), then create `n` empty entries while the
/// checkpoint loop runs. Returns the create chunk rows and checkpoint rounds.
fn checkpoint_create_phase(
    fs: &Arc<Mutex<Fs>>,
    store: &Store,
    n: usize,
    chunk: usize,
    interval: Option<Duration>,
    tag: &str,
) -> (Vec<(usize, f64)>, Vec<RoundStat>, Vec<u64>, [Vec<u8>; 3], u64) {
    let root = Identity::root();
    {
        let mut guard = lock(fs);
        guard
            .create("/bench", Kind::Dir, 0o755, &root, None)
            .unwrap();
    }
    let payloads = [
        vec![0xA1u8; CKPT_DATA_FILE_BYTES],
        vec![0xB2u8; CKPT_DATA_FILE_BYTES],
        vec![0xC3u8; CKPT_DATA_FILE_BYTES],
    ];
    let mut data_inos = Vec::new();
    for (index, payload) in payloads.iter().enumerate() {
        let ino = create_file(fs, &format!("/bench/data{index}")).unwrap();
        let mut guard = lock(fs);
        guard.write(ino, 0, payload, &root, None).unwrap();
        guard.sync().unwrap();
        data_inos.push(ino);
    }
    let runner = interval.map(|interval| {
        CheckpointRunner::start(fs.clone(), store.backend.clone(), interval, true)
    });
    let mut rows = Vec::new();
    let mut last = Instant::now();
    for index in 0..n {
        create_file(fs, &format!("/bench/e{index:07}")).unwrap();
        if (index + 1) % chunk == 0 {
            let now = Instant::now();
            rows.push((index + 1, ms(now - last)));
            last = now;
        }
    }
    if n % chunk != 0 {
        rows.push((n, ms(Instant::now() - last)));
    }
    let mut rounds = runner.map(CheckpointRunner::stop).unwrap_or_default();
    println!(
        "checkpoint-create mode={tag} n={n} chunk={} interval_ms={} rounds_during_creates={}",
        chunk,
        interval.map(|value| value.as_millis()).unwrap_or(0),
        rounds.len()
    );
    for row in &rows {
        println!("create-chunk mode={tag} at={} took={:.0}ms", row.0, row.1);
    }
    let bench_ino = {
        let guard = lock(fs);
        guard.resolve("/bench", &root).unwrap()
    };
    (rows, rounds.drain(..).collect(), data_inos, payloads, bench_ino)
}

/// Verify a restored Fs: inode/file counts, sample lookups, data read-back,
/// and the checkpoint read-format tag.
fn checkpoint_verify_restore(
    fs: &mut Fs,
    expected_format: u64,
    entries: usize,
    extra_files: usize,
    data_inos: &[u64],
    payloads: &[Vec<u8>; 3],
) {
    let root = Identity::root();
    assert!(fs.recover().unwrap(), "recover must find a durable root");
    assert_eq!(
        fs.checkpoint_read_format(),
        expected_format,
        "restored root format"
    );
    let bench_ino = fs.resolve("/bench", &root).unwrap();
    let listing = fs.list(bench_ino, &root).unwrap();
    assert_eq!(
        listing.len(),
        entries + extra_files + data_inos.len(),
        "file count after restore"
    );
    for sample in [0usize, entries / 2, entries.saturating_sub(1)] {
        let name = format!("e{sample:07}");
        let stat = fs.lookup_child(bench_ino, &name, &root).unwrap();
        assert_eq!(stat.kind, Kind::File);
        assert_eq!(stat.size, 0);
    }
    assert_eq!(fs.inode(bench_ino).unwrap().stat.nlink, 2, "directory nlink");
    for (index, ino) in data_inos.iter().enumerate() {
        let bytes = fs
            .read(*ino, 0, payloads[index].len(), &root, false)
            .unwrap();
        assert_eq!(
            bytes, payloads[index],
            "data file {index} must survive the checkpoint round-trip"
        );
    }
    println!(
        "restore-verify ok format={expected_format} inodes={} files={} data_files={}",
        fs.tree().inodes.len(),
        entries + extra_files + data_inos.len(),
        data_inos.len()
    );
}

#[test]
#[ignore = "segmented checkpoint benchmark; run with --ignored --nocapture meta_checkpoint"]
fn meta_checkpoint_segmented_bench() {
    let n = std::env::var("CKPT_N")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1_000_000usize);
    let modes = env_list("CKPT_MODES", "v1,v2-default,v2-tuned");
    let interval = Duration::from_millis(
        std::env::var("CKPT_INTERVAL_MS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1000),
    );
    let tuned_inodes = std::env::var("CKPT_SEG_INODES_TUNED")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(65_536u64);
    let tuned_parallel = std::env::var("CKPT_SEG_PARALLEL_TUNED")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(8u64);
    let verify = std::env::var("CKPT_VERIFY").ok().map_or(true, |value| value != "0");
    let chunk = std::env::var("CKPT_CHUNK")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(100_000usize);
    println!(
        "meta_checkpoint n={n} modes={modes:?} interval_ms={} tuned_inodes={tuned_inodes} tuned_parallel={tuned_parallel} verify={verify}",
        interval.as_millis()
    );
    for mode in &modes {
        let limits = checkpoint_limits(mode, tuned_inodes, tuned_parallel);
        let store = Store::new(mode);
        let fs = Arc::new(Mutex::new(store.open(&limits, "live").unwrap()));
        let mode_interval = if mode == "off" { None } else { Some(interval) };
        let (rows, mut rounds, data_inos, payloads, _bench_ino) =
            checkpoint_create_phase(&fs, &store, n, chunk, mode_interval, mode);
        let create_total: f64 = rows.iter().map(|row| row.1).sum();
        println!(
            "create-total mode={mode} n={n} total={create_total:.0}ms rate={:.0}/s",
            n as f64 / (create_total / 1e3)
        );
        if mode != "off" {
            // Minimal-change round: one more create touches only the
            // directory's range and the tail range. This is the steady-state
            // cost the PRD's "reuse tracks the changed fraction" claim
            // applies to.
            create_file(&fs, "/bench/extra").unwrap();
            rounds.push(checkpoint_round(&fs, &store.backend, "minimal-change"));
            // Quiescent round: nothing changed since the last publish.
            rounds.push(checkpoint_round(&fs, &store.backend, "quiescent"));
        }
        for round in &rounds {
            round.print();
        }
        let total_bytes: u64 = rounds.iter().map(|round| round.bytes.total).sum();
        let total_seg: u64 = rounds.iter().map(|round| round.bytes.seg).sum();
        let total_root: u64 = rounds.iter().map(|round| round.bytes.root).sum();
        println!(
            "checkpoint-total mode={mode} rounds={} bytes_total={total_bytes} bytes_seg={total_seg} bytes_root={total_root} store_bytes={} create_total_ms={create_total:.0}",
            rounds.len(),
            store.object_bytes(),
        );
        let durable = {
            let guard = lock(&fs);
            guard.durable_generation() == guard.tree().generation
        };
        if verify && durable {
            drop(fs);
            let mut reopened = store.open(&limits, "reopen").unwrap();
            checkpoint_verify_restore(
                &mut reopened,
                if limits.checkpoint_segmented { 2 } else { 1 },
                n,
                1, // the minimal-change entry
                &data_inos,
                &payloads,
            );
            // The restored Fs must keep accepting writes and checkpoints.
            let root = Identity::root();
            let ino = reopened
                .create("/bench/after-restore", Kind::File, 0o644, &root, None)
                .unwrap()
                .ino;
            reopened.write(ino, 0, b"post-restore", &root, None).unwrap();
            reopened.sync().unwrap();
            drop(reopened);
            let mut again = store.open(&limits, "reopen2").unwrap();
            assert!(again.recover().unwrap());
            let bench_ino = again.resolve("/bench", &root).unwrap();
            assert_eq!(
                again.list(bench_ino, &root).unwrap().len(),
                n + 5,
                "write after restore must persist"
            );
            let stat = again.lookup_child(bench_ino, "after-restore", &root).unwrap();
            assert_eq!(
                again.read(stat.ino, 0, 12, &root, false).unwrap(),
                b"post-restore"
            );
            println!("restore-continue mode={mode} ok");
        } else if verify {
            println!(
                "verify-skip mode={mode} durable_generation behind tree generation (persist failed or incomplete); see round table"
            );
            if std::env::var("CKPT_JSON_PROBE").ok().as_deref() == Some("1") {
                let guard = lock(&fs);
                let logical = serde_json::to_vec(guard.tree()).unwrap().len();
                println!(
                    "json-probe mode={mode} inodes={} logical_bytes={logical} bytes_per_inode={:.0}",
                    guard.tree().inodes.len(),
                    logical as f64 / guard.tree().inodes.len() as f64
                );
            }
            drop(fs);
        }
    }
}

/// PRD §4 compatibility matrix at the server config level: a v1 root upgrades
/// to v2 when the switch turns on (first v2 publish is a full segment set),
/// the v2 root stays readable with the switch off, and switching off again
/// republishes a v1 root. Kept as a regular test: it is the regression guard
/// for the window-config flip path.
#[test]
fn checkpoint_v1_v2_switch_matrix() {
    let n = 128usize;
    let store = Store::new("switch");
    let root = Identity::root();
    let mut v1_limits = bench_limits();
    v1_limits.checkpoint_segmented = false;
    // Small width so the shape exercises several segments at this size.
    let mut v2_limits = bench_limits();
    v2_limits.checkpoint_segmented = true;
    v2_limits.checkpoint_segment_inodes = 64;
    v2_limits.checkpoint_segment_parallel = 2;

    // Stage 1: write a v1 root.
    {
        let mut fs = store.open(&v1_limits, "v1").unwrap();
        fs.create("/bench", Kind::Dir, 0o755, &root, None).unwrap();
        for index in 0..n {
            fs.create(&format!("/bench/f{index:03}"), Kind::File, 0o644, &root, None)
                .unwrap();
        }
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let generation = task.generation();
        let result = task.persist();
        fs.finish_checkpoint(generation, result.is_ok());
        result.unwrap();
    }
    {
        let mut fs = store.open(&v1_limits, "v1-check").unwrap();
        assert!(fs.recover().unwrap());
        assert_eq!(fs.checkpoint_read_format(), 1);
    }
    // Stage 2: switch on, restore the v1 root, publish the first v2 root.
    {
        let mut fs = store.open(&v2_limits, "v2").unwrap();
        assert!(fs.recover().unwrap(), "v2 code must read a v1 root");
        assert_eq!(fs.checkpoint_read_format(), 1);
        fs.create("/bench/g000", Kind::File, 0o644, &root, None)
            .unwrap();
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let generation = task.generation();
        let result = task.persist();
        fs.finish_checkpoint(generation, result.is_ok());
        result.unwrap();
    }
    // Stage 3: switch off again, restore and write a v1 root (rollback path);
    // the v2 root itself stays readable with the switch off.
    {
        let mut fs = store.open(&v1_limits, "rollback").unwrap();
        assert!(fs.recover().unwrap(), "v1 writer must read a v2 root");
        assert_eq!(fs.checkpoint_read_format(), 2);
        let bench = fs.resolve("/bench", &root).unwrap();
        assert_eq!(fs.list(bench, &root).unwrap().len(), n as usize + 1);
        fs.unlink("/bench/g000", false, &root).unwrap();
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let generation = task.generation();
        let result = task.persist();
        fs.finish_checkpoint(generation, result.is_ok());
        result.unwrap();
    }
    {
        let mut fs = store.open(&v1_limits, "final").unwrap();
        assert!(fs.recover().unwrap());
        assert_eq!(fs.checkpoint_read_format(), 1, "switch off writes v1");
        let bench = fs.resolve("/bench", &root).unwrap();
        assert_eq!(fs.list(bench, &root).unwrap().len(), n as usize);
    }
    println!("checkpoint-v1-v2-switch-matrix ok");
}

// ===========================================================================
// Idle-CPU budget: what the server runs while no client traffic arrives
// ===========================================================================
//
// B10 window 8 stalled at ~531,700 entries (~53% of a 1M single-directory
// create): the client stopped issuing metadata requests while the server kept
// roughly a core busy for 20+ CPU-minutes (README §98). This harness
// recreates the state in-process — N entries, the production checkpoint loop
// at 1 s, then silence — and measures process CPU (utime+stime over all
// threads) per idle minute together with the checkpoint rounds the loop still
// attempts. It also prices one real metadata-GC pass (list + live set +
// dry-run sweep) so a full-tree GC walk can be confirmed or acquitted.
//
// Run:
//   cargo test -p dtfs-server --bins -- --ignored --nocapture --test-threads=1 meta_idle_cpu
//
// Environment:
//   IDLE_N            directory size (default 531700, the window-8 stall point)
//   IDLE_SECS         idle window per mode (default 60)
//   IDLE_MODES        comma list; default "seg262k-112M,seg65k-112M,off"
//                     known: off, seg262k-112M, seg65k-112M, seg262k-256M,
//                     seg65k-256M, v1-256M, v1-2g
//   IDLE_JSON_PROBE   1/0 (default 1): per-width range logical sizes at N

fn proc_cpu_ms() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").expect("/proc/self/stat");
    let after_comm = stat
        .rfind(')')
        .map(|index| &stat[index + 2..])
        .expect("proc stat comm");
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // Field list after "(comm)": state=0, ppid=1, ... utime=11, stime=12.
    let utime: u64 = fields[11].parse().unwrap();
    let stime: u64 = fields[12].parse().unwrap();
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    (utime + stime) as f64 * 1000.0 / ticks
}

fn idle_limits(mode: &str) -> Limits {
    let mut limits = bench_limits();
    match mode {
        "off" => {}
        "seg262k-112M" => {
            limits.checkpoint_segmented = true;
            limits.checkpoint_segment_inodes = 262_144;
            limits.memory_bytes = 768 << 20;
            limits.hot_bytes = 128 << 20;
            limits.inflight_bytes = 256 << 20;
            limits.metadata_bytes = 112 << 20;
        }
        "seg65k-112M" => {
            limits.checkpoint_segmented = true;
            limits.checkpoint_segment_inodes = 65_536;
            limits.memory_bytes = 768 << 20;
            limits.hot_bytes = 128 << 20;
            limits.inflight_bytes = 256 << 20;
            limits.metadata_bytes = 112 << 20;
        }
        "seg262k-256M" => {
            limits.checkpoint_segmented = true;
            limits.checkpoint_segment_inodes = 262_144;
        }
        "seg65k-256M" => {
            limits.checkpoint_segmented = true;
            limits.checkpoint_segment_inodes = 65_536;
        }
        "v1-256M" => {}
        "v1-2g" => {
            limits.memory_bytes = 4 << 30;
            limits.metadata_bytes = 2 << 30;
        }
        other => panic!("unknown IDLE_MODES entry {other:?}"),
    }
    limits
}

/// Logical checkpoint JSON bytes per inode range, exactly the quantity the
/// segment encoder bounds: TreeSegment overhead plus the range's inodes. The
/// root/directory inode embeds its entire children map, so the range holding
/// it grows with the directory size even when every file is empty.
fn json_range_probe(fs: &Arc<Mutex<Fs>>, widths: &[u64]) {
    let guard = lock(fs);
    let tree = guard.tree();
    for width in widths {
        let mut worst = (0u64, 0u64, 0usize); // (range start, bytes, inodes)
        let mut total = 0u64;
        let mut start = 0u64;
        while start <= tree.next_ino {
            let end = start + width;
            let map: BTreeMap<u64, &dtfs_core::model::Inode> = tree
                .inodes
                .range(start..end)
                .map(|(ino, inode)| (*ino, inode.as_ref()))
                .collect();
            if map.is_empty() {
                start = end;
                continue;
            }
            // ~40 B for the TreeSegment v/minor/first_ino envelope.
            let bytes = serde_json::to_vec(&map).unwrap().len() as u64 + 40;
            total += bytes;
            if bytes > worst.1 {
                worst = (start, bytes, map.len());
            }
            start = end;
        }
        println!(
            "json-range width={width} ranges_total_bytes={total} worst_start={} worst_bytes={} worst_inodes={}",
            worst.0, worst.1, worst.2
        );
    }
}

/// One real metadata-GC pass over the same backend (the exact functions
/// `metadata_gc_once` calls), dry-run so the evidence survives.
fn gc_pass_probe(store: &Store) {
    let backend: &dyn Backend = store.backend.as_ref();
    let started = Instant::now();
    let listed = match dtfs_core::gc::list_metadata(backend) {
        Ok(listed) => listed,
        Err(error) => {
            println!("gc-pass skipped list errno={}", error.code);
            return;
        }
    };
    let listed_ns = started.elapsed();
    let started = Instant::now();
    let live = match dtfs_core::gc::metadata_live_keys(backend, 1 << 30) {
        Ok(live) => live,
        Err(error) => {
            println!("gc-pass skipped live errno={}", error.code);
            return;
        }
    };
    let live_ns = started.elapsed();
    let started = Instant::now();
    match dtfs_core::gc::sweep_metadata_listing(backend, listed, &live, 512, true) {
        Ok(report) => println!(
            "gc-pass listed={} live={} planned={} listed_ms={:.1} live_ms={:.1} sweep_ms={:.1}",
            report.listed,
            report.live,
            report.planned,
            ms(listed_ns),
            ms(live_ns),
            ms(started.elapsed()),
        ),
        Err(error) => println!("gc-pass sweep errno={}", error.code),
    }
}

#[test]
#[ignore = "idle-CPU budget benchmark; run with --ignored --nocapture meta_idle_cpu"]
fn meta_idle_cpu_bench() {
    let n = std::env::var("IDLE_N")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(531_700usize);
    let idle = Duration::from_secs(
        std::env::var("IDLE_SECS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(60),
    );
    let modes = env_list("IDLE_MODES", "seg262k-112M,seg65k-112M,off");
    let json_probe = std::env::var("IDLE_JSON_PROBE").ok().as_deref() != Some("0");
    let interval = Duration::from_secs(1);
    println!(
        "meta_idle n={n} idle_secs={} modes={modes:?}",
        idle.as_secs()
    );
    for mode in &modes {
        let fail_backoff = !mode.ends_with("-1hz");
        let base_mode = mode.trim_end_matches("-1hz");
        let limits = idle_limits(base_mode);
        let store = Store::new(&format!("idle-{mode}"));
        let fs = Arc::new(Mutex::new(store.open(&limits, "live").unwrap()));
        let root = Identity::root();
        {
            let mut guard = lock(&fs);
            guard
                .create("/bench", Kind::Dir, 0o755, &root, None)
                .unwrap();
        }
        let runner = if mode == "off" {
            None
        } else {
            Some(CheckpointRunner::start(
                fs.clone(),
                store.backend.clone(),
                interval,
                fail_backoff,
            ))
        };
        for index in 0..n {
            create_file(&fs, &format!("/bench/e{index:07}")).unwrap();
        }
        if json_probe && mode == &modes[0] {
            // Shape probes run once, on the first measured mode's tree.
            json_range_probe(&fs, &[262_144, 65_536]);
            gc_pass_probe(&store);
        }
        // Two consecutive windows: the first still absorbs the final
        // catch-up publish (legitimate one-time work), the second is the true
        // steady-state idle budget the window observation is about.
        for window in 1..=2 {
            let (cpu0, rounds0, failures0) = {
                let (r0, f0) = runner
                    .as_ref()
                    .map(|runner| runner.snapshot())
                    .unwrap_or((0, 0));
                (proc_cpu_ms(), r0, f0)
            };
            let idle_started = Instant::now();
            std::thread::sleep(idle);
            let (cpu1, rounds1, failures1) = {
                let (r1, f1) = runner
                    .as_ref()
                    .map(|runner| runner.snapshot())
                    .unwrap_or((0, 0));
                (proc_cpu_ms(), r1, f1)
            };
            let wall_min = idle_started.elapsed().as_secs_f64() / 60.0;
            let (durable, generation) = {
                let guard = lock(&fs);
                (guard.durable_generation(), guard.tree().generation)
            };
            println!(
                "idle mode={mode} window={window} n={n} wall_s={:.0} cpu_ms={:.0} cpu_pct_of_core={:.1} rounds_delta={} failures_delta={} durable_behind={}",
                idle_started.elapsed().as_secs_f64(),
                cpu1 - cpu0,
                (cpu1 - cpu0) / (wall_min * 60_000.0) * 100.0,
                rounds1 - rounds0,
                failures1 - failures0,
                generation.saturating_sub(durable),
            );
            if let Some(runner) = &runner {
                let rounds = runner.rounds.lock().unwrap();
                if let Some(last) = rounds.last() {
                    last.print();
                }
            }
        }
        if let Some(runner) = runner {
            let rounds = runner.stop();
            let failures = rounds.iter().filter(|round| !round.ok).count();
            if let Some(last) = rounds.last() {
                last.print();
            }
            println!(
                "idle-phase mode={mode} rounds_total={} failures_total={failures} store_bytes={}",
                rounds.len(),
                store.object_bytes()
            );
        }
        gc_pass_probe(&store);
    }
}
