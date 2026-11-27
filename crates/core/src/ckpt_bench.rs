//! Checkpoint shape benchmark (in-crate, in-memory mock store).
//!
//! The segmented checkpoint v2 producer is measured over the two shapes the
//! B10/B14 windows exercise:
//!
//! * `flat` — one directory with `SHAPE_N` entries (the pathological shape:
//!   the directory inode's serialized `children` map grows with the whole
//!   tree; a 1M-entry directory is a single ~20 MiB JSON object inside one
//!   inode-range segment);
//! * `tree` — `SHAPE_DIRS` directories x `SHAPE_FILES_PER_DIR` files (1000 x
//!   1000 by default): evenly distributed directory inodes.
//!
//! The backend is an in-memory [`Backend`] (`mem-mock`) so the numbers are
//! the checkpoint's own capture/scan/encode costs and memory, with no object
//! store IO noise. Rounds follow the server loop shape exactly: capture under
//! the fs lock, persist with the lock released, finish under the lock.
//!
//! Per round the bench prints capture/persist wall time, the core phase
//! timings (`CheckpointTimings`), the manifest's segment size distribution
//! (logical bytes decoded from each segment's zlib header, checked against
//! the manifest ref), and — with `SHAPE_MEM=1` — process RSS/high-water
//! around the capture and persist phases.
//!
//! Run:
//!   cargo test -p dtfs-core --lib -- --ignored --nocapture --test-threads=1 \
//!     --exact ckpt_bench::ckpt_shape_bench
//!
//! Environment (all optional):
//!   SHAPE_KINDS       comma list: flat,tree (default "flat,tree")
//!   SHAPE_N           entries in the flat directory (default 1000000)
//!   SHAPE_DIRS        directories in the tree shape (default 1000)
//!   SHAPE_FILES_PER_DIR  files per directory in the tree shape (default 1000)
//!   SHAPE_WIDTH       checkpoint_segment_inodes (default 65536)
//!   SHAPE_PARALLEL    checkpoint_segment_parallel (default 8)
//!   SHAPE_STORM       extra creates for the storm leg (default 10000)
//!   SHAPE_STORM_CKPT  checkpoint every K storm creates (default 1000)
//!   SHAPE_JSON        1: per-range JSON size probe on the first shape
//!   SHAPE_MEM         0: skip RSS probes (default 1)

use crate::{
    model::{Identity, Inode, Kind, Limits, CHUNK},
    storage::{Backend, Chunks},
    Error, Result,
};
use crate::{checkpoint_codec, checkpoint_segments};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

// ---------------------------------------------------------------------------
// In-memory mock backend
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MemInner {
    objects: BTreeMap<String, Vec<u8>>,
    /// Per-round accounting: (key, stored bytes) of every accepted PUT.
    puts: Vec<(String, usize)>,
}

/// Minimal in-memory object store. `exists` is a real map probe and
/// `put_owned` moves the vector, so the content-addressed dedup path behaves
/// exactly like a real store minus IO.
struct MemBackend {
    inner: Mutex<MemInner>,
}

impl MemBackend {
    fn new() -> Self {
        Self {
            inner: Mutex::new(MemInner::default()),
        }
    }
    fn lock(&self) -> MutexGuard<'_, MemInner> {
        self.inner.lock().unwrap_or_else(|poison| poison.into_inner())
    }
    fn put_count(&self) -> usize {
        self.lock().puts.len()
    }
    /// PUTs since `since` (key, stored bytes).
    fn puts_since(&self, since: usize) -> Vec<(String, usize)> {
        self.lock().puts[since..].to_vec()
    }
    fn object(&self, key: &str) -> Option<Vec<u8>> {
        self.lock().objects.get(key).cloned()
    }
    fn object_bytes(&self) -> u64 {
        self.lock().objects.values().map(|v| v.len() as u64).sum()
    }
}

impl Backend for MemBackend {
    fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
        let inner = self.lock();
        match inner.objects.get(key) {
            Some(bytes) if bytes.len() <= max => Ok(bytes.clone()),
            Some(_) => Err(Error::new(libc::EFBIG, "object exceeds read bound")),
            None => Err(Error::new(libc::ENOENT, "object missing")),
        }
    }
    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        let bytes = self.get(key, CHUNK)?;
        let end = offset.saturating_add(len as u64);
        if len == 0 || end > bytes.len() as u64 {
            return Err(Error::new(libc::EINVAL, "range outside object"));
        }
        Ok(bytes[offset as usize..end as usize].to_vec())
    }
    fn get_prefix(&self, key: &str, len: usize) -> Result<Vec<u8>> {
        let bytes = self.get(key, CHUNK)?;
        Ok(bytes[..bytes.len().min(len)].to_vec())
    }
    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        self.put_owned(key, value.to_vec())
    }
    fn put_owned(&self, key: &str, value: Vec<u8>) -> Result<()> {
        let len = value.len();
        let mut inner = self.lock();
        inner.objects.insert(key.to_owned(), value);
        inner.puts.push((key.to_owned(), len));
        Ok(())
    }
    fn name(&self) -> &str {
        "mem-mock"
    }
    fn exists(&self, key: &str) -> Result<bool> {
        Ok(self.lock().objects.contains_key(key))
    }
    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        Ok(self
            .lock()
            .objects
            .range(prefix.to_owned()..)
            .take_while(|(key, _)| key.starts_with(prefix))
            .map(|(key, _)| key.clone())
            .collect())
    }
    fn delete_batch(&self, keys: &[String]) -> Result<()> {
        let mut inner = self.lock();
        for key in keys {
            inner.objects.remove(key);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Bench rig
// ---------------------------------------------------------------------------

/// Production-shaped limits: the performance profile's 512 MiB metadata
/// floor, page/group/packed overwrite paths and the volatile staging that
/// makes the capture derive the live set under the write lock (the window
/// configuration this lane measures).
fn shape_limits(width: u64, parallel: u64) -> Limits {
    let metadata_bytes = std::env::var("SHAPE_METADATA_MB")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(|mib| mib << 20)
        .unwrap_or(512 << 20);
    Limits {
        memory_bytes: 4 << 30,
        hot_bytes: 512 << 20,
        inflight_bytes: 512 << 20,
        metadata_bytes,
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
        checkpoint_segmented: true,
        checkpoint_segment_inodes: width,
        checkpoint_segment_parallel: parallel,
        ..Limits::default()
    }
}

struct Rig {
    dir: PathBuf,
    fs: Mutex<crate::fs::Fs>,
    backend: Arc<MemBackend>,
}

impl Rig {
    fn new(tag: &str, width: u64, parallel: u64) -> Self {
        static RUN: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "dtfs-ckpt-shape-{}-{}-{}",
            std::process::id(),
            RUN.fetch_add(1, Ordering::Relaxed),
            tag
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let limits = shape_limits(width, parallel);
        let backend = Arc::new(MemBackend::new());
        let chunks = Arc::new(
            Chunks::new_with_physical_limit(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
                limits.disk_physical_bytes,
            )
            .unwrap(),
        );
        let fs = crate::fs::Fs::new(chunks, limits).unwrap();
        std::fs::create_dir_all(dir.join("objects")).unwrap();
        Self {
            dir,
            fs: Mutex::new(fs),
            backend,
        }
    }
    fn lock(&self) -> MutexGuard<'_, crate::fs::Fs> {
        self.fs.lock().unwrap_or_else(|poison| poison.into_inner())
    }
    /// The server's create pipeline shape: stage an O_TMPFILE-like inode,
    /// publish it as a dirent, close the handle.
    fn create_open(&self, path: &str) -> Result<u64> {
        let root = Identity::root();
        let mut fs = self.lock();
        let (ino, fh) = fs.create_stage(path, &root)?;
        let stat = fs.publish_stage(ino, path, &root)?;
        fs.close(fh, &root)?;
        Ok(stat.ino)
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1e3
}

/// (RSS, VmHWM) in MiB, process-wide.
fn rss_mib() -> (f64, f64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| -> f64 {
        status
            .lines()
            .find_map(|line| {
                line.strip_prefix(name)
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|value| value.parse::<u64>().ok())
            })
            .unwrap_or(0) as f64
            / 1024.0
    };
    (field("VmRSS:"), field("VmHWM:"))
}

/// One checkpoint round in the server loop shape, plus the segment size
/// distribution of the manifest it published.
#[derive(Default)]
struct RoundStat {
    label: String,
    ok: bool,
    skipped: bool,
    errno: i32,
    capture_ms: f64,
    persist_ms: f64,
    encode_ms: f64,
    segment_encode_ms: f64,
    segment_put_ms: f64,
    root_put_ms: f64,
    live_ms: f64,
    segments_put: u64,
    segments_dedup: u64,
    segments_reused: u64,
    new_seg_puts: usize,
    new_seg_bytes: u64,
    manifest: Option<ManifestStat>,
    rss_before: (f64, f64),
    rss_after_capture: (f64, f64),
    rss_after_persist: (f64, f64),
}

#[derive(Default, Clone)]
struct ManifestStat {
    segments: usize,
    stored: u64,
    logical: u64,
    /// (first_ino, count, logical bytes) per segment, sorted largest first.
    rows: Vec<(u64, u64, u64)>,
}

fn read_manifest(backend: &MemBackend) -> Option<ManifestStat> {
    // metadata/current holds the 64-hex digest of the root object.
    let pointer = backend.object("metadata/current")?;
    let digest = String::from_utf8(pointer).ok()?;
    let bytes = backend.object(&format!("metadata/{digest}"))?;
    if !checkpoint_codec::is_v2(&bytes) {
        return None;
    }
    let manifest: checkpoint_segments::CheckpointManifest =
        checkpoint_codec::decode_v2(&bytes, 512 << 20).ok()?;
    let mut stat = ManifestStat {
        segments: manifest.inodes.len(),
        ..ManifestStat::default()
    };
    for segment in &manifest.inodes {
        // The v2 envelope header carries the true uncompressed byte count
        // (magic + u64 LE), regardless of the segment's digest.
        let object = backend.object(&checkpoint_segments::segment_key(&segment.digest))?;
        let logical = (object.len() >= 16)
            .then(|| {
                u64::from_le_bytes(object[8..16].try_into().expect("fixed header"))
            })
            .unwrap_or(0);
        stat.stored += object.len() as u64;
        stat.logical += logical;
        stat.rows.push((segment.first_ino, segment.count, logical));
    }
    stat.rows.sort_by_key(|row| std::cmp::Reverse(row.2));
    Some(stat)
}

fn checkpoint_round(rig: &Rig, label: &str) -> RoundStat {
    let mut stat = RoundStat {
        label: label.to_owned(),
        ..RoundStat::default()
    };
    stat.rss_before = rss_mib();
    let capture_started = Instant::now();
    let prepared = {
        let mut fs = rig.lock();
        match fs.prepare_checkpoint() {
            Ok(prepared) => prepared,
            Err(error) => {
                stat.capture_ms = ms(capture_started.elapsed());
                stat.errno = error.code;
                eprintln!("round {label}: prepare failed errno={} {}", error.code, error.message);
                return stat;
            }
        }
    };
    stat.capture_ms = ms(capture_started.elapsed());
    stat.rss_after_capture = rss_mib();
    let Some(mut prepared) = prepared else {
        stat.ok = true;
        stat.skipped = true;
        println!("round {label:<16} skipped (no pending change)");
        return stat;
    };
    let generation = prepared.generation();
    let puts_before = rig.backend.put_count();
    let persist_started = Instant::now();
    let (result, timings) = prepared.persist_timed();
    stat.persist_ms = ms(persist_started.elapsed());
    stat.rss_after_persist = rss_mib();
    stat.ok = result.is_ok();
    if let Err(error) = &result {
        stat.errno = error.code;
        eprintln!("round {label}: persist failed errno={} {}", error.code, error.message);
    }
    stat.encode_ms = ms(timings.encode);
    stat.segment_encode_ms = ms(timings.segment_encode);
    stat.segment_put_ms = ms(timings.segment_put);
    stat.root_put_ms = ms(timings.root_put);
    stat.live_ms = ms(timings.live);
    stat.segments_put = timings.segments_put;
    stat.segments_dedup = timings.segments_dedup;
    stat.segments_reused = timings.segments_reused;
    {
        let mut fs = rig.lock();
        fs.finish_checkpoint(generation, result.is_ok());
    }
    for (key, bytes) in rig.backend.puts_since(puts_before) {
        if key.starts_with("metadata/seg/") {
            stat.new_seg_puts += 1;
            stat.new_seg_bytes += bytes as u64;
        }
    }
    if stat.ok {
        stat.manifest = read_manifest(&rig.backend);
    }
    stat
}

fn print_round(stat: &RoundStat) {
    println!(
        "round {:<18} ok={} skip={} errno={} capture={:7.1}ms persist={:8.1}ms capture_lock+rss={:.0}/{:.0}MiB peak={:.0}MiB phases(seg_encode={:.1} seg_put={:.1} root_put={:.1} live={:.1}) seg put/dedup/reused={}/{}/{} new_seg_puts={} new_seg_stored={}",
        stat.label,
        stat.ok,
        stat.skipped,
        stat.errno,
        stat.capture_ms,
        stat.persist_ms,
        stat.rss_after_capture.0,
        stat.rss_after_capture.1,
        stat.rss_after_persist.1,
        stat.segment_encode_ms,
        stat.segment_put_ms,
        stat.root_put_ms,
        stat.live_ms,
        stat.segments_put,
        stat.segments_dedup,
        stat.segments_reused,
        stat.new_seg_puts,
        stat.new_seg_bytes,
    );
    if let Some(manifest) = &stat.manifest {
        let mut logical: Vec<u64> = manifest.rows.iter().map(|row| row.2).collect();
        logical.sort_unstable();
        let median = logical.get(logical.len() / 2).copied().unwrap_or(0);
        let largest: Vec<String> = manifest
            .rows
            .iter()
            .take(4)
            .map(|(first, count, bytes)| format!("{first}+{count}:{bytes}"))
            .collect();
        println!(
            "  manifest segments={} stored={} logical={} seg_logical min/median/max={}/{}/{} largest(first_ino+count:logical)={:?}",
            manifest.segments,
            manifest.stored,
            manifest.logical,
            logical.first().copied().unwrap_or(0),
            median,
            logical.last().copied().unwrap_or(0),
            largest,
        );
    }
}

/// JSON size of the whole tree plus per-width-range sizes: the quantity the
/// segment encoder bounds. The flat shape's range holding the big directory
/// inode grows with the directory even when every file is empty.
fn json_probe(rig: &Rig, width: u64) {
    let fs = rig.lock();
    let tree = fs.tree();
    let bytes = serde_json::to_vec(tree).unwrap().len() as u64;
    println!(
        "json-probe shape tree inodes={} logical_bytes={} bytes_per_inode={:.0}",
        tree.inodes.len(),
        bytes,
        bytes as f64 / tree.inodes.len().max(1) as f64,
    );
    let mut worst = (0u64, 0u64, 0usize);
    let mut total = 0u64;
    let mut ranges = 0usize;
    let mut start = 0u64;
    while start <= tree.next_ino {
        let end = start + width;
        let map: BTreeMap<u64, &Inode> = tree
            .inodes
            .range(start..end)
            .map(|(ino, inode)| (*ino, inode.as_ref()))
            .collect();
        if map.is_empty() {
            start = end;
            continue;
        }
        ranges += 1;
        // ~40 B for the TreeSegment v/minor/first_ino envelope.
        let bytes = serde_json::to_vec(&map).unwrap().len() as u64 + 40;
        total += bytes;
        if bytes > worst.1 {
            worst = (start, bytes, map.len());
        }
        start = end;
    }
    println!(
        "json-range width={width} ranges={ranges} ranges_total_bytes={total} worst_start={} worst_bytes={} worst_inodes={}",
        worst.0, worst.1, worst.2
    );
}

fn shape_flat(rig: &Rig, n: usize) {
    let root = Identity::root();
    rig.lock().create("/bench", Kind::Dir, 0o755, &root, None).unwrap();
    let started = Instant::now();
    for index in 0..n {
        rig.create_open(&format!("/bench/e{index:07}")).unwrap();
    }
    println!(
        "build flat n={n} took={:.0}ms rate={:.0}/s",
        ms(started.elapsed()),
        n as f64 / started.elapsed().as_secs_f64(),
    );
}

fn shape_tree(rig: &Rig, dirs: usize, files_per_dir: usize) {
    let root = Identity::root();
    rig.lock().create("/bench", Kind::Dir, 0o755, &root, None).unwrap();
    let started = Instant::now();
    for d in 0..dirs {
        rig.lock()
            .create(&format!("/bench/d{d:04}"), Kind::Dir, 0o755, &root, None)
            .unwrap();
        for f in 0..files_per_dir {
            rig.create_open(&format!("/bench/d{d:04}/e{f:07}")).unwrap();
        }
    }
    let total = dirs * (files_per_dir + 1);
    println!(
        "build tree dirs={dirs} files_per_dir={files_per_dir} inodes={total} took={:.0}ms rate={:.0}/s",
        ms(started.elapsed()),
        total as f64 / started.elapsed().as_secs_f64(),
    );
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn run_shape(
    kind: &str,
    n: usize,
    dirs: usize,
    files_per_dir: usize,
    width: u64,
    parallel: u64,
    json: bool,
) {
    println!("== shape {kind} width={width} parallel={parallel} ==");
    let rig = Rig::new(kind, width, parallel);
    match kind {
        "flat" => shape_flat(&rig, n),
        "tree" => shape_tree(&rig, dirs, files_per_dir),
        other => panic!("unknown SHAPE_KINDS entry {other:?}"),
    }
    if json {
        json_probe(&rig, width);
    }
    let (rss, hwm) = rss_mib();
    println!("after-build rss={rss:.0}MiB peak={hwm:.0}MiB store_bytes={}", rig.backend.object_bytes());

    let full = checkpoint_round(&rig, "full");
    print_round(&full);

    // Minimal change: one more create touches the hot directory inode's
    // range and the tail range; this is the steady-state publish cost.
    rig.create_open("/bench/extra").unwrap();
    let minimal = checkpoint_round(&rig, "minimal-change");
    print_round(&minimal);

    // Quiescent: nothing changed, the loop must publish nothing.
    let quiescent = checkpoint_round(&rig, "quiescent");
    print_round(&quiescent);

    // Storm leg: the create pipeline with a checkpoint every `storm_ckpt`
    // creates, exactly the B10-flat interaction.
    let storm = env_usize("SHAPE_STORM", 10_000);
    let storm_ckpt = env_usize("SHAPE_STORM_CKPT", 1_000).max(1);
    if storm > 0 {
        let started = Instant::now();
        let mut rounds = Vec::new();
        for index in 0..storm {
            if kind == "flat" {
                rig.create_open(&format!("/bench/s{index:07}")).unwrap();
            } else {
                rig.create_open(&format!("/bench/d{:04}/s{index:07}", index % dirs))
                    .unwrap();
            }
            if (index + 1) % storm_ckpt == 0 {
                rounds.push(checkpoint_round(&rig, &format!("storm-{}", index + 1)));
            }
        }
        println!(
            "storm creates={storm} every={storm_ckpt} took={:.0}ms rate={:.0}/s",
            ms(started.elapsed()),
            storm as f64 / started.elapsed().as_secs_f64(),
        );
        for round in &rounds {
            print_round(round);
        }
    }
    let (rss, hwm) = rss_mib();
    println!("after-rounds rss={rss:.0}MiB peak={hwm:.0}MiB store_bytes={}", rig.backend.object_bytes());
    let durable = {
        let fs = rig.lock();
        (fs.durable_generation(), fs.tree().generation)
    };
    println!("generations durable={} tree={}", durable.0, durable.1);
}

#[test]
#[ignore = "capture window breakdown; run with --ignored --nocapture --test-threads=1 ckpt_capture_breakdown"]
fn ckpt_capture_breakdown() {
    let n = env_usize("SHAPE_N", 1_000_000);
    let dirs = env_usize("SHAPE_DIRS", 1_000);
    let files_per_dir = env_usize("SHAPE_FILES_PER_DIR", 1_000);
    let kind = std::env::var("SHAPE_KINDS").unwrap_or_else(|_| "flat".to_owned());
    let width = std::env::var("SHAPE_WIDTH")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(65_536u64);
    let parallel = 8u64;
    println!("capture-breakdown kind={kind} n={n} width={width}");
    let rig = Rig::new(&format!("breakdown-{kind}"), width, parallel);
    match kind.as_str() {
        "flat" => shape_flat(&rig, n),
        "tree" => shape_tree(&rig, dirs, files_per_dir),
        other => panic!("unknown SHAPE_KINDS entry {other:?}"),
    }
    // 1) The frozen inode-map clone the capture pays under the fs lock.
    let started = Instant::now();
    let clone = {
        let fs = rig.lock();
        fs.tree().clone()
    };
    let clone_ms = ms(started.elapsed());
    let inodes = clone.inodes.len();
    drop(clone);
    // 2) The serial live-set visit (checkpoint_chunks) the capture pays
    //    under the fs lock whenever volatile/pack state is enabled.
    let started = Instant::now();
    let hashes = {
        let fs = rig.lock();
        let mut hashes = std::collections::BTreeSet::new();
        for inode in fs.tree().inodes.values() {
            hashes.extend(inode.chunk_hashes().cloned());
        }
        hashes
    };
    let live_ms = ms(started.elapsed());
    // 3) The copy-on-write clone the *first* mutation of a directory pays
    //    while a frozen capture still shares its `children` Arc: an
    //    O(children) BTreeMap copy, once per capture window.
    let (children_clone_ms, children) = {
        let fs = rig.lock();
        let bench = fs.resolve("/bench", &Identity::root()).unwrap();
        let inode = fs.inode(bench).unwrap();
        let started = Instant::now();
        let clone = inode.children.as_ref().clone();
        (ms(started.elapsed()), clone.len())
    };
    // 4) The sharded live-set visit the capture now uses (`pin_pending_capture`
    //    shares the exact sharding parameters with `capture_full_checkpoint`).
    let parallel_visit_ms = {
        let started = Instant::now();
        rig.lock().pin_pending_capture("probe").unwrap();
        let elapsed = ms(started.elapsed());
        rig.lock().unpin_pending_capture("probe");
        elapsed
    };
    // 5) End-to-end capture.
    let started = Instant::now();
    let prepared = {
        let mut fs = rig.lock();
        fs.prepare_checkpoint().unwrap()
    };
    let capture_ms = ms(started.elapsed());
    println!(
        "capture-breakdown inodes={inodes} tree_clone={clone_ms:.1}ms live_visit_serial={live_ms:.1}ms live_visit_parallel={parallel_visit_ms:.1}ms (hashes={}) children_cow_clone={children_clone_ms:.1}ms (children={children}) prepare_checkpoint={capture_ms:.1}ms",
        hashes.len()
    );
    if let Some(mut prepared) = prepared {
        let generation = prepared.generation();
        let (result, timings) = prepared.persist_timed();
        println!(
            "capture-breakdown persist ok={} total seg_encode={:.0}ms seg_put={:.0}ms root={:.1}ms",
            result.is_ok(),
            ms(timings.segment_encode),
            ms(timings.segment_put),
            ms(timings.root_put),
        );
        rig.lock().finish_checkpoint(generation, result.is_ok());
    }
}

/// Encoder micro-benchmark: where does one segment's encode time go —
/// serde_json serialization or the zlib envelope? Also compares the owned
/// `TreeSegment` path against the streaming `TreeSegmentView`.
#[test]
#[ignore = "encoder micro; run with --ignored --nocapture ckpt_encode_micro"]
fn ckpt_encode_micro() {
    let count = env_usize("SHAPE_SEG_INODES", 65_536);
    let identity = Identity::root();
    let mut map: BTreeMap<u64, Arc<Inode>> = BTreeMap::new();
    for ino in 3..3 + count as u64 {
        map.insert(ino, Arc::new(Inode::new(ino, Kind::File, 0o644, &identity)));
    }
    let first_ino = 0u64;
    let end_ino = 3 + count as u64;
    let started = Instant::now();
    let plain = serde_json::to_vec(&map).unwrap();
    let json_ms = ms(started.elapsed());
    let started = Instant::now();
    let encoded = checkpoint_codec::encode_raw_v2(&plain, 512 << 20).unwrap();
    let deflate_ms = ms(started.elapsed());    let segment = checkpoint_segments::TreeSegment {
        v: checkpoint_segments::VERSION,
        minor: checkpoint_segments::WRITE_MINOR,
        first_ino,
        inodes: map.clone(),
    };
    let started = Instant::now();
    let owned = checkpoint_codec::encode_v2(&segment, 512 << 20).unwrap();
    let owned_ms = ms(started.elapsed());
    let started = Instant::now();
    let view = checkpoint_codec::encode_v2(
        &checkpoint_segments::TreeSegmentView {
            v: checkpoint_segments::VERSION,
            minor: checkpoint_segments::WRITE_MINOR,
            first_ino,
            inodes: &map,
            end_ino,
        },
        512 << 20,
    )
    .unwrap();
    let view_ms = ms(started.elapsed());
    assert_eq!(owned, view, "streaming view must be byte-identical");
    let segment_json = serde_json::to_vec(&segment).unwrap().len();
    // `logical_size` only recognizes the v1 magic (`DTFSZ001`); for the v2
    // envelope it reports the stored length. The per-segment logical bound is
    // still enforced inside `encode_v2`/`decode_v2` from the DTFSC002 header.
    assert_eq!(checkpoint_codec::logical_size(&owned).unwrap(), owned.len());
    let decoded: checkpoint_segments::TreeSegment =
        checkpoint_codec::decode_v2(&owned, 512 << 20).unwrap();
    assert_eq!(decoded.inodes.len(), count);
    println!(
        "encode-micro inodes={count} json={}B segment_json={segment_json}B json_ms={json_ms:.1} raw_deflate_ms={deflate_ms:.1} ({:.1} MB/s) deflated={}B owned_encode_ms={owned_ms:.1} view_encode_ms={view_ms:.1} stored={}B",
        plain.len(),
        plain.len() as f64 / deflate_ms / 1e3,
        encoded.len(),
        owned.len(),
    );
}

#[test]
#[ignore = "checkpoint shape benchmark; run with --ignored --nocapture --test-threads=1 ckpt_shape_bench"]
fn ckpt_shape_bench() {
    let kinds: Vec<String> = std::env::var("SHAPE_KINDS")
        .unwrap_or_else(|_| "flat,tree".to_owned())
        .split(',')
        .map(|part| part.trim().to_owned())
        .filter(|part| !part.is_empty())
        .collect();
    let n = env_usize("SHAPE_N", 1_000_000);
    let dirs = env_usize("SHAPE_DIRS", 1_000);
    let files_per_dir = env_usize("SHAPE_FILES_PER_DIR", 1_000);
    let width = std::env::var("SHAPE_WIDTH")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(65_536u64);
    let parallel = std::env::var("SHAPE_PARALLEL")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(8u64);
    let json = std::env::var("SHAPE_JSON").ok().as_deref() == Some("1");
    let mem = std::env::var("SHAPE_MEM").ok().as_deref() != Some("0");
    println!(
        "ckpt_shape kinds={kinds:?} n={n} dirs={dirs} files_per_dir={files_per_dir} width={width} parallel={parallel} json={json} mem={mem}",
    );
    for kind in &kinds {
        run_shape(kind, n, dirs, files_per_dir, width, parallel, json);
    }
}
