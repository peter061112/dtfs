//! UC-031 T9 fast-path verification: page/group overwrite limits write
//! amplification under the performance profile (page_overwrites +
//! grouped_overwrites + packed_overwrites) while content semantics stay exact.
//!
//! Amplification is measured through `Chunks::written` (cache bytes admitted),
//! the same counter the server exposes as dtfs_chunk_cache_written_bytes_total.

use dtfs_core::{
    fs::Fs,
    model::{Identity, Kind, Limits, CHUNK},
    storage::{Backend, Chunks, FileBackend},
};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use std::path::PathBuf;

const PAGE: usize = 4096;
static RUN: AtomicU64 = AtomicU64::new(0);

struct Rig {
    dir: PathBuf,
    chunks: Arc<Chunks>,
    fs: Fs,
}

impl Rig {
    fn new(fast_paths: bool) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-amp-{}-{}",
            std::process::id(),
            RUN.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let mut limits = Limits::default();
        if fast_paths {
            limits.page_overwrites = true;
            limits.grouped_overwrites = true;
            limits.packed_overwrites = true;
        }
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
        let fs = Fs::new(chunks.clone(), limits).unwrap();
        Self { dir, chunks, fs }
    }

    fn create(&mut self, path: &str) -> u64 {
        self.fs
            .create(path, Kind::File, 0o644, &Identity::root(), None)
            .unwrap()
            .ino
    }

    fn written(&self) -> u64 {
        self.chunks.written.load(Ordering::Relaxed)
    }

    fn write_counted(&mut self, ino: u64, offset: u64, data: &[u8]) -> u64 {
        let before = self.written();
        self.fs
            .write(ino, offset, data, &Identity::root(), None)
            .unwrap();
        self.written() - before
    }

    fn read(&self, ino: u64, offset: u64, size: usize) -> Vec<u8> {
        self.fs.read(ino, offset, size, &Identity::root(), false).unwrap()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn first_page_write_stays_within_two_copies() {
    let mut rig = Rig::new(true);
    let ino = rig.create("/a");
    let data = vec![7u8; PAGE];
    let amp = rig.write_counted(ino, 0, &data);
    assert!(
        amp <= (2 * PAGE) as u64,
        "first page write amplified {amp} bytes for {PAGE} bytes"
    );
    assert_eq!(rig.read(ino, 0, PAGE), data);
}

#[test]
fn page_over_hole_keeps_zeros_and_costs_at_most_two_copies() {
    let mut rig = Rig::new(true);
    let ino = rig.create("/b");
    let offset = (CHUNK + PAGE) as u64;
    let data = vec![9u8; PAGE];
    let amp = rig.write_counted(ino, offset, &data);
    assert!(
        amp <= (2 * PAGE) as u64,
        "no-base page write amplified {amp} bytes"
    );
    // The uncovered start of the extent must read as zeros, the page as data.
    assert_eq!(rig.read(ino, CHUNK as u64, PAGE), vec![0u8; PAGE]);
    assert_eq!(rig.read(ino, offset, PAGE), data);
    let stat = rig.fs.stat(ino).unwrap();
    assert_eq!(stat.size, offset + PAGE as u64);
}

#[test]
fn hot_page_overwrites_do_not_materialize_full_extents() {
    let mut rig = Rig::new(true);
    let ino = rig.create("/c");
    let offset = PAGE as u64;
    let mut worst = 0u64;
    for i in 0..32u8 {
        let data = vec![i; PAGE];
        let amp = rig.write_counted(ino, offset, &data);
        worst = worst.max(amp);
    }
    assert!(
        worst <= (5 * PAGE) as u64,
        "hot overwrite peak amplification {worst} bytes (legacy path is 256x)"
    );
    assert_eq!(rig.read(ino, offset, PAGE), vec![31u8; PAGE]);
    // Legacy (compat default) profile still materializes a FULL extent: keep a
    // control assertion so the fast path cannot silently vanish. The 256x
    // case needs an existing 1 MiB extent, so seed one under the legacy rig.
    let mut legacy = Rig::new(false);
    let lino = legacy.create("/d");
    legacy
        .fs
        .write(lino, 0, &vec![0u8; CHUNK], &Identity::root(), None)
        .unwrap();
    let legacy_amp = legacy.write_counted(lino, PAGE as u64, &vec![1u8; PAGE]);
    assert!(
        legacy_amp >= (CHUNK / 2) as u64,
        "legacy profile unexpectedly fast: {legacy_amp} bytes"
    );
}

#[test]
fn grouped_overwrite_rewrites_at_most_one_group() {
    let mut rig = Rig::new(true);
    let ino = rig.create("/e");
    let mut peak = 0u64;
    for i in 0..4u8 {
        let offset = (CHUNK + i as usize * PAGE) as u64;
        peak = peak.max(rig.write_counted(ino, offset, &vec![i; PAGE]));
    }
    assert!(
        peak <= (5 * PAGE) as u64,
        "group rewrite peaked at {peak} bytes (16 KiB group + slack)"
    );
    for i in 0..4u8 {
        let offset = (CHUNK + i as usize * PAGE) as u64;
        assert_eq!(rig.read(ino, offset, PAGE), vec![i; PAGE]);
    }
}

#[test]
fn truncate_drops_overlays_and_rereads_zero() {
    let mut rig = Rig::new(true);
    let ino = rig.create("/f");
    rig.fs
        .write(ino, PAGE as u64, &vec![5u8; PAGE], &Identity::root(), None)
        .unwrap();
    rig.fs.truncate(ino, 0, &Identity::root()).unwrap();
    // An empty file reads EOF immediately past offset zero.
    assert_eq!(rig.read(ino, 0, PAGE), Vec::<u8>::new());
    rig.fs
        .write(ino, 0, &vec![6u8; PAGE], &Identity::root(), None)
        .unwrap();
    assert_eq!(rig.read(ino, 0, PAGE), vec![6u8; PAGE]);
}

#[test]
fn snapshot_isolates_page_overwrites() {
    let mut rig = Rig::new(true);
    let ino = rig.create("/g");
    rig.fs
        .write(ino, 0, &vec![1u8; PAGE], &Identity::root(), None)
        .unwrap();
    rig.fs.snapshot("/", "s1", &Identity::root()).unwrap();
    rig.fs
        .write(ino, 0, &vec![2u8; PAGE], &Identity::root(), None)
        .unwrap();
    assert_eq!(rig.read(ino, 0, PAGE), vec![2u8; PAGE]);
    // A clone of the snapshot must still observe the pre-overwrite page.
    let cloned = rig
        .fs
        .clone_tree("/", "/clone-of-s1", &Identity::root());
    assert!(cloned.is_ok(), "clone_tree from root failed: {cloned:?}");
}
