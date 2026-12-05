use super::*;
use model::*;
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Condvar, Mutex, Weak,
    },
    time::Duration,
};
use storage::{Backend, Chunks, FileBackend};
static RUN: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    dir: PathBuf,
    fs: fs::Fs,
}
impl Fixture {
    fn new() -> Self {
        Self::with_limits(Limits::default())
    }
    fn with_limits(limits: Limits) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-unit-{}-{}",
            std::process::id(),
            RUN.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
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
        let fs = fs::Fs::new(chunks, limits).unwrap();
        Self { dir, fs }
    }
    fn file(&mut self, path: &str) -> u64 {
        self.fs
            .create(path, Kind::File, 0o644, &Identity::root(), None)
            .unwrap()
            .ino
    }
    fn reopen(&mut self) {
        self.reopen_with_limits(Limits::default());
    }
    fn reopen_with_limits(&mut self, limits: Limits) {
        let backend: Arc<dyn Backend> =
            Arc::new(FileBackend::new(self.dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                self.dir.join(format!(
                    "cache-reopen-{}",
                    RUN.fetch_add(1, Ordering::Relaxed)
                )),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        self.fs = fs::Fs::new(chunks, limits).unwrap();
        assert!(self.fs.recover().unwrap());
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn assert_logical_usage(fs: &fs::Fs, expected: u64) {
    let independent_total = fs
        .tree
        .inodes
        .values()
        .filter(|node| node.stat.kind == Kind::File)
        .map(|node| node.stat.size)
        .sum::<u64>();
    assert_eq!(independent_total, expected);
    assert_eq!(fs.logical_used(), independent_total);
}

#[test]
fn raw_extent_staging_leaves_namespace_available_and_rechecks_current_layout() {
    let mut fixture = Fixture::new();
    let root = Identity::root();
    let ino = fixture.file("/extent");
    let old = vec![3; CHUNK];
    let replacement = vec![4; CHUNK];
    let neighbor = vec![5; CHUNK];
    fixture.fs.write(ino, 0, &old, &root, None).unwrap();
    fixture.fs.sync().unwrap();
    let chunks = Arc::clone(&fixture.fs.chunks);

    let namespace = Mutex::new(&mut fixture.fs);
    let staged = std::thread::scope(|scope| {
        let payload = fs::RawExtentData::new(0, &replacement).unwrap();
        let prepared = namespace
            .lock()
            .unwrap()
            .prepare_raw_extent_write(ino, 0, payload, &root, None)
            .unwrap()
            .unwrap();
        let disk = chunks.lock_disk_for_test();
        let (entered, ready) = std::sync::mpsc::channel();
        let store = scope.spawn(move || {
            entered.send(()).unwrap();
            prepared.store()
        });
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        {
            let mut fs = namespace.lock().unwrap();
            assert_eq!(fs.read(ino, 0, CHUNK, &root, false).unwrap(), old);
            fs.create("/unrelated", Kind::File, 0o600, &root, None)
                .unwrap();
        }
        drop(disk);
        store.join().unwrap()
    });
    drop(namespace);

    fixture.fs.gc().unwrap();
    let hash = storage::digest(&replacement);
    assert!(fixture.dir.join("cache").join(&hash).is_file());
    fixture.fs.sync().unwrap();
    assert_eq!(
        chunks
            .backend()
            .get(&format!("chunks/{hash}"), CHUNK)
            .unwrap_err()
            .code,
        libc::ENOENT
    );
    fixture.fs.truncate(ino, 0, &root).unwrap();
    fixture
        .fs
        .write(ino, CHUNK as u64, &neighbor, &root, None)
        .unwrap();
    assert_eq!(
        fixture
            .fs
            .commit_raw_extent_write(staged, &root, None)
            .unwrap(),
        Some(CHUNK)
    );
    assert_logical_usage(&fixture.fs, 2 * CHUNK as u64);
    fixture.fs.sync().unwrap();
    fixture.reopen();
    assert_eq!(
        fixture.fs.read(ino, 0, 2 * CHUNK, &root, false).unwrap(),
        [replacement, neighbor].concat()
    );
}

#[test]
fn raw_extent_staging_rechecks_quota_after_rename_and_excludes_append() {
    let mut fixture = Fixture::new();
    let root = Identity::root();
    let ino = fixture.file("/extent");
    let old = vec![3; CHUNK];
    let replacement = vec![4; CHUNK];
    fixture.fs.write(ino, 0, &old, &root, None).unwrap();
    fixture
        .fs
        .create("/limited", Kind::Dir, 0o755, &root, None)
        .unwrap();
    fixture
        .fs
        .quota_set("/limited", CHUNK as u64, &root)
        .unwrap();

    let offset = CHUNK as u64;
    let payload = fs::RawExtentData::new(offset, &replacement).unwrap();
    let staged = fixture
        .fs
        .prepare_raw_extent_write(ino, offset, payload, &root, None)
        .unwrap()
        .unwrap()
        .store();
    fixture
        .fs
        .rename("/extent", "/limited/extent", 0, &root)
        .unwrap();
    assert_eq!(
        fixture
            .fs
            .commit_raw_extent_write(staged, &root, None)
            .unwrap_err()
            .code,
        libc::EDQUOT
    );
    assert_eq!(fixture.fs.stat(ino).unwrap().size, CHUNK as u64);
    assert_eq!(fixture.fs.read(ino, 0, CHUNK, &root, false).unwrap(), old);

    let append = fixture
        .fs
        .open(ino, libc::O_WRONLY | libc::O_APPEND, &root)
        .unwrap();
    let payload = fs::RawExtentData::new(offset, &replacement).unwrap();
    assert!(fixture
        .fs
        .prepare_raw_extent_write(ino, offset, payload, &root, Some(append))
        .unwrap()
        .is_none());
}

#[test]
fn shared_raw_extent_keeps_the_receive_allocation_across_commit() {
    let mut f = Fixture::with_limits(Limits {
        volatile_raw_extents: true,
        hot_bytes: 4 * CHUNK as u64,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/extent");
    let old = vec![3; CHUNK];
    f.fs.write(ino, 0, &old, &root, None).unwrap();
    let disk_before = f.fs.chunks.disk_used();

    let mut receive_buffer = Vec::with_capacity(CHUNK + 4096);
    receive_buffer.resize(CHUNK, 4);
    let receive = Arc::new(receive_buffer);
    let hash = storage::digest(receive.as_slice());
    let payload = fs::RawExtentData::from_shared(0, &receive).unwrap();
    let staged =
        f.fs.prepare_raw_extent_write(ino, 0, payload, &root, None)
            .unwrap()
            .unwrap()
            .store();
    assert!(staged.used_volatile());
    assert_eq!(f.fs.chunks.disk_used(), disk_before);
    assert_eq!(
        f.fs.chunks.volatile_used().unwrap(),
        receive.capacity() as u64
    );
    assert!(Arc::ptr_eq(&f.fs.chunks.get(&hash).unwrap(), &receive));
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), old);

    // The commit must publish against the layout that now exists, preserving
    // the neighbor that was written after the original extent was prepared.
    f.fs.truncate(ino, 0, &root).unwrap();
    let neighbor = vec![5; CHUNK];
    f.fs.write(ino, CHUNK as u64, &neighbor, &root, None)
        .unwrap();
    let generation = f.fs.tree.generation;
    assert_eq!(
        f.fs.commit_raw_extent_write(staged, &root, None).unwrap(),
        Some(CHUNK)
    );
    assert_eq!(f.fs.tree.generation, generation + 1);
    assert!(Arc::ptr_eq(&f.fs.chunks.get(&hash).unwrap(), &receive));
    assert_logical_usage(&f.fs, 2 * CHUNK as u64);

    f.fs.sync().unwrap();
    assert_eq!(f.fs.chunks.volatile_used().unwrap(), 0);
    f.reopen();
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), *receive);
    assert_eq!(
        f.fs.read(ino, CHUNK as u64, CHUNK, &root, false).unwrap(),
        neighbor
    );
}

#[test]
fn shared_raw_extent_spills_for_full_or_oversized_receive_buffers() {
    for oversized in [false, true] {
        let mut f = Fixture::with_limits(Limits {
            volatile_raw_extents: true,
            hot_bytes: 2 * CHUNK as u64,
            ..Limits::default()
        });
        let root = Identity::root();
        let retained = if oversized {
            None
        } else {
            let first = f.file("/retained");
            let data = Arc::new(vec![7; CHUNK]);
            let staged =
                f.fs.prepare_raw_extent_write(
                    first,
                    0,
                    fs::RawExtentData::from_shared(0, &data).unwrap(),
                    &root,
                    None,
                )
                .unwrap()
                .unwrap()
                .store();
            assert!(staged.used_volatile());
            assert_eq!(
                f.fs.commit_raw_extent_write(staged, &root, None).unwrap(),
                Some(CHUNK)
            );
            Some((first, data))
        };
        let volatile_before = f.fs.chunks.volatile_used().unwrap();
        assert_eq!(volatile_before, if oversized { 0 } else { CHUNK as u64 });

        let ino = f.file("/spill");
        let mut buffer = Vec::with_capacity(if oversized { CHUNK + 1 } else { CHUNK });
        buffer.resize(CHUNK, 9);
        let receive = Arc::new(buffer);
        let hash = storage::digest(receive.as_slice());
        let staged =
            f.fs.prepare_raw_extent_write(
                ino,
                0,
                fs::RawExtentData::from_shared(0, &receive).unwrap(),
                &root,
                None,
            )
            .unwrap()
            .unwrap()
            .store();
        assert!(!staged.used_volatile());
        assert_eq!(f.fs.chunks.volatile_used().unwrap(), volatile_before);
        assert_eq!(f.fs.chunks.disk_used(), CHUNK as u64);
        assert_eq!(
            std::fs::read(f.dir.join("cache").join(hash)).unwrap(),
            *receive
        );
        assert_eq!(
            f.fs.commit_raw_extent_write(staged, &root, None).unwrap(),
            Some(CHUNK)
        );
        f.fs.sync().unwrap();
        f.reopen();
        assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), *receive);
        if let Some((first, data)) = retained {
            assert_eq!(f.fs.read(first, 0, CHUNK, &root, false).unwrap(), *data);
        }
    }
}

#[test]
fn shared_raw_extent_rechecks_quota_before_publication() {
    let mut f = Fixture::with_limits(Limits {
        volatile_raw_extents: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/extent");
    let old = vec![3; CHUNK];
    f.fs.write(ino, 0, &old, &root, None).unwrap();
    f.fs.create("/limited", Kind::Dir, 0o755, &root, None)
        .unwrap();
    f.fs.quota_set("/limited", CHUNK as u64, &root).unwrap();

    let receive = Arc::new(vec![4; CHUNK]);
    let offset = CHUNK as u64;
    let stage = |fs: &mut fs::Fs| {
        fs.prepare_raw_extent_write(
            ino,
            offset,
            fs::RawExtentData::from_shared(offset, &receive).unwrap(),
            &root,
            None,
        )
        .unwrap()
        .unwrap()
        .store()
    };
    let staged = stage(&mut f.fs);
    assert!(staged.used_volatile());
    f.fs.rename("/extent", "/limited/extent", 0, &root).unwrap();
    let generation = f.fs.tree.generation;
    assert_eq!(
        f.fs.commit_raw_extent_write(staged, &root, None)
            .unwrap_err()
            .code,
        libc::EDQUOT
    );
    assert_eq!(f.fs.tree.generation, generation);
    assert_eq!(f.fs.stat(ino).unwrap().size, offset);
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), old);

    f.fs.quota_set("/limited", 2 * offset, &root).unwrap();
    let retry = stage(&mut f.fs);
    assert_eq!(
        f.fs.commit_raw_extent_write(retry, &root, None).unwrap(),
        Some(CHUNK)
    );
    assert_eq!(f.fs.stat(ino).unwrap().size, 2 * offset);
    assert_logical_usage(&f.fs, 2 * offset);
    f.fs.sync().unwrap();
    f.reopen();
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), old);
    assert_eq!(
        f.fs.read(ino, offset, CHUNK, &root, false).unwrap(),
        *receive
    );
}

#[test]
fn volatile_raw_extent_pins_pending_bytes_and_spills_when_full() {
    let mut fixture = Fixture::with_limits(Limits {
        volatile_raw_extents: true,
        hot_bytes: 2 * CHUNK as u64,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = fixture.file("/extent");
    let old = vec![1; CHUNK];
    let replacement = vec![2; CHUNK];
    let neighbor = vec![3; CHUNK];
    fixture.fs.write(ino, 0, &old, &root, None).unwrap();
    fixture.fs.sync().unwrap();
    let chunks = Arc::clone(&fixture.fs.chunks);
    let disk_bytes = chunks.disk_used();

    let payload = fs::RawExtentData::new(0, &replacement).unwrap();
    let prepared = fixture
        .fs
        .prepare_raw_extent_write(ino, 0, payload, &root, None)
        .unwrap()
        .unwrap();
    let staged = std::thread::scope(|scope| {
        let disk = chunks.lock_disk_for_test();
        let (ready, pending) = std::sync::mpsc::channel();
        let store = scope.spawn(move || ready.send(prepared.store()).unwrap());
        let staged = pending.recv_timeout(Duration::from_secs(5));
        drop(disk);
        store.join().unwrap();
        staged.expect("volatile staging must complete while the disk lock is held")
    });
    assert!(staged.used_volatile());
    assert_eq!(chunks.volatile_used().unwrap(), CHUNK as u64);
    assert_eq!(chunks.disk_used(), disk_bytes);

    let duplicate = fixture
        .fs
        .prepare_raw_extent_write(
            ino,
            0,
            fs::RawExtentData::new(0, &replacement).unwrap(),
            &root,
            None,
        )
        .unwrap()
        .unwrap()
        .store();
    assert!(duplicate.used_volatile());
    assert_eq!(chunks.disk_used(), disk_bytes);
    assert_eq!(chunks.volatile_used().unwrap(), CHUNK as u64);
    drop(duplicate);

    let replacement_hash = storage::digest(&replacement);
    fixture.file("/checkpoint");
    fixture.fs.gc().unwrap();
    fixture.fs.sync().unwrap();
    assert_eq!(chunks.volatile_used().unwrap(), CHUNK as u64);
    assert_eq!(fixture.fs.read(ino, 0, CHUNK, &root, false).unwrap(), old);
    assert_eq!(
        chunks
            .backend()
            .get(&format!("chunks/{replacement_hash}"), CHUNK)
            .unwrap_err()
            .code,
        libc::ENOENT,
    );

    let offset = CHUNK as u64;
    let payload = fs::RawExtentData::new(offset, &neighbor).unwrap();
    let spilled = fixture
        .fs
        .prepare_raw_extent_write(ino, offset, payload, &root, None)
        .unwrap()
        .unwrap()
        .store();
    assert!(!spilled.used_volatile());
    assert_eq!(chunks.disk_used(), disk_bytes + CHUNK as u64);
    assert_eq!(chunks.volatile_used().unwrap(), CHUNK as u64);
    assert!(chunks.hot_used() <= fixture.fs.limits.hot_bytes);

    assert_eq!(
        fixture
            .fs
            .commit_raw_extent_write(staged, &root, None)
            .unwrap(),
        Some(CHUNK)
    );
    assert_eq!(
        fixture
            .fs
            .commit_raw_extent_write(spilled, &root, None)
            .unwrap(),
        Some(CHUNK)
    );
    fixture.fs.sync().unwrap();
    assert_eq!(chunks.volatile_used().unwrap(), 0);
    fixture.reopen();
    assert_eq!(
        fixture.fs.read(ino, 0, 2 * CHUNK, &root, false).unwrap(),
        [replacement, neighbor].concat()
    );
}

#[test]
fn peer_read_plan_routes_only_published_objects_and_preserves_the_selected_version() {
    let mut fixture = Fixture::with_limits(Limits {
        packed_overwrites: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = fixture.file("/peer");
    let handle = fixture.fs.open(ino, libc::O_RDONLY, &root).unwrap();
    fixture
        .fs
        .write(ino, 0, &vec![3; CHUNK], &root, None)
        .unwrap();
    fixture
        .fs
        .write(ino, CHUNK as u64 * 2, &[7; 32], &root, None)
        .unwrap();
    fixture.fs.write(ino, 0, &[5; 4096], &root, None).unwrap();
    let layout =
        |fs: &fs::Fs, offset, size| fs.plan_peer_read(ino, offset, size, &root, Some(handle));
    assert!(layout(&fixture.fs, 0, 4096).unwrap().is_none());

    let mut pending = fixture.fs.prepare_checkpoint().unwrap().unwrap();
    pending.persist().unwrap();
    assert!(layout(&fixture.fs, 0, 4096).unwrap().is_none());
    fixture.fs.finish_checkpoint(pending.generation(), true);
    let plan = layout(&fixture.fs, 4094, 2 * CHUNK).unwrap().unwrap();
    assert_eq!(plan.size, 2 * CHUNK + 32 - 4094);
    assert_eq!(plan.extents.len(), 3);
    assert!(plan.extents[0].overlay.is_some());
    assert!(plan.extents[1].base.is_none());
    assert_eq!(plan.extents[2].extent_size, 32);
    let expected = fixture.fs.read(ino, 4094, 2 * CHUNK, &root, false).unwrap();
    fixture.fs.write(ino, 0, &[9; 4096], &root, None).unwrap();
    assert!(layout(&fixture.fs, 0, 4096).unwrap().is_none());
    fixture.fs.sync().unwrap();

    let peer = Chunks::new(
        fixture.dir.join("peer"),
        fixture.fs.chunks.backend().clone(),
        CHUNK as u64,
        0,
    )
    .unwrap();
    let mut result = Vec::new();
    for (index, extent) in plan.extents.iter().enumerate() {
        let body = fs::read_peer_extent_body(&peer, extent).unwrap();
        assert_eq!(matches!(&body, fs::PeerReadBody::Shared(_)), index == 2);
        result.extend_from_slice(body.as_ref());
    }
    assert_eq!(result, expected);
    assert_eq!(&result[..4], &[5, 5, 3, 3]);
    assert_eq!(peer.disk_used(), 0);
    let eof = layout(&fixture.fs, u64::MAX, 16).unwrap().unwrap();
    assert_eq!(eof.size, 0);
    assert!(eof.extents.is_empty());
    fixture.fs.close(handle, &root).unwrap();
    assert_eq!(layout(&fixture.fs, 0, 4096).unwrap_err().code, libc::EBADF);
}

#[test]
fn peer_read_body_shares_complete_ranges_and_copies_short_objects_once() {
    let fixture = Fixture::new();
    let chunks = &fixture.fs.chunks;
    let hash = chunks.put(b"abcd").unwrap();
    let backing = chunks.get(&hash).unwrap();
    let mut extent = fs::PeerReadExtent {
        offset: 1,
        size: 2,
        extent_size: 8,
        base: Some(hash),
        overlay: None,
        page: None,
    };
    let body = fs::read_peer_extent_body(chunks, &extent).unwrap();
    let fs::PeerReadBody::Shared(view) = &body else {
        panic!("fully covered base range should borrow the verified bytes");
    };
    assert_eq!(view.as_ref(), b"bc");
    assert_eq!(view.as_ref().as_ptr(), backing[1..].as_ptr());
    assert_eq!(view.backing_capacity(), backing.capacity());
    assert_eq!(body.into_vec().unwrap(), b"bc");

    extent.offset = 2;
    extent.size = 4;
    let before = chunks.reads.load(Ordering::Relaxed);
    let body = fs::read_peer_extent_body(chunks, &extent).unwrap();
    assert!(matches!(&body, fs::PeerReadBody::Owned(_)));
    assert_eq!(body.as_ref(), b"cd\0\0");
    assert_eq!(chunks.reads.load(Ordering::Relaxed) - before, 1);

    extent.offset = 4;
    assert_eq!(fs::read_peer_extent(chunks, &extent).unwrap(), [0; 4]);
}

#[test]
fn peer_read_body_shares_verified_page_subranges() {
    let fixture = Fixture::new();
    let chunks = &fixture.fs.chunks;
    let mut page = [0; 4096];
    page[3..5].copy_from_slice(b"xy");
    let hash = chunks.put(&page).unwrap();
    let backing = chunks.get(&hash).unwrap();
    let extent = fs::PeerReadExtent {
        offset: 4096 + 3,
        size: 2,
        extent_size: 8192,
        base: Some(hash),
        overlay: None,
        page: Some(fs::PeerReadPage {
            pack: None,
            offset: 0,
        }),
    };
    let body = fs::read_peer_extent_body(chunks, &extent).unwrap();
    let fs::PeerReadBody::Shared(view) = &body else {
        panic!("verified page should borrow the requested subrange");
    };
    assert_eq!(view.as_ref(), b"xy");
    assert_eq!(view.as_ref().as_ptr(), backing[3..].as_ptr());
    assert_eq!(fs::read_peer_extent(chunks, &extent).unwrap(), b"xy");
}

#[test]
fn peer_read_layout_rejects_unauthorized_and_malformed_ranges() {
    let missing_hash_field =
        serde_json::json!({"offset":0,"size":1,"extent_size":1,"overlay":null});
    assert!(serde_json::from_value::<fs::PeerReadExtent>(missing_hash_field).is_err());
    let mut fixture = Fixture::new();
    let root = Identity::root();
    let ino = fixture
        .fs
        .create("/private", Kind::File, 0o600, &root, None)
        .unwrap()
        .ino;
    let outsider = Identity {
        uid: 123,
        gid: 123,
        groups: vec![],
    };
    assert_eq!(
        fixture
            .fs
            .plan_peer_read(ino, 0, 1, &outsider, None)
            .unwrap_err()
            .code,
        libc::EACCES
    );
    assert_eq!(
        fixture
            .fs
            .plan_peer_read(ino, 0, 8 * CHUNK + 1, &root, None)
            .unwrap_err()
            .code,
        libc::EFBIG
    );
    let mut extent = fs::PeerReadExtent {
        offset: usize::MAX,
        size: 1,
        extent_size: CHUNK,
        base: None,
        overlay: None,
        page: None,
    };
    assert_eq!(
        fs::read_peer_extent(&fixture.fs.chunks, &extent)
            .unwrap_err()
            .code,
        libc::EINVAL
    );
    extent.offset = 0;
    extent.base = Some("../private".into());
    assert_eq!(
        fs::read_peer_extent(&fixture.fs.chunks, &extent)
            .unwrap_err()
            .code,
        libc::EINVAL
    );
    extent.base = Some("a".repeat(64));
    assert_eq!(
        fs::read_peer_extent(&fixture.fs.chunks, &extent)
            .unwrap_err()
            .code,
        libc::EIO
    );
}

#[test]
fn peer_stage_is_verified_and_keeps_unpersisted_bytes_inside_its_budget() {
    use storage::VerifiedPeerExtent;
    let fixture = Fixture::new();
    let backend = fixture.fs.chunks.backend().clone();
    let cache = Chunks::new(
        fixture.dir.join("staged"),
        backend.clone(),
        2 * CHUNK as u64,
        0,
    )
    .unwrap();
    let data = vec![4; CHUNK];
    let hash = storage::digest(&data);
    assert_eq!(
        VerifiedPeerExtent::new(data.clone(), &"a".repeat(64))
            .err()
            .unwrap()
            .code,
        libc::EINVAL
    );
    assert_eq!(cache.hot_used(), 0);
    let extent = VerifiedPeerExtent::new(data.clone(), &hash).unwrap();
    assert_eq!(cache.stage_verified_peer_write(extent).unwrap(), hash);
    let another = vec![5; CHUNK];
    let another_hash = storage::digest(&another);
    assert_eq!(
        cache
            .stage_verified_peer_write(
                VerifiedPeerExtent::new(another.clone(), &another_hash).unwrap()
            )
            .unwrap_err()
            .code,
        libc::EAGAIN
    );
    assert_eq!(&*cache.get(&hash).unwrap(), &data);
    assert_eq!(cache.disk_used(), 0);
    cache.persist(&hash).unwrap();
    assert_eq!(backend.get(&format!("chunks/{hash}"), CHUNK).unwrap(), data);
    assert_eq!(
        cache
            .stage_verified_peer_write(VerifiedPeerExtent::new(another, &another_hash).unwrap())
            .unwrap(),
        another_hash
    );
}

#[test]
fn staged_commit_checks_authority_and_checkpoint_waits_for_remote_durability() {
    struct StagedBackend {
        durable: FileBackend,
        key: String,
        data: Vec<u8>,
        fail: AtomicBool,
        relays: AtomicU64,
    }
    impl Backend for StagedBackend {
        fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
            if key == self.key {
                self.relays.fetch_add(1, Ordering::Relaxed);
                return Ok(self.data.clone());
            }
            self.durable.get(key, max)
        }
        fn put(&self, key: &str, bytes: &[u8]) -> Result<()> {
            self.durable.put(key, bytes)
        }
        fn name(&self) -> &str {
            "test-stage"
        }
        fn staged_writes(&self) -> bool {
            true
        }
        fn persist_staged(&self, key: &str) -> Result<bool> {
            if key != self.key {
                return Ok(false);
            }
            if self.fail.load(Ordering::Relaxed) {
                return Err(Error::new(libc::EIO, "peer durability unavailable"));
            }
            self.durable.put(key, &self.data)?;
            Ok(true)
        }
    }
    let mut fixture = Fixture::new();
    let data = vec![9; CHUNK];
    let hash = storage::digest(&data);
    let backend = Arc::new(StagedBackend {
        durable: FileBackend::new(fixture.dir.join("peer-objects")).unwrap(),
        key: format!("chunks/{hash}"),
        data,
        fail: AtomicBool::new(true),
        relays: AtomicU64::new(0),
    });
    let limits = Limits {
        logical_bytes: CHUNK as u64,
        ..Limits::default()
    };
    let cache = Arc::new(
        Chunks::new(
            fixture.dir.join("authority"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    fixture.fs = fs::Fs::new(cache, limits).unwrap();
    let root = Identity::root();
    let outsider = Identity {
        uid: 123,
        gid: 123,
        groups: vec![],
    };
    let ino = fixture.file("/staged");
    assert_eq!(
        fixture
            .fs
            .commit_peer_extent(ino, 0, &hash, &outsider, None)
            .unwrap_err()
            .code,
        libc::EACCES
    );
    assert_eq!(
        fixture
            .fs
            .commit_peer_extent(ino, 1, &hash, &root, None)
            .unwrap_err()
            .code,
        libc::EOPNOTSUPP
    );
    assert_eq!(
        fixture
            .fs
            .commit_peer_extent(ino, CHUNK as u64, &hash, &root, None)
            .unwrap_err()
            .code,
        libc::EDQUOT
    );
    assert_eq!(fixture.fs.stat(ino).unwrap().size, 0);
    assert_eq!(
        fixture
            .fs
            .commit_peer_extent(ino, 0, &hash, &root, None)
            .unwrap(),
        CHUNK
    );
    assert_eq!(fixture.fs.read(ino, 1, 2, &root, false).unwrap(), [9, 9]);
    assert!(fixture
        .fs
        .plan_peer_read(ino, 0, 1, &root, None)
        .unwrap()
        .is_none());
    assert_eq!(fixture.fs.sync().unwrap_err().code, libc::EIO);
    assert_eq!(
        backend
            .durable
            .get("metadata/current", 1024)
            .unwrap_err()
            .code,
        libc::ENOENT
    );
    backend.fail.store(false, Ordering::Relaxed);
    fixture.fs.sync().unwrap();
    assert!(fixture
        .fs
        .plan_peer_read(ino, 0, 1, &root, None)
        .unwrap()
        .is_some());
    assert_eq!(fixture.fs.chunks.disk_used(), 0);
    assert_eq!(
        backend.relays.load(Ordering::Relaxed),
        1,
        "only the explicit dirty read relays bytes"
    );
    assert_eq!(fixture.fs.chunks.persisted_bytes.load(Ordering::Relaxed), 0);
}

#[test]
fn read_lease_retains_unlinked_base_and_overlay_until_reader_exits() {
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/a");
    f.fs.write(ino, 0, &vec![1; CHUNK], &root, None).unwrap();
    f.fs.write(ino, 0, &[2; 4096], &root, None).unwrap();
    let old_hashes: Vec<_> = f.fs.inode(ino).unwrap().chunk_hashes().cloned().collect();
    assert_eq!(old_hashes.len(), 2);
    let handle = f.fs.open(ino, libc::O_RDONLY, &root).unwrap();
    let lease =
        f.fs.prepare_read(ino, 4094, 4, &root, Some(handle))
            .unwrap();

    std::thread::scope(|scope| {
        let (ready, active) = std::sync::mpsc::channel();
        let (proceed, release) = std::sync::mpsc::channel();
        let reader = scope.spawn(move || {
            ready.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(60)).unwrap();
            lease.read().unwrap()
        });
        active.recv_timeout(Duration::from_secs(60)).unwrap();
        f.fs.write(ino, 0, &vec![3; CHUNK], &root, None).unwrap();
        f.fs.unlink("/a", false, &root).unwrap();
        f.fs.close(handle, &root).unwrap();
        assert_eq!(f.fs.inode(ino).unwrap_err().code, libc::ENOENT);
        f.fs.gc().unwrap();
        f.fs.sync().unwrap();
        for hash in &old_hashes {
            assert!(f.dir.join("cache").join(hash).is_file());
            assert_eq!(
                f.fs.chunks
                    .backend()
                    .get(&format!("chunks/{hash}"), CHUNK)
                    .unwrap_err()
                    .code,
                libc::ENOENT
            );
        }
        proceed.send(()).unwrap();
        assert_eq!(reader.join().unwrap(), [2, 2, 1, 1]);
    });

    f.fs.gc().unwrap();
    for hash in &old_hashes {
        assert!(!f.dir.join("cache").join(hash).exists());
    }
}

#[test]
fn read_lease_prunes_expired_slots_even_when_inode_stays_live() {
    for (max_handles, expected_limit) in [(2, 2), (1024, 64)] {
        let mut f = Fixture::with_limits(Limits {
            max_handles,
            ..Limits::default()
        });
        let root = Identity::root();
        let ino = f.file("/a");
        f.fs.write(ino, 0, b"bytes", &root, None).unwrap();
        let mut active = (0..expected_limit)
            .map(|_| f.fs.prepare_read(ino, 0, 1, &root, None).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            f.fs.prepare_read(ino, 0, 1, &root, None).unwrap_err().code,
            libc::EAGAIN
        );
        drop(active.pop());
        let resumed = f.fs.prepare_read(ino, 1, 3, &root, None).unwrap();
        assert_eq!(resumed.read().unwrap(), b"yte");
    }
}

#[test]
fn read_lease_preserves_handle_grants_and_unopened_acl_checks() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let reader = Identity {
        uid: 1000,
        gid: 1000,
        groups: Vec::new(),
    };
    let other = Identity {
        uid: 1001,
        gid: 1001,
        groups: Vec::new(),
    };
    let ino = f.file("/a");
    let unrelated = f.file("/b");
    f.fs.write(ino, 0, b"contents", &root, None).unwrap();
    let handle = f.fs.open(ino, libc::O_RDONLY, &reader).unwrap();
    let write_only = f.fs.open(ino, libc::O_WRONLY, &root).unwrap();
    f.fs.setattr(ino, Some(0), None, None, None, None, &root)
        .unwrap();

    assert_eq!(
        f.fs.prepare_read(ino, 0, 1, &reader, None)
            .unwrap_err()
            .code,
        libc::EACCES
    );
    assert_eq!(
        f.fs.prepare_read(ino, 0, 1, &other, Some(handle))
            .unwrap_err()
            .code,
        libc::EACCES
    );
    assert_eq!(
        f.fs.prepare_read(unrelated, 0, 1, &reader, Some(handle))
            .unwrap_err()
            .code,
        libc::EBADF
    );
    assert_eq!(
        f.fs.prepare_read(ino, 0, 1, &root, Some(write_only))
            .unwrap_err()
            .code,
        libc::EBADF
    );
    assert_eq!(
        f.fs.prepare_read(ino, 0, f.fs.limits.max_request_bytes + 1, &root, None)
            .unwrap_err()
            .code,
        libc::EFBIG
    );
    assert_eq!(
        f.fs.prepare_read(f.fs.tree.root, 0, 1, &root, None)
            .unwrap_err()
            .code,
        libc::EISDIR
    );
    let authorized =
        f.fs.prepare_read(ino, 5, 10, &reader, Some(handle))
            .unwrap();
    f.fs.close(handle, &reader).unwrap();
    assert_eq!(
        f.fs.prepare_read(ino, 0, 1, &reader, Some(handle))
            .unwrap_err()
            .code,
        libc::EBADF
    );
    assert_eq!(authorized.read().unwrap(), b"nts");
}

fn durable_checkpoint(f: &Fixture) -> Checkpoint {
    let backend = f.fs.chunks.backend();
    let pointer = backend.get("metadata/current", 64).unwrap();
    let hash = std::str::from_utf8(&pointer).unwrap();
    serde_json::from_slice(&backend.get(&format!("metadata/{hash}"), 1 << 20).unwrap()).unwrap()
}

fn backend_chunk_bytes(f: &Fixture) -> u64 {
    std::fs::read_dir(f.dir.join("objects/chunks"))
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum()
}

#[test]
fn volatile_packs_fall_back_to_disk_when_live_staging_fills_hot_headroom() {
    let invalid = Limits {
        volatile_packed_writes: true,
        ..Limits::default()
    };
    assert_eq!(invalid.validate().unwrap_err().code, libc::EINVAL);
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        volatile_packed_writes: true,
        hot_bytes: CHUNK as u64 + 5000,
        ..Limits::default()
    });
    let root = Identity::root();
    let a = f.file("/a");
    let b = f.file("/b");
    f.fs.write(a, 0, &vec![1; CHUNK], &root, None).unwrap();
    f.fs.write(b, 0, &vec![2; CHUNK], &root, None).unwrap();
    let disk = f.fs.chunks.disk_used();
    f.fs.write(a, 0, &[3; 4096], &root, None).unwrap();
    let first = f.fs.inode(a).unwrap().overlays[&0].clone();
    assert_eq!(f.fs.chunks.disk_used(), disk);
    assert!(!f.dir.join("cache").join(&first).exists());

    f.fs.write(b, 0, &[4; 4096], &root, None).unwrap();
    let second = &f.fs.inode(b).unwrap().overlays[&0];
    let disk_pack = f.dir.join("cache").join(second);
    assert!(disk_pack.is_file());
    assert_eq!(
        f.fs.chunks.disk_used(),
        disk + disk_pack.metadata().unwrap().len()
    );
    assert_eq!(f.fs.read(a, 4095, 2, &root, false).unwrap(), [3, 1]);
    assert_eq!(f.fs.read(b, 4095, 2, &root, false).unwrap(), [4, 2]);

    f.fs.write(a, 0, &[5; 4096], &root, None).unwrap();
    let disk_after_replacement = f.fs.chunks.disk_used();
    f.fs.write(b, 0, &[6; 4096], &root, None).unwrap();
    let recovered_slot = &f.fs.inode(b).unwrap().overlays[&0];
    assert_eq!(f.fs.chunks.disk_used(), disk_after_replacement);
    assert!(!f.dir.join("cache").join(recovered_slot).exists());
    assert_eq!(f.fs.chunks.get(&first).unwrap_err().code, libc::EIO);
    assert_eq!(f.fs.read(b, 4095, 2, &root, false).unwrap(), [6, 2]);
    assert!(f.fs.chunks.hot_used() <= f.fs.limits.hot_bytes);
}

#[test]
fn volatile_orphan_is_pruned_only_after_read_lease_and_buffer_release() {
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        volatile_packed_writes: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/a");
    f.fs.write(ino, 0, &vec![1; CHUNK], &root, None).unwrap();
    f.fs.write(ino, 0, &[2; 4096], &root, None).unwrap();
    let overlay = f.fs.inode(ino).unwrap().overlays[&0].clone();
    assert!(!f.dir.join("cache").join(&overlay).exists());
    let lease = f.fs.prepare_read(ino, 4095, 2, &root, None).unwrap();
    f.fs.write(ino, 0, &vec![3; CHUNK], &root, None).unwrap();
    f.fs.gc().unwrap();
    assert_eq!(lease.read().unwrap(), [2, 1]);

    let borrowed = f.fs.chunks.get(&overlay).unwrap();
    let charged = borrowed.capacity() as u64;
    drop(lease);
    f.fs.gc().unwrap();
    let held = f.fs.chunks.hot_used();
    assert!(held >= charged);
    drop(borrowed);
    f.fs.gc().unwrap();
    assert_eq!(f.fs.chunks.hot_used(), held - charged);
    assert_eq!(f.fs.chunks.get(&overlay).unwrap_err().code, libc::EIO);
}

#[test]
fn packed_overwrites_bound_local_and_backend_bytes_across_cold_recovery() {
    const PAGE: usize = 4096;
    let mut f = Fixture::new();
    let root = Identity::root();
    let ino = f.file("/a");
    let mut expected = vec![1; CHUNK];
    f.fs.write(ino, 0, &expected, &root, None).unwrap();
    assert_eq!(f.fs.chunks.written.load(Ordering::Relaxed), CHUNK as u64);
    f.fs.sync().unwrap();
    assert_eq!(durable_checkpoint(&f).schema, 1);
    assert_eq!(backend_chunk_bytes(&f), CHUNK as u64);
    f.reopen();
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), expected);

    f.fs.limits.packed_overwrites = true;
    let original_hash = f.fs.inode(ino).unwrap().chunks[&0].clone();
    for (page, byte) in [(3, 2), (1, 3), (3, 4), (0, 5)] {
        let start = page * PAGE;
        expected[start..start + PAGE].fill(byte);
        f.fs.write(
            ino,
            start as u64,
            &expected[start..start + PAGE],
            &root,
            None,
        )
        .unwrap();
    }
    assert_eq!(f.fs.inode(ino).unwrap().chunks[&0], original_hash);
    assert_eq!(f.fs.inode(ino).unwrap().overlays.len(), 1);
    assert_logical_usage(&f.fs, CHUNK as u64);
    let written = f.fs.chunks.written.load(Ordering::Relaxed);
    assert!(
        (4 * PAGE as u64..=40 * 1024).contains(&written),
        "actual local bytes {written}"
    );
    assert_eq!(backend_chunk_bytes(&f), CHUNK as u64);
    f.fs.sync().unwrap();
    assert_eq!(durable_checkpoint(&f).schema, 2);
    let persisted = backend_chunk_bytes(&f) - CHUNK as u64;
    assert!(
        (3 * PAGE as u64..=16 * 1024).contains(&persisted),
        "actual backend bytes {persisted}"
    );
    f.reopen();
    assert!(!f.fs.limits.packed_overwrites);
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), expected);
    assert_eq!(
        f.fs.read(ino, (PAGE - 3) as u64, 11, &root, false).unwrap(),
        expected[PAGE - 3..PAGE + 8]
    );
    assert_eq!(
        f.fs.read(ino, (3 * PAGE) as u64, PAGE, &root, false)
            .unwrap(),
        expected[3 * PAGE..4 * PAGE]
    );

    // Full sequential replacements keep the base-only format even after v2.
    expected.fill(9);
    f.fs.write(ino, 0, &expected, &root, None).unwrap();
    assert!(f.fs.inode(ino).unwrap().overlays.is_empty());
    assert_eq!(f.fs.chunks.written.load(Ordering::Relaxed), CHUNK as u64);
    f.fs.sync().unwrap();
    assert_eq!(durable_checkpoint(&f).schema, 1);
    f.reopen();
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), expected);
}

#[test]
fn packed_overwrite_compaction_preserves_truncate_and_hole_semantics() {
    const PAGE: usize = 4096;
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/a");
    let mut expected = vec![1; CHUNK];
    f.fs.write(ino, 0, &expected, &root, None).unwrap();
    for page in (0..16).rev() {
        let start = page * PAGE;
        expected[start..start + PAGE].fill((page + 2) as u8);
        f.fs.write(
            ino,
            start as u64,
            &expected[start..start + PAGE],
            &root,
            None,
        )
        .unwrap();
    }
    let original_hash = f.fs.inode(ino).unwrap().chunks[&0].clone();
    expected[..PAGE].fill(70);
    f.fs.write(ino, 0, &expected[..PAGE], &root, None).unwrap();
    assert_eq!(f.fs.inode(ino).unwrap().chunks[&0], original_hash);
    let start = 16 * PAGE;
    expected[start..start + PAGE].fill(71);
    f.fs.write(
        ino,
        start as u64,
        &expected[start..start + PAGE],
        &root,
        None,
    )
    .unwrap();
    assert!(f.fs.inode(ino).unwrap().overlays.is_empty());
    assert_ne!(f.fs.inode(ino).unwrap().chunks[&0], original_hash);
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), expected);

    f.fs.write(ino, 0, &[72; PAGE], &root, None).unwrap();
    f.fs.write(ino, 5, b"xyz", &root, None).unwrap();
    assert!(f.fs.inode(ino).unwrap().overlays.is_empty());
    assert_eq!(f.fs.read(ino, 4, 5, &root, false).unwrap(), b"HxyzH");
    f.fs.write(ino, 0, &[73; PAGE], &root, None).unwrap();
    f.fs.truncate(ino, 2048, &root).unwrap();
    f.fs.truncate(ino, CHUNK as u64, &root).unwrap();
    assert!(f.fs.inode(ino).unwrap().overlays.is_empty());
    assert_eq!(f.fs.read(ino, 2047, 2, &root, false).unwrap(), [73, 0]);

    let punch = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
    f.fs.write(ino, 0, &[74; PAGE], &root, None).unwrap();
    f.fs.fallocate(ino, 1024, 2048, punch, &root).unwrap();
    assert!(f.fs.inode(ino).unwrap().overlays.is_empty());
    assert_eq!(f.fs.read(ino, 1023, 2, &root, false).unwrap(), [74, 0]);
    assert_eq!(f.fs.read(ino, 3071, 2, &root, false).unwrap(), [0, 74]);
    f.fs.write(ino, 0, &[75; PAGE], &root, None).unwrap();
    f.fs.fallocate(ino, 0, CHUNK as u64, punch, &root).unwrap();
    assert!(f.fs.inode(ino).unwrap().chunk_hashes().next().is_none());
    assert_eq!(f.fs.lseek(ino, 0, libc::SEEK_HOLE).unwrap(), 0);
    assert_eq!(
        f.fs.lseek(ino, 0, libc::SEEK_DATA).unwrap_err().code,
        libc::ENXIO
    );
    assert_eq!(
        f.fs.read(ino, 0, PAGE, &root, false).unwrap(),
        vec![0; PAGE]
    );
}

#[test]
fn packed_versions_survive_snapshot_clone_pinned_read_and_pending_checkpoint_gc() {
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        volatile_packed_writes: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/a");
    f.fs.write(ino, 0, &vec![1; CHUNK], &root, None).unwrap();
    f.fs.write(ino, 0, &[2; 4096], &root, None).unwrap();
    f.fs.snapshot("/a", "saved", &root).unwrap();
    let clone =
        f.fs.clone_tree("snapshot:saved", "/copy", &root)
            .unwrap()
            .ino;
    f.fs.write(ino, 0, &[3; 4096], &root, None).unwrap();
    let (handle, pinned) = f.fs.pin_read(ino, &root).unwrap();
    let mut checkpoint = f.fs.prepare_checkpoint().unwrap().unwrap();
    f.fs.write(ino, 0, &vec![4; CHUNK], &root, None).unwrap();
    f.fs.gc().unwrap();
    assert_eq!(f.fs.read_version(&pinned, 0, 2).unwrap(), [3, 3]);
    f.fs.close(handle, &root).unwrap();
    f.fs.gc().unwrap();
    checkpoint.persist().unwrap();
    f.fs.finish_checkpoint(checkpoint.generation(), true);
    f.fs.sync().unwrap();
    f.reopen();
    assert_eq!(f.fs.read(ino, 0, 2, &root, false).unwrap(), [4, 4]);
    assert_eq!(f.fs.read(clone, 0, 2, &root, false).unwrap(), [2, 2]);
    let saved = &f.fs.snapshots["saved"].tree.inodes[&ino];
    assert_eq!(f.fs.read_version(saved, 0, 2).unwrap(), [2, 2]);
    assert_eq!(durable_checkpoint(&f).schema, 2);
}

#[test]
fn insufficient_local_budget_does_not_install_packed_overwrite() {
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        disk_bytes: CHUNK as u64 + 1024,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/a");
    f.fs.write(ino, 0, &vec![1; CHUNK], &root, None).unwrap();
    let generation = f.fs.tree.generation;
    assert_eq!(
        f.fs.write(ino, 0, &[2; 4096], &root, None)
            .unwrap_err()
            .code,
        libc::ENOSPC
    );
    assert_eq!(f.fs.tree.generation, generation);
    assert!(f.fs.inode(ino).unwrap().overlays.is_empty());
    assert_eq!(f.fs.read(ino, 0, 2, &root, false).unwrap(), [1, 1]);
    assert_logical_usage(&f.fs, CHUNK as u64);
}

#[test]
fn logical_usage_tracks_resize_clone_hardlinks_and_last_close() {
    let mut f = Fixture::new();
    let root = Identity::root();
    f.fs.create("/source", Kind::Dir, 0o755, &root, None)
        .unwrap();
    let a = f.file("/source/a");
    f.fs.create("/source/link", Kind::Symlink, 0o777, &root, Some("a"))
        .unwrap();
    assert_logical_usage(&f.fs, 0);
    f.fs.write(a, 3, b"ab", &root, None).unwrap();
    assert_logical_usage(&f.fs, 5);
    f.fs.write(a, 0, b"c", &root, None).unwrap();
    assert_logical_usage(&f.fs, 5);
    f.fs.truncate(a, 3, &root).unwrap();
    f.fs.link(a, "/source/alias", &root).unwrap();
    assert_logical_usage(&f.fs, 3);
    f.fs.clone_tree("/source", "/copy", &root).unwrap();
    assert_logical_usage(&f.fs, 6);

    let handle = f.fs.open(a, libc::O_RDWR, &root).unwrap();
    f.fs.unlink("/source/a", false, &root).unwrap();
    f.fs.unlink("/source/alias", false, &root).unwrap();
    assert_logical_usage(&f.fs, 6);
    f.fs.write(a, 3, b"++", &root, Some(handle)).unwrap();
    assert_logical_usage(&f.fs, 8);
    f.fs.close(handle, &root).unwrap();
    assert_logical_usage(&f.fs, 3);

    let b = f.fs.resolve("/copy/a", &root).unwrap();
    f.fs.fallocate(b, 3, 5, libc::FALLOC_FL_ZERO_RANGE, &root)
        .unwrap();
    assert_logical_usage(&f.fs, 8);
    f.fs.limits.logical_bytes = 8;
    assert_eq!(f.fs.truncate(b, 9, &root).unwrap_err().code, libc::EDQUOT);
    assert_eq!(
        f.fs.clone_tree("/copy", "/too-large", &root)
            .unwrap_err()
            .code,
        libc::EDQUOT
    );
    assert_logical_usage(&f.fs, 8);
}

#[test]
fn logical_usage_tracks_publish_replacement_and_recovery_of_unlinked_staging() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let old = f.file("/target");
    f.fs.write(old, 0, b"old", &root, None).unwrap();
    let open_old = f.fs.open(old, libc::O_RDONLY, &root).unwrap();
    let (staged, open_staged) = f.fs.create_stage("/target", &root).unwrap();
    f.fs.write(staged, 0, b"abcdef", &root, Some(open_staged))
        .unwrap();
    assert_logical_usage(&f.fs, 9);
    f.fs.publish_stage(staged, "/target", &root).unwrap();
    assert_logical_usage(&f.fs, 9);
    f.fs.close(open_old, &root).unwrap();
    f.fs.close(open_staged, &root).unwrap();
    assert_logical_usage(&f.fs, 6);

    let next = f.file("/next");
    f.fs.write(next, 0, b"ok", &root, None).unwrap();
    f.fs.rename("/next", "/target", 0, &root).unwrap();
    assert_logical_usage(&f.fs, 2);
    let (orphan, open_orphan) = f.fs.create_stage("/target", &root).unwrap();
    f.fs.write(orphan, 0, b"lost", &root, Some(open_orphan))
        .unwrap();
    assert_logical_usage(&f.fs, 6);
    f.fs.sync().unwrap();
    f.reopen();
    assert_eq!(f.fs.inode(orphan).unwrap_err().code, libc::ENOENT);
    assert_eq!(f.fs.read(next, 0, 2, &root, false).unwrap(), b"ok");
    assert_logical_usage(&f.fs, 2);
}

#[test]
fn sparse_write_and_truncate_never_resurrect_bytes() {
    let mut f = Fixture::new();
    let i = f.file("/a");
    let root = Identity::root();
    f.fs.write(i, 8, b"abc", &root, None).unwrap();
    assert_eq!(
        f.fs.read(i, 0, 16, &root, false).unwrap(),
        b"\0\0\0\0\0\0\0\0abc"
    );
    f.fs.truncate(i, 9, &root).unwrap();
    f.fs.truncate(i, 11, &root).unwrap();
    assert_eq!(f.fs.read(i, 8, 3, &root, false).unwrap(), b"a\0\0");
}
#[test]
fn short_chunks_and_padded_legacy_chunks_preserve_sparse_ranges() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let ino = f.file("/a");
    f.fs.write(ino, 0, b"abc", &root, None).unwrap();
    assert_eq!(f.fs.chunks.disk_used(), 3);
    let hash = &f.fs.inode(ino).unwrap().chunks[&0];
    let cold = Chunks::new(
        f.dir.join("cache"),
        f.fs.chunks.backend().clone(),
        CHUNK as u64,
        f.fs.limits.disk_bytes,
    )
    .unwrap();
    assert_eq!(cold.get(hash).unwrap().as_slice(), b"abc");
    assert_eq!(cold.hot_used(), 3);

    let mut legacy = vec![0; CHUNK];
    legacy[..3].copy_from_slice(b"abc");
    let padded = f.fs.chunks.put(&legacy).unwrap();
    Arc::make_mut(f.fs.tree.inodes.get_mut(&ino).unwrap()).chunks =
        Arc::new(BTreeMap::from([(0, padded)]));
    f.fs.write(ino, 1, b"X", &root, None).unwrap();
    let hash = &f.fs.inode(ino).unwrap().chunks[&0];
    assert_eq!(f.fs.chunks.get(hash).unwrap().as_slice(), b"aXc");

    f.fs.truncate(ino, 10, &root).unwrap();
    f.fs.fallocate(
        ino,
        2,
        7,
        libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
        &root,
    )
    .unwrap();
    f.fs.fallocate(ino, 11, 1, libc::FALLOC_FL_ZERO_RANGE, &root)
        .unwrap();
    assert_eq!(
        f.fs.read(ino, 0, 12, &root, false).unwrap(),
        b"aX\0\0\0\0\0\0\0\0\0\0"
    );
}

#[test]
fn pressure_reclaims_orphans_and_preserves_staged_checkpoint_and_pinned_data() {
    let mut f = Fixture::with_limits(Limits {
        disk_bytes: (7 * CHUNK) as u64,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/a");
    f.fs.write(ino, 0, &vec![1; CHUNK], &root, None).unwrap();
    let mut checkpoint = f.fs.prepare_checkpoint().unwrap().unwrap();
    f.fs.write(ino, 0, &vec![2; CHUNK], &root, None).unwrap();
    let (handle, view) = f.fs.pin_read(ino, &root).unwrap();
    f.fs.write(ino, 0, &vec![3; CHUNK], &root, None).unwrap();
    let trash = f.file("/trash");
    for byte in 4..=6 {
        f.fs.write(
            trash,
            u64::from(byte - 4) * CHUNK as u64,
            &vec![byte; CHUNK],
            &root,
            None,
        )
        .unwrap();
    }
    f.fs.unlink("/trash", false, &root).unwrap();

    // The first staged chunk fits, but the second must trigger GC.
    let mut data = vec![7; 2 * CHUNK];
    data[CHUNK..].fill(8);
    assert_eq!(f.fs.write(ino, 0, &data, &root, None).unwrap(), data.len());
    assert_eq!(f.fs.chunks.disk_used(), (5 * CHUNK) as u64);
    assert_eq!(f.fs.read(ino, 0, data.len(), &root, false).unwrap(), data);
    assert_eq!(f.fs.read_version(&view, 0, 1).unwrap(), [2]);
    f.fs.close(handle, &root).unwrap();
    checkpoint.persist().unwrap();
    f.fs.finish_checkpoint(checkpoint.generation(), true);
    f.reopen();
    assert_eq!(f.fs.read(ino, 0, 1, &root, false).unwrap(), [1]);
}

#[test]
fn unreclaimable_disk_pressure_keeps_previous_extent_map() {
    let mut f = Fixture::with_limits(Limits {
        disk_bytes: (2 * CHUNK) as u64,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/a");
    let before = vec![1; CHUNK];
    f.fs.write(ino, 0, &before, &root, None).unwrap();
    let mut data = vec![2; 2 * CHUNK];
    data[CHUNK..].fill(3);
    assert_eq!(
        f.fs.write(ino, 0, &data, &root, None).unwrap_err().code,
        libc::ENOSPC
    );
    assert_eq!(f.fs.read(ino, 0, data.len(), &root, false).unwrap(), before);
    assert_logical_usage(&f.fs, CHUNK as u64);
}

#[test]
fn writes_reclaim_orphan_versions_on_physical_pressure() {
    let mut f = Fixture::with_limits(Limits {
        disk_bytes: 1 << 20,
        disk_physical_bytes: Some(64 << 10),
        ..Limits::default()
    });
    let root = Identity::root();
    let kept = f.file("/kept");
    let hot = f.file("/hot");
    f.fs.write(kept, 0, b"keep", &root, None).unwrap();
    for version in 1..=32 {
        f.fs.write(hot, 0, &[version], &root, None).unwrap();
        assert!(f.fs.chunks.disk_physical_used().unwrap() <= 64 << 10);
    }
    assert_eq!(f.fs.chunks.written.load(Ordering::Relaxed), 36);
    assert!(f.fs.chunks.disk_used() < 36);
    assert_logical_usage(&f.fs, 5);
    assert_eq!(f.fs.read(hot, 0, 1, &root, false).unwrap(), [32]);
    assert_eq!(f.fs.read(kept, 0, 4, &root, false).unwrap(), b"keep");
}

struct RecordingBackend {
    inner: FileBackend,
    chunk_puts: Mutex<BTreeMap<String, usize>>,
    fail_pointer: AtomicBool,
    fail_chunk: AtomicBool,
}
impl Backend for RecordingBackend {
    fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
        self.inner.get(key, max)
    }
    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        if key == "metadata/current" && self.fail_pointer.swap(false, Ordering::Relaxed) {
            return Err(Error::new(libc::EIO, "injected pointer failure"));
        }
        if let Some(hash) = key.strip_prefix("chunks/") {
            if self.fail_chunk.swap(false, Ordering::Relaxed) {
                return Err(Error::new(libc::EIO, "injected chunk PUT failure"));
            }
            *self
                .chunk_puts
                .lock()
                .unwrap()
                .entry(hash.to_owned())
                .or_default() += 1;
        }
        self.inner.put(key, value)
    }
    fn name(&self) -> &str {
        "recording-file"
    }
}

struct SharedRecordingBackend {
    inner: RecordingBackend,
    shared_chunks: Mutex<Vec<Weak<Vec<u8>>>>,
    owned_chunks: AtomicU64,
    clean_payload: Mutex<Option<Weak<Vec<u8>>>>,
}

impl Backend for SharedRecordingBackend {
    fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
        self.inner.get(key, max)
    }

    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        self.inner.put(key, value)
    }

    fn put_owned(&self, key: &str, value: Vec<u8>) -> Result<()> {
        if key.starts_with("chunks/") {
            self.owned_chunks.fetch_add(1, Ordering::Relaxed);
            if let Some(payload) = &*self.clean_payload.lock().unwrap() {
                assert_eq!(
                    payload.strong_count(),
                    1,
                    "the clean cache owns the sole Arc"
                );
            }
        }
        self.inner.put(key, &value)
    }

    fn put_shared(&self, key: &str, value: Arc<Vec<u8>>) -> Result<()> {
        assert!(key.starts_with("chunks/"));
        self.shared_chunks
            .lock()
            .unwrap()
            .push(Arc::downgrade(&value));
        self.inner.put(key, &value)
    }

    fn name(&self) -> &str {
        self.inner.name()
    }
}

fn shared_put_fixture() -> (Fixture, Arc<SharedRecordingBackend>) {
    let mut f = Fixture::new();
    let backend = Arc::new(SharedRecordingBackend {
        inner: RecordingBackend {
            inner: FileBackend::new(f.dir.join("objects")).unwrap(),
            chunk_puts: Mutex::default(),
            fail_pointer: AtomicBool::new(false),
            fail_chunk: AtomicBool::new(false),
        },
        shared_chunks: Mutex::default(),
        owned_chunks: AtomicU64::new(0),
        clean_payload: Mutex::default(),
    });
    let limits = Limits {
        volatile_raw_extents: true,
        hot_bytes: 4 * CHUNK as u64,
        ..Limits::default()
    };
    let chunks = Arc::new(
        Chunks::new(
            f.dir.join("cache"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    f.fs = fs::Fs::new(chunks, limits).unwrap();
    (f, backend)
}

fn stage_shared_extent(fs: &mut fs::Fs, ino: u64, data: &Arc<Vec<u8>>, user: &Identity) {
    let extent = fs::RawExtentData::from_shared(0, data).unwrap();
    let staged = fs
        .prepare_raw_extent_write(ino, 0, extent, user, None)
        .unwrap()
        .unwrap()
        .store();
    assert!(staged.used_volatile());
    assert_eq!(
        fs.commit_raw_extent_write(staged, user, None).unwrap(),
        Some(CHUNK)
    );
}

#[test]
fn volatile_put_reuses_cache_allocation_and_clean_put_releases_cache_pin() {
    let (mut f, backend) = shared_put_fixture();
    let root = Identity::root();
    let clean_ino = f.file("/clean");
    let clean = vec![1; CHUNK];
    f.fs.write(clean_ino, 0, &clean, &root, None).unwrap();
    let clean_hash = storage::digest(&clean);
    let clean_payload = f.fs.chunks.get(&clean_hash).unwrap();
    *backend.clean_payload.lock().unwrap() = Some(Arc::downgrade(&clean_payload));
    drop(clean_payload);

    let hot_ino = f.file("/volatile");
    let hot = Arc::new(vec![2; CHUNK]);
    stage_shared_extent(&mut f.fs, hot_ino, &hot, &root);
    f.fs.sync().unwrap();
    {
        let shared = backend.shared_chunks.lock().unwrap();
        assert_eq!(shared.len(), 1);
        assert!(Weak::ptr_eq(&shared[0], &Arc::downgrade(&hot)));
    }
    assert_eq!(backend.owned_chunks.load(Ordering::Relaxed), 1);
    assert_eq!(f.fs.chunks.volatile_used().unwrap(), 0);
    assert_eq!(
        f.fs.chunks.persisted_bytes.load(Ordering::Relaxed),
        2 * CHUNK as u64
    );

    f.reopen();
    assert_eq!(f.fs.read(clean_ino, 0, CHUNK, &root, false).unwrap(), clean);
    assert_eq!(f.fs.read(hot_ino, 0, CHUNK, &root, false).unwrap(), *hot);
}

#[test]
fn shared_volatile_preupload_retries_and_keeps_the_published_root() {
    let (mut f, backend) = shared_put_fixture();
    let root = Identity::root();
    let ino = f.file("/extent");
    let old = vec![3; CHUNK];
    f.fs.write(ino, 0, &old, &root, None).unwrap();
    f.fs.sync().unwrap();
    let prior = backend.get("metadata/current", 64).unwrap();
    let hot = Arc::new(vec![4; CHUNK]);
    let hash = storage::digest(&hot);
    stage_shared_extent(&mut f.fs, ino, &hot, &root);
    let chunks = Arc::clone(&f.fs.chunks);
    chunks.enable_volatile_extent_preupload();

    backend.inner.fail_chunk.store(true, Ordering::Relaxed);
    assert_eq!(
        chunks.preupload_volatile_extent(&hash).unwrap_err().code,
        libc::EIO
    );
    assert_eq!(backend.get("metadata/current", 64).unwrap(), prior);
    f.fs.gc().unwrap();
    assert_eq!(chunks.volatile_used().unwrap(), CHUNK as u64);
    assert!(chunks.preupload_volatile_extent(&hash).unwrap());

    backend.inner.fail_pointer.store(true, Ordering::Relaxed);
    assert_eq!(f.fs.sync().unwrap_err().code, libc::EIO);
    assert_eq!(backend.get("metadata/current", 64).unwrap(), prior);
    assert_eq!(backend.get(&format!("chunks/{hash}"), CHUNK).unwrap(), *hot);
    let mut cold = fs::Fs::new(
        Arc::new(
            Chunks::new(
                f.dir.join("cache-prior"),
                backend.clone(),
                2 * CHUNK as u64,
                4 * CHUNK as u64,
            )
            .unwrap(),
        ),
        Limits::default(),
    )
    .unwrap();
    assert!(cold.recover().unwrap());
    assert_eq!(cold.read(ino, 0, CHUNK, &root, false).unwrap(), old);

    f.fs.sync().unwrap();
    let shared = backend.shared_chunks.lock().unwrap();
    assert_eq!(
        shared.len(),
        2,
        "one failed attempt and one successful upload"
    );
    assert!(shared
        .iter()
        .all(|payload| Weak::ptr_eq(payload, &Arc::downgrade(&hot))));
    assert_eq!(backend.inner.chunk_puts.lock().unwrap()[&hash], 1);
    assert_eq!(chunks.volatile_used().unwrap(), 0);
    f.reopen();
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), *hot);
}

#[test]
fn small_volatile_prefix_write_is_opt_in_and_bounded() {
    use crate::overlay_keys::PAGE_BYTES;

    const LIMIT: usize = 16 * 1024;
    let root = Identity::root();
    let prefix = [1; PAGE_BYTES];
    let suffix = [2; LIMIT - PAGE_BYTES];
    let mut expected = prefix.to_vec();
    expected.extend_from_slice(&suffix);

    for volatile_raw_extents in [false, true] {
        let limits = Limits {
            volatile_raw_extents,
            ..Limits::default()
        };
        let mut f = Fixture::with_limits(limits.clone());
        let ino = f.file("/small");
        assert_eq!(
            f.fs.write(ino, 0, &prefix, &root, None).unwrap(),
            prefix.len()
        );
        assert_eq!(
            f.fs.write(ino, prefix.len() as u64, &suffix, &root, None)
                .unwrap(),
            suffix.len()
        );
        let disk_written = if volatile_raw_extents {
            0
        } else {
            (prefix.len() + LIMIT) as u64
        };
        assert_eq!(f.fs.chunks.written.load(Ordering::Relaxed), disk_written);
        assert_eq!(f.fs.chunks.persisted_bytes.load(Ordering::Relaxed), 0);
        f.fs.gc().unwrap();
        let volatile_used = if volatile_raw_extents {
            LIMIT as u64
        } else {
            0
        };
        assert_eq!(f.fs.chunks.volatile_used().unwrap(), volatile_used);
        assert_eq!(f.fs.chunks.disk_used(), LIMIT as u64 - volatile_used);

        f.fs.sync().unwrap();
        assert_eq!(f.fs.chunks.volatile_used().unwrap(), 0);
        assert_eq!(
            f.fs.chunks.persisted_bytes.load(Ordering::Relaxed),
            LIMIT as u64
        );
        assert_eq!(f.fs.chunks.persisted_chunks.load(Ordering::Relaxed), 1);
        assert_eq!(backend_chunk_bytes(&f), LIMIT as u64);
        assert_eq!(durable_checkpoint(&f).schema, 1);
        f.reopen_with_limits(limits);
        assert_eq!(f.fs.read(ino, 0, LIMIT, &root, false).unwrap(), expected);

        assert_eq!(f.fs.write(ino, LIMIT as u64, b"!", &root, None).unwrap(), 1);
        assert_eq!(f.fs.chunks.volatile_used().unwrap(), 0);
        assert_eq!(
            f.fs.chunks.written.load(Ordering::Relaxed),
            (LIMIT + 1) as u64
        );
        f.fs.sync().unwrap();
        f.reopen();
        let mut grown = expected.clone();
        grown.push(b'!');
        assert_eq!(f.fs.read(ino, 0, LIMIT + 1, &root, false).unwrap(), grown);
    }
}

#[test]
fn small_volatile_base_charges_a_page_and_spills_under_pressure() {
    use crate::overlay_keys::PAGE_BYTES;

    let limits = Limits {
        volatile_raw_extents: true,
        hot_bytes: (CHUNK + PAGE_BYTES) as u64,
        ..Limits::default()
    };
    let mut f = Fixture::with_limits(limits.clone());
    let root = Identity::root();
    let first = f.file("/first");
    let second = f.file("/second");
    assert_eq!(f.fs.write(first, 0, b"a", &root, None).unwrap(), 1);
    assert_eq!(f.fs.chunks.volatile_used().unwrap(), PAGE_BYTES as u64);
    assert_eq!(f.fs.chunks.disk_used(), 0);
    assert_eq!(f.fs.write(second, 0, b"bc", &root, None).unwrap(), 2);
    assert_eq!(f.fs.chunks.volatile_used().unwrap(), PAGE_BYTES as u64);
    assert_eq!(f.fs.chunks.disk_used(), 2);
    assert_eq!(f.fs.chunks.written.load(Ordering::Relaxed), 2);

    f.fs.gc().unwrap();
    f.fs.sync().unwrap();
    assert_eq!(f.fs.chunks.volatile_used().unwrap(), 0);
    assert_eq!(f.fs.chunks.persisted_bytes.load(Ordering::Relaxed), 3);
    assert_eq!(f.fs.chunks.persisted_chunks.load(Ordering::Relaxed), 2);
    f.reopen_with_limits(limits);

    // The durable first object is cold here. Reusing it cannot leave a
    // volatile reservation that the next checkpoint would skip uploading.
    let copy = f.file("/copy");
    assert_eq!(f.fs.write(copy, 0, b"a", &root, None).unwrap(), 1);
    assert_eq!(f.fs.chunks.volatile_used().unwrap(), 0);
    f.fs.sync().unwrap();
    assert_eq!(f.fs.chunks.persisted_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(backend_chunk_bytes(&f), 3);
    f.reopen();
    for ino in [first, copy] {
        assert_eq!(f.fs.read(ino, 0, 1, &root, false).unwrap(), b"a");
    }
    assert_eq!(f.fs.read(second, 0, 2, &root, false).unwrap(), b"bc");
}

#[test]
fn small_volatile_base_survives_pending_checkpoint_gc_and_put_failures() {
    use crate::overlay_keys::PAGE_BYTES;

    let mut f = Fixture::new();
    let root = Identity::root();
    let backend = Arc::new(RecordingBackend {
        inner: FileBackend::new(f.dir.join("objects")).unwrap(),
        chunk_puts: Mutex::default(),
        fail_pointer: AtomicBool::new(false),
        fail_chunk: AtomicBool::new(false),
    });
    let limits = Limits {
        volatile_raw_extents: true,
        ..Limits::default()
    };
    let chunks = Arc::new(
        Chunks::new(
            f.dir.join("cache"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    f.fs = fs::Fs::new(chunks.clone(), limits).unwrap();
    let ino = f.file("/prefix");
    let old = [1; PAGE_BYTES];
    let middle = [2; PAGE_BYTES];
    let suffix = [3; 2 * PAGE_BYTES];
    let staged = [old.as_slice(), middle.as_slice()].concat();
    let latest = [staged.as_slice(), suffix.as_slice()].concat();
    f.fs.write(ino, 0, &old, &root, None).unwrap();
    f.fs.sync().unwrap();
    let prior = backend.get("metadata/current", 64).unwrap();
    let prior_generation = f.fs.durable_generation();

    f.fs.write(ino, old.len() as u64, &middle, &root, None)
        .unwrap();
    let mut pending = f.fs.prepare_checkpoint().unwrap().unwrap();
    f.fs.write(ino, staged.len() as u64, &suffix, &root, None)
        .unwrap();
    f.fs.gc().unwrap();
    assert_eq!(
        chunks.get(&storage::digest(&staged)).unwrap().as_slice(),
        staged
    );
    assert_eq!(chunks.written.load(Ordering::Relaxed), 0);

    backend.fail_chunk.store(true, Ordering::Relaxed);
    assert_eq!(pending.persist().unwrap_err().code, libc::EIO);
    assert!(!backend.fail_chunk.load(Ordering::Relaxed));
    f.fs.finish_checkpoint(pending.generation(), false);
    assert_eq!(f.fs.durable_generation(), prior_generation);
    assert_eq!(backend.get("metadata/current", 64).unwrap(), prior);
    assert_eq!(backend_chunk_bytes(&f), old.len() as u64);
    f.fs.gc().unwrap();
    assert_eq!(
        f.fs.read(ino, 0, latest.len(), &root, false).unwrap(),
        latest
    );

    backend.fail_pointer.store(true, Ordering::Relaxed);
    assert_eq!(f.fs.sync().unwrap_err().code, libc::EIO);
    assert_eq!(backend.get("metadata/current", 64).unwrap(), prior);
    assert_eq!(backend_chunk_bytes(&f), (old.len() + latest.len()) as u64);
    let cold_chunks = Arc::new(
        Chunks::new(
            f.dir.join("cache-prior-small"),
            backend.clone(),
            CHUNK as u64,
            CHUNK as u64,
        )
        .unwrap(),
    );
    let mut cold = fs::Fs::new(cold_chunks, Limits::default()).unwrap();
    assert!(cold.recover().unwrap());
    assert_eq!(cold.read(ino, 0, latest.len(), &root, false).unwrap(), old);

    f.fs.sync().unwrap();
    assert_ne!(backend.get("metadata/current", 64).unwrap(), prior);
    assert_eq!(chunks.volatile_used().unwrap(), 0);
    assert_eq!(chunks.written.load(Ordering::Relaxed), 0);
    f.reopen();
    assert_eq!(
        f.fs.read(ino, 0, latest.len(), &root, false).unwrap(),
        latest
    );
}

#[test]
fn volatile_raw_extent_preserves_prior_root_across_upload_and_pointer_failure() {
    let mut fixture = Fixture::new();
    let root = Identity::root();
    let backend = Arc::new(RecordingBackend {
        inner: FileBackend::new(fixture.dir.join("objects")).unwrap(),
        chunk_puts: Mutex::default(),
        fail_pointer: AtomicBool::new(false),
        fail_chunk: AtomicBool::new(false),
    });
    let limits = Limits {
        volatile_raw_extents: true,
        hot_bytes: 2 * CHUNK as u64,
        ..Limits::default()
    };
    let chunks = Arc::new(
        Chunks::new(
            fixture.dir.join("cache"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    fixture.fs = fs::Fs::new(chunks.clone(), limits).unwrap();
    let ino = fixture.file("/extent");
    let old = vec![1; CHUNK];
    let replacement = vec![2; CHUNK];
    fixture.fs.write(ino, 0, &old, &root, None).unwrap();
    fixture.fs.sync().unwrap();
    let old_pointer = backend.get("metadata/current", 64).unwrap();

    let payload = fs::RawExtentData::new(0, &replacement).unwrap();
    let staged = fixture
        .fs
        .prepare_raw_extent_write(ino, 0, payload, &root, None)
        .unwrap()
        .unwrap()
        .store();
    assert!(staged.used_volatile());
    assert_eq!(
        fixture
            .fs
            .commit_raw_extent_write(staged, &root, None)
            .unwrap(),
        Some(CHUNK)
    );
    let replacement_hash = storage::digest(&replacement);
    let replacement_key = format!("chunks/{replacement_hash}");

    backend.fail_chunk.store(true, Ordering::Relaxed);
    assert_eq!(fixture.fs.sync().unwrap_err().code, libc::EIO);
    assert_eq!(
        backend.get(&replacement_key, CHUNK).unwrap_err().code,
        libc::ENOENT
    );
    assert_eq!(backend.get("metadata/current", 64).unwrap(), old_pointer);
    fixture.fs.gc().unwrap();
    assert_eq!(chunks.volatile_used().unwrap(), CHUNK as u64);
    assert_eq!(
        fixture.fs.read(ino, 0, CHUNK, &root, false).unwrap(),
        replacement
    );

    backend.fail_pointer.store(true, Ordering::Relaxed);
    assert_eq!(fixture.fs.sync().unwrap_err().code, libc::EIO);
    assert_eq!(backend.get("metadata/current", 64).unwrap(), old_pointer);
    assert_eq!(backend.get(&replacement_key, CHUNK).unwrap(), replacement);
    assert!(!fixture.dir.join("cache").join(&replacement_hash).exists());
    let cold_chunks = Arc::new(
        Chunks::new(
            fixture.dir.join("cache-prior"),
            backend.clone(),
            2 * CHUNK as u64,
            4 * CHUNK as u64,
        )
        .unwrap(),
    );
    let mut cold = fs::Fs::new(cold_chunks, Limits::default()).unwrap();
    assert!(cold.recover().unwrap());
    assert_eq!(cold.read(ino, 0, CHUNK, &root, false).unwrap(), old);

    fixture.fs.sync().unwrap();
    assert_ne!(backend.get("metadata/current", 64).unwrap(), old_pointer);
    fixture.reopen();
    assert_eq!(
        fixture.fs.read(ino, 0, CHUNK, &root, false).unwrap(),
        replacement
    );
}

#[test]
fn volatile_pack_uses_no_l1_bytes_and_survives_failed_upload_and_pointer() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let backend = Arc::new(RecordingBackend {
        inner: FileBackend::new(f.dir.join("objects")).unwrap(),
        chunk_puts: Mutex::default(),
        fail_pointer: AtomicBool::new(false),
        fail_chunk: AtomicBool::new(false),
    });
    let limits = Limits {
        packed_overwrites: true,
        volatile_packed_writes: true,
        hot_bytes: (2 * CHUNK) as u64,
        ..Limits::default()
    };
    let chunks = Arc::new(
        Chunks::new(
            f.dir.join("cache"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    f.fs = fs::Fs::new(chunks, limits).unwrap();
    let ino = f.file("/a");
    f.fs.write(ino, 0, &vec![1; CHUNK], &root, None).unwrap();
    f.fs.sync().unwrap();
    let v1 = backend.get("metadata/current", 64).unwrap();
    f.fs.write(ino, 0, &[2; 4096], &root, None).unwrap();
    let hash = f.fs.inode(ino).unwrap().overlays[&0].clone();
    let key = format!("chunks/{hash}");
    assert_eq!(f.fs.chunks.written.load(Ordering::Relaxed), CHUNK as u64);
    assert_eq!(f.fs.chunks.disk_used(), CHUNK as u64);
    assert!(!f.dir.join("cache").join(&hash).exists());

    backend.fail_chunk.store(true, Ordering::Relaxed);
    assert_eq!(f.fs.sync().unwrap_err().code, libc::EIO);
    assert_eq!(backend.get(&key, CHUNK).unwrap_err().code, libc::ENOENT);
    assert_eq!(backend.get("metadata/current", 64).unwrap(), v1);
    for byte in [3, 4] {
        f.fs.chunks.put(&vec![byte; CHUNK]).unwrap();
    }
    assert_eq!(f.fs.read(ino, 0, 2, &root, false).unwrap(), [2, 2]);

    backend.fail_pointer.store(true, Ordering::Relaxed);
    assert_eq!(f.fs.sync().unwrap_err().code, libc::EIO);
    assert_eq!(backend.get("metadata/current", 64).unwrap(), v1);
    assert_eq!(storage::digest(&backend.get(&key, CHUNK).unwrap()), hash);
    for byte in [5, 6] {
        f.fs.chunks.put(&vec![byte; CHUNK]).unwrap();
    }
    let hits = f.fs.chunks.hits.load(Ordering::Relaxed);
    assert_eq!(f.fs.read(ino, 0, 2, &root, false).unwrap(), [2, 2]);
    assert_eq!(
        f.fs.chunks.hits.load(Ordering::Relaxed),
        hits,
        "evicted pack reloads from the confirmed backend object"
    );
    assert!(!f.dir.join("cache").join(&hash).exists());

    f.fs.sync().unwrap();
    assert_eq!(durable_checkpoint(&f).schema, 2);
    f.reopen();
    assert_eq!(f.fs.read(ino, 4095, 2, &root, false).unwrap(), [2, 1]);
}

#[test]
fn packed_checkpoint_failure_preserves_v1_and_rejects_invalid_v2_content() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let backend = Arc::new(RecordingBackend {
        inner: FileBackend::new(f.dir.join("objects")).unwrap(),
        chunk_puts: Mutex::default(),
        fail_pointer: AtomicBool::new(false),
        fail_chunk: AtomicBool::new(false),
    });
    let directory = f.dir.clone();
    let new_fs = |cache: &str| {
        let limits = Limits {
            packed_overwrites: true,
            ..Limits::default()
        };
        let chunks = Arc::new(
            Chunks::new(
                directory.join(cache),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        fs::Fs::new(chunks, limits).unwrap()
    };
    f.fs = new_fs("cache");
    let ino = f.file("/a");
    f.fs.write(ino, 0, &vec![1; CHUNK], &root, None).unwrap();
    f.fs.sync().unwrap();
    let old_pointer = backend.get("metadata/current", 64).unwrap();
    assert_eq!(durable_checkpoint(&f).schema, 1);
    f.fs.write(ino, 0, &[2; 4096], &root, None).unwrap();
    backend.fail_pointer.store(true, Ordering::Relaxed);
    assert_eq!(f.fs.sync().unwrap_err().code, libc::EIO);
    assert_eq!(backend.get("metadata/current", 64).unwrap(), old_pointer);
    let mut cold = new_fs("cold-v1");
    assert!(cold.recover().unwrap());
    assert_eq!(cold.read(ino, 0, 2, &root, false).unwrap(), [1, 1]);

    f.fs.sync().unwrap();
    let v2_pointer = backend.get("metadata/current", 64).unwrap();
    let mut mislabeled = durable_checkpoint(&f);
    assert_eq!(mislabeled.schema, 2);
    let overlay = mislabeled.tree.inodes[&ino].overlays[&0].clone();
    mislabeled.schema = 1;
    let bytes = serde_json::to_vec(&mislabeled).unwrap();
    let hash = storage::digest(&bytes);
    backend.put(&format!("metadata/{hash}"), &bytes).unwrap();
    backend.put("metadata/current", hash.as_bytes()).unwrap();
    assert_eq!(new_fs("invalid-v1").recover().unwrap_err().code, libc::EIO);

    backend.put("metadata/current", &v2_pointer).unwrap();
    backend
        .put(&format!("chunks/{overlay}"), b"damaged packed bytes")
        .unwrap();
    let mut corrupt = new_fs("corrupt-v2");
    assert!(corrupt.recover().unwrap());
    assert_eq!(
        corrupt.read(ino, 0, 2, &root, false).unwrap_err().code,
        libc::EIO
    );
}

#[test]
fn checkpoint_uploads_new_chunks_only_after_successful_publication_and_recovery() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let backend = Arc::new(RecordingBackend {
        inner: FileBackend::new(f.dir.join("objects")).unwrap(),
        chunk_puts: Mutex::default(),
        fail_pointer: AtomicBool::new(false),
        fail_chunk: AtomicBool::new(false),
    });
    let new_fs = |cache: PathBuf| {
        let limits = Limits::default();
        let chunks = Arc::new(
            Chunks::new(cache, backend.clone(), limits.hot_bytes, limits.disk_bytes).unwrap(),
        );
        fs::Fs::new(chunks, limits).unwrap()
    };
    f.fs = new_fs(f.dir.join("cache"));
    let a = f.file("/a");
    let b = f.file("/b");
    f.fs.write(a, 0, b"stable", &root, None).unwrap();
    f.fs.write(b, 0, b"previous", &root, None).unwrap();
    f.fs.sync().unwrap();
    let first = backend.get("metadata/current", 64).unwrap();
    backend.fail_pointer.store(true, Ordering::Relaxed);
    f.fs.write(b, 0, b"replaced", &root, None).unwrap();
    assert_eq!(f.fs.sync().unwrap_err().code, libc::EIO);
    assert_eq!(backend.get("metadata/current", 64).unwrap(), first);
    f.fs.sync().unwrap();
    let published = backend.get("metadata/current", 64).unwrap();
    assert_ne!(published, first);

    f.fs = new_fs(f.dir.join("cache2"));
    assert!(f.fs.recover().unwrap());
    assert_eq!(f.fs.read(b, 0, 8, &root, false).unwrap(), b"replaced");
    f.file("/metadata-only");
    f.fs.sync().unwrap();
    assert_ne!(backend.get("metadata/current", 64).unwrap(), published);
    assert_eq!(
        *backend.chunk_puts.lock().unwrap(),
        BTreeMap::from([
            (storage::digest(b"stable"), 1),
            (storage::digest(b"previous"), 1),
            (storage::digest(b"replaced"), 2),
        ])
    );
}

struct GatedBackend {
    inner: FileBackend,
    hashes: Vec<String>,
    fail_first: AtomicBool,
    state: Mutex<GatedUploadState>,
    progress: Condvar,
}
#[derive(Default)]
struct GatedUploadState {
    started: usize,
    released: bool,
    packs_finished: usize,
    roots_started: usize,
}
impl Backend for GatedBackend {
    fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
        self.inner.get(key, max)
    }
    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        if let Some(hash) = key
            .strip_prefix("chunks/")
            .filter(|h| self.hashes.iter().any(|id| id == h))
        {
            let mut state = self.state.lock().unwrap();
            state.started += 1;
            self.progress.notify_all();
            let (state, wait) = self
                .progress
                .wait_timeout_while(state, Duration::from_secs(5), |s| !s.released)
                .unwrap();
            drop(state);
            if wait.timed_out() {
                return Err(Error::new(libc::ETIMEDOUT, "test gate did not open"));
            }
            if hash == self.hashes[0] && self.fail_first.swap(false, Ordering::Relaxed) {
                return Err(Error::new(libc::EIO, "injected chunk PUT failure"));
            }
        }
        if key.starts_with("metadata/") && key != "metadata/current" {
            self.state.lock().unwrap().roots_started += 1;
        }
        self.inner.put(key, value)?;
        if key.starts_with("group-packs/") {
            self.state.lock().unwrap().packs_finished += 1;
            self.progress.notify_all();
        }
        Ok(())
    }
    fn name(&self) -> &str {
        "gated-file"
    }
}

#[test]
fn parallel_checkpoint_waits_for_every_upload_before_publishing() {
    for fail_first in [false, true] {
        let mut f = Fixture::new();
        let root = Identity::root();
        let first = vec![1; CHUNK];
        let second = vec![2; CHUNK];
        let limits = Limits {
            hot_bytes: CHUNK as u64,
            ..Limits::default()
        };
        let backend = Arc::new(GatedBackend {
            inner: FileBackend::new(f.dir.join("objects")).unwrap(),
            hashes: vec![storage::digest(&first), storage::digest(&second)],
            fail_first: AtomicBool::new(fail_first),
            state: Mutex::default(),
            progress: Condvar::new(),
        });
        let chunks = Arc::new(
            Chunks::new(
                f.dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        f.fs = fs::Fs::new(chunks, limits).unwrap();
        let a = f.file("/a");
        f.fs.write(a, 0, b"previous", &root, None).unwrap();
        f.fs.sync().unwrap();
        let old_pointer = backend.get("metadata/current", 64).unwrap();
        let b = f.file("/b");
        f.fs.write(a, 0, &first, &root, None).unwrap();
        f.fs.write(b, 0, &second, &root, None).unwrap();
        let mut checkpoint = f.fs.prepare_checkpoint().unwrap().unwrap();
        let result = std::thread::scope(|scope| {
            let worker = scope.spawn(|| checkpoint.persist());
            let state = backend.state.lock().unwrap();
            let (mut state, _) = backend
                .progress
                .wait_timeout_while(state, Duration::from_secs(5), |s| s.started < 2)
                .unwrap();
            let started = state.started;
            let pointer = backend.get("metadata/current", 64);
            state.released = true;
            backend.progress.notify_all();
            drop(state);
            let result = worker.join().unwrap();
            assert_eq!(started, 2, "both PUTs must start while each is blocked");
            assert_eq!(pointer.unwrap(), old_pointer);
            result
        });
        f.fs.finish_checkpoint(checkpoint.generation(), result.is_ok());
        let new_pointer = backend.get("metadata/current", 64).unwrap();
        f.reopen();
        if fail_first {
            assert_eq!(result.unwrap_err().code, libc::EIO);
            assert_eq!(new_pointer, old_pointer);
            assert_eq!(f.fs.read(a, 0, 8, &root, false).unwrap(), b"previous");
            assert!(f.fs.resolve("/b", &root).is_err());
        } else {
            result.unwrap();
            assert_ne!(new_pointer, old_pointer);
            assert_eq!(f.fs.read(a, 0, CHUNK, &root, false).unwrap(), first);
            assert_eq!(f.fs.read(b, 0, CHUNK, &root, false).unwrap(), second);
        }
    }
}

#[test]
fn checkpoint_pack_finishes_while_last_extent_upload_is_held() {
    for fail_extent in [false, true] {
        let mut f = Fixture::new();
        let root = Identity::root();
        let bulk_bytes = vec![7; CHUNK];
        let limits = Limits {
            memory_bytes: 38 << 20,
            hot_bytes: 8 << 20,
            inflight_bytes: 8 << 20,
            metadata_bytes: 16 << 20,
            packed_overwrites: true,
            grouped_overwrites: true,
            checkpoint_group_packs: true,
            ..Limits::default()
        };
        let backend = Arc::new(GatedBackend {
            inner: FileBackend::new(f.dir.join("objects")).unwrap(),
            hashes: vec![storage::digest(&bulk_bytes)],
            fail_first: AtomicBool::new(fail_extent),
            state: Mutex::default(),
            progress: Condvar::new(),
        });
        let chunks = Arc::new(
            Chunks::new(
                f.dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        f.fs = fs::Fs::new(chunks, limits).unwrap();
        let bulk = f.file("/bulk");
        let grouped = f.file("/grouped");
        f.fs.write(bulk, 0, b"previous", &root, None).unwrap();
        f.fs.write(grouped, 0, &vec![1; CHUNK], &root, None)
            .unwrap();
        f.fs.sync().unwrap();
        let old_pointer = backend.get("metadata/current", 64).unwrap();
        let old_generation = f.fs.durable_generation();
        let old_roots = backend.state.lock().unwrap().roots_started;
        f.fs.write(bulk, 0, &bulk_bytes, &root, None).unwrap();
        let expected = write_pack_groups(&mut f, grouped, 4);

        let mut checkpoint = f.fs.prepare_checkpoint().unwrap().unwrap();
        let result = std::thread::scope(|scope| {
            let worker = scope.spawn(|| checkpoint.persist());
            let state = backend.state.lock().unwrap();
            let (mut state, _) = backend
                .progress
                .wait_timeout_while(state, Duration::from_secs(5), |s| {
                    s.started == 0 || s.packs_finished == 0
                })
                .unwrap();
            let observed = (state.started, state.packs_finished, state.roots_started);
            let pointer = backend.get("metadata/current", 64);
            state.released = true;
            backend.progress.notify_all();
            drop(state);
            let result = worker.join().unwrap();
            assert_eq!(
                observed,
                (1, 1, old_roots),
                "pack must complete before extent release"
            );
            assert_eq!(pointer.unwrap(), old_pointer);
            result
        });
        f.fs.finish_checkpoint(checkpoint.generation(), result.is_ok());
        if fail_extent {
            assert_eq!(result.unwrap_err().code, libc::EIO);
            assert_eq!(backend.get("metadata/current", 64).unwrap(), old_pointer);
            assert_eq!(f.fs.durable_generation(), old_generation);
            assert_eq!(backend.state.lock().unwrap().roots_started, old_roots);
            f.fs.sync().unwrap();
        } else {
            result.unwrap();
        }
        assert_ne!(backend.get("metadata/current", 64).unwrap(), old_pointer);
        assert_eq!(backend.state.lock().unwrap().packs_finished, 1);
        f.reopen();
        assert_eq!(f.fs.read(bulk, 0, CHUNK, &root, false).unwrap(), bulk_bytes);
        assert_eq!(
            f.fs.read(grouped, 0, CHUNK, &root, false).unwrap(),
            expected
        );
    }
}

#[test]
fn unlink_open_inode_survives_until_final_close() {
    let mut f = Fixture::new();
    let i = f.file("/a");
    let root = Identity::root();
    let h = f.fs.open(i, libc::O_RDWR, &root).unwrap();
    f.fs.unlink("/a", false, &root).unwrap();
    assert!(f.fs.resolve("/a", &root).is_err());
    f.fs.write(i, 0, b"live", &root, Some(h)).unwrap();
    assert_eq!(f.fs.read(i, 0, 4, &root, true).unwrap(), b"live");
    f.fs.close(h, &root).unwrap();
    assert_eq!(f.fs.stat(i).unwrap_err().code, libc::ENOENT);
}
#[test]
fn append_ignores_explicit_offset() {
    let mut f = Fixture::new();
    let i = f.file("/a");
    let root = Identity::root();
    let h =
        f.fs.open(i, libc::O_WRONLY | libc::O_APPEND, &root)
            .unwrap();
    for data in [b"abc", b"def"] {
        f.fs.write(i, 0, data, &root, Some(h)).unwrap();
    }
    assert_eq!(f.fs.read(i, 0, 6, &root, false).unwrap(), b"abcdef");
}
#[test]
fn hardlinks_share_inode_and_deletion_preserves_other_name() {
    let mut f = Fixture::new();
    let i = f.file("/a");
    let root = Identity::root();
    f.fs.link(i, "/b", &root).unwrap();
    f.fs.write(i, 0, b"shared", &root, None).unwrap();
    f.fs.unlink("/a", false, &root).unwrap();
    assert_eq!(f.fs.resolve("/b", &root).unwrap(), i);
    assert_eq!(f.fs.stat(i).unwrap().nlink, 1);
}
#[test]
fn rename_noreplace_failure_has_no_side_effect() {
    let mut f = Fixture::new();
    let a = f.file("/a");
    let b = f.file("/b");
    let root = Identity::root();
    assert_eq!(
        f.fs.rename("/a", "/b", 1, &root).unwrap_err().code,
        libc::EEXIST
    );
    assert_eq!(f.fs.resolve("/a", &root).unwrap(), a);
    assert_eq!(f.fs.resolve("/b", &root).unwrap(), b);
    f.fs.rename("/a", "/b", 2, &root).unwrap();
    assert_eq!(f.fs.resolve("/a", &root).unwrap(), b);
    assert_eq!(f.fs.resolve("/b", &root).unwrap(), a);
}
#[test]
fn device_nodes_keep_encoded_rdev_and_reject_stray_device_numbers() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let whiteout =
        f.fs.create_node("/.wh.a", Kind::Char, 0, 0, &root, None)
            .unwrap();
    assert_eq!(whiteout.kind, Kind::Char);
    assert_eq!(whiteout.rdev, 0);
    assert_eq!(whiteout.nlink, 1);
    assert_eq!(f.fs.stat(whiteout.ino).unwrap().kind, Kind::Char);
    assert_eq!(f.fs.stat(whiteout.ino).unwrap().rdev, 0);
    let block =
        f.fs.create_node("/blk", Kind::Block, 0o600, 0x1234_5678, &root, None)
            .unwrap();
    assert_eq!(block.kind, Kind::Block);
    assert_eq!(block.rdev, 0x1234_5678);
    assert_eq!(
        f.fs.create_node("/bad", Kind::File, 0o644, 1, &root, None)
            .unwrap_err()
            .code,
        libc::EINVAL
    );
    assert_eq!(f.fs.resolve("/bad", &root).unwrap_err().code, libc::ENOENT);
    // Device kinds serialize with the names the FUSE client maps to d_type.
    assert_eq!(serde_json::to_string(&whiteout.kind).unwrap(), "\"char\"");
    assert_eq!(serde_json::to_string(&block.kind).unwrap(), "\"block\"");
}
#[test]
fn rename_whiteout_moves_source_and_leaves_char_0_0_at_the_old_name() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let source = f.file("/a");
    f.fs.write(source, 0, b"payload", &root, None).unwrap();
    let before = f.fs.tree().inodes.len();
    f.fs.rename("/a", "/b", 4, &root).unwrap();
    assert_eq!(f.fs.resolve("/a", &root).unwrap(), {
        let whiteout = f.fs.lookup_child(f.fs.tree().root, "a", &root).unwrap();
        assert_eq!(whiteout.kind, Kind::Char);
        assert_eq!(whiteout.rdev, 0);
        assert_eq!(whiteout.size, 0);
        whiteout.ino
    });
    assert_eq!(f.fs.resolve("/b", &root).unwrap(), source);
    assert_eq!(f.fs.read(source, 0, 7, &root, false).unwrap(), b"payload");
    assert_eq!(f.fs.tree().inodes.len(), before + 1);
    // Exchange and whiteout cannot be combined; unknown bits stay rejected.
    for flags in [6, 7, 8, 1 | 4 | 2] {
        assert_eq!(
            f.fs.rename("/a", "/c", flags, &root).unwrap_err().code,
            libc::EINVAL,
            "flags {flags}"
        );
    }
    // NOREPLACE | WHITEOUT is a valid combination and honours EEXIST first.
    f.file("/c");
    assert_eq!(
        f.fs.rename("/a", "/c", 1 | 4, &root).unwrap_err().code,
        libc::EEXIST
    );
}
#[test]
fn rename_whiteout_of_a_directory_leaves_the_whiteout_in_the_old_parent() {
    let mut f = Fixture::new();
    let root = Identity::root();
    f.fs.create("/d", Kind::Dir, 0o755, &root, None).unwrap();
    f.fs.create("/d/x", Kind::File, 0o644, &root, None).unwrap();
    f.fs.create("/e", Kind::Dir, 0o755, &root, None).unwrap();
    f.fs.rename("/d", "/e/moved", 4, &root).unwrap();
    let whiteout = f.fs.lookup_child(f.fs.tree().root, "d", &root).unwrap();
    assert_eq!(whiteout.kind, Kind::Char);
    assert_eq!(whiteout.rdev, 0);
    let moved = f.fs.resolve("/e/moved/x", &root).unwrap();
    assert_eq!(f.fs.stat(moved).unwrap().nlink, 1);
}
#[test]
fn directory_cycle_and_nonempty_remove_rejected() {
    let mut f = Fixture::new();
    let root = Identity::root();
    f.fs.create("/a", Kind::Dir, 0o755, &root, None).unwrap();
    f.fs.create("/a/b", Kind::Dir, 0o755, &root, None).unwrap();
    assert_eq!(
        f.fs.rename("/a", "/a/b/c", 0, &root).unwrap_err().code,
        libc::EINVAL
    );
    assert_eq!(
        f.fs.unlink("/a", true, &root).unwrap_err().code,
        libc::ENOTEMPTY
    );
}
#[test]
fn snapshot_restores_prior_bytes_not_live_source() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let i = f.file("/a");
    f.fs.write(i, 0, b"old", &root, None).unwrap();
    f.fs.snapshot("/a", "before", &root).unwrap();
    f.fs.write(i, 0, b"new", &root, None).unwrap();
    let clone = f.fs.clone_tree("snapshot:before", "/b", &root).unwrap();
    assert_eq!(f.fs.read(clone.ino, 0, 3, &root, false).unwrap(), b"old");
    f.fs.delete_snapshot("before", &root).unwrap();
    assert_eq!(f.fs.read(clone.ino, 0, 3, &root, false).unwrap(), b"old");
}

#[test]
fn pending_capture_pin_survives_volatile_prune() {
    let mut fixture = Fixture::with_limits(Limits {
        volatile_raw_extents: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = fixture.file("/extent");
    fixture.fs.write(ino, 0, &vec![1u8; CHUNK], &root, None).unwrap();
    fixture.fs.sync().unwrap();
    // Volatile raw-extent overwrite: the chunk exists only in the volatile
    // layer until a checkpoint uploads it.
    let replacement = vec![2u8; CHUNK];
    let prepared = fixture
        .fs
        .prepare_raw_extent_write(
            ino,
            0,
            fs::RawExtentData::new(0, &replacement).unwrap(),
            &root,
            None,
        )
        .unwrap()
        .unwrap();
    let staged = prepared.store();
    fixture
        .fs
        .commit_raw_extent_write(staged, &root, None)
        .unwrap();
    let digest = storage::digest(&replacement);
    assert!(fixture.fs.chunks.exists(&digest).unwrap());
    // Pin while the tree still references the volatile chunk, then overwrite
    // again so the live tree no longer does.
    fixture.fs.pin_pending_capture("p").unwrap();
    let third = vec![3u8; CHUNK];
    let prepared = fixture
        .fs
        .prepare_raw_extent_write(
            ino,
            0,
            fs::RawExtentData::new(0, &third).unwrap(),
            &root,
            None,
        )
        .unwrap()
        .unwrap();
    let staged = prepared.store();
    fixture
        .fs
        .commit_raw_extent_write(staged, &root, None)
        .unwrap();
    // A checkpoint prunes volatile chunks the live tree dropped; the pin must
    // keep the pending capture's chunk resident.
    fixture.file("/dirty");
    fixture.fs.sync().unwrap();
    assert!(fixture.fs.chunks.exists(&digest).unwrap());
    // Releasing the pin lets a later checkpoint prune it.
    fixture.fs.unpin_pending_capture("p");
    fixture.file("/dirty2");
    fixture.fs.sync().unwrap();
    assert!(!fixture.fs.chunks.exists(&digest).unwrap());
}

#[test]
fn segmented_checkpoint_roundtrips_and_detects_v2() {
    let limits = Limits {
        checkpoint_segmented: true,
        checkpoint_segment_inodes: 64,
        checkpoint_segment_parallel: 2,
        ..Limits::default()
    };
    let mut f = Fixture::with_limits(limits.clone());
    let root = Identity::root();
    f.fs.create("/dir", Kind::Dir, 0o755, &root, None).unwrap();
    for index in 0..150u64 {
        let ino = f.file(&format!("/dir/f{index:03}"));
        f.fs.write(ino, 0, &[index as u8; 4096], &root, None)
            .unwrap();
    }
    f.fs.create("/dir/link", Kind::Symlink, 0o777, &root, Some("f000"))
        .unwrap();
    f.fs.sync().unwrap();
    f.reopen_with_limits(limits);
    assert_eq!(f.fs.checkpoint_read_format(), 2);
    let dir = f.fs.resolve("/dir", &root).unwrap();
    let entries = f.fs.list(dir, &root).unwrap();
    assert_eq!(entries.len(), 151);
    let sample = f.fs.resolve("/dir/f123", &root).unwrap();
    assert_eq!(
        f.fs.read(sample, 0, 4096, &root, false).unwrap(),
        vec![123u8; 4096]
    );
    assert_eq!(
        f.fs.stat(f.fs.resolve("/dir/link", &root).unwrap())
            .unwrap()
            .kind,
        Kind::Symlink
    );
}

#[test]
fn segmented_delta_applies_on_v2_root() {
    let limits = Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        page_overwrites: true,
        checkpoint_page_deltas: true,
        checkpoint_segmented: true,
        checkpoint_segment_inodes: 64,
        ..Limits::default()
    };
    let mut f = Fixture::with_limits(limits.clone());
    let root = Identity::root();
    let ino = f.file("/a");
    f.fs.write(ino, 0, &[1u8; 4096], &root, None).unwrap();
    f.fs.sync().unwrap();
    f.fs.write(ino, 0, &[2u8; 4096], &root, None).unwrap();
    f.fs.sync().unwrap();
    f.reopen_with_limits(limits);
    assert_eq!(
        f.fs.read(ino, 0, 4096, &root, false).unwrap(),
        vec![2u8; 4096]
    );
    assert_eq!(f.fs.checkpoint_read_format(), 2);
}

#[test]
fn segmented_gc_live_chain_covers_segments_and_sweeps_orphans() {
    let limits = Limits {
        checkpoint_segmented: true,
        checkpoint_segment_inodes: 64,
        ..Limits::default()
    };
    let mut f = Fixture::with_limits(limits.clone());
    let root = Identity::root();
    for index in 0..200u64 {
        let ino = f.file(&format!("/f{index:03}"));
        f.fs.write(ino, 0, &[7u8; 512], &root, None).unwrap();
    }
    f.fs.sync().unwrap();
    let backend = f.fs.chunks.backend().clone();
    let live = crate::gc::metadata_live_keys(backend.as_ref(), 16 << 20).unwrap();
    assert!(live.contains("metadata/current"));
    assert!(
        live.iter().filter(|key| key.starts_with("metadata/seg/")).count() >= 3,
        "expected several live segments: {live:?}"
    );
    backend
        .put(
            "metadata/seg/0000000000000000000000000000000000000000000000000000000000000000",
            b"orphan",
        )
        .unwrap();
    let dry = crate::gc::sweep_metadata_prefix(backend.as_ref(), &live, 16, true).unwrap();
    assert!(dry.planned >= 1);
    let real = crate::gc::sweep_metadata_prefix(backend.as_ref(), &live, 16, false).unwrap();
    assert!(real.deleted >= 1);
    f.reopen_with_limits(limits);
    let sample = f.fs.resolve("/f199", &root).unwrap();
    assert_eq!(
        f.fs.read(sample, 0, 512, &root, false).unwrap(),
        vec![7u8; 512]
    );
}

#[test]
fn segmented_snapshots_roundtrip_and_clone() {
    let limits = Limits {
        checkpoint_segmented: true,
        checkpoint_segment_inodes: 64,
        ..Limits::default()
    };
    let mut f = Fixture::with_limits(limits.clone());
    let root = Identity::root();
    for index in 0..120u64 {
        let ino = f.file(&format!("/f{index:03}"));
        f.fs.write(ino, 0, &[index as u8; 1024], &root, None)
            .unwrap();
    }
    f.fs.snapshot_deferred("/", "s1", &root).unwrap();
    let changed = f.fs.resolve("/f007", &root).unwrap();
    f.fs.write(changed, 0, &[0xeeu8; 1024], &root, None)
        .unwrap();
    f.fs.sync().unwrap();
    f.reopen_with_limits(limits);
    assert!(f.fs.snapshots.contains_key("s1"));
    let clone = f.fs.clone_tree("snapshot:s1", "/clone", &root).unwrap();
    let cloned = f.fs.resolve("/clone/f007", &root).unwrap();
    assert_eq!(
        f.fs.read(cloned, 0, 1024, &root, false).unwrap(),
        vec![7u8; 1024]
    );
    assert_eq!(
        f.fs.read(changed, 0, 1024, &root, false).unwrap(),
        vec![0xeeu8; 1024]
    );
    assert_eq!(clone.ino, f.fs.resolve("/clone", &root).unwrap());
}

#[test]
fn segmented_publish_enforces_aggregate_budget() {
    let limits = Limits {
        checkpoint_segmented: true,
        checkpoint_segment_inodes: 16,
        // Tight budget: individual segments fit, the aggregate must not.
        metadata_bytes: 32 << 10,
        memory_bytes: 1024 << 20,
        hot_bytes: 64 << 20,
        inflight_bytes: 16 << 20,
        ..Limits::default()
    };
    let mut f = Fixture::with_limits(limits.clone());
    let root = Identity::root();
    for index in 0..600u64 {
        let ino = f.file(&format!("/f{index:03}"));
        f.fs.write(ino, 0, &[index as u8; 1024], &root, None)
            .unwrap();
    }
    let mut task = f.fs.prepare_checkpoint().unwrap().unwrap();
    let mut timings = crate::fs::CheckpointTimings::default();
    let error = match task.encode_timed(&mut timings) {
        Ok(_) => panic!("aggregate gate must reject this publication"),
        Err(error) => error,
    };
    assert_eq!(error.code, libc::EFBIG);
    assert!(error.message.contains("aggregate"), "{}", error.message);
    f.fs.finish_checkpoint(task.generation(), false);
    // The pointer never moved: nothing published, no recoverable partial root.
    let backend = f.fs.chunks.backend().clone();
    assert_eq!(
        backend.get("metadata/current", 64).unwrap_err().code,
        libc::ENOENT
    );
}

#[test]
fn segmented_publish_and_recover_share_aggregate_accounting() {
    let limits = Limits {
        checkpoint_segmented: true,
        checkpoint_segment_inodes: 16,
        // Roomy but finite: the aggregate gate and the reader must both agree
        // this state is publishable and recoverable.
        metadata_bytes: 8 << 20,
        memory_bytes: 1024 << 20,
        hot_bytes: 64 << 20,
        inflight_bytes: 16 << 20,
        ..Limits::default()
    };
    let mut f = Fixture::with_limits(limits.clone());
    let root = Identity::root();
    for index in 0..120u64 {
        let ino = f.file(&format!("/f{index:03}"));
        f.fs.write(ino, 0, &[index as u8; 512], &root, None)
            .unwrap();
    }
    f.fs.sync().unwrap();
    // A second generation exercises the unified head口径 with a follow-up
    // checkpoint before the cold recovery gate.
    let ino = f.fs.resolve("/f007", &root).unwrap();
    f.fs.write(ino, 0, &[0xaa; 512], &root, None).unwrap();
    f.fs.sync().unwrap();
    f.reopen_with_limits(limits);
    assert_eq!(f.fs.checkpoint_read_format(), 2);
    let sample = f.fs.resolve("/f007", &root).unwrap();
    assert_eq!(
        f.fs.read(sample, 0, 512, &root, false).unwrap(),
        vec![0xaau8; 512]
    );
}

#[test]
fn segmented_config_validation_bounds() {
    let limits = Limits::default();
    assert!(!limits.checkpoint_segmented);
    assert_eq!(limits.checkpoint_segment_inodes, 262_144);
    let mut limits = Limits::default();
    limits.checkpoint_segment_inodes = 0;
    assert!(limits.validate().is_err());
    let mut limits = Limits::default();
    limits.checkpoint_segment_parallel = 33;
    assert!(limits.validate().is_err());
}

fn current_segmented_manifest(
    backend: &dyn Backend,
    limit: usize,
) -> crate::checkpoint_segments::CheckpointManifest {
    let pointer = backend.get("metadata/current", 64).unwrap();
    let digest = String::from_utf8(pointer).unwrap();
    let bytes = backend.get(&format!("metadata/{digest}"), limit).unwrap();
    crate::checkpoint_codec::decode_v2(&bytes, limit).unwrap()
}

/// A width-group whose encoded size exceeds the metadata budget must fall
/// back to bisected segments instead of failing the whole publication
/// (3ebecda6f's "段超预算无回退拆分" leftover): the manifest format already
/// allows arbitrary `(first_ino, count)` refs, so the split is invisible to
/// recovery. The split refs must survive both a clean restore and a later
/// dirty re-publish of the same group.
#[test]
fn segmented_budget_bisection_publishes_and_recovers() {
    let limits = Limits {
        checkpoint_segmented: true,
        checkpoint_segment_inodes: 64,
        checkpoint_segment_parallel: 2,
        // Tight: the root/directory width group (~51 KiB logical: ~26 KiB of
        // empty file inodes plus the directory's 1000-entry children map)
        // overflows, while every bisected half (~38 KiB) and the compressed
        // aggregate (~25-30 KiB) fit.
        metadata_bytes: 48 << 10,
        memory_bytes: 1024 << 20,
        hot_bytes: 64 << 20,
        inflight_bytes: 16 << 20,
        ..Limits::default()
    };
    let mut f = Fixture::with_limits(limits.clone());
    let root = Identity::root();
    f.fs.create("/dir", Kind::Dir, 0o755, &root, None).unwrap();
    for index in 0..1000u64 {
        f.file(&format!("/dir/entry-{index:014}"));
    }
    f.fs.sync().unwrap();
    let backend = f.fs.chunks.backend().clone();
    let budget = limits.metadata_bytes as usize;
    let manifest = current_segmented_manifest(backend.as_ref(), budget);
    let split: Vec<(u64, u64)> = manifest
        .inodes
        .iter()
        .filter(|segment| segment.count < 64)
        .map(|segment| (segment.first_ino, segment.count))
        .collect();
    assert!(
        !split.is_empty(),
        "an over-budget width group must be bisected, got {:?}",
        manifest
            .inodes
            .iter()
            .map(|segment| (segment.first_ino, segment.count))
            .collect::<Vec<_>>()
    );
    for segment_ref in &manifest.inodes {
        let key = crate::checkpoint_segments::segment_key(&segment_ref.digest);
        let bytes = backend.get(&key, budget).unwrap();
        // The reader enforces the per-segment logical budget from the
        // envelope header, so a successful decode proves the bisection
        // respected it.
        let segment: crate::checkpoint_segments::TreeSegment =
            crate::checkpoint_codec::decode_v2(&bytes, budget).unwrap();
        assert_eq!(segment.first_ino, segment_ref.first_ino);
        assert_eq!(segment.inodes.len() as u64, segment_ref.count);
    }
    // A later dirty publish re-encodes the split group as one width range
    // and bisects it again (the directory is in it). Recovery must still see
    // one consistent namespace.
    f.file("/dir/late");
    f.fs.sync().unwrap();
    let manifest = current_segmented_manifest(backend.as_ref(), budget);
    assert!(manifest.inodes.iter().any(|segment| segment.count < 64));
    f.reopen_with_limits(limits);
    assert_eq!(f.fs.checkpoint_read_format(), 2);
    let dir = f.fs.resolve("/dir", &root).unwrap();
    assert_eq!(f.fs.list(dir, &root).unwrap().len(), 1001);
    assert_eq!(
        f.fs.lookup_child(dir, "entry-00000000000099", &root)
            .unwrap()
            .kind,
        Kind::File
    );
    assert_eq!(
        f.fs.lookup_child(dir, "late", &root).unwrap().kind,
        Kind::File
    );
}

/// Snapshot trees go through the same budget-bisected encoder (worker tree
/// index > 0). The live tree is emptied after the snapshot so the aggregate
/// gate (live + snapshot segments) leaves room for a per-segment overflow in
/// the snapshot tree's directory group.
#[test]
fn segmented_snapshot_budget_bisection_and_clone() {
    let limits = Limits {
        checkpoint_segmented: true,
        checkpoint_segment_inodes: 64,
        checkpoint_segment_parallel: 2,
        // The snapshot tree's ino 0 group (~54 KiB logical: directory with
        // 1000 long-named children plus 62 empty file inodes) overflows,
        // while the compressed aggregate (snapshot segments + empty live
        // tree) stays under the budget.
        metadata_bytes: 40 << 10,
        memory_bytes: 1024 << 20,
        hot_bytes: 64 << 20,
        inflight_bytes: 16 << 20,
        ..Limits::default()
    };
    let mut f = Fixture::with_limits(limits.clone());
    let root = Identity::root();
    f.fs.create("/dir", Kind::Dir, 0o755, &root, None).unwrap();
    for index in 0..1000u64 {
        f.file(&format!("/dir/entry-{index:014}"));
    }
    f.fs.snapshot_deferred("/dir", "s1", &root).unwrap();
    for index in 0..1000u64 {
        f.fs.unlink(&format!("/dir/entry-{index:014}"), false, &root)
            .unwrap();
    }
    f.fs.unlink("/dir", true, &root).unwrap();
    f.fs.sync().unwrap();
    let backend = f.fs.chunks.backend().clone();
    let budget = limits.metadata_bytes as usize;
    let manifest = current_segmented_manifest(backend.as_ref(), budget);
    let snapshot = match manifest.snapshots.get("s1").expect("snapshot in manifest") {
        crate::checkpoint_segments::SnapshotManifest::Segmented(snapshot) => snapshot,
        _ => panic!("v2.2 writer must segment snapshot trees"),
    };
    assert!(
        snapshot.inodes.iter().any(|segment| segment.count < 64),
        "snapshot width group must be bisected, got {:?}",
        snapshot
            .inodes
            .iter()
            .map(|segment| (segment.first_ino, segment.count))
            .collect::<Vec<_>>()
    );
    for segment_ref in &snapshot.inodes {
        let key = crate::checkpoint_segments::segment_key(&segment_ref.digest);
        let bytes = backend.get(&key, budget).unwrap();
        let segment: crate::checkpoint_segments::TreeSegment =
            crate::checkpoint_codec::decode_v2(&bytes, budget).unwrap();
        assert_eq!(segment.first_ino, segment_ref.first_ino);
        assert_eq!(segment.inodes.len() as u64, segment_ref.count);
    }
    f.reopen_with_limits(limits);
    assert_eq!(f.fs.checkpoint_read_format(), 2);
    assert!(f.fs.snapshots.contains_key("s1"));
    let clone = f.fs.clone_tree("snapshot:s1", "/clone", &root).unwrap();
    assert_eq!(f.fs.list(clone.ino, &root).unwrap().len(), 1000);
    assert_eq!(
        f.fs.lookup_child(clone.ino, "entry-00000000000099", &root)
            .unwrap()
            .kind,
        Kind::File
    );
}

/// The format's per-inode limit: when a single inode's own encoded size
/// exceeds the segment budget, bisection bottoms out and the publication
/// must fail closed (pointer unmoved, old durable root intact); removing the
/// oversized attribute lets the same tree publish normally.
#[test]
fn segmented_single_inode_over_budget_fails_closed() {
    let limits = Limits {
        checkpoint_segmented: true,
        checkpoint_segment_inodes: 64,
        checkpoint_segment_parallel: 2,
        metadata_bytes: 64 << 10,
        memory_bytes: 1024 << 20,
        hot_bytes: 64 << 20,
        inflight_bytes: 16 << 20,
        ..Limits::default()
    };
    let mut f = Fixture::with_limits(limits.clone());
    let root = Identity::root();
    let ino = f.file("/big");
    // 32 KiB of high-entropy bytes: the JSON array is ~112 KiB logical and
    // incompressible, so the inode alone overflows the 64 KiB budget.
    let mut seed = 0x1234_5678_9abc_def0_u64;
    let value: Vec<u8> = (0..32 << 10)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed & 0xff) as u8
        })
        .collect();
    f.fs.set_xattr(ino, "user.big", Some(value), 0, &root)
        .unwrap();
    let error = f.fs.sync().unwrap_err();
    assert!(
        matches!(error.code, libc::ENOMEM | libc::EFBIG),
        "single inode over budget must fail closed: {error:?}"
    );
    let backend = f.fs.chunks.backend().clone();
    assert_eq!(
        backend.get("metadata/current", 64).unwrap_err().code,
        libc::ENOENT,
        "a failed publication must not move the durable pointer"
    );
    // The failed window is closed; shrinking the inode back under the budget
    // publishes and recovers the same tree.
    f.fs.set_xattr(ino, "user.big", None, 0, &root).unwrap();
    f.fs.sync().unwrap();
    f.reopen_with_limits(limits);
    assert_eq!(f.fs.checkpoint_read_format(), 2);
    assert_eq!(
        f.fs.stat(f.fs.resolve("/big", &root).unwrap()).unwrap().kind,
        Kind::File
    );
}

#[test]
fn segmented_dedup_reuses_unchanged_ranges() {
    let limits = Limits {
        checkpoint_segmented: true,
        checkpoint_segment_inodes: 64,
        checkpoint_segment_parallel: 2,
        ..Limits::default()
    };
    let mut f = Fixture::with_limits(limits);
    let root = Identity::root();
    for index in 0..130u64 {
        let ino = f.file(&format!("/f{index:03}"));
        f.fs.write(ino, 0, &[3u8; 256], &root, None).unwrap();
    }
    f.fs.sync().unwrap();
    // Adopting a snapshot changes only the manifest (the live inode map is
    // untouched), so every segment is an unchanged range and must dedupe.
    f.fs.snapshot_deferred("/", "s1", &root).unwrap();
    let mut task = f.fs.prepare_checkpoint().unwrap().unwrap();
    let (result, timings) = task.persist_timed();
    result.unwrap();
    assert!(timings.segments_put >= 2, "{timings:?}");
    assert_eq!(timings.segments_dedup, timings.segments_put);
    f.fs.finish_checkpoint(task.generation(), true);
}

#[test]
fn snapshot_delete_deferred_restores_cleanly() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let i = f.file("/a");
    f.fs.write(i, 0, b"data", &root, None).unwrap();
    f.fs.snapshot_deferred("/a", "gone", &root).unwrap();
    assert!(f.fs.snapshots.contains_key("gone"));
    // Deferred delete returns the frozen table entry for rollback and does
    // not serialize a checkpoint of its own.
    let snapshot = f.fs.delete_snapshot_deferred("gone", &root).unwrap();
    assert!(!f.fs.snapshots.contains_key("gone"));
    f.fs.restore_snapshot(snapshot);
    assert!(f.fs.snapshots.contains_key("gone"));
    // A created snapshot rolled back after a failed flush leaves no residue.
    f.fs.snapshot_deferred("/a", "temp", &root).unwrap();
    f.fs.remove_snapshot_rollback("temp");
    assert!(!f.fs.snapshots.contains_key("temp"));
}
#[test]
fn clone_has_independent_writes_and_deduplicated_chunks() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let i = f.file("/a");
    f.fs.write(i, 0, b"data", &root, None).unwrap();
    let before = f.fs.chunks.disk_used();
    let clone = f.fs.clone_tree("/a", "/b", &root).unwrap();
    assert_eq!(f.fs.chunks.disk_used(), before);
    f.fs.write(clone.ino, 0, b"edit", &root, None).unwrap();
    assert_eq!(f.fs.read(i, 0, 4, &root, false).unwrap(), b"data");
}
#[test]
fn checkpoint_restores_content_acl_and_quota() {
    let mut f = Fixture::new();
    let root = Identity::root();
    f.fs.create("/vol", Kind::Dir, 0o755, &root, None).unwrap();
    f.fs.quota_set("/vol", 16, &root).unwrap();
    let i = f.file("/vol/a");
    f.fs.write(i, 0, b"persist", &root, None).unwrap();
    f.fs.setattr(i, Some(0o640), None, None, None, None, &root)
        .unwrap();
    f.fs.sync().unwrap();
    f.reopen();
    let i = f.fs.resolve("/vol/a", &root).unwrap();
    assert_eq!(f.fs.read(i, 0, 7, &root, false).unwrap(), b"persist");
    assert_eq!(f.fs.stat(i).unwrap().mode, 0o640);
    assert_eq!(f.fs.quota_get("/vol", &root).unwrap(), (16, 7));
}
#[test]
fn quota_rejects_growth_and_clone_into_limited_subtree() {
    let mut f = Fixture::new();
    let root = Identity::root();
    f.fs.create("/v", Kind::Dir, 0o755, &root, None).unwrap();
    f.fs.quota_set("/v", 2, &root).unwrap();
    let i = f.file("/v/a");
    assert_eq!(
        f.fs.write(i, 0, b"abc", &root, None).unwrap_err().code,
        libc::EDQUOT
    );
    assert_eq!(f.fs.stat(i).unwrap().size, 0);
    let source = f.file("/source");
    f.fs.write(source, 0, b"abc", &root, None).unwrap();
    assert_eq!(
        f.fs.clone_tree("/source", "/v/c", &root).unwrap_err().code,
        libc::EDQUOT
    );
}

#[test]
fn quota_growth_counts_nested_hardlinks_once_across_exchange() {
    let mut f = Fixture::new();
    let root = Identity::root();
    for path in ["/v", "/v/inner"] {
        f.fs.create(path, Kind::Dir, 0o755, &root, None).unwrap();
    }
    f.fs.quota_set("/v", 9, &root).unwrap();
    f.fs.quota_set("/v/inner", 6, &root).unwrap();

    let outer = f.file("/v/outer");
    let inner = f.file("/v/inner/file");
    assert_eq!(f.fs.write(outer, 0, b"uv", &root, None).unwrap(), 2);
    assert_eq!(f.fs.write(inner, 0, b"abc", &root, None).unwrap(), 3);
    f.fs.link(inner, "/v/inner/alias", &root).unwrap();
    assert_eq!(f.fs.write(inner, 3, b"def", &root, None).unwrap(), 3);
    assert_eq!(f.fs.quota_get("/v/inner", &root).unwrap(), (6, 6));
    assert_eq!(
        f.fs.write(inner, 6, b"g", &root, None).unwrap_err().code,
        libc::EDQUOT
    );

    let extra = f.file("/v/extra");
    assert_eq!(f.fs.write(extra, 0, b"z", &root, None).unwrap(), 1);
    f.fs.truncate(inner, 4, &root).unwrap();
    f.fs.rename("/v/inner/file", "/v/outer", 2, &root).unwrap();
    assert_eq!(f.fs.resolve("/v/outer", &root).unwrap(), inner);
    assert_eq!(f.fs.resolve("/v/inner/file", &root).unwrap(), outer);
    assert_eq!(f.fs.quota_get("/v", &root).unwrap(), (9, 7));
    assert_eq!(f.fs.quota_get("/v/inner", &root).unwrap(), (6, 6));
    assert_eq!(
        f.fs.write(inner, 4, b"YZ", &root, None).unwrap_err().code,
        libc::EDQUOT,
        "the remaining inner alias still charges growth in both quotas"
    );

    f.fs.unlink("/v/inner/alias", false, &root).unwrap();
    assert_eq!(f.fs.write(inner, 4, b"YZ", &root, None).unwrap(), 2);
    f.fs.sync().unwrap();
    f.reopen();
    assert_eq!(f.fs.quota_get("/v", &root).unwrap(), (9, 9));
    assert_eq!(f.fs.quota_get("/v/inner", &root).unwrap(), (6, 2));
    assert_eq!(f.fs.read(inner, 0, 6, &root, false).unwrap(), b"abcdYZ");
    assert_eq!(f.fs.read(outer, 0, 2, &root, false).unwrap(), b"uv");
}

#[test]
fn quota_growth_staged_extents_compete_at_publication() {
    let mut f = Fixture::new();
    let root = Identity::root();
    f.fs.create("/v", Kind::Dir, 0o755, &root, None).unwrap();
    f.fs.quota_set("/v", CHUNK as u64, &root).unwrap();
    let first = f.file("/v/first");
    let second = f.file("/v/second");
    let first_data = vec![1; CHUNK];
    let second_data = vec![2; CHUNK];
    let stage = |fs: &mut fs::Fs, ino, data: &[u8]| {
        fs.prepare_raw_extent_write(
            ino,
            0,
            fs::RawExtentData::new(0, data).unwrap(),
            &root,
            None,
        )
        .unwrap()
        .unwrap()
        .store()
    };
    let first_staged = stage(&mut f.fs, first, &first_data);
    let second_staged = stage(&mut f.fs, second, &second_data);
    assert_eq!(f.fs.quota_get("/v", &root).unwrap(), (CHUNK as u64, 0));
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(CHUNK as u64));
    assert_eq!(
        f.fs.commit_raw_extent_write(first_staged, &root, None)
            .unwrap(),
        Some(CHUNK)
    );
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(0));
    let generation = f.fs.tree.generation;
    assert_eq!(
        f.fs.commit_raw_extent_write(second_staged, &root, None)
            .unwrap_err()
            .code,
        libc::EDQUOT
    );
    assert_eq!(f.fs.tree.generation, generation);
    assert_eq!(f.fs.stat(second).unwrap().size, 0);
    assert_logical_usage(&f.fs, CHUNK as u64);

    f.fs.truncate(first, 0, &root).unwrap();
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(0));
    let retry = stage(&mut f.fs, second, &second_data);
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(CHUNK as u64));
    assert_eq!(
        f.fs.commit_raw_extent_write(retry, &root, None).unwrap(),
        Some(CHUNK)
    );
    f.fs.sync().unwrap();
    f.reopen();
    assert_eq!(f.fs.known_subtree_quota_headroom(), None);
    assert_eq!(
        f.fs.quota_get("/v", &root).unwrap(),
        (CHUNK as u64, CHUNK as u64)
    );
    assert_eq!(
        f.fs.read(second, 0, CHUNK, &root, false).unwrap(),
        second_data
    );
}

#[test]
fn quota_growth_failed_storage_and_unrelated_shrink_preserve_admission() {
    let mut f = Fixture::with_limits(Limits {
        disk_bytes: 4,
        ..Limits::default()
    });
    let root = Identity::root();
    let held = f.file("/held");
    assert_eq!(f.fs.write(held, 0, b"held", &root, None).unwrap(), 4);
    f.fs.create("/v", Kind::Dir, 0o755, &root, None).unwrap();
    f.fs.quota_set("/v", 4, &root).unwrap();
    let target = f.file("/v/target");
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(4));
    let generation = f.fs.tree.generation;
    assert_eq!(
        f.fs.write(target, 0, b"fill", &root, None)
            .unwrap_err()
            .code,
        libc::ENOSPC
    );
    assert_eq!(f.fs.tree.generation, generation);
    assert_eq!(f.fs.stat(target).unwrap().size, 0);
    assert_eq!(f.fs.quota_get("/v", &root).unwrap(), (4, 0));
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(4));
    assert_logical_usage(&f.fs, 4);

    f.fs.truncate(held, 0, &root).unwrap();
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(4));
    assert_eq!(
        f.fs.write(target, 0, b"fill!", &root, None)
            .unwrap_err()
            .code,
        libc::EDQUOT
    );
    assert_eq!(f.fs.write(target, 0, b"fill", &root, None).unwrap(), 4);
    assert_eq!(f.fs.quota_get("/v", &root).unwrap(), (4, 4));
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(0));
    assert_eq!(f.fs.read(target, 0, 4, &root, false).unwrap(), b"fill");
    assert_logical_usage(&f.fs, 4);
}

#[test]
fn quota_growth_charges_page_publish_clone_and_staged_upload() {
    use crate::overlay_keys::PAGE_BYTES;

    let mut f = Fixture::with_limits(quota_hot_page_limits());
    let root = Identity::root();
    let page = PAGE_BYTES as u64;
    for path in ["/v", "/v/inner"] {
        f.fs.create(path, Kind::Dir, 0o755, &root, None).unwrap();
    }
    let source = f.file("/source");
    f.fs.write(source, 0, &[1; 2 * PAGE_BYTES], &root, None)
        .unwrap();
    let (upload, handle) = f.fs.create_stage("/v/inner/upload", &root).unwrap();
    f.fs.write(upload, 0, &[2; PAGE_BYTES], &root, Some(handle))
        .unwrap();
    f.fs.quota_set("/v", 12 * page, &root).unwrap();
    f.fs.quota_set("/v/inner", 8 * page, &root).unwrap();

    let target = f.file("/v/inner/file");
    f.fs.write(target, 0, &[3; PAGE_BYTES], &root, None)
        .unwrap();
    f.fs.write(target, page, &[4; PAGE_BYTES], &root, None)
        .unwrap();
    assert!(!f.fs.inode(target).unwrap().overlay_groups.is_empty());
    f.fs.clone_tree("/source", "/v/inner/clone", &root).unwrap();
    f.fs.publish_stage(upload, "/v/inner/upload", &root)
        .unwrap();
    f.fs.close(handle, &root).unwrap();
    assert_eq!(
        f.fs.quota_get("/v/inner", &root).unwrap(),
        (8 * page, 5 * page)
    );
    assert_eq!(
        f.fs.truncate(target, 6 * page, &root).unwrap_err().code,
        libc::EDQUOT
    );
    assert_eq!(f.fs.stat(target).unwrap().size, 2 * page);

    f.fs.fallocate(
        target,
        2 * page,
        3 * page,
        libc::FALLOC_FL_ZERO_RANGE,
        &root,
    )
    .unwrap();
    assert_eq!(
        f.fs.quota_get("/v/inner", &root).unwrap(),
        (8 * page, 8 * page)
    );
    assert_eq!(f.fs.quota_get("/v", &root).unwrap(), (12 * page, 8 * page));
    assert_eq!(
        f.fs.write(target, 5 * page, b"x", &root, None)
            .unwrap_err()
            .code,
        libc::EDQUOT
    );
    assert_eq!(
        f.fs.read(target, page, PAGE_BYTES, &root, false).unwrap(),
        [4; PAGE_BYTES]
    );
    assert_eq!(
        f.fs.read(target, 2 * page, PAGE_BYTES, &root, false)
            .unwrap(),
        [0; PAGE_BYTES]
    );
    assert_eq!(
        f.fs.read(upload, 0, PAGE_BYTES, &root, false).unwrap(),
        [2; PAGE_BYTES]
    );
    assert_logical_usage(&f.fs, 10 * page);
}

fn quota_hot_page_limits() -> Limits {
    Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        page_overwrites: true,
        volatile_packed_writes: true,
        ..Limits::default()
    }
}

#[test]
fn valid_subtree_quota_allows_hot_pages_at_the_limit() {
    use crate::overlay_keys::PAGE_BYTES;

    let mut f = Fixture::with_limits(quota_hot_page_limits());
    let root = Identity::root();
    f.fs.create("/v", Kind::Dir, 0o755, &root, None).unwrap();
    let ino = f.file("/v/file");
    f.fs.write(ino, 0, &[1; PAGE_BYTES], &root, None).unwrap();
    f.fs.quota_set("/v", PAGE_BYTES as u64, &root).unwrap();
    f.file("/v/empty");
    f.fs.rename("/v/file", "/v/renamed", 0, &root).unwrap();

    for value in [2, 3] {
        let page = [value; PAGE_BYTES];
        assert_eq!(
            f.fs.try_write_raw_hot_page(ino, 0, &page, &root, None)
                .unwrap(),
            Some(PAGE_BYTES)
        );
        assert_eq!(f.fs.read(ino, 0, PAGE_BYTES, &root, false).unwrap(), page);
    }
    assert_eq!(
        f.fs.quota_get("/v", &root).unwrap(),
        (PAGE_BYTES as u64, PAGE_BYTES as u64)
    );
    assert_eq!(
        f.fs.write(ino, PAGE_BYTES as u64, b"x", &root, None)
            .unwrap_err()
            .code,
        libc::EDQUOT
    );
}

#[test]
fn quota_hot_page_proof_is_invalidated_by_unchecked_namespace_growth() {
    use crate::overlay_keys::PAGE_BYTES;

    for operation in ["link", "rename", "exchange", "symlink"] {
        let mut f = Fixture::with_limits(quota_hot_page_limits());
        let root = Identity::root();
        f.fs.create("/v", Kind::Dir, 0o755, &root, None).unwrap();
        let ino = f.file("/v/file");
        let incoming = f.file("/outside");
        let unrelated = f.file("/unrelated");
        f.fs.write(incoming, 0, b"x", &root, None).unwrap();
        f.fs.write(unrelated, 0, b"y", &root, None).unwrap();
        f.fs.write(ino, 0, &[1; PAGE_BYTES], &root, None).unwrap();
        f.fs.quota_set("/v", PAGE_BYTES as u64, &root).unwrap();
        assert_eq!(
            f.fs.try_write_raw_hot_page(ino, 0, &[2; PAGE_BYTES], &root, None)
                .unwrap(),
            Some(PAGE_BYTES),
            "{operation} setup must prime a valid proof"
        );

        match operation {
            "link" => {
                f.fs.link(incoming, "/v/incoming", &root).unwrap();
            }
            "rename" => f.fs.rename("/outside", "/v/incoming", 0, &root).unwrap(),
            "exchange" => {
                f.file("/v/incoming");
                f.fs.rename("/outside", "/v/incoming", 2, &root).unwrap();
            }
            "symlink" => {
                f.fs.create("/v/incoming", Kind::Symlink, 0o777, &root, Some("x"))
                    .unwrap();
            }
            _ => unreachable!(),
        }

        assert_eq!(
            f.fs.quota_get("/v", &root).unwrap(),
            (PAGE_BYTES as u64, PAGE_BYTES as u64 + 1),
            "{operation} must place one more byte inside the quota"
        );
        let generation = f.fs.tree.generation;
        let denied = [3; PAGE_BYTES];
        assert_eq!(
            f.fs.try_write_raw_hot_page(ino, 0, &denied, &root, None)
                .unwrap(),
            None,
            "{operation} must disable the hot write"
        );
        assert_eq!(
            f.fs.write(ino, 0, &denied, &root, None).unwrap_err().code,
            libc::EDQUOT,
            "{operation} must retain the legacy quota error"
        );
        assert_eq!(f.fs.tree.generation, generation);
        assert_eq!(
            f.fs.read(ino, 0, PAGE_BYTES, &root, false).unwrap(),
            [2; PAGE_BYTES]
        );
        assert_eq!(f.fs.write(unrelated, 0, b"z", &root, None).unwrap(), 1);
        assert_eq!(f.fs.read(unrelated, 0, 1, &root, false).unwrap(), b"z");
    }
}

#[test]
fn quota_hot_page_proof_rebuilds_after_repair_and_resets_on_recover() {
    use crate::overlay_keys::PAGE_BYTES;

    let limits = quota_hot_page_limits();
    let mut f = Fixture::with_limits(limits.clone());
    let root = Identity::root();
    f.fs.create("/v", Kind::Dir, 0o755, &root, None).unwrap();
    let ino = f.file("/v/file");
    let incoming = f.file("/outside");
    let original = [1; PAGE_BYTES];
    let replacement = [2; PAGE_BYTES];
    f.fs.write(ino, 0, &original, &root, None).unwrap();
    f.fs.write(incoming, 0, b"x", &root, None).unwrap();
    f.fs.quota_set("/v", PAGE_BYTES as u64, &root).unwrap();
    f.fs.link(incoming, "/v/incoming", &root).unwrap();
    f.fs.sync().unwrap();
    f.reopen_with_limits(limits);

    assert_eq!(
        f.fs.write(ino, 0, &replacement, &root, None)
            .unwrap_err()
            .code,
        libc::EDQUOT
    );
    f.fs.quota_set("/v", PAGE_BYTES as u64 + 1, &root).unwrap();
    assert_eq!(
        f.fs.write(ino, 0, &replacement, &root, None).unwrap(),
        PAGE_BYTES
    );
    assert_eq!(
        f.fs.try_write_raw_hot_page(ino, 0, &[3; PAGE_BYTES], &root, None)
            .unwrap(),
        Some(PAGE_BYTES)
    );

    // Reload the durable over-limit tree into the process that just proved
    // the repaired tree valid.
    assert!(f.fs.recover().unwrap());
    assert_eq!(
        f.fs.quota_get("/v", &root).unwrap(),
        (PAGE_BYTES as u64, PAGE_BYTES as u64 + 1)
    );
    assert_eq!(
        f.fs.try_write_raw_hot_page(ino, 0, &replacement, &root, None)
            .unwrap(),
        None
    );
    assert_eq!(
        f.fs.write(ino, 0, &replacement, &root, None)
            .unwrap_err()
            .code,
        libc::EDQUOT
    );
    assert_eq!(
        f.fs.read(ino, 0, PAGE_BYTES, &root, false).unwrap(),
        original
    );
}

#[test]
fn quota_recovery_preserves_error_for_removed_open_file_root() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let removed = f.file("/removed");
    let live = f.file("/live");
    f.fs.write(live, 0, b"a", &root, None).unwrap();
    f.fs.quota_set("/removed", 1, &root).unwrap();
    let _handle = f.fs.open(removed, libc::O_RDWR, &root).unwrap();
    f.fs.unlink("/removed", false, &root).unwrap();
    f.fs.sync().unwrap();
    f.reopen();

    let generation = f.fs.tree.generation;
    assert_eq!(
        f.fs.write(live, 0, b"b", &root, None).unwrap_err().code,
        libc::ENOENT
    );
    assert_eq!(f.fs.tree.generation, generation);
    assert_eq!(f.fs.read(live, 0, 1, &root, false).unwrap(), b"a");
}

#[test]
fn quota_set_cannot_certify_overflowing_subtree_bytes() {
    let mut f = Fixture::with_limits(Limits {
        logical_bytes: u64::MAX,
        ..Limits::default()
    });
    let root = Identity::root();
    f.fs.create("/v", Kind::Dir, 0o755, &root, None).unwrap();
    let first =
        f.fs.create("/v/first", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
    f.fs.create("/v/second", Kind::Symlink, 0o777, &root, Some("y"))
        .unwrap();
    f.fs.fallocate(first, 1, u64::MAX - 1, libc::FALLOC_FL_ZERO_RANGE, &root)
        .unwrap();
    let generation = f.fs.tree.generation;
    assert_eq!(
        f.fs.quota_set("/v", u64::MAX, &root).unwrap_err().code,
        libc::EDQUOT
    );
    assert_eq!(f.fs.tree.generation, generation);
}

#[test]
fn intra_quota_rename_symlink_and_link_preserve_certified_headroom() {
    let mut f = Fixture::with_limits(quota_hot_page_limits());
    let root = Identity::root();
    for dir in [
        "/pv",
        "/pv/a",
        "/pv/b",
        "/pv/a/sub",
        "/pv/inner",
        "/pv/inner/x",
        "/pv/inner/y",
        "/outside",
    ] {
        f.fs.create(dir, Kind::Dir, 0o755, &root, None).unwrap();
    }
    let file_a = f.file("/pv/a/f");
    f.fs.write(file_a, 0, &[7u8; 4096], &root, None).unwrap();
    let quota_bytes = 1 << 20;
    f.fs.quota_set("/pv", quota_bytes, &root).unwrap();
    assert_eq!(
        f.fs.known_subtree_quota_headroom(),
        Some(quota_bytes - 4096)
    );

    // Cross-directory rename within the same quota root preserves headroom.
    f.fs.rename("/pv/a/f", "/pv/b/f", 0, &root).unwrap();
    assert_eq!(
        f.fs.known_subtree_quota_headroom(),
        Some(quota_bytes - 4096)
    );

    // Journal cross-directory file + directory renames within /pv also preserve headroom.
    let dir_a = f.fs.resolve("/pv/a", &root).unwrap();
    let dir_b = f.fs.resolve("/pv/b", &root).unwrap();
    let sub_ino = f.fs.resolve("/pv/a/sub", &root).unwrap();
    f.fs.journal_rename_at(dir_b, dir_a, file_a, 0, 0, "f", "f2", false)
        .unwrap();
    f.fs.journal_rename_at(dir_a, dir_b, sub_ino, 0, 0, "sub", "sub_moved", false)
        .unwrap();
    assert_eq!(
        f.fs.known_subtree_quota_headroom(),
        Some(quota_bytes - 4096)
    );

    // Symlink inside quota debits headroom in O(1) without invalidating.
    let sym_target = "relative/target/path";
    f.fs.create("/pv/a/sym1", Kind::Symlink, 0o777, &root, Some(sym_target))
        .unwrap();
    let expected = quota_bytes - 4096 - sym_target.len() as u64;
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(expected));

    let sym2_ino = f.fs.lease_inodes(1).unwrap().0;
    f.fs.journal_create_at(
        dir_b,
        sym2_ino,
        Kind::Symlink,
        0o777,
        0,
        0,
        0,
        "sym2",
        Some("abc"),
        false,
    )
    .unwrap();
    let expected = expected - 3;
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(expected));

    // Symlink outside all quotas does not even debit headroom.
    f.fs.create(
        "/outside/sym_out",
        Kind::Symlink,
        0o777,
        &root,
        Some("outside_target"),
    )
    .unwrap();
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(expected));

    // Hardlink inside quota debits conservatively without invalidating.
    f.fs.link(file_a, "/pv/b/f2_link", &root).unwrap();
    let expected = expected - 4096;
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(expected));
    f.fs.journal_link_at(dir_a, file_a, "f2_j_link", false)
        .unwrap();
    let expected = expected - 4096;
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(expected));

    // Hardlink outside all quotas leaves headroom untouched.
    f.fs.link(file_a, "/outside/f2_out", &root).unwrap();
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(expected));

    // Nested quota: intra-inner rename preserves headroom; crossing boundary invalidates.
    f.fs.quota_set("/pv/inner", 8192, &root).unwrap();
    let inner_f = f.file("/pv/inner/x/item");
    f.fs.write(inner_f, 0, &[1u8; 4096], &root, None).unwrap();
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(4096));
    f.fs.rename("/pv/inner/x/item", "/pv/inner/y/item", 0, &root)
        .unwrap();
    assert_eq!(f.fs.known_subtree_quota_headroom(), Some(4096));

    // Moving /pv/a/f2 (4096B) into /pv/inner crosses quota boundary -> invalidates.
    f.fs.rename("/pv/a/f2", "/pv/inner/y/from_outer", 0, &root)
        .unwrap();
    assert_eq!(f.fs.known_subtree_quota_headroom(), None);
    // /pv/inner now holds 8192B (at its 8192B limit), so any growth must fail EDQUOT.
    assert_eq!(
        f.fs.write(inner_f, 4096, b"x", &root, None).unwrap_err().code,
        libc::EDQUOT
    );

    // Moving /outside/big into /pv crosses quota boundary -> invalidates.
    let outside_big = f.file("/outside/big");
    f.fs.write(outside_big, 0, &[9u8; 16], &root, None).unwrap();
    f.fs.rename("/outside/big", "/pv/a/big", 0, &root).unwrap();
    assert_eq!(f.fs.known_subtree_quota_headroom(), None);
}

#[test]
fn rename_cycle_detection_uses_dir_ancestry_without_subtree_scan() {
    let mut f = Fixture::new();
    let root = Identity::root();
    for dir in ["/a", "/a/b", "/a/b/c", "/x"] {
        f.fs.create(dir, Kind::Dir, 0o755, &root, None).unwrap();
    }
    assert_eq!(
        f.fs.rename("/a", "/a/b/c/into_self", 0, &root)
            .unwrap_err()
            .code,
        libc::EINVAL
    );
    assert_eq!(
        f.fs.rename("/a", "/a/into_direct", 0, &root)
            .unwrap_err()
            .code,
        libc::EINVAL
    );
    // RENAME_EXCHANGE between ancestor and descendant must also fail with EINVAL.
    assert_eq!(
        f.fs.rename("/a/b/c", "/a", 2, &root).unwrap_err().code,
        libc::EINVAL
    );
    // Move /a/b to /x/b and confirm updated parent backlinks catch new cycles.
    let dir_a = f.fs.resolve("/a", &root).unwrap();
    let dir_b = f.fs.resolve("/a/b", &root).unwrap();
    let dir_c = f.fs.resolve("/a/b/c", &root).unwrap();
    let dir_x = f.fs.resolve("/x", &root).unwrap();
    f.fs.journal_rename_at(dir_a, dir_x, dir_b, 0, 0, "b", "b_moved", false)
        .unwrap();
    assert_eq!(
        f.fs.journal_rename_at(dir_x, dir_c, dir_b, 0, 0, "b_moved", "cycle", false)
            .unwrap_err()
            .code,
        libc::EINVAL
    );
}

#[test]
fn intra_quota_rename_and_write_stays_fast_with_many_inodes() {
    let mut f = Fixture::new();
    let root = Identity::root();
    for dir in ["/pv", "/pv/d1", "/pv/d2", "/pv/bulk"] {
        f.fs.create(dir, Kind::Dir, 0o755, &root, None).unwrap();
    }
    let bulk_dir = f.fs.resolve("/pv/bulk", &root).unwrap();
    let (base_ino, _) = f.fs.lease_inodes(20_000).unwrap();
    for i in 0..20_000u64 {
        f.fs.journal_create_at(
            bulk_dir,
            base_ino + i,
            Kind::File,
            0o644,
            0,
            0,
            0,
            &format!("f{i}"),
            None,
            false,
        )
        .unwrap();
    }
    f.fs.quota_set("/pv", 1 << 30, &root).unwrap();
    let d1 = f.fs.resolve("/pv/d1", &root).unwrap();
    let d2 = f.fs.resolve("/pv/d2", &root).unwrap();
    let moving = f.file("/pv/d1/work");
    let (sym_base, _) = f.fs.lease_inodes(512).unwrap();

    let started = std::time::Instant::now();
    for iter in 0..500u64 {
        let (src, dst) = if iter % 2 == 0 { (d1, d2) } else { (d2, d1) };
        f.fs.journal_rename_at(src, dst, moving, 0, 0, "work", "work", false)
            .unwrap();
        f.fs.journal_create_at(
            dst,
            sym_base + iter,
            Kind::Symlink,
            0o777,
            0,
            0,
            0,
            &format!("s{iter}"),
            Some("target"),
            false,
        )
        .unwrap();
        f.fs.write(moving, iter * 64, &[b'a'; 64], &root, None)
            .unwrap();
        assert!(
            f.fs.known_subtree_quota_headroom().is_some(),
            "iteration {iter} must keep certified quota headroom"
        );
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "500 intra-quota rename+symlink+write cycles under 20k inodes took {elapsed:?}"
    );
}

#[test]
fn lease_inodes_from_honors_min_base_and_enforces_max_inodes() {
    let mut f = Fixture::with_limits(Limits {
        max_inodes: 10,
        ..Limits::default()
    });
    let root = Identity::root();
    // Root occupies 1 inode, leaving 9 slots.
    let (base, count) = f.fs.lease_inodes_from(4096, 50_000).unwrap();
    assert_eq!(base, 50_000, "client high-water min_base must raise lease floor");
    assert_eq!(count, 9, "lease count must clamp to remaining max_inodes headroom");
    assert_eq!(f.fs.tree.next_ino, 50_009);

    // Fill remaining 9 inodes to reach max_inodes == 10.
    for i in 0..9u64 {
        f.fs.journal_create_at(
            1,
            base + i,
            Kind::File,
            0o644,
            0,
            0,
            0,
            &format!("f{i}"),
            None,
            false,
        )
        .unwrap();
    }
    assert_eq!(
        f.fs.lease_inodes_from(4096, 60_000).unwrap_err().code,
        libc::ENOSPC,
        "lease_inodes_from must reject synchronously with ENOSPC at max_inodes"
    );
    // Releasing one inode restores 1 slot of lease headroom and keeps min_base monotonic.
    f.fs.unlink("/f0", false, &root).unwrap();
    let (base2, count2) = f.fs.lease_inodes_from(4096, 60_000).unwrap();
    assert_eq!(base2, 60_000);
    assert_eq!(count2, 1);
}

#[test]
fn denied_path_lookup_cannot_open_descendant() {
    let mut f = Fixture::new();
    let root = Identity::root();
    f.fs.create("/private", Kind::Dir, 0o700, &root, None)
        .unwrap();
    f.file("/private/file");
    let user = Identity {
        uid: 1001,
        gid: 1001,
        groups: vec![],
    };
    assert_eq!(
        f.fs.resolve("/private/file", &user).unwrap_err().code,
        libc::EACCES
    );
}
#[test]
fn xattr_create_replace_and_ctime_only() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let i = f.file("/a");
    let m = f.fs.stat(i).unwrap().mtime_ns;
    f.fs.set_xattr(i, "user.test", Some(b"one".to_vec()), 1, &root)
        .unwrap();
    assert_eq!(
        f.fs.set_xattr(i, "user.test", Some(vec![]), 1, &root)
            .unwrap_err()
            .code,
        libc::EEXIST
    );
    f.fs.set_xattr(i, "user.test", Some(b"two".to_vec()), 2, &root)
        .unwrap();
    assert_eq!(f.fs.xattr(i, "user.test", &root).unwrap(), b"two");
    assert_eq!(f.fs.stat(i).unwrap().mtime_ns, m);
}
#[test]
fn listing_gate_does_not_disable_lookup() {
    let mut f = Fixture::new();
    let root = Identity::root();
    f.file("/a");
    f.file("/b");
    f.fs.list_limit_set("/", 1, &root).unwrap();
    assert_eq!(f.fs.list(1, &root).unwrap_err().code, libc::EOVERFLOW);
    assert!(f.fs.resolve("/b", &root).is_ok());
}
#[test]
fn staging_is_unlisted_and_publish_replaces_whole_file() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let old = f.file("/final");
    f.fs.write(old, 0, b"old", &root, None).unwrap();
    let (ino, fh) = f.fs.create_stage("/final", &root).unwrap();
    f.fs.write(ino, 0, b"new", &root, Some(fh)).unwrap();
    assert_eq!(f.fs.list(1, &root).unwrap().len(), 1);
    assert_eq!(f.fs.read(old, 0, 3, &root, false).unwrap(), b"old");
    f.fs.publish_stage(ino, "/final", &root).unwrap();
    f.fs.close(fh, &root).unwrap();
    assert_eq!(
        f.fs.read(f.fs.resolve("/final", &root).unwrap(), 0, 3, &root, false)
            .unwrap(),
        b"new"
    );
}
#[test]
fn pinned_download_survives_overwrite_and_gc() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let i = f.file("/a");
    f.fs.write(i, 0, b"first", &root, None).unwrap();
    let (fh, view) = f.fs.pin_read(i, &root).unwrap();
    f.fs.write(i, 0, b"other", &root, None).unwrap();
    f.fs.gc().unwrap();
    assert_eq!(f.fs.read_version(&view, 0, 5).unwrap(), b"first");
    f.fs.close(fh, &root).unwrap();
}
#[test]
fn allocation_failure_keeps_previous_content() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let i = f.file("/a");
    f.fs.write(i, 0, b"keep", &root, None).unwrap();
    f.fs.limits.logical_bytes = 4;
    assert!(f.fs.write(i, 4, b"overflow", &root, None).is_err());
    assert_eq!(f.fs.read(i, 0, 4, &root, false).unwrap(), b"keep");
}
#[test]
fn missing_durable_chunk_is_error_not_zero() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let i = f.file("/a");
    f.fs.write(i, 0, b"abc", &root, None).unwrap();
    f.fs.sync().unwrap();
    let hash = f.fs.inode(i).unwrap().chunks[&0].clone();
    std::fs::remove_file(f.dir.join("objects/chunks").join(&hash)).unwrap();
    f.reopen();
    let i = f.fs.resolve("/a", &root).unwrap();
    assert!(f.fs.read(i, 0, 3, &root, false).is_err());
}

#[test]
fn inode_relative_paths_follow_renames_and_clones() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let parent =
        f.fs.create("/a", Kind::Dir, 0o755, &root, None)
            .unwrap()
            .ino;
    let nested =
        f.fs.create("/a/sub", Kind::Dir, 0o755, &root, None)
            .unwrap()
            .ino;
    assert_eq!(
        f.fs.child_path(nested, "file", &root).unwrap(),
        "/a/sub/file"
    );
    f.fs.rename("/a", "/moved", 0, &root).unwrap();
    assert_eq!(
        f.fs.child_path(nested, "file", &root).unwrap(),
        "/moved/sub/file"
    );
    let cloned = f.fs.clone_tree("/moved", "/clone", &root).unwrap();
    let child = f.fs.lookup_child(cloned.ino, "sub", &root).unwrap();
    assert_eq!(
        f.fs.child_path(child.ino, "file", &root).unwrap(),
        "/clone/sub/file"
    );
    f.fs.sync().unwrap();
    f.reopen();
    assert_eq!(
        f.fs.child_path(parent, "next", &root).unwrap(),
        "/moved/next"
    );
}

#[test]
fn native_directory_pages_are_bounded_and_respect_server_gate() {
    let mut f = Fixture::new();
    let root = Identity::root();
    for name in ["a", "b", "c"] {
        f.file(&format!("/{name}"));
    }
    let first = f.fs.list_page(1, 0, 4 + 69, &root).unwrap();
    let second = f.fs.list_page(1, 1, 4 + 69, &root).unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].0, "a");
    assert_eq!(second[0].0, "b");
    assert!(f.fs.list_page(1, 3, 4 + 69, &root).unwrap().is_empty());
    assert_eq!(
        f.fs.list_page(1, 0, 4, &root).unwrap_err().code,
        libc::ERANGE
    );
    f.fs.list_limit_set("/", 2, &root).unwrap();
    assert_eq!(
        f.fs.list_page(1, 0, 4096, &root).unwrap_err().code,
        libc::EOVERFLOW
    );
}

#[test]
fn truncate_open_handle_retains_access_after_chmod() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let ino = f.file("/file");
    f.fs.setattr(ino, Some(0o666), None, None, None, None, &root)
        .unwrap();
    let user = Identity {
        uid: 1000,
        gid: 1000,
        groups: vec![],
    };
    let fh = f.fs.open(ino, libc::O_RDWR, &user).unwrap();
    f.fs.write(ino, 0, b"data", &user, Some(fh)).unwrap();
    f.fs.setattr(ino, Some(0), None, None, None, None, &root)
        .unwrap();
    assert_eq!(f.fs.truncate(ino, 0, &user).unwrap_err().code, libc::EACCES);
    f.fs.truncate_with_handle(ino, 2, &user, Some(fh)).unwrap();
    assert_eq!(f.fs.read(ino, 0, 4, &user, true).unwrap(), b"da");
    assert_eq!(
        f.fs.validate_setattr(ino, Some(0o777), None, None, None, None, &user)
            .unwrap_err()
            .code,
        libc::EPERM
    );
}

#[test]
fn posix_acl_xattr_and_api_permissions_cannot_diverge() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let ino = f.file("/acl");
    let policy = Acl {
        owner: 0,
        group: 0,
        mode: 0o640,
        users: std::collections::BTreeMap::from([(1000, 7)]),
        groups: Default::default(),
        group_permissions: Some(7),
    };
    f.fs.set_xattr(
        ino,
        crate::acl::ACCESS,
        Some(crate::acl::encode(&policy)),
        0,
        &root,
    )
    .unwrap();
    let user = Identity {
        uid: 1000,
        gid: 1000,
        groups: vec![],
    };
    assert!(f.fs.inode(ino).unwrap().acl.check(&user, 4).is_ok());
    assert!(f.fs.inode(ino).unwrap().acl.check(&user, 2).is_err());
    f.fs.setattr(ino, Some(0o600), None, None, None, None, &root)
        .unwrap();
    let wire = f.fs.xattr(ino, crate::acl::ACCESS, &root).unwrap();
    let updated = crate::acl::decode(&wire, 0, 0, 0).unwrap();
    assert_eq!(updated.mode, 0o600);
    assert!(updated.check(&user, 4).is_err());
}

#[test]
fn default_acl_inheritance_masks_requested_mode_and_excludes_symlinks() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let dir =
        f.fs.create("/dir", Kind::Dir, 0o777, &root, None)
            .unwrap()
            .ino;
    let policy = Acl {
        owner: 0,
        group: 0,
        mode: 0o770,
        users: std::collections::BTreeMap::from([(1000, 7)]),
        groups: Default::default(),
        group_permissions: Some(7),
    };
    f.fs.set_xattr(
        dir,
        crate::acl::DEFAULT,
        Some(crate::acl::encode(&policy)),
        0,
        &root,
    )
    .unwrap();
    let child =
        f.fs.create("/dir/file", Kind::File, 0o640, &root, None)
            .unwrap();
    assert_eq!(child.mode, 0o640);
    let user = Identity {
        uid: 1000,
        gid: 1000,
        groups: vec![],
    };
    assert!(f.fs.inode(child.ino).unwrap().acl.check(&user, 4).is_ok());
    assert!(f.fs.inode(child.ino).unwrap().acl.check(&user, 2).is_err());
    let link =
        f.fs.create("/dir/link", Kind::Symlink, 0o777, &root, Some("file"))
            .unwrap();
    assert_eq!(link.mode, 0o777);
    assert_eq!(
        f.fs.xattr(link.ino, crate::acl::ACCESS, &root)
            .unwrap_err()
            .code,
        libc::ENODATA
    );
}

#[test]
fn durable_live_working_set_exceeds_physical_cache_and_cold_reads_recover() {
    let cap = CHUNK as u64 + (64 << 10);
    let mut f = Fixture::with_limits(Limits {
        hot_bytes: CHUNK as u64,
        disk_bytes: 16 * CHUNK as u64,
        disk_physical_bytes: Some(cap),
        ..Limits::default()
    });
    let root = Identity::root();
    let mut inodes = Vec::new();
    for byte in 1..=3u8 {
        let ino = f.file(&format!("/file-{byte}"));
        f.fs.write(ino, 0, &vec![byte; CHUNK], &root, None).unwrap();
        f.fs.sync().unwrap();
        inodes.push((ino, byte));
        assert!(f.fs.chunks.disk_physical_used().unwrap() <= cap);
        assert_eq!(f.fs.chunks.disk_used(), CHUNK as u64);
    }
    assert_logical_usage(&f.fs, 3 * CHUNK as u64);
    let old_hash = f.fs.inode(inodes[0].0).unwrap().chunks[&0].clone();
    assert!(!f.dir.join("cache").join(old_hash).exists());
    let hits = f.fs.chunks.hits.load(Ordering::Relaxed);
    assert_eq!(
        f.fs.read(inodes[0].0, 0, CHUNK, &root, false).unwrap(),
        vec![1; CHUNK]
    );
    assert_eq!(
        f.fs.chunks.hits.load(Ordering::Relaxed),
        hits,
        "cold backend fallback, not RAM"
    );
    for (ino, byte) in inodes {
        assert_eq!(
            f.fs.read(ino, 0, CHUNK, &root, false).unwrap(),
            vec![byte; CHUNK]
        );
    }
    assert_eq!(
        f.fs.gc().unwrap(),
        0,
        "explicit GC still retains live local copies"
    );
}

#[test]
fn pending_and_failed_root_publication_cannot_enable_pressure_eviction() {
    for fail_pointer in [false, true] {
        let mut f = Fixture::new();
        let limits = Limits {
            hot_bytes: 2 * CHUNK as u64,
            disk_bytes: 16 * CHUNK as u64,
            disk_physical_bytes: Some(CHUNK as u64 + (64 << 10)),
            ..Limits::default()
        };
        let backend = Arc::new(RecordingBackend {
            inner: FileBackend::new(f.dir.join("objects")).unwrap(),
            chunk_puts: Mutex::default(),
            fail_pointer: AtomicBool::new(fail_pointer),
            fail_chunk: AtomicBool::new(false),
        });
        let chunks = Arc::new(
            Chunks::new_with_physical_limit(
                f.dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
                limits.disk_physical_bytes,
            )
            .unwrap(),
        );
        f.fs = fs::Fs::new(chunks, limits).unwrap();
        let root = Identity::root();
        let old = f.file("/old");
        let next = f.file("/next");
        f.fs.write(old, 0, &vec![1; CHUNK], &root, None).unwrap();
        let hash = f.fs.inode(old).unwrap().chunks[&0].clone();
        let mut task = f.fs.prepare_checkpoint().unwrap().unwrap();
        assert_eq!(task.persist().is_err(), fail_pointer);
        assert_eq!(
            f.fs.write(next, 0, &vec![2; CHUNK], &root, None)
                .unwrap_err()
                .code,
            libc::ENOSPC
        );
        assert!(f.dir.join("cache").join(&hash).exists());
        f.fs.finish_checkpoint(task.generation(), !fail_pointer);
        if fail_pointer {
            assert_eq!(
                f.fs.write(next, 0, &vec![2; CHUNK], &root, None)
                    .unwrap_err()
                    .code,
                libc::ENOSPC
            );
            assert!(f.dir.join("cache").join(&hash).exists());
            f.fs.sync().unwrap();
        }
        f.fs.write(next, 0, &vec![2; CHUNK], &root, None).unwrap();
        assert!(!f.dir.join("cache").join(&hash).exists());
        let hits = f.fs.chunks.hits.load(Ordering::Relaxed);
        assert_eq!(f.fs.read(old, 0, 1, &root, false).unwrap(), [1]);
        assert_eq!(
            f.fs.chunks.hits.load(Ordering::Relaxed),
            hits + 1,
            "eviction preserves hot copy"
        );
    }
}

#[test]
fn durable_eviction_is_opt_in_and_reclaims_only_required_headroom() {
    let root = Identity::root();
    let mut legacy = Fixture::with_limits(Limits {
        disk_bytes: CHUNK as u64,
        ..Limits::default()
    });
    let a = legacy.file("/a");
    let b = legacy.file("/b");
    legacy.fs.write(a, 0, &vec![1; CHUNK], &root, None).unwrap();
    legacy.fs.sync().unwrap();
    assert_eq!(
        legacy
            .fs
            .write(b, 0, &vec![2; CHUNK], &root, None)
            .unwrap_err()
            .code,
        libc::ENOSPC
    );
    assert_eq!(legacy.fs.chunks.disk_used(), CHUNK as u64);
    let mut bounded = Fixture::with_limits(Limits {
        disk_bytes: 16 * CHUNK as u64,
        disk_physical_bytes: Some(3 * CHUNK as u64 + (64 << 10)),
        ..Limits::default()
    });
    let mut hashes = Vec::new();
    for byte in 1..=3 {
        let ino = bounded.file(&format!("/file-{byte}"));
        bounded
            .fs
            .write(ino, 0, &vec![byte; CHUNK], &root, None)
            .unwrap();
        hashes.push(bounded.fs.inode(ino).unwrap().chunks[&0].clone());
    }
    bounded.fs.sync().unwrap();
    let next = bounded.file("/next");
    bounded
        .fs
        .write(next, 0, &vec![4; CHUNK], &root, None)
        .unwrap();
    assert_eq!(bounded.fs.chunks.disk_used(), 3 * CHUNK as u64);
    assert_eq!(
        hashes
            .iter()
            .filter(|hash| bounded.dir.join("cache").join(hash).exists())
            .count(),
        2
    );
    let mut multi_chunk = vec![5; CHUNK];
    multi_chunk.extend_from_slice(&vec![6; CHUNK]);
    let multi = bounded.file("/multi");
    assert_eq!(
        bounded
            .fs
            .write(multi, 0, &multi_chunk, &root, None)
            .unwrap(),
        multi_chunk.len()
    );
    assert_eq!(
        bounded.fs.read(multi, 0, 2 * CHUNK, &root, false).unwrap(),
        multi_chunk
    );
    assert!(hashes
        .iter()
        .all(|hash| !bounded.dir.join("cache").join(hash).exists()));
}

#[test]
fn durable_pressure_watermark_amortizes_following_writes() {
    let mut f = Fixture::with_limits(Limits {
        disk_bytes: 16 << 20,
        disk_physical_bytes: Some(1 << 20),
        ..Limits::default()
    });
    let root = Identity::root();
    let mut hashes = Vec::new();
    for index in 0..200u64 {
        let ino = f.file(&format!("/seed-{index}"));
        let mut data = vec![3; 16384];
        data[..8].copy_from_slice(&index.to_le_bytes());
        match f.fs.write(ino, 0, &data, &root, None) {
            Ok(_) => hashes.push(f.fs.inode(ino).unwrap().chunks[&0].clone()),
            Err(error) => {
                assert_eq!(error.code, libc::ENOSPC);
                break;
            }
        }
    }
    assert!(hashes.len() > 10 && hashes.len() < 200);
    // One orphan alone makes the next write fit. The durable eviction must
    // still restore the watermark in this same pressure pass.
    f.fs.unlink("/seed-0", false, &root).unwrap();
    let orphan = f.dir.join("cache").join(&hashes[0]);
    assert!(orphan.exists());
    f.fs.sync().unwrap();
    let before = f.fs.chunks.disk_pressure_reclaims.load(Ordering::Relaxed);
    let next = f.file("/next");
    f.fs.write(next, 0, &[4; 16384], &root, None).unwrap();
    assert!(!orphan.exists());
    assert_eq!(
        f.fs.chunks.disk_pressure_reclaims.load(Ordering::Relaxed),
        before + 1
    );
    let bytes =
        f.fs.chunks
            .disk_pressure_reclaimed_bytes
            .load(Ordering::Relaxed);
    assert!(bytes >= 2 * 16384 && bytes <= (1 << 16) + 2 * 16384);
    let scans = f.fs.chunks.disk_physical_scan_count();
    for value in [5, 6] {
        let ino = f.file(&format!("/follow-{value}"));
        f.fs.write(ino, 0, &[value; 16384], &root, None).unwrap();
    }
    assert_eq!(
        f.fs.chunks.disk_pressure_reclaims.load(Ordering::Relaxed),
        before + 1,
        "following writes consume headroom without another pressure scan"
    );
    assert_eq!(
        f.fs.chunks
            .disk_pressure_reclaimed_bytes
            .load(Ordering::Relaxed),
        bytes
    );
    assert_eq!(f.fs.chunks.disk_physical_scan_count(), scans);
    assert!(f.fs.chunks.disk_physical_used().unwrap() <= 1 << 20);
    assert_eq!(f.fs.read(next, 0, 16384, &root, false).unwrap(), [4; 16384]);
}

#[test]
fn durable_content_reuse_skips_cold_local_write_only_when_opted_in() {
    for enabled in [false, true] {
        let mut f = Fixture::with_limits(Limits {
            disk_physical_bytes: enabled.then_some(8 * CHUNK as u64),
            hot_bytes: CHUNK as u64,
            ..Limits::default()
        });
        let root = Identity::root();
        let ino = f.file("/original");
        let payload = vec![31; CHUNK];
        f.fs.write(ino, 0, &payload, &root, None).unwrap();
        f.fs.sync().unwrap();
        let limits = f.fs.limits.clone();
        let cold = f.dir.join("cold-cache");
        let backend = Arc::new(FileBackend::new(f.dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new_with_physical_limit(
                cold.clone(),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
                limits.disk_physical_bytes,
            )
            .unwrap(),
        );
        f.fs = fs::Fs::new(chunks, limits).unwrap();
        assert!(f.fs.recover().unwrap());
        let duplicate = f.file("/duplicate");
        f.fs.write(duplicate, 0, &payload, &root, None).unwrap();
        assert_eq!(
            f.fs.chunks.written.load(Ordering::Relaxed),
            if enabled { 0 } else { CHUNK as u64 }
        );
        assert_eq!(
            f.fs.chunks.disk_used(),
            if enabled { 0 } else { CHUNK as u64 }
        );
        if enabled {
            assert_eq!(f.fs.chunks.dedup.load(Ordering::Relaxed), CHUNK as u64);
            assert_eq!(std::fs::read_dir(&cold).unwrap().count(), 0);
            assert_eq!(f.fs.chunks.hot_used(), CHUNK as u64);
        }
        assert_logical_usage(&f.fs, 2 * CHUNK as u64);
        assert_eq!(
            f.fs.read(duplicate, 0, CHUNK, &root, false).unwrap(),
            payload
        );
        let dedup = f.fs.chunks.dedup.load(Ordering::Relaxed);
        let mut denied = Identity::root();
        denied.uid = 123;
        assert_eq!(
            f.fs.write(duplicate, 0, &payload, &denied, None)
                .unwrap_err()
                .code,
            libc::EACCES
        );
        f.fs.limits.logical_bytes = 2 * CHUNK as u64;
        let over_quota = f.file("/over-quota");
        assert_eq!(
            f.fs.write(over_quota, 0, &payload, &root, None)
                .unwrap_err()
                .code,
            libc::EDQUOT
        );
        assert_eq!(
            f.fs.chunks.dedup.load(Ordering::Relaxed),
            dedup,
            "permissions and logical quotas are checked before durable dedup"
        );
        f.fs.sync().unwrap();
        // A genuinely cold recovery must fetch and checksum the backend copy.
        f.reopen();
        let duplicate = f.fs.resolve("/duplicate", &root).unwrap();
        assert_eq!(
            f.fs.read(duplicate, 0, CHUNK, &root, false).unwrap(),
            payload
        );
    }
}

#[test]
fn pending_and_failed_publication_do_not_skip_local_content_write() {
    for fail_pointer in [false, true] {
        let mut f = Fixture::new();
        let limits = Limits {
            disk_physical_bytes: Some(8 * CHUNK as u64),
            ..Limits::default()
        };
        let backend = Arc::new(RecordingBackend {
            inner: FileBackend::new(f.dir.join("objects")).unwrap(),
            chunk_puts: Mutex::default(),
            fail_pointer: AtomicBool::new(fail_pointer),
            fail_chunk: AtomicBool::new(false),
        });
        let chunks = Arc::new(
            Chunks::new_with_physical_limit(
                f.dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
                limits.disk_physical_bytes,
            )
            .unwrap(),
        );
        f.fs = fs::Fs::new(chunks, limits).unwrap();
        let root = Identity::root();
        let original = f.file("/original");
        let payload = vec![53; CHUNK];
        f.fs.write(original, 0, &payload, &root, None).unwrap();
        let mut task = f.fs.prepare_checkpoint().unwrap().unwrap();
        assert_eq!(task.persist().is_err(), fail_pointer);
        // Deliberate local-copy loss while publication proof is absent. GC may
        // remove it here only because this test supplies an empty live set.
        f.fs.chunks.gc_local(&Default::default()).unwrap();
        if fail_pointer {
            f.fs.finish_checkpoint(task.generation(), false);
        }
        let duplicate = f.file("/duplicate");
        let written = f.fs.chunks.written.load(Ordering::Relaxed);
        f.fs.write(duplicate, 0, &payload, &root, None).unwrap();
        assert_eq!(
            f.fs.chunks.written.load(Ordering::Relaxed),
            written + CHUNK as u64
        );
        assert_eq!(f.fs.chunks.disk_used(), CHUNK as u64);
        assert_eq!(
            f.fs.read(duplicate, 0, CHUNK, &root, false).unwrap(),
            payload
        );
        if !fail_pointer {
            f.fs.finish_checkpoint(task.generation(), true);
        }
    }
}

#[test]
fn grouped_dispersed_overwrites_keep_base_and_bound_actual_storage_bytes() {
    const PAGE: usize = 4096;
    const GROUP: usize = 4 * PAGE;
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/grouped");
    let mut expected = vec![11; CHUNK];
    f.fs.write(ino, 0, &expected, &root, None).unwrap();
    let base = f.fs.inode(ino).unwrap().chunks[&0].clone();
    let initial = f.fs.chunks.written.load(Ordering::Relaxed);
    for index in 0..32 {
        let offset = index * GROUP;
        expected[offset..offset + PAGE].fill((100 + index) as u8);
        f.fs.write(
            ino,
            offset as u64,
            &expected[offset..offset + PAGE],
            &root,
            None,
        )
        .unwrap();
    }
    let inode = f.fs.inode(ino).unwrap();
    assert_eq!(
        inode.chunks[&0], base,
        "more than 16 dispersed pages must not rewrite a MiB base"
    );
    assert!(inode.overlays.is_empty());
    assert_eq!(
        inode.overlay_groups.keys().copied().collect::<Vec<_>>(),
        (0..32).collect::<Vec<u64>>()
    );
    for hash in inode.overlay_groups.values() {
        let bytes = f.fs.chunks.get(hash).unwrap();
        assert!(
            bytes.len() <= GROUP + 128,
            "bounded group object, including format header"
        );
    }
    let written = f.fs.chunks.written.load(Ordering::Relaxed) - initial;
    assert!(
        (32 * PAGE as u64..=32 * (GROUP + 128) as u64).contains(&written),
        "actual written bytes: {written}"
    );
    assert!(written < CHUNK as u64);
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), expected);
    f.fs.sync().unwrap();
    assert_eq!(durable_checkpoint(&f).schema, 3);
    assert!(backend_chunk_bytes(&f) <= CHUNK as u64 + written);
    f.reopen();
    assert!(!f.fs.limits.grouped_overwrites);
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), expected);
}

#[test]
fn grouped_four_pages_boundary_dedup_and_peer_plan_scope() {
    const PAGE: usize = 4096;
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/boundary");
    let mut expected = vec![1; 2 * CHUNK];
    f.fs.write(ino, 0, &expected, &root, None).unwrap();
    for page in 0..5 {
        expected[page * PAGE..(page + 1) * PAGE].fill((page + 2) as u8);
        f.fs.write(
            ino,
            (page * PAGE) as u64,
            &expected[page * PAGE..(page + 1) * PAGE],
            &root,
            None,
        )
        .unwrap();
    }
    assert_eq!(
        f.fs.inode(ino)
            .unwrap()
            .overlay_groups
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
    assert_eq!(
        f.fs.read(ino, (4 * PAGE - 3) as u64, 9, &root, false)
            .unwrap(),
        expected[4 * PAGE - 3..4 * PAGE + 6]
    );
    let written = f.fs.chunks.written.load(Ordering::Relaxed);
    let dedup = f.fs.chunks.dedup.load(Ordering::Relaxed);
    f.fs.write(
        ino,
        3 * PAGE as u64,
        &expected[3 * PAGE..4 * PAGE],
        &root,
        None,
    )
    .unwrap();
    assert_eq!(f.fs.chunks.written.load(Ordering::Relaxed), written);
    assert!(f.fs.chunks.dedup.load(Ordering::Relaxed) >= dedup + PAGE as u64);
    // Absolute group indexing must not collide at the next MiB extent.
    expected[CHUNK..CHUNK + PAGE].fill(9);
    f.fs.write(ino, CHUNK as u64, &[9; PAGE], &root, None)
        .unwrap();
    assert!(f.fs.inode(ino).unwrap().overlay_groups.contains_key(&64));
    f.fs.sync().unwrap();
    assert!(f
        .fs
        .plan_peer_read(ino, 3 * PAGE as u64, PAGE, &root, None)
        .unwrap()
        .is_none());
    assert!(
        f.fs.plan_peer_read(ino, 8 * PAGE as u64, PAGE, &root, None)
            .unwrap()
            .is_some(),
        "an unrelated range in the same inode remains peer-readable"
    );
    assert_eq!(
        f.fs.read(ino, (CHUNK - 3) as u64, 9, &root, false).unwrap(),
        expected[CHUNK - 3..CHUNK + 6]
    );
}

#[test]
fn grouped_aligned_multi_page_overwrites_keep_base_and_recover_from_checkpoint() {
    const PAGE: usize = 4096;
    const GROUP: usize = 4 * PAGE;
    const FULL_PACK: u64 = (8 + 4 * (PAGE + 1)) as u64;
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        checkpoint_group_packs: true,
        ..Limits::default()
    });
    let id = Identity::root();
    let ino = f.file("/multi-page");
    let mut expected = vec![1; CHUNK];
    f.fs.write(ino, 0, &expected, &id, None).unwrap();
    let base = f.fs.inode(ino).unwrap().chunks[&0].clone();
    for (group, pages) in [2, 3, 4].into_iter().enumerate() {
        let start = group * GROUP;
        for page in [0, 3] {
            let offset = start + page * PAGE;
            expected[offset..offset + PAGE].fill((page + 2) as u8);
            f.fs.write(
                ino,
                offset as u64,
                &expected[offset..offset + PAGE],
                &id,
                None,
            )
            .unwrap();
        }
        let offset = start + if pages == 4 { 0 } else { PAGE };
        let data = &mut expected[offset..offset + pages * PAGE];
        for (page, bytes) in data.chunks_exact_mut(PAGE).enumerate() {
            bytes.fill((10 + group * 4 + page) as u8);
        }
        let written = f.fs.chunks.written.load(Ordering::Relaxed);
        let reads = f.fs.chunks.reads.load(Ordering::Relaxed);
        assert_eq!(
            f.fs.write(ino, offset as u64, data, &id, None).unwrap(),
            pages * PAGE
        );
        assert_eq!(
            f.fs.chunks.written.load(Ordering::Relaxed) - written,
            FULL_PACK
        );
        assert_eq!(
            f.fs.chunks.reads.load(Ordering::Relaxed) - reads,
            u64::from(pages != 4)
        );
        assert_eq!(f.fs.inode(ino).unwrap().chunks[&0], base);
    }

    let ready =
        f.fs.prepare_group_overwrite(ino, 0, GROUP, &id, None)
            .unwrap()
            .unwrap();
    let reads = f.fs.chunks.reads.load(Ordering::Relaxed);
    expected[..GROUP].fill(32);
    let loaded = ready.load(&expected[..GROUP]);
    assert_eq!(
        f.fs.commit_group_overwrite(loaded, &id, None).unwrap(),
        Some(GROUP)
    );
    assert_eq!(f.fs.chunks.reads.load(Ordering::Relaxed), reads);
    f.fs.sync().unwrap();
    let checkpoint = durable_checkpoint(&f);
    assert_eq!(checkpoint.schema, 4);
    assert_eq!(checkpoint.pack_locations.len(), 3);
    f.reopen();
    assert_eq!(f.fs.read(ino, 0, CHUNK, &id, false).unwrap(), expected);
}

#[test]
fn multi_page_overwrites_outside_group_contract_rematerialize_extent() {
    const PAGE: usize = 4096;
    const GROUP: usize = 4 * PAGE;
    for (offset, legacy, size) in [
        (PAGE + 1, false, CHUNK),
        (GROUP - PAGE, false, CHUNK),
        (PAGE, true, CHUNK),
        (PAGE, false, 2 * PAGE),
    ] {
        let mut f = Fixture::with_limits(Limits {
            packed_overwrites: true,
            grouped_overwrites: !legacy,
            ..Limits::default()
        });
        let id = Identity::root();
        let ino = f.file("/boundary");
        let mut expected = vec![1; size];
        f.fs.write(ino, 0, &expected, &id, None).unwrap();
        f.fs.write(ino, 0, &[2; PAGE], &id, None).unwrap();
        expected[..PAGE].fill(2);
        if legacy {
            assert_eq!(f.fs.inode(ino).unwrap().overlays.len(), 1);
            f.fs.limits.grouped_overwrites = true;
        } else {
            assert_eq!(f.fs.inode(ino).unwrap().overlay_groups.len(), 1);
        }
        let written = f.fs.chunks.written.load(Ordering::Relaxed);
        assert!(f
            .fs
            .prepare_group_overwrite(ino, offset as u64, 2 * PAGE, &id, None)
            .unwrap()
            .is_none());
        f.fs.write(ino, offset as u64, &[3; 2 * PAGE], &id, None)
            .unwrap();
        expected.resize(size.max(offset + 2 * PAGE), 0);
        expected[offset..offset + 2 * PAGE].fill(3);
        assert_eq!(
            f.fs.chunks.written.load(Ordering::Relaxed) - written,
            expected.len() as u64
        );
        let inode = f.fs.inode(ino).unwrap();
        assert!(inode.overlays.is_empty() && inode.overlay_groups.is_empty());
        assert_eq!(
            f.fs.read(ino, 0, expected.len(), &id, false).unwrap(),
            expected
        );
    }
}

#[test]
fn prepared_group_overwrite_pins_old_bytes_and_rechecks_the_selected_group() {
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        volatile_packed_writes: true,
        ..Limits::default()
    });
    let id = Identity::root();
    let ino = f.file("/overwrite");
    f.fs.write(ino, 0, &vec![1; CHUNK], &id, None).unwrap();
    f.fs.write(ino, 0, &[2; 4096], &id, None).unwrap();
    let old = f.fs.inode(ino).unwrap().overlay_groups[&0].clone();
    let prepare = |fs: &mut fs::Fs| {
        fs.prepare_group_overwrite(ino, 0, 8192, &id, None)
            .unwrap()
            .unwrap()
    };
    let stale = prepare(&mut f.fs);
    f.fs.write(ino, 8192, &[3; 4096], &id, None).unwrap();
    f.fs.gc().unwrap();
    assert!(f.fs.chunks.get(&old).is_ok());
    assert!(f
        .fs
        .commit_group_overwrite(stale.load(&[4; 8192]), &id, None)
        .unwrap()
        .is_none());
    f.fs.gc().unwrap();
    assert!(f.fs.chunks.get(&old).is_err());

    let current = prepare(&mut f.fs);
    f.fs.write(ino, 16384, &[5; 4096], &id, None).unwrap();
    assert_eq!(
        f.fs.commit_group_overwrite(current.load(&[4; 8192]), &id, None)
            .unwrap(),
        Some(8192)
    );
    assert_eq!(
        f.fs.read(ino, 0, 20480, &id, false).unwrap(),
        [[4; 4096], [4; 4096], [3; 4096], [1; 4096], [5; 4096]].concat()
    );
    let bad = prepare(&mut f.fs).load(&[0; 4096]);
    assert_eq!(
        f.fs.commit_group_overwrite(bad, &id, None)
            .unwrap_err()
            .code,
        libc::EINVAL
    );

    let fh = f.fs.open(ino, libc::O_WRONLY, &id).unwrap();
    let ready =
        f.fs.prepare_group_overwrite(ino, 0, 4096, &id, Some(fh))
            .unwrap()
            .unwrap()
            .load(&[6; 4096]);
    f.fs.close(fh, &id).unwrap();
    assert_eq!(
        f.fs.commit_group_overwrite(ready, &id, Some(fh))
            .unwrap_err()
            .code,
        libc::EBADF
    );
    assert_eq!(f.fs.read(ino, 0, 4096, &id, false).unwrap(), [4; 4096]);
}

#[test]
fn checkpoint_pack_places_neighboring_groups_in_logical_order() {
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        checkpoint_group_packs: true,
        ..Limits::default()
    });
    let id = Identity::root();
    let ino = f.file("/packed");
    f.fs.write(ino, 0, &vec![1; CHUNK], &id, None).unwrap();
    for group in 0..8 {
        f.fs.write(ino, group * 16384, &[group as u8 + 2; 4096], &id, None)
            .unwrap();
    }
    f.fs.sync().unwrap();
    let checkpoint = durable_checkpoint(&f);
    let groups = &f.fs.inode(ino).unwrap().overlay_groups;
    let locations: Vec<_> = groups
        .values()
        .map(|hash| &checkpoint.pack_locations[hash])
        .collect();
    assert_eq!(locations.len(), 8);
    assert!(
        locations
            .windows(2)
            .all(|pair| pair[0].pack == pair[1].pack
                && pair[0].offset + pair[0].len == pair[1].offset)
    );
}

#[test]
fn checkpoint_metadata_budget_rejects_before_upload_and_keeps_durable_root() {
    let mut f = Fixture::with_limits(Limits {
        metadata_bytes: 1024,
        ..Limits::default()
    });
    f.fs.sync().unwrap();
    let pointer = f.fs.chunks.backend().get("metadata/current", 64).unwrap();
    let generation = f.fs.durable_generation();
    let metadata_puts = f.fs.chunks.metadata_persisted_puts.load(Ordering::Relaxed);
    for index in 0..8 {
        f.file(&format!("/entry-{index}"));
    }
    assert_eq!(f.fs.sync().unwrap_err().code, libc::ENOMEM);
    assert_eq!(f.fs.durable_generation(), generation);
    assert_eq!(
        f.fs.chunks.backend().get("metadata/current", 64).unwrap(),
        pointer
    );
    assert_eq!(
        f.fs.chunks.metadata_persisted_puts.load(Ordering::Relaxed),
        metadata_puts
    );

    f.fs.limits.metadata_bytes = Limits::default().metadata_bytes;
    f.fs.sync().unwrap();
    assert!(f.fs.durable_generation() > generation);
    f.reopen();
    assert!(f.fs.resolve("/entry-7", &Identity::root()).is_ok());
}

#[test]
fn grouped_sparse_truncate_and_fallocate_do_not_resurrect_bytes() {
    const PAGE: usize = 4096;
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/sparse-grouped");
    let mut expected = vec![7; CHUNK];
    f.fs.write(ino, 0, &expected, &root, None).unwrap();
    f.fs.truncate(ino, 2 * CHUNK as u64, &root).unwrap();
    expected.resize(2 * CHUNK, 0);
    for (offset, byte) in [(3 * PAGE, 8), (4 * PAGE, 9), (CHUNK + PAGE, 10)] {
        expected[offset..offset + PAGE].fill(byte);
        f.fs.write(ino, offset as u64, &[byte; PAGE], &root, None)
            .unwrap();
    }
    assert_eq!(
        f.fs.read(ino, 0, 2 * CHUNK, &root, false).unwrap(),
        expected
    );
    let punch = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
    let offset = 4 * PAGE - 5;
    f.fs.fallocate(ino, offset as u64, 13, punch, &root)
        .unwrap();
    expected[offset..offset + 13].fill(0);
    assert_eq!(
        f.fs.read(ino, (offset - 3) as u64, 19, &root, false)
            .unwrap(),
        expected[offset - 3..offset + 16]
    );
    f.fs.fallocate(
        ino,
        (CHUNK - 9) as u64,
        27,
        libc::FALLOC_FL_ZERO_RANGE,
        &root,
    )
    .unwrap();
    expected[CHUNK - 9..CHUNK + 18].fill(0);
    // Ensure v3 groups are actually present when reopened with legacy defaults.
    expected[3 * PAGE..4 * PAGE].fill(42);
    f.fs.write(ino, 3 * PAGE as u64, &[42; PAGE], &root, None)
        .unwrap();
    assert!(!f.fs.inode(ino).unwrap().overlay_groups.is_empty());
    let hole_copy =
        f.fs.clone_tree("/sparse-grouped", "/hole-copy", &root)
            .unwrap()
            .ino;
    f.fs.sync().unwrap();
    assert_eq!(durable_checkpoint(&f).schema, 3);
    f.reopen();
    assert!(!f.fs.limits.grouped_overwrites);
    assert_eq!(
        f.fs.read(ino, 0, 2 * CHUNK, &root, false).unwrap(),
        expected
    );
    let mut punched = expected.clone();
    f.fs.fallocate(hole_copy, (3 * PAGE + 2) as u64, 3, punch, &root)
        .unwrap();
    punched[3 * PAGE + 2..3 * PAGE + 5].fill(0);
    assert_eq!(
        f.fs.read(hole_copy, 0, 2 * CHUNK, &root, false).unwrap(),
        punched
    );
    assert!(
        !f.fs.inode(ino).unwrap().overlay_groups.is_empty(),
        "clone mutation cannot materialize the original"
    );
    let tail = 3 * PAGE + 7;
    f.fs.truncate(ino, tail as u64, &root).unwrap();
    expected.truncate(tail);
    f.fs.truncate(ino, 2 * CHUNK as u64, &root).unwrap();
    expected.resize(2 * CHUNK, 0);
    assert_eq!(
        f.fs.read(ino, (tail - 1) as u64, 3, &root, false).unwrap(),
        expected[tail - 1..tail + 2]
    );
    f.fs.write(ino, 2, b"new", &root, None).unwrap();
    expected[2..5].copy_from_slice(b"new");
    f.fs.sync().unwrap();
    f.reopen();
    assert_eq!(
        f.fs.read(ino, 0, 2 * CHUNK, &root, false).unwrap(),
        expected
    );
}

#[test]
fn grouped_snapshot_clone_and_pinned_checkpoint_survive_default_recovery() {
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/grouped-snapshot");
    f.fs.write(ino, 0, &vec![1; CHUNK], &root, None).unwrap();
    f.fs.write(ino, 16384, &[2; 4096], &root, None).unwrap();
    f.fs.snapshot("/grouped-snapshot", "group-saved", &root)
        .unwrap();
    let clone =
        f.fs.clone_tree("snapshot:group-saved", "/copy-group", &root)
            .unwrap()
            .ino;
    f.fs.write(ino, 16384, &[3; 4096], &root, None).unwrap();
    let (handle, pinned) = f.fs.pin_read(ino, &root).unwrap();
    let mut checkpoint = f.fs.prepare_checkpoint().unwrap().unwrap();
    f.fs.write(ino, 0, &vec![4; CHUNK], &root, None).unwrap();
    f.fs.gc().unwrap();
    assert_eq!(f.fs.read_version(&pinned, 16383, 3).unwrap(), [1, 3, 3]);
    checkpoint.persist().unwrap();
    f.fs.finish_checkpoint(checkpoint.generation(), true);
    f.fs.close(handle, &root).unwrap();
    f.fs.sync().unwrap();
    f.reopen();
    assert!(!f.fs.limits.grouped_overwrites);
    assert_eq!(
        durable_checkpoint(&f).schema,
        3,
        "reachable snapshot groups retain v3 schema"
    );
    assert_eq!(f.fs.read(ino, 16383, 3, &root, false).unwrap(), [4, 4, 4]);
    assert_eq!(f.fs.read(clone, 16383, 3, &root, false).unwrap(), [1, 2, 2]);
    let restored =
        f.fs.clone_tree("snapshot:group-saved", "/restored-group", &root)
            .unwrap()
            .ino;
    assert_eq!(
        f.fs.read(restored, 16383, 3, &root, false).unwrap(),
        [1, 2, 2]
    );
    f.fs.write(restored, 16384, b"X", &root, None).unwrap();
    assert_eq!(
        f.fs.read(restored, 16383, 3, &root, false).unwrap(),
        [1, b'X', 2]
    );
    assert_eq!(f.fs.read(clone, 16383, 3, &root, false).unwrap(), [1, 2, 2]);
}

#[test]
fn grouped_opt_in_keeps_legacy_v2_overlay_until_extent_replacement() {
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/v2");
    f.fs.write(ino, 0, &vec![1; CHUNK], &root, None).unwrap();
    f.fs.write(ino, 4096, &[2; 4096], &root, None).unwrap();
    f.fs.sync().unwrap();
    assert_eq!(durable_checkpoint(&f).schema, 2);
    f.reopen();
    assert!(f.fs.inode(ino).unwrap().overlay_groups.is_empty());
    f.fs.limits.packed_overwrites = true;
    f.fs.limits.grouped_overwrites = true;
    f.fs.write(ino, 3 * 4096, &[3; 4096], &root, None).unwrap();
    assert!(f.fs.inode(ino).unwrap().overlay_groups.is_empty());
    assert!(!f.fs.inode(ino).unwrap().overlays.is_empty());
    assert_eq!(f.fs.read(ino, 4095, 3, &root, false).unwrap(), [1, 2, 2]);
    f.fs.sync().unwrap();
    assert_eq!(durable_checkpoint(&f).schema, 2);
    f.fs.write(ino, 0, &vec![4; CHUNK], &root, None).unwrap();
    f.fs.write(ino, 4 * 4096, &[5; 4096], &root, None).unwrap();
    assert!(f.fs.inode(ino).unwrap().overlays.is_empty());
    assert_eq!(f.fs.inode(ino).unwrap().overlay_groups.len(), 1);
    f.fs.sync().unwrap();
    assert_eq!(durable_checkpoint(&f).schema, 3);
    f.reopen();
    assert_eq!(
        f.fs.read(ino, 4 * 4096 - 1, 3, &root, false).unwrap(),
        [4, 5, 5]
    );
}

#[test]
fn grouped_reference_capacity_updates_existing_and_frees_on_aligned_replacement() {
    let mut f = Fixture::with_limits(Limits {
        metadata_bytes: 1024,
        packed_overwrites: true,
        grouped_overwrites: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/group-cap");
    f.fs.write(ino, 0, &vec![1; 3 * CHUNK], &root, None)
        .unwrap();
    f.fs.write(ino, 0, &[2; 4096], &root, None).unwrap();
    f.fs.write(ino, CHUNK as u64, &[3; 4096], &root, None)
        .unwrap();
    assert_eq!(
        f.fs.inode(ino)
            .unwrap()
            .overlay_groups
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![0, 64]
    );
    let base = f.fs.inode(ino).unwrap().chunks[&0].clone();
    f.fs.write(ino, 0, &[4; 4096], &root, None).unwrap();
    assert_eq!(
        f.fs.inode(ino).unwrap().chunks[&0],
        base,
        "existing group update is allowed at capacity"
    );
    assert_eq!(f.fs.inode(ino).unwrap().overlay_groups.len(), 2);
    let generation = f.fs.tree.generation;
    assert_eq!(
        f.fs.clone_tree("/group-cap", "/denied-copy", &root)
            .unwrap_err()
            .code,
        libc::ENOSPC
    );
    assert_eq!(
        f.fs.snapshot("/group-cap", "denied-snapshot", &root)
            .err()
            .unwrap()
            .code,
        libc::ENOSPC
    );
    assert_eq!(f.fs.tree.generation, generation);
    assert!(!f.fs.snapshots.contains_key("denied-snapshot"));
    assert_eq!(
        f.fs.resolve("/denied-copy", &root).unwrap_err().code,
        libc::ENOENT
    );
    // No sync: this deliberately small metadata budget only exercises reference admission.
    f.fs.write(ino, 0, &vec![5; CHUNK], &root, None).unwrap();
    assert_eq!(
        f.fs.inode(ino)
            .unwrap()
            .overlay_groups
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![64]
    );
    f.fs.write(ino, 2 * CHUNK as u64, &[6; 4096], &root, None)
        .unwrap();
    assert_eq!(
        f.fs.inode(ino)
            .unwrap()
            .overlay_groups
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![64, 128]
    );
    assert_eq!(f.fs.read(ino, 0, 2, &root, false).unwrap(), [5, 5]);
    assert_eq!(
        f.fs.read(ino, CHUNK as u64, 2, &root, false).unwrap(),
        [3, 3]
    );
    assert_eq!(
        f.fs.read(ino, 2 * CHUNK as u64, 2, &root, false).unwrap(),
        [6, 6]
    );
}

#[test]
fn grouped_subset_leases_bound_pin_refs_and_release_without_handle_leaks() {
    let mut f = Fixture::with_limits(Limits {
        metadata_bytes: 1024,
        max_handles: 8,
        packed_overwrites: true,
        grouped_overwrites: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/pin-budget");
    f.fs.write(ino, 0, &vec![1; CHUNK], &root, None).unwrap();
    f.fs.write(ino, 0, &[2; 4096], &root, None).unwrap();
    f.fs.write(ino, 16384, &[3; 4096], &root, None).unwrap();
    assert_eq!(f.fs.inode(ino).unwrap().overlay_groups.len(), 2);
    // Each subset must charge one reference, not the whole two-group inode.
    let first = f.fs.prepare_read(ino, 0, 4096, &root, None).unwrap();
    let second = f.fs.prepare_read(ino, 0, 4096, &root, None).unwrap();
    assert_eq!(
        f.fs.prepare_read(ino, 16384, 4096, &root, None)
            .err()
            .unwrap()
            .code,
        libc::EAGAIN
    );
    assert_eq!(first.read().unwrap(), [2; 4096]);
    assert_eq!(second.read().unwrap(), [2; 4096]);
    // Full-file rejection must happen without leaking a newly opened handle.
    assert_eq!(f.fs.pin_read(ino, &root).err().unwrap().code, libc::EAGAIN);
    f.fs.limits.max_handles = 2;
    let one = f.fs.open(ino, libc::O_RDONLY, &root).unwrap();
    let two = f.fs.open(ino, libc::O_RDONLY, &root).unwrap();
    assert_eq!(
        f.fs.open(ino, libc::O_RDONLY, &root).unwrap_err().code,
        libc::EMFILE
    );
    f.fs.close(one, &root).unwrap();
    f.fs.close(two, &root).unwrap();
    f.fs.limits.max_handles = 8;
    drop(first);
    let replacement = f.fs.prepare_read(ino, 16384, 4096, &root, None).unwrap();
    assert_eq!(replacement.read().unwrap(), [3; 4096]);
    drop(second);
    drop(replacement);
    let (handle, view) = f.fs.pin_read(ino, &root).unwrap();
    assert_eq!(f.fs.read_version(&view, 16383, 3).unwrap(), [1, 3, 3]);
    assert_eq!(
        f.fs.prepare_read(ino, 0, 4096, &root, None)
            .err()
            .unwrap()
            .code,
        libc::EAGAIN
    );
    drop(view);
    f.fs.close(handle, &root).unwrap();
    let (again, view) = f.fs.pin_read(ino, &root).unwrap();
    drop(view);
    f.fs.close(again, &root).unwrap();
    assert_eq!(
        f.fs.prepare_read(ino, 0, 4096, &root, None)
            .unwrap()
            .read()
            .unwrap(),
        [2; 4096]
    );
}

#[test]
fn grouped_pin_exhaustion_does_not_charge_empty_sparse_or_unauthorized_reads() {
    let mut f = Fixture::with_limits(Limits {
        metadata_bytes: 1024,
        max_handles: 8,
        packed_overwrites: true,
        grouped_overwrites: true,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = f.file("/guarded");
    f.fs.write(ino, 0, &vec![1; CHUNK], &root, None).unwrap();
    f.fs.write(ino, 0, &[2; 4096], &root, None).unwrap();
    f.fs.write(ino, 16384, &[3; 4096], &root, None).unwrap();
    f.fs.setattr(ino, Some(0o600), None, None, None, None, &root)
        .unwrap();
    let mut outsider = Identity::root();
    outsider.uid = 123;
    outsider.gid = 123;
    assert_eq!(
        f.fs.prepare_read(ino, 0, 4096, &outsider, None)
            .err()
            .unwrap()
            .code,
        libc::EACCES
    );
    assert_eq!(
        f.fs.pin_read(ino, &outsider).err().unwrap().code,
        libc::EACCES
    );
    let (handle, view) = f.fs.pin_read(ino, &root).unwrap();
    let empty = f.file("/empty-pin");
    let sparse = f.file("/sparse-pin");
    f.fs.truncate(sparse, CHUNK as u64, &root).unwrap();
    let empty_lease = f.fs.prepare_read(empty, 0, 4096, &root, None).unwrap();
    let sparse_lease = f.fs.prepare_read(sparse, 0, 4096, &root, None).unwrap();
    assert!(empty_lease.read().unwrap().is_empty());
    assert_eq!(sparse_lease.read().unwrap(), [0; 4096]);
    assert!(f
        .fs
        .prepare_read(ino, CHUNK as u64, 4096, &root, None)
        .unwrap()
        .read()
        .unwrap()
        .is_empty());
    assert_eq!(
        f.fs.prepare_read(ino, 0, 4096, &root, None)
            .err()
            .unwrap()
            .code,
        libc::EAGAIN
    );
    drop(view);
    f.fs.close(handle, &root).unwrap();
    assert_eq!(
        f.fs.prepare_read(ino, 0, 4096, &root, None)
            .unwrap()
            .read()
            .unwrap(),
        [2; 4096]
    );
}

#[derive(Default)]
struct ClassUploadState {
    active: [usize; 2],
    peak: [usize; 2],
    released: [bool; 2],
    overlaps: usize,
}
struct ClassUploadBackend {
    inner: FileBackend,
    armed: AtomicBool,
    state: Mutex<ClassUploadState>,
    changed: Condvar,
}
impl Backend for ClassUploadBackend {
    fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
        self.inner.get(key, max)
    }
    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        if !self.armed.load(Ordering::Relaxed) {
            return self.inner.put(key, value);
        }
        if !key.starts_with("chunks/") {
            assert_eq!(
                self.state.lock().unwrap().active,
                [0, 0],
                "metadata cannot publish before all uploads finish"
            );
            return self.inner.put(key, value);
        }
        let class = usize::from(value.len() < CHUNK);
        let target = if class == 0 { 8 } else { 9 };
        let mut state = self.state.lock().unwrap();
        if state.active[1 - class] > 0 {
            state.overlaps += 1;
        }
        state.active[class] += 1;
        state.peak[class] = state.peak[class].max(state.active[class]);
        if state.active[class] >= target {
            state.released[class] = true;
            self.changed.notify_all();
        }
        let (mut state, wait) = self
            .changed
            .wait_timeout_while(state, Duration::from_secs(30), |s| !s.released[class])
            .unwrap();
        if wait.timed_out() {
            state.active[class] -= 1;
            return Err(Error::new(
                libc::ETIMEDOUT,
                "size-class upload concurrency threshold not reached",
            ));
        }
        drop(state);
        let result = self.inner.put(key, value);
        let mut state = self.state.lock().unwrap();
        state.active[class] -= 1;
        self.changed.notify_all();
        result
    }
    fn name(&self) -> &str {
        "size-class-recording-file"
    }
}

#[test]
fn grouped_checkpoint_parallelizes_small_uploads_but_keeps_base_class_bounded() {
    let mut f = Fixture::new();
    let backend = Arc::new(ClassUploadBackend {
        inner: FileBackend::new(f.dir.join("objects")).unwrap(),
        armed: AtomicBool::new(false),
        state: Mutex::default(),
        changed: Condvar::new(),
    });
    let limits = Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        ..Limits::default()
    };
    let chunks = Arc::new(
        Chunks::new(
            f.dir.join("cache"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    f.fs = fs::Fs::new(chunks, limits).unwrap();
    let root = Identity::root();
    let old = f.file("/old-root");
    f.fs.write(old, 0, b"old", &root, None).unwrap();
    f.fs.sync().unwrap();
    let old_pointer = backend.get("metadata/current", 64).unwrap();
    for index in 0..12 {
        let ino = f.file(&format!("/mixed-{index}"));
        f.fs.write(ino, 0, &vec![(index + 1) as u8; CHUNK], &root, None)
            .unwrap();
        f.fs.write(ino, 0, &[(100 + 2 * index) as u8; 4096], &root, None)
            .unwrap();
        f.fs.write(ino, 16384, &[(101 + 2 * index) as u8; 4096], &root, None)
            .unwrap();
        assert_eq!(f.fs.inode(ino).unwrap().overlay_groups.len(), 2);
    }
    backend.armed.store(true, Ordering::Relaxed);
    f.fs.sync().unwrap();
    let state = backend.state.lock().unwrap();
    assert!(
        (1..=8).contains(&state.peak[0]),
        "base peak {}",
        state.peak[0]
    );
    assert!(
        (9..=48).contains(&state.peak[1]),
        "small group peak {}",
        state.peak[1]
    );
    assert_eq!(
        state.overlaps, 0,
        "upload size classes must execute sequentially"
    );
    assert_eq!(state.active, [0, 0]);
    drop(state);
    assert_ne!(backend.get("metadata/current", 64).unwrap(), old_pointer);
    assert_eq!(durable_checkpoint(&f).schema, 3);
    f.reopen();
    for index in 0..12 {
        let ino = f.fs.resolve(&format!("/mixed-{index}"), &root).unwrap();
        assert_eq!(
            f.fs.read(ino, 4095, 2, &root, false).unwrap(),
            [(100 + 2 * index) as u8, (index + 1) as u8]
        );
        assert_eq!(
            f.fs.read(ino, 16383, 2, &root, false).unwrap(),
            [(index + 1) as u8, (101 + 2 * index) as u8]
        );
    }
}

#[test]
fn grouped_checkpoint_upload_failure_keeps_old_root_and_retry_recovers() {
    let mut f = Fixture::new();
    let backend = Arc::new(RecordingBackend {
        inner: FileBackend::new(f.dir.join("objects")).unwrap(),
        chunk_puts: Mutex::default(),
        fail_pointer: AtomicBool::new(false),
        fail_chunk: AtomicBool::new(false),
    });
    let limits = Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        ..Limits::default()
    };
    let chunks = Arc::new(
        Chunks::new(
            f.dir.join("cache"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    f.fs = fs::Fs::new(chunks, limits).unwrap();
    let root = Identity::root();
    let ino = f.file("/failed-groups");
    let mut expected = vec![1; CHUNK];
    f.fs.write(ino, 0, &expected, &root, None).unwrap();
    f.fs.sync().unwrap();
    let old_pointer = backend.get("metadata/current", 64).unwrap();
    let old_generation = f.fs.durable_generation();
    for group in 0..24 {
        let offset = group * 16384;
        expected[offset..offset + 4096].fill((group + 2) as u8);
        f.fs.write(
            ino,
            offset as u64,
            &expected[offset..offset + 4096],
            &root,
            None,
        )
        .unwrap();
    }
    backend.fail_chunk.store(true, Ordering::Relaxed);
    assert_eq!(f.fs.sync().unwrap_err().code, libc::EIO);
    assert_eq!(backend.get("metadata/current", 64).unwrap(), old_pointer);
    assert_eq!(f.fs.durable_generation(), old_generation);
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), expected);
    f.fs.sync().unwrap();
    assert_ne!(backend.get("metadata/current", 64).unwrap(), old_pointer);
    assert_eq!(f.fs.durable_generation(), f.fs.tree.generation);
    assert_eq!(durable_checkpoint(&f).schema, 3);
    f.reopen();
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), expected);
}

struct GroupPackBackend {
    inner: FileBackend,
    puts: Mutex<BTreeMap<String, usize>>,
    range_reads: AtomicU64,
    fail_pack: AtomicBool,
    fail_pointer: AtomicBool,
}
impl Backend for GroupPackBackend {
    fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
        self.inner.get(key, max)
    }
    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.range_reads.fetch_add(1, Ordering::Relaxed);
        self.inner.get_range(key, offset, len)
    }
    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        if key.starts_with("group-packs/") && self.fail_pack.swap(false, Ordering::Relaxed) {
            return Err(Error::new(libc::EIO, "injected group pack PUT failure"));
        }
        if key == "metadata/current" && self.fail_pointer.swap(false, Ordering::Relaxed) {
            return Err(Error::new(
                libc::EIO,
                "injected packed root publication failure",
            ));
        }
        self.inner.put(key, value)?;
        *self.puts.lock().unwrap().entry(key.into()).or_default() += 1;
        Ok(())
    }
    fn name(&self) -> &str {
        "group-pack-recording-file"
    }
}
fn group_pack_fixture() -> (Fixture, Arc<GroupPackBackend>, u64) {
    let mut f = Fixture::new();
    let backend = Arc::new(GroupPackBackend {
        inner: FileBackend::new(f.dir.join("objects")).unwrap(),
        puts: Mutex::default(),
        range_reads: AtomicU64::new(0),
        fail_pack: AtomicBool::new(false),
        fail_pointer: AtomicBool::new(false),
    });
    let limits = Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        checkpoint_group_packs: true,
        ..Limits::default()
    };
    let chunks = Arc::new(
        Chunks::new(
            f.dir.join("cache"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    f.fs = fs::Fs::new(chunks, limits).unwrap();
    let ino = f.file("/packed-groups");
    f.fs.write(ino, 0, &vec![1; CHUNK], &Identity::root(), None)
        .unwrap();
    f.fs.sync().unwrap();
    (f, backend, ino)
}
fn write_pack_groups(f: &mut Fixture, ino: u64, count: usize) -> Vec<u8> {
    let mut expected = vec![1; CHUNK];
    for group in 0..count {
        let start = group * 16384;
        expected[start..start + 4096].fill((group + 21) as u8);
        f.fs.write(
            ino,
            start as u64,
            &expected[start..start + 4096],
            &Identity::root(),
            None,
        )
        .unwrap();
    }
    expected
}
fn cold_pack_fs(f: &Fixture, backend: Arc<GroupPackBackend>) -> fs::Fs {
    cold_pack_fs_with_limits(f, backend, Limits::default())
}
fn cold_pack_fs_with_limits(f: &Fixture, backend: Arc<GroupPackBackend>, limits: Limits) -> fs::Fs {
    let path = f
        .dir
        .join(format!("pack-cold-{}", RUN.fetch_add(1, Ordering::Relaxed)));
    let chunks = Arc::new(Chunks::new(path, backend, limits.hot_bytes, limits.disk_bytes).unwrap());
    fs::Fs::new(chunks, limits).unwrap()
}
fn pack_put_count(backend: &GroupPackBackend) -> usize {
    backend
        .puts
        .lock()
        .unwrap()
        .iter()
        .filter(|(key, _)| key.starts_with("group-packs/"))
        .map(|(_, n)| *n)
        .sum()
}

const COMPACTION_GROUP_LIMIT: u64 = 48;
const COMPACTION_PAGE: usize = crate::overlay_keys::PAGE_BYTES;
const COMPACTION_GROUP: usize = crate::overlay_keys::GROUP_BYTES;

fn compaction_fixture(enabled: bool) -> (Fixture, Arc<GroupPackBackend>, u64, u64) {
    let limits = Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        checkpoint_group_packs: true,
        compact_group_overwrites: enabled,
        metadata_bytes: COMPACTION_GROUP_LIMIT * 768,
        ..Limits::default()
    };
    let mut f = Fixture::with_limits(limits.clone());
    let backend = Arc::new(GroupPackBackend {
        inner: FileBackend::new(f.dir.join("objects")).unwrap(),
        puts: Mutex::default(),
        range_reads: AtomicU64::new(0),
        fail_pack: AtomicBool::new(false),
        fail_pointer: AtomicBool::new(false),
    });
    let chunks = Arc::new(
        Chunks::new(
            f.dir.join("cache"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    f.fs = fs::Fs::new(chunks, limits).unwrap();
    let root = Identity::root();
    let donor = f.file("/donor");
    let target = f.file("/target");
    f.fs.write(donor, 0, &vec![1; CHUNK], &root, None).unwrap();
    f.fs.write(target, 0, &vec![2; CHUNK], &root, None).unwrap();
    (f, backend, donor, target)
}

fn saturate_compaction_donor(f: &mut Fixture, ino: u64, count: usize, original: u8) -> Vec<u8> {
    let root = Identity::root();
    let mut expected = vec![original; CHUNK];
    for group in 0..count {
        let offset = group * COMPACTION_GROUP;
        expected[offset..offset + COMPACTION_PAGE].fill((group + 21) as u8);
        f.fs.write(
            ino,
            offset as u64,
            &expected[offset..offset + COMPACTION_PAGE],
            &root,
            None,
        )
        .unwrap();
    }
    expected
}

#[test]
fn dense_group_compaction_at_capacity_reuses_a_slot_and_preserves_v4_history() {
    let (mut f, backend, donor, target) = compaction_fixture(true);
    let root = Identity::root();
    f.fs.snapshot("/", "before", &root).unwrap();
    // Update the base and then the live groups so this donor does not share
    // either mapping with the snapshot when maintenance replaces its extent.
    f.fs.write(donor, 0, &vec![3; CHUNK], &root, None).unwrap();
    let donor_bytes = saturate_compaction_donor(&mut f, donor, COMPACTION_GROUP_LIMIT as usize, 3);
    f.fs.sync().unwrap();
    let sealed = durable_checkpoint(&f);
    assert_eq!(sealed.schema, 4);
    assert_eq!(
        sealed.tree.inodes[&donor].overlay_groups.len(),
        COMPACTION_GROUP_LIMIT as usize
    );
    let old_pointer = backend.get("metadata/current", 64).unwrap();
    let old_generation = f.fs.durable_generation();
    let donor_stat = f.fs.inode(donor).unwrap().stat.clone();
    let target_base = f.fs.inode(target).unwrap().chunks[&0].clone();
    let before = f.fs.group_overwrite_stats();
    assert_eq!(before.references as u64, before.limit);
    assert_eq!(before.limit, COMPACTION_GROUP_LIMIT);

    let mut target_bytes = vec![2; CHUNK];
    target_bytes[COMPACTION_PAGE..2 * COMPACTION_PAGE].fill(99);
    assert_eq!(
        f.fs.write(
            target,
            COMPACTION_PAGE as u64,
            &[99; COMPACTION_PAGE],
            &root,
            None
        )
        .unwrap(),
        COMPACTION_PAGE
    );
    let stats = f.fs.group_overwrite_stats();
    assert_eq!(stats.references, 1);
    assert_eq!(stats.budget_misses, 1);
    assert_eq!(stats.full_fallbacks, 0);
    assert_eq!(stats.compacted_extents, 1);
    assert_eq!(stats.reclaimed_references, COMPACTION_GROUP_LIMIT);
    assert_eq!(stats.compaction_failures, 0);
    assert!(f.fs.inode(donor).unwrap().overlay_groups.is_empty());
    assert_eq!(f.fs.inode(target).unwrap().chunks[&0], target_base);
    let updated = &f.fs.inode(donor).unwrap().stat;
    assert_eq!(
        (
            updated.size,
            updated.mode,
            updated.mtime_ns,
            updated.ctime_ns
        ),
        (
            donor_stat.size,
            donor_stat.mode,
            donor_stat.mtime_ns,
            donor_stat.ctime_ns
        )
    );
    assert_logical_usage(&f.fs, 2 * CHUNK as u64);
    assert_eq!(
        f.fs.read(donor, 0, CHUNK, &root, false).unwrap(),
        donor_bytes
    );
    assert_eq!(
        f.fs.read(target, 0, CHUNK, &root, false).unwrap(),
        target_bytes
    );

    backend.fail_pointer.store(true, Ordering::Relaxed);
    assert_eq!(f.fs.sync().unwrap_err().code, libc::EIO);
    assert_eq!(backend.get("metadata/current", 64).unwrap(), old_pointer);
    assert_eq!(f.fs.durable_generation(), old_generation);
    let mut previous = cold_pack_fs(&f, backend.clone());
    assert!(previous.recover().unwrap());
    assert_eq!(
        previous.read(donor, 0, CHUNK, &root, false).unwrap(),
        donor_bytes
    );
    assert_eq!(
        previous.read(target, 0, CHUNK, &root, false).unwrap(),
        vec![2; CHUNK]
    );
    f.fs.sync().unwrap();
    assert_eq!(durable_checkpoint(&f).schema, 4);
    let mut cold = cold_pack_fs(&f, backend);
    assert!(cold.recover().unwrap());
    assert!(!cold.limits.compact_group_overwrites);
    assert_eq!(
        cold.read(donor, 0, CHUNK, &root, false).unwrap(),
        donor_bytes
    );
    assert_eq!(
        cold.read(target, 0, CHUNK, &root, false).unwrap(),
        target_bytes
    );
    let snapshot = &cold.snapshots["before"].tree.inodes[&donor];
    assert_eq!(
        cold.read_version(snapshot, 0, CHUNK).unwrap(),
        vec![1; CHUNK]
    );
}

#[test]
fn group_capacity_without_eligible_donor_uses_one_ordinary_extent_fallback() {
    for enabled in [false, true] {
        let (mut f, _backend, donor, target) = compaction_fixture(enabled);
        let root = Identity::root();
        let count = if enabled {
            COMPACTION_GROUP_LIMIT as usize / 2
        } else {
            COMPACTION_GROUP_LIMIT as usize
        };
        let donor_bytes = saturate_compaction_donor(&mut f, donor, count, 1);
        if enabled {
            let second = f.file("/sparse-donor");
            f.fs.write(second, 0, &vec![4; CHUNK], &root, None).unwrap();
            // Distinct inodes remain individually below the dense donor threshold.
            saturate_compaction_donor(&mut f, second, count, 4);
        }
        let old = f.fs.inode(target).unwrap().chunks[&0].clone();
        assert_eq!(
            f.fs.group_overwrite_stats().references,
            COMPACTION_GROUP_LIMIT as usize
        );
        assert_eq!(
            f.fs.write(target, 0, &[90; COMPACTION_PAGE], &root, None)
                .unwrap(),
            COMPACTION_PAGE
        );
        let stats = f.fs.group_overwrite_stats();
        assert_eq!(stats.references, COMPACTION_GROUP_LIMIT as usize);
        assert_eq!(
            (
                stats.budget_misses,
                stats.full_fallbacks,
                stats.compacted_extents
            ),
            (1, 1, 0)
        );
        assert_ne!(f.fs.inode(target).unwrap().chunks[&0], old);
        assert!(f.fs.inode(target).unwrap().overlay_groups.is_empty());
        assert_eq!(
            f.fs.read(donor, 0, CHUNK, &root, false).unwrap(),
            donor_bytes
        );
        assert_eq!(
            f.fs.read(target, 0, COMPACTION_PAGE + 1, &root, false)
                .unwrap(),
            [&[90; COMPACTION_PAGE][..], &[2]].concat()
        );
    }
}

#[test]
fn pinned_live_donor_is_skipped_until_its_read_view_is_released() {
    let (mut f, _backend, donor, target) = compaction_fixture(true);
    let root = Identity::root();
    let donor_bytes = saturate_compaction_donor(&mut f, donor, COMPACTION_GROUP_LIMIT as usize, 1);
    let view =
        f.fs.prepare_read(donor, 0, COMPACTION_PAGE, &root, None)
            .unwrap();
    f.fs.write(target, 0, &[90; COMPACTION_PAGE], &root, None)
        .unwrap();
    let pinned = f.fs.group_overwrite_stats();
    assert_eq!((pinned.full_fallbacks, pinned.compacted_extents), (1, 0));
    assert_eq!(pinned.references, COMPACTION_GROUP_LIMIT as usize);
    assert_eq!(view.read().unwrap(), donor_bytes[..COMPACTION_PAGE]);

    drop(view);
    f.fs.write(
        target,
        COMPACTION_GROUP as u64,
        &[91; COMPACTION_PAGE],
        &root,
        None,
    )
    .unwrap();
    let unpinned = f.fs.group_overwrite_stats();
    assert_eq!(
        (unpinned.full_fallbacks, unpinned.compacted_extents),
        (1, 1)
    );
    assert_eq!(unpinned.references, 1);
    assert_eq!(
        f.fs.read(donor, 0, CHUNK, &root, false).unwrap(),
        donor_bytes
    );
    assert_eq!(
        f.fs.read(target, 0, COMPACTION_PAGE, &root, false).unwrap(),
        [90; COMPACTION_PAGE]
    );
    assert_eq!(
        f.fs.read(
            target,
            COMPACTION_GROUP as u64,
            COMPACTION_PAGE,
            &root,
            false
        )
        .unwrap(),
        [91; COMPACTION_PAGE]
    );
}

#[test]
fn loaded_group_compaction_cannot_replace_a_donor_changed_while_pinned() {
    let (mut f, _backend, donor, target) = compaction_fixture(true);
    let root = Identity::root();
    let mut donor_bytes =
        saturate_compaction_donor(&mut f, donor, COMPACTION_GROUP_LIMIT as usize, 1);
    let donor_base = f.fs.inode(donor).unwrap().chunks[&0].clone();
    let prepared =
        f.fs.prepare_raw_group_compaction(target, 0, COMPACTION_PAGE, &root, None)
            .unwrap()
            .unwrap();
    donor_bytes[..COMPACTION_PAGE].fill(103);
    f.fs.write(donor, 0, &donor_bytes[..COMPACTION_PAGE], &root, None)
        .unwrap();
    f.fs.gc().unwrap();

    f.fs.commit_raw_group_compaction(prepared.load(), target, 0, COMPACTION_PAGE, &root, None)
        .unwrap();
    assert_eq!(
        f.fs.group_overwrite_stats().compaction_failures,
        0,
        "the pinned donor version remained readable"
    );
    assert_eq!(f.fs.inode(donor).unwrap().chunks[&0], donor_base);
    assert_eq!(
        f.fs.group_overwrite_stats().references,
        COMPACTION_GROUP_LIMIT as usize
    );
    assert_eq!(
        f.fs.write_without_group_compaction(target, 0, &[90; COMPACTION_PAGE], &root, None)
            .unwrap(),
        COMPACTION_PAGE
    );
    let stats = f.fs.group_overwrite_stats();
    assert_eq!(
        (
            stats.budget_misses,
            stats.full_fallbacks,
            stats.compacted_extents
        ),
        (1, 1, 0)
    );
    assert_eq!(stats.references, COMPACTION_GROUP_LIMIT as usize);
    assert_eq!(
        f.fs.read(donor, 0, CHUNK, &root, false).unwrap(),
        donor_bytes
    );
    assert_eq!(
        f.fs.read(target, 0, COMPACTION_PAGE + 1, &root, false)
            .unwrap(),
        [&[90; COMPACTION_PAGE][..], &[2]].concat()
    );
}

#[test]
fn loaded_stable_group_compaction_releases_refs_before_the_target_write() {
    let (mut f, backend, donor, target) = compaction_fixture(true);
    let root = Identity::root();
    let donor_bytes = saturate_compaction_donor(&mut f, donor, COMPACTION_GROUP_LIMIT as usize, 1);
    let target_base = f.fs.inode(target).unwrap().chunks[&0].clone();
    let loaded =
        f.fs.prepare_raw_group_compaction(target, 0, COMPACTION_PAGE, &root, None)
            .unwrap()
            .unwrap()
            .load();
    assert_eq!(
        f.fs.group_overwrite_stats().references,
        COMPACTION_GROUP_LIMIT as usize
    );

    f.fs.commit_raw_group_compaction(loaded, target, 0, COMPACTION_PAGE, &root, None)
        .unwrap();
    let donor_stats = f.fs.group_overwrite_stats();
    assert_eq!(donor_stats.references, 0);
    assert_eq!(donor_stats.compacted_extents, 1);
    assert_eq!(donor_stats.reclaimed_references, COMPACTION_GROUP_LIMIT);
    assert_eq!(
        f.fs.read(target, 0, COMPACTION_PAGE, &root, false).unwrap(),
        [2; COMPACTION_PAGE]
    );
    f.fs.write_without_group_compaction(target, 0, &[90; COMPACTION_PAGE], &root, None)
        .unwrap();
    let stats = f.fs.group_overwrite_stats();
    assert_eq!(
        (stats.budget_misses, stats.full_fallbacks, stats.references),
        (1, 0, 1)
    );
    assert_eq!(f.fs.inode(target).unwrap().chunks[&0], target_base);
    f.fs.sync().unwrap();
    let mut cold = cold_pack_fs(&f, backend);
    assert!(cold.recover().unwrap());
    assert_eq!(
        cold.read(donor, 0, CHUNK, &root, false).unwrap(),
        donor_bytes
    );
    assert_eq!(
        cold.read(target, 0, COMPACTION_PAGE + 1, &root, false)
            .unwrap(),
        [&[90; COMPACTION_PAGE][..], &[2]].concat()
    );
}

#[test]
fn loaded_group_compaction_accepts_a_change_to_another_extent_of_the_donor() {
    let (mut f, _backend, donor, target) = compaction_fixture(true);
    let root = Identity::root();
    let offset = CHUNK as u64;
    f.fs.write(donor, offset, &vec![4; CHUNK], &root, None)
        .unwrap();
    let first = saturate_compaction_donor(&mut f, donor, COMPACTION_GROUP_LIMIT as usize, 1);
    let generation = f.fs.inode(donor).unwrap().generation;
    let loaded =
        f.fs.prepare_raw_group_compaction(target, 0, COMPACTION_PAGE, &root, None)
            .unwrap()
            .unwrap()
            .load();
    let second = vec![5; CHUNK];
    f.fs.write(donor, offset, &second, &root, None).unwrap();
    assert_ne!(f.fs.inode(donor).unwrap().generation, generation);
    assert_eq!(
        f.fs.group_overwrite_stats().references as u64,
        COMPACTION_GROUP_LIMIT
    );

    f.fs.commit_raw_group_compaction(loaded, target, 0, COMPACTION_PAGE, &root, None)
        .unwrap();
    assert_eq!(f.fs.group_overwrite_stats().compacted_extents, 1);
    assert_eq!(f.fs.group_overwrite_stats().references, 0);
    f.fs.write_without_group_compaction(target, 0, &[90; COMPACTION_PAGE], &root, None)
        .unwrap();
    assert_eq!(f.fs.group_overwrite_stats().full_fallbacks, 0);
    assert_eq!(f.fs.read(donor, 0, CHUNK, &root, false).unwrap(), first);
    assert_eq!(
        f.fs.read(donor, offset, CHUNK, &root, false).unwrap(),
        second
    );
    assert_eq!(
        f.fs.read(target, 0, COMPACTION_PAGE, &root, false).unwrap(),
        [90; COMPACTION_PAGE]
    );
}

fn saturated_fallback_fixture() -> (Fixture, Arc<GroupPackBackend>, u64) {
    let (mut f, backend, donor, target) = compaction_fixture(true);
    let root = Identity::root();
    saturate_compaction_donor(&mut f, donor, COMPACTION_GROUP_LIMIT as usize - 1, 1);
    f.fs.write(
        target,
        COMPACTION_GROUP as u64,
        &[61; COMPACTION_PAGE],
        &root,
        None,
    )
    .unwrap();
    assert_eq!(
        f.fs.group_overwrite_stats().references as u64,
        COMPACTION_GROUP_LIMIT
    );
    (f, backend, target)
}

#[test]
fn loaded_target_fallback_preserves_other_groups_and_the_v4_root() {
    let (mut f, backend, target) = saturated_fallback_fixture();
    let root = Identity::root();
    f.fs.sync().unwrap();
    let mut expected = vec![2; CHUNK];
    expected[COMPACTION_GROUP..COMPACTION_GROUP + COMPACTION_PAGE].fill(61);
    let generation = f.fs.tree.generation;
    let old = f.fs.inode(target).unwrap().chunks[&0].clone();
    let page = [90; COMPACTION_PAGE];
    let loaded =
        f.fs.prepare_raw_group_fallback(target, 0, &page, &root, None)
            .unwrap()
            .unwrap()
            .load();
    assert_eq!(f.fs.tree.generation, generation);
    assert_eq!(f.fs.inode(target).unwrap().chunks[&0], old);
    assert_eq!(f.fs.read(target, 0, CHUNK, &root, false).unwrap(), expected);
    assert_eq!(
        f.fs.commit_raw_group_fallback(loaded, &root, None).unwrap(),
        Some(COMPACTION_PAGE)
    );
    let stats = f.fs.group_overwrite_stats();
    assert_eq!((stats.budget_misses, stats.full_fallbacks), (1, 1));
    assert_eq!(stats.references as u64, COMPACTION_GROUP_LIMIT - 1);
    assert!(f.fs.inode(target).unwrap().overlay_groups.is_empty());
    assert_logical_usage(&f.fs, 2 * CHUNK as u64);
    expected[..COMPACTION_PAGE].copy_from_slice(&page);
    f.fs.sync().unwrap();
    assert_eq!(durable_checkpoint(&f).schema, 4);
    let mut cold = cold_pack_fs(&f, backend);
    assert!(cold.recover().unwrap());
    assert_eq!(cold.read(target, 0, CHUNK, &root, false).unwrap(), expected);
}

#[test]
fn loaded_target_fallback_rejects_stale_overlap_and_keeps_concurrent_append() {
    let (mut f, _backend, target) = saturated_fallback_fixture();
    let root = Identity::root();
    let page = [90; COMPACTION_PAGE];
    let loaded =
        f.fs.prepare_raw_group_fallback(target, 0, &page, &root, None)
            .unwrap()
            .unwrap()
            .load();
    f.fs.write(
        target,
        COMPACTION_GROUP as u64,
        &[62; COMPACTION_PAGE],
        &root,
        None,
    )
    .unwrap();
    let after_group = f.fs.tree.generation;
    // The cap remains full and the target size is unchanged: only the
    // layout CAS prevents overwriting the newer bytes in the same extent.
    assert_eq!(
        f.fs.commit_raw_group_fallback(loaded, &root, None).unwrap(),
        None
    );
    assert_eq!(f.fs.tree.generation, after_group);

    let loaded =
        f.fs.prepare_raw_group_fallback(target, 0, &page, &root, None)
            .unwrap()
            .unwrap()
            .load();
    let append =
        f.fs.open(target, libc::O_WRONLY | libc::O_APPEND, &root)
            .unwrap();
    assert!(f
        .fs
        .prepare_raw_group_fallback(target, 0, &page, &root, Some(append))
        .unwrap()
        .is_none());
    f.fs.write(target, 0, &[77; COMPACTION_PAGE], &root, Some(append))
        .unwrap();
    assert_eq!(
        f.fs.commit_raw_group_fallback(loaded, &root, None).unwrap(),
        None
    );
    f.fs.write_without_group_compaction(target, 0, &page, &root, None)
        .unwrap();
    assert_eq!(
        f.fs.read(target, 0, COMPACTION_PAGE, &root, false).unwrap(),
        page
    );
    assert_eq!(
        f.fs.read(
            target,
            COMPACTION_GROUP as u64,
            COMPACTION_PAGE,
            &root,
            false
        )
        .unwrap(),
        [62; COMPACTION_PAGE]
    );
    assert_eq!(
        f.fs.read(target, CHUNK as u64, COMPACTION_PAGE, &root, false)
            .unwrap(),
        [77; COMPACTION_PAGE]
    );
    assert_logical_usage(&f.fs, 2 * CHUNK as u64 + COMPACTION_PAGE as u64);
}

#[test]
fn loaded_target_fallback_accepts_a_change_to_another_extent_of_the_target() {
    let (mut f, _backend, target) = saturated_fallback_fixture();
    let root = Identity::root();
    let offset = CHUNK as u64;
    f.fs.write(target, offset, &vec![4; CHUNK], &root, None)
        .unwrap();
    let generation = f.fs.inode(target).unwrap().generation;
    let page = [90; COMPACTION_PAGE];
    let loaded =
        f.fs.prepare_raw_group_fallback(target, 0, &page, &root, None)
            .unwrap()
            .unwrap()
            .load();
    let second = vec![5; CHUNK];
    f.fs.write(target, offset, &second, &root, None).unwrap();
    assert_ne!(f.fs.inode(target).unwrap().generation, generation);
    assert_eq!(
        f.fs.group_overwrite_stats().references as u64,
        COMPACTION_GROUP_LIMIT
    );

    assert_eq!(
        f.fs.commit_raw_group_fallback(loaded, &root, None).unwrap(),
        Some(COMPACTION_PAGE)
    );
    assert_eq!(f.fs.group_overwrite_stats().full_fallbacks, 1);
    let mut first = vec![2; CHUNK];
    first[..COMPACTION_PAGE].copy_from_slice(&page);
    first[COMPACTION_GROUP..COMPACTION_GROUP + COMPACTION_PAGE].fill(61);
    assert_eq!(f.fs.read(target, 0, CHUNK, &root, false).unwrap(), first);
    assert_eq!(
        f.fs.read(target, offset, CHUNK, &root, false).unwrap(),
        second
    );
    assert_logical_usage(&f.fs, 3 * CHUNK as u64);
}

#[test]
fn loaded_target_fallback_keeps_the_existing_short_materialization_length() {
    let (mut f, _backend, _) = saturated_fallback_fixture();
    let root = Identity::root();
    let short = f.file("/short-target");
    f.fs.write(short, 0, &[2; COMPACTION_PAGE], &root, None)
        .unwrap();
    f.fs.truncate(short, CHUNK as u64, &root).unwrap();
    let offset = 2 * COMPACTION_PAGE as u64;
    let page = [90; COMPACTION_PAGE];
    let loaded =
        f.fs.prepare_raw_group_fallback(short, offset, &page, &root, None)
            .unwrap()
            .unwrap()
            .load();
    assert_eq!(
        f.fs.commit_raw_group_fallback(loaded, &root, None).unwrap(),
        Some(COMPACTION_PAGE)
    );
    let inode = f.fs.inode(short).unwrap();
    assert_eq!(inode.stat.size, CHUNK as u64);
    assert_eq!(
        f.fs.chunks.get(&inode.chunks[&0]).unwrap().len(),
        3 * COMPACTION_PAGE
    );
    assert_eq!(
        f.fs.read(short, offset - 1, COMPACTION_PAGE + 2, &root, false)
            .unwrap(),
        [&[0][..], &page, &[0]].concat()
    );
}

#[test]
fn unreadable_cold_donor_keeps_all_references_and_falls_back_on_the_target() {
    let (mut f, backend, donor, target) = compaction_fixture(true);
    let root = Identity::root();
    let donor_bytes = saturate_compaction_donor(&mut f, donor, COMPACTION_GROUP_LIMIT as usize, 1);
    f.fs.sync().unwrap();
    let sealed = durable_checkpoint(&f);
    let first_hash = &sealed.tree.inodes[&donor].overlay_groups[&0];
    let location = &sealed.pack_locations[first_hash];
    let key = format!("group-packs/{}", location.pack);
    let original = backend.get(&key, CHUNK).unwrap();
    let mut corrupt = original.clone();
    corrupt[location.offset as usize] ^= 0x80;
    backend.inner.put(&key, &corrupt).unwrap();

    let limits = f.fs.limits.clone();
    f.fs = cold_pack_fs_with_limits(&f, backend.clone(), limits);
    assert!(f.fs.recover().unwrap());
    let target_base = f.fs.inode(target).unwrap().chunks[&0].clone();
    assert_eq!(
        f.fs.write(target, 0, &[90; COMPACTION_PAGE], &root, None)
            .unwrap(),
        COMPACTION_PAGE
    );
    let stats = f.fs.group_overwrite_stats();
    assert_eq!(stats.references, COMPACTION_GROUP_LIMIT as usize);
    assert_eq!(
        (
            stats.budget_misses,
            stats.full_fallbacks,
            stats.compaction_failures
        ),
        (1, 1, 1)
    );
    assert_eq!(stats.compacted_extents, 0);
    assert_eq!(
        f.fs.inode(donor).unwrap().overlay_groups,
        sealed.tree.inodes[&donor].overlay_groups
    );
    assert_ne!(f.fs.inode(target).unwrap().chunks[&0], target_base);
    backend.inner.put(&key, &original).unwrap();
    f.fs.sync().unwrap();
    let mut cold = cold_pack_fs(&f, backend);
    assert!(cold.recover().unwrap());
    assert_eq!(
        cold.read(donor, 0, CHUNK, &root, false).unwrap(),
        donor_bytes
    );
    assert_eq!(
        cold.read(target, 0, COMPACTION_PAGE + 1, &root, false)
            .unwrap(),
        [&[90; COMPACTION_PAGE][..], &[2]].concat()
    );
}

#[test]
fn checkpoint_short_base_pack_leaves_singletons_standalone() {
    let (mut f, backend, _) = group_pack_fixture();
    let root = Identity::root();
    f.fs.limits.volatile_raw_extents = true;
    let page = f.file("/one-aligned-page");
    let short = f.file("/one-short-base");
    let puts = f.fs.chunks.persisted_chunks.load(Ordering::Relaxed);
    f.fs.write(page, 0, &[9; 4096], &root, None).unwrap();
    f.fs.write(short, 0, b"short", &root, None).unwrap();
    f.fs.sync().unwrap();
    assert_eq!(pack_put_count(&backend), 0);
    assert!(durable_checkpoint(&f).pack_locations.is_empty());
    assert_eq!(
        f.fs.chunks.persisted_chunks.load(Ordering::Relaxed) - puts,
        2
    );
}

#[test]
fn checkpoint_short_base_pack_uses_encoded_root_budget_and_spills_remainder() {
    let (mut f, backend, _) = group_pack_fixture();
    let root = Identity::root();
    f.fs.limits.volatile_raw_extents = true;
    let ino = f.file("/sparse-short-bases");
    let expected = [vec![1], vec![2; 143], vec![3; 1024], vec![4; 16 * 1024]];
    for (index, data) in expected.iter().enumerate() {
        assert_eq!(
            f.fs.write(ino, (index * CHUNK) as u64, data, &root, None)
                .unwrap(),
            data.len()
        );
    }
    let plain_root = Checkpoint {
        schema: 1,
        tree: f.fs.tree().clone(),
        snapshots: BTreeMap::new(),
        quotas: BTreeMap::new(),
        list_limits: BTreeMap::new(),
        pack_locations: BTreeMap::new(),
    };
    let plain_bytes = serde_json::to_vec(&plain_root).unwrap().len();
    // Allow two conservative locator reservations after the actual root.
    // A budget based on locator count alone could select all four objects.
    let budget = plain_bytes + 1280;
    assert!(budget / 512 >= expected.len());
    f.fs.limits.metadata_bytes = budget as u64;
    let before_bytes = f.fs.chunks.persisted_bytes.load(Ordering::Relaxed);
    let before_puts = f.fs.chunks.persisted_chunks.load(Ordering::Relaxed);
    f.fs.sync().unwrap();
    let checkpoint = durable_checkpoint(&f);
    assert_eq!(checkpoint.schema, 4);
    assert_eq!(checkpoint.pack_locations.len(), 2);
    assert_eq!(pack_put_count(&backend), 1);
    assert_eq!(
        f.fs.chunks.persisted_chunks.load(Ordering::Relaxed) - before_puts,
        3
    );
    assert_eq!(
        f.fs.chunks.persisted_bytes.load(Ordering::Relaxed) - before_bytes,
        expected.iter().map(|data| data.len() as u64).sum::<u64>()
    );

    let mut cold = cold_pack_fs(&f, backend.clone());
    assert!(cold.recover().unwrap());
    for (index, data) in expected.iter().enumerate() {
        let digest = storage::digest(data);
        if let Some(location) = checkpoint.pack_locations.get(&digest) {
            assert_eq!(location.len as usize, data.len());
            assert!(!f.dir.join("objects/chunks").join(&digest).exists());
        } else {
            assert_eq!(
                backend.get(&format!("chunks/{digest}"), CHUNK).unwrap(),
                *data
            );
        }
        assert_eq!(
            cold.read(ino, (index * CHUNK) as u64, data.len(), &root, false)
                .unwrap(),
            *data
        );
    }
    assert_eq!(cold.read(ino, 1, 32, &root, false).unwrap(), [0; 32]);
}

#[test]
fn checkpoint_short_base_pack_keeps_shared_pages_aligned_across_delta() {
    use crate::overlay_keys::{page_key, GROUP_BYTES, PAGE_BYTES};

    let (mut f, backend, ino) = group_pack_fixture();
    let root = Identity::root();
    let disk_short = b"disk-backed-short";
    let disk_short_ino = f.file("/disk-short-base");
    f.fs.write(disk_short_ino, 0, disk_short, &root, None)
        .unwrap();
    f.fs.limits.volatile_raw_extents = true;
    f.fs.limits.page_overwrites = true;
    f.fs.limits.checkpoint_page_deltas = true;
    let tagged = [31; PAGE_BYTES];
    let future_tag = [37; PAGE_BYTES];
    let group = [23; GROUP_BYTES];
    let short = b"tiny";
    let other_short = b"second";
    let large = vec![49; 16 * 1024 + 1];
    let alias = f.file("/shared-page");
    let future_alias = f.file("/future-page");
    let short_ino = f.file("/short-base");
    let other_short_ino = f.file("/other-short-base");
    let large_ino = f.file("/standalone-base");
    for (target, data) in [
        (alias, tagged.as_slice()),
        (future_alias, future_tag.as_slice()),
        (short_ino, short.as_slice()),
        (other_short_ino, other_short.as_slice()),
        (large_ino, large.as_slice()),
    ] {
        f.fs.write(target, 0, data, &root, None).unwrap();
    }
    f.fs.write(ino, 0, &group, &root, None).unwrap();
    f.fs.write(ino, GROUP_BYTES as u64, &tagged, &root, None)
        .unwrap();
    let tagged_digest = storage::digest(&tagged);
    let future_digest = storage::digest(&future_tag);
    assert_eq!(
        f.fs.inode(ino).unwrap().overlay_groups[&page_key(GROUP_BYTES as u64)],
        tagged_digest
    );
    assert_eq!(f.fs.inode(alias).unwrap().chunks[&0], tagged_digest);
    let group_digest = f.fs.inode(ino).unwrap().overlay_groups[&0].clone();
    let before_bytes = f.fs.chunks.persisted_bytes.load(Ordering::Relaxed);
    f.fs.sync().unwrap();
    let full = durable_checkpoint(&f);
    assert_eq!(full.schema, 5);
    assert_eq!(full.pack_locations.len(), 5);
    assert!(full.pack_locations.contains_key(&group_digest));
    assert_eq!(
        full.pack_locations[&storage::digest(short)].len as usize,
        short.len()
    );
    assert_eq!(
        full.pack_locations[&storage::digest(other_short)].len as usize,
        other_short.len()
    );
    assert!(!full.pack_locations.contains_key(&storage::digest(&large)));
    assert!(!full
        .pack_locations
        .contains_key(&storage::digest(disk_short)));
    for digest in [&tagged_digest, &future_digest] {
        let location = &full.pack_locations[digest];
        assert_eq!(location.len as usize, PAGE_BYTES);
        assert_eq!(location.offset as usize % PAGE_BYTES, 0);
        assert!(!f.dir.join("objects/chunks").join(digest).exists());
    }
    // The group adds an eight-byte header and one byte per 4 KiB record.
    let group_object_bytes = GROUP_BYTES + 8 + GROUP_BYTES / PAGE_BYTES;
    assert_eq!(
        f.fs.chunks.persisted_bytes.load(Ordering::Relaxed) - before_bytes,
        (group_object_bytes
            + 2 * PAGE_BYTES
            + short.len()
            + other_short.len()
            + disk_short.len()
            + large.len()) as u64
    );

    let next_page_offset = (GROUP_BYTES + PAGE_BYTES) as u64;
    let before_delta = f.fs.chunks.persisted_chunks.load(Ordering::Relaxed);
    f.fs.write(ino, next_page_offset, &future_tag, &root, None)
        .unwrap();
    f.fs.sync().unwrap();
    assert!(current_checkpoint_blob(backend.as_ref()).starts_with(b"DTFSD001"));
    assert_eq!(
        f.fs.chunks.persisted_chunks.load(Ordering::Relaxed),
        before_delta
    );

    let mut cold = cold_pack_fs(&f, backend);
    assert!(cold.recover().unwrap());
    let plan = cold
        .plan_peer_read_with_pages(ino, next_page_offset, PAGE_BYTES, &root, None, true)
        .unwrap()
        .unwrap();
    assert_eq!(
        plan.extents[0].page.as_ref().unwrap().offset,
        full.pack_locations[&future_digest].offset
    );
    assert!(cold
        .plan_peer_read(alias, 0, PAGE_BYTES, &root, None)
        .unwrap()
        .is_none());
    for (target, data) in [
        (alias, tagged.as_slice()),
        (future_alias, future_tag.as_slice()),
        (short_ino, short.as_slice()),
        (other_short_ino, other_short.as_slice()),
        (large_ino, large.as_slice()),
        (disk_short_ino, disk_short.as_slice()),
    ] {
        assert_eq!(
            cold.read(target, 0, data.len(), &root, false).unwrap(),
            data
        );
    }
    assert_eq!(
        cold.read(ino, 0, GROUP_BYTES + 2 * PAGE_BYTES, &root, false)
            .unwrap(),
        [group.as_slice(), tagged.as_slice(), future_tag.as_slice()].concat()
    );
}

#[test]
fn checkpoint_short_base_pack_and_pointer_failures_keep_prior_root() {
    let root = Identity::root();
    for fail_pointer in [false, true] {
        let (mut f, backend, _) = group_pack_fixture();
        let first = f.file("/first-short");
        let second = f.file("/second-short");
        for ino in [first, second] {
            f.fs.write(ino, 0, b"old", &root, None).unwrap();
        }
        f.fs.sync().unwrap();
        let prior = backend.get("metadata/current", 64).unwrap();
        let generation = f.fs.durable_generation();
        f.fs.limits.volatile_raw_extents = true;
        f.fs.write(first, 0, b"hello", &root, None).unwrap();
        f.fs.write(second, 0, b"world!", &root, None).unwrap();

        if fail_pointer {
            backend.fail_pointer.store(true, Ordering::Relaxed);
        } else {
            backend.fail_pack.store(true, Ordering::Relaxed);
        }
        assert_eq!(f.fs.sync().unwrap_err().code, libc::EIO);
        assert_eq!(f.fs.durable_generation(), generation);
        assert_eq!(backend.get("metadata/current", 64).unwrap(), prior);
        assert_eq!(pack_put_count(&backend), usize::from(fail_pointer));
        f.fs.gc().unwrap();
        let mut old = cold_pack_fs(&f, backend.clone());
        assert!(old.recover().unwrap());
        for ino in [first, second] {
            assert_eq!(old.read(ino, 0, 8, &root, false).unwrap(), b"old");
        }
        assert_eq!(f.fs.read(first, 0, 8, &root, false).unwrap(), b"hello");
        assert_eq!(f.fs.read(second, 0, 8, &root, false).unwrap(), b"world!");

        f.fs.sync().unwrap();
        assert_ne!(backend.get("metadata/current", 64).unwrap(), prior);
        assert_eq!(durable_checkpoint(&f).schema, 4);
        assert_eq!(pack_put_count(&backend), 1);
        assert_eq!(f.fs.chunks.volatile_used().unwrap(), 0);
        let mut cold = cold_pack_fs(&f, backend);
        assert!(cold.recover().unwrap());
        assert_eq!(cold.read(first, 0, 8, &root, false).unwrap(), b"hello");
        assert_eq!(cold.read(second, 0, 8, &root, false).unwrap(), b"world!");
    }
}

#[test]
fn page_overwrites_seed_empty_extents_once_and_recover_holes() {
    use crate::overlay_keys::{page_key, PAGE_BYTES};

    let limits = Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        page_overwrites: true,
        checkpoint_group_packs: true,
        checkpoint_page_deltas: true,
        volatile_packed_writes: true,
        ..Limits::default()
    };
    let mut fixture = Fixture::with_limits(limits.clone());
    let root = Identity::root();
    let ino = fixture.file("/sparse-seeded");
    fixture.fs.truncate(ino, (2 * CHUNK) as u64, &root).unwrap();
    fixture.fs.sync().unwrap();
    let written = fixture.fs.chunks.written.load(Ordering::Relaxed);
    let persisted = fixture.fs.chunks.persisted_bytes.load(Ordering::Relaxed);
    let seed = storage::digest(&[0]);
    let mut expected = vec![0; 2 * CHUNK];
    for (index, value) in [(0, 17), (1, 29)] {
        let start = (index + 1) * CHUNK - PAGE_BYTES;
        let page = [value; PAGE_BYTES];
        assert_eq!(
            fixture
                .fs
                .write(ino, start as u64, &page, &root, None)
                .unwrap(),
            PAGE_BYTES
        );
        expected[start..start + PAGE_BYTES].copy_from_slice(&page);
        let inode = fixture.fs.inode(ino).unwrap();
        assert_eq!(inode.chunks[&(index as u64)], seed);
        assert_eq!(
            inode.overlay_groups[&page_key(start as u64)],
            storage::digest(&page)
        );
    }
    assert_logical_usage(&fixture.fs, (2 * CHUNK) as u64);
    assert!(fixture.fs.chunks.written.load(Ordering::Relaxed) - written <= 1);
    fixture.fs.gc().unwrap();
    fixture.fs.sync().unwrap();
    assert_eq!(durable_checkpoint(&fixture).schema, 5);
    assert_eq!(backend_chunk_bytes(&fixture), 1);
    assert_eq!(
        fixture.fs.chunks.persisted_bytes.load(Ordering::Relaxed) - persisted,
        (2 * PAGE_BYTES + 1) as u64
    );
    fixture
        .fs
        .snapshot("/sparse-seeded", "sparse-saved", &root)
        .unwrap();
    let cloned = fixture
        .fs
        .clone_tree("snapshot:sparse-saved", "/sparse-clone", &root)
        .unwrap()
        .ino;
    fixture
        .fs
        .fallocate(
            ino,
            0,
            CHUNK as u64,
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            &root,
        )
        .unwrap();
    assert_eq!(
        fixture.fs.lseek(ino, 0, libc::SEEK_DATA).unwrap(),
        CHUNK as u64
    );
    fixture.fs.sync().unwrap();
    fixture.fs.gc().unwrap();
    fixture.reopen();
    assert!(!fixture.fs.limits.page_overwrites);
    assert_eq!(
        fixture.fs.read(cloned, 0, 2 * CHUNK, &root, false).unwrap(),
        expected
    );
    expected[..CHUNK].fill(0);
    assert_eq!(
        fixture.fs.read(ino, 0, 2 * CHUNK, &root, false).unwrap(),
        expected
    );

    fixture.reopen_with_limits(limits);
    let cold_seed = fixture.file("/sparse-cold-seed");
    let offset = (CHUNK - PAGE_BYTES) as u64;
    fixture
        .fs
        .write(cold_seed, offset, &[37; PAGE_BYTES], &root, None)
        .unwrap();
    assert_eq!(
        fixture.fs.chunks.volatile_used().unwrap(),
        PAGE_BYTES as u64
    );
    fixture.fs.sync().unwrap();
    assert_eq!(fixture.fs.chunks.volatile_used().unwrap(), 0);
}

#[test]
fn page_overwrites_extend_existing_base_with_full_checkpoint() {
    use crate::overlay_keys::{page_key, PAGE_BYTES};

    let mut fixture = Fixture::with_limits(Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        page_overwrites: true,
        checkpoint_group_packs: true,
        checkpoint_page_deltas: true,
        logical_bytes: (4 * PAGE_BYTES) as u64,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = fixture.file("/page-growth");
    let old_size = PAGE_BYTES + 17;
    let original = vec![3; old_size];
    fixture.fs.write(ino, 0, &original, &root, None).unwrap();
    fixture.fs.sync().unwrap();
    fixture
        .fs
        .write(ino, 0, &[11; PAGE_BYTES], &root, None)
        .unwrap();
    fixture.fs.sync().unwrap();
    assert!(current_checkpoint_blob(fixture.fs.chunks.backend().as_ref()).starts_with(b"DTFSD001"));

    let base = storage::digest(&original);
    let persisted = fixture.fs.chunks.persisted_bytes.load(Ordering::Relaxed);
    let written = fixture.fs.chunks.written.load(Ordering::Relaxed);
    let new_page = (3 * PAGE_BYTES) as u64;
    assert_eq!(
        fixture
            .fs
            .write(ino, new_page, &[23; PAGE_BYTES], &root, None)
            .unwrap(),
        PAGE_BYTES
    );
    let inode = fixture.fs.inode(ino).unwrap();
    assert_eq!(inode.chunks[&0], base);
    assert_eq!(
        inode.overlay_groups[&page_key(new_page)],
        storage::digest(&[23; PAGE_BYTES])
    );
    assert_logical_usage(&fixture.fs, (4 * PAGE_BYTES) as u64);
    let generation = fixture.fs.tree.generation;
    assert_eq!(
        fixture
            .fs
            .write(ino, (4 * PAGE_BYTES) as u64, &[37; PAGE_BYTES], &root, None)
            .unwrap_err()
            .code,
        libc::EDQUOT
    );
    assert_eq!(fixture.fs.tree.generation, generation);
    assert_eq!(
        fixture.fs.chunks.written.load(Ordering::Relaxed) - written,
        PAGE_BYTES as u64
    );

    fixture.fs.sync().unwrap();
    assert_eq!(durable_checkpoint(&fixture).schema, 5);
    assert_eq!(
        fixture.fs.chunks.persisted_bytes.load(Ordering::Relaxed) - persisted,
        PAGE_BYTES as u64
    );
    fixture.reopen();
    assert_eq!(fixture.fs.stat(ino).unwrap().size, (4 * PAGE_BYTES) as u64);
    let mut expected = original;
    expected.resize(4 * PAGE_BYTES, 0);
    expected[..PAGE_BYTES].fill(11);
    expected[3 * PAGE_BYTES..].fill(23);
    assert_eq!(
        fixture
            .fs
            .read(ino, 0, 4 * PAGE_BYTES, &root, false)
            .unwrap(),
        expected
    );
}

#[test]
fn page_overwrites_keep_seed_and_page_across_disk_pressure_gc() {
    use crate::overlay_keys::PAGE_BYTES;

    let mut fixture = Fixture::with_limits(Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        page_overwrites: true,
        disk_bytes: (PAGE_BYTES + 1) as u64,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = fixture.file("/sparse-pressure");
    fixture.fs.truncate(ino, (2 * CHUNK) as u64, &root).unwrap();
    let orphan = fixture.fs.chunks.put(&[47]).unwrap();
    let tail = (CHUNK - PAGE_BYTES) as u64;
    assert_eq!(
        fixture
            .fs
            .write(ino, tail, &[7; PAGE_BYTES], &root, None)
            .unwrap(),
        PAGE_BYTES
    );
    assert!(!fixture.dir.join("cache").join(orphan).exists());
    assert_eq!(fixture.fs.chunks.disk_used(), (PAGE_BYTES + 1) as u64);
    let generation = fixture.fs.tree.generation;
    assert_eq!(
        fixture
            .fs
            .write(ino, tail + CHUNK as u64, &[9; PAGE_BYTES], &root, None)
            .unwrap_err()
            .code,
        libc::ENOSPC
    );
    assert_eq!(fixture.fs.tree.generation, generation);
    fixture.fs.sync().unwrap();
    fixture.reopen();
    assert_eq!(
        fixture
            .fs
            .read(ino, tail - 1, PAGE_BYTES + 2, &root, false)
            .unwrap(),
        [&[0], &[7; PAGE_BYTES][..], &[0]].concat()
    );
    assert_eq!(
        fixture
            .fs
            .read(ino, tail + CHUNK as u64, PAGE_BYTES, &root, false)
            .unwrap(),
        [0; PAGE_BYTES]
    );
}

#[test]
fn page_overwrites_reserve_reference_capacity_for_grouped_writes() {
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        page_overwrites: true,
        metadata_bytes: 8 * 512,
        ..Limits::default()
    });
    let id = Identity::root();
    let ino = f.file("/reference-pressure");
    f.fs.write(ino, 0, &vec![1; CHUNK], &id, None).unwrap();
    let base = f.fs.inode(ino).unwrap().chunks[&0].clone();
    for group in 0..8u64 {
        f.fs.write(ino, group * 16384, &[group as u8 + 2; 4096], &id, None)
            .unwrap();
    }
    let inode = f.fs.inode(ino).unwrap();
    assert_eq!(inode.chunks[&0], base);
    assert_eq!(inode.overlay_groups.len(), 8);
    assert_eq!(
        inode
            .overlay_groups
            .keys()
            .filter(|&&key| crate::overlay_keys::is_page(key))
            .count(),
        6
    );
    assert!(inode.overlay_groups.contains_key(&6) && inode.overlay_groups.contains_key(&7));
    f.fs.write(ino, 0, &[41; 4096], &id, None).unwrap();
    assert!(f
        .fs
        .inode(ino)
        .unwrap()
        .overlay_groups
        .contains_key(&crate::overlay_keys::page_key(0)));
    assert_eq!(f.fs.read(ino, 0, 4096, &id, false).unwrap(), [41; 4096]);
}

#[test]
fn page_overwrites_preserve_newer_writes_around_a_prepared_group_commit() {
    let (mut f, _, ino) = group_pack_fixture();
    let id = Identity::root();
    write_pack_groups(&mut f, ino, 1);
    f.fs.limits.page_overwrites = true;
    let prepared =
        f.fs.prepare_group_overwrite(ino, 0, 8192, &id, None)
            .unwrap()
            .unwrap();
    let prepared = prepared.load(&[52; 8192]);
    f.fs.write(ino, 0, &[31; 4096], &id, None).unwrap();
    f.fs.write(ino, 8192, &[41; 4096], &id, None).unwrap();
    assert_eq!(
        f.fs.commit_group_overwrite(prepared, &id, None).unwrap(),
        Some(8192)
    );
    let data = f.fs.read(ino, 0, 16384, &id, false).unwrap();
    assert_eq!(&data[..8192], &[52; 8192]);
    assert_eq!(&data[8192..12288], &[41; 4096]);
    assert_eq!(&data[12288..], &[1; 4096]);
}

#[test]
fn page_overwrites_can_share_a_packed_digest_with_an_ordinary_small_file() {
    let (mut f, backend, ino) = group_pack_fixture();
    let id = Identity::root();
    let alias = f.file("/small-alias");
    f.fs.limits.page_overwrites = true;
    let page = [61; 4096];
    f.fs.write(alias, 0, &page, &id, None).unwrap();
    f.fs.write(ino, 0, &page, &id, None).unwrap();
    f.fs.sync().unwrap();
    let root = durable_checkpoint(&f);
    assert_eq!(root.schema, 5);
    assert_eq!(root.pack_locations[&storage::digest(&page)].len, 4096);
    let mut cold = cold_pack_fs(&f, backend);
    assert!(cold.recover().unwrap());
    for file in [alias, ino] {
        assert_eq!(cold.read(file, 0, 4096, &id, false).unwrap(), page);
    }
}

#[test]
fn page_overwrites_spill_at_the_volatile_cap_and_recover() {
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        page_overwrites: true,
        checkpoint_group_packs: true,
        volatile_packed_writes: true,
        hot_bytes: 2 * CHUNK as u64,
        ..Limits::default()
    });
    let id = Identity::root();
    let ino = f.file("/volatile-pages");
    f.fs.write(ino, 0, &vec![1; 2 * CHUNK], &id, None).unwrap();
    f.fs.sync().unwrap();
    let before = f.fs.chunks.written.load(Ordering::Relaxed);
    for page in 0..=(CHUNK / 4096) as u64 {
        let mut data = [2; 4096];
        data[..8].copy_from_slice(&page.to_le_bytes());
        f.fs.write(ino, page * 4096, &data, &id, None).unwrap();
    }
    assert_eq!(f.fs.chunks.written.load(Ordering::Relaxed) - before, 4096);
    f.fs.sync().unwrap();
    f.reopen();
    let mut last = [2; 4096];
    last[..8].copy_from_slice(&((CHUNK / 4096) as u64).to_le_bytes());
    assert_eq!(
        f.fs.read(ino, CHUNK as u64, 4096, &id, false).unwrap(),
        last
    );
}

#[test]
fn raw_page_spill_releases_namespace_and_pins_local_data_until_publish() {
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        page_overwrites: true,
        volatile_packed_writes: true,
        hot_bytes: CHUNK as u64,
        ..Limits::default()
    });
    let id = Identity::root();
    let ino = f.file("/spill");
    f.fs.write(ino, 0, &vec![1; CHUNK], &id, None).unwrap();
    f.fs.sync().unwrap();
    let chunks = f.fs.chunks.clone();
    let disk = chunks.lock_disk_for_test();
    let namespace = Mutex::new(&mut f.fs);
    let (prepared, ready) = std::sync::mpsc::channel();
    let (completed, stored) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let namespace = &namespace;
        let id = &id;
        scope.spawn(move || {
            let result = namespace
                .lock()
                .unwrap()
                .begin_raw_page_write(ino, 0, &[7; 4096], id, None)
                .unwrap();
            let fs::RawPageWrite::Spill(spill) = result else {
                panic!("page did not require a spill")
            };
            prepared.send(()).unwrap();
            completed.send(spill.store()).unwrap();
        });
        let reached_disk = ready.recv_timeout(Duration::from_secs(2)).is_ok();
        let during_spill = reached_disk
            .then(|| namespace.try_lock().ok())
            .flatten()
            .and_then(|mut fs| {
                let old = fs.read(ino, 0, 4096, id, false).ok()?;
                fs.create("/other", Kind::File, 0o600, id, None).ok()?;
                Some(old)
            });
        let still_waiting = matches!(stored.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty));
        drop(disk);
        assert_eq!(during_spill.unwrap(), [1; 4096]);
        assert!(still_waiting);
    });
    let staged = stored.recv_timeout(Duration::from_secs(2)).unwrap();
    let namespace = namespace.into_inner().unwrap();
    namespace.gc().unwrap();
    namespace.sync().unwrap();
    assert_eq!(namespace.read(ino, 0, 4096, &id, false).unwrap(), [1; 4096]);
    assert_eq!(
        namespace.commit_raw_page_spill(staged, &id, None).unwrap(),
        Some(4096)
    );
    namespace.sync().unwrap();
    f.reopen();
    assert_eq!(f.fs.read(ino, 0, 4096, &id, false).unwrap(), [7; 4096]);
}

#[test]
fn raw_page_spill_rechecks_layout_after_truncate() {
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        page_overwrites: true,
        ..Limits::default()
    });
    let id = Identity::root();
    let ino = f.file("/spill-truncate");
    f.fs.write(ino, 0, &vec![1; CHUNK], &id, None).unwrap();
    let fs::RawPageWrite::Spill(spill) =
        f.fs.begin_raw_page_write(ino, 4096, &[7; 4096], &id, None)
            .unwrap()
    else {
        panic!("disk-backed page did not stage")
    };
    let staged = spill.store();
    f.fs.truncate(ino, 0, &id).unwrap();
    assert_eq!(f.fs.commit_raw_page_spill(staged, &id, None).unwrap(), None);
    assert!(f.fs.read(ino, 4096, 4096, &id, false).unwrap().is_empty());
    assert!(f.fs.inode(ino).unwrap().overlay_groups.is_empty());
}

#[test]
fn raw_batch_page_prepare_keeps_volatile_updates_invisible_until_ordered_publish() {
    let mut f = Fixture::with_limits(Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        page_overwrites: true,
        volatile_packed_writes: true,
        hot_bytes: 2 * CHUNK as u64,
        ..Limits::default()
    });
    let id = Identity::root();
    let ino = f.file("/batch-volatile");
    f.fs.write(ino, 0, &vec![1; CHUNK], &id, None).unwrap();
    f.fs.sync().unwrap();
    assert!(!f.fs.raw_page_spill_window_needed().unwrap());
    let before = f.fs.chunks.written.load(Ordering::Relaxed);
    let generation = f.fs.tree.generation;
    let first =
        f.fs.prepare_raw_batch_page_write(ino, 0, &[7; 4096], &id, None)
            .unwrap()
            .unwrap()
            .store();
    let second =
        f.fs.prepare_raw_batch_page_write(ino, 0, &[8; 4096], &id, None)
            .unwrap()
            .unwrap()
            .store();
    f.fs.gc().unwrap();
    assert_eq!(f.fs.tree.generation, generation);
    assert_eq!(f.fs.chunks.written.load(Ordering::Relaxed), before);
    assert_eq!(f.fs.read(ino, 0, 4096, &id, false).unwrap(), [1; 4096]);
    assert_eq!(
        f.fs.commit_raw_page_spill(first, &id, None).unwrap(),
        Some(4096)
    );
    assert_eq!(f.fs.read(ino, 0, 4096, &id, false).unwrap(), [7; 4096]);
    assert_eq!(
        f.fs.commit_raw_page_spill(second, &id, None).unwrap(),
        Some(4096)
    );
    f.fs.sync().unwrap();
    f.reopen();
    assert_eq!(f.fs.read(ino, 0, 4096, &id, false).unwrap(), [8; 4096]);
}

#[test]
fn raw_page_spill_keeps_durable_pack_location_across_checkpoint_turnover() {
    let limits = Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        page_overwrites: true,
        checkpoint_group_packs: true,
        disk_physical_bytes: Some(16 << 20),
        ..Limits::default()
    };
    let mut f = Fixture::with_limits(limits.clone());
    let id = Identity::root();
    let old = f.file("/retired-page");
    let target = f.file("/new-page");
    f.fs.write(old, 0, &vec![1; CHUNK], &id, None).unwrap();
    f.fs.write(target, 0, &vec![2; CHUNK], &id, None).unwrap();
    let page = [83; 4096];
    let hash = storage::digest(&page);
    f.fs.write(old, 0, &page, &id, None).unwrap();
    f.fs.sync().unwrap();
    let chunks = Arc::new(
        Chunks::new_with_physical_limit(
            f.dir.join("spill-cold"),
            f.fs.chunks.backend().clone(),
            limits.hot_bytes,
            limits.disk_bytes,
            limits.disk_physical_bytes,
        )
        .unwrap(),
    );
    f.fs = fs::Fs::new(chunks.clone(), limits).unwrap();
    assert!(f.fs.recover().unwrap());
    assert!(chunks.has_pack_location(&hash).unwrap());

    let fs::RawPageWrite::Spill(spill) =
        f.fs.begin_raw_page_write(target, 0, &page, &id, None)
            .unwrap()
    else {
        panic!("page spill did not prepare")
    };
    f.fs.unlink("/retired-page", false, &id).unwrap();
    f.fs.sync().unwrap();
    f.file("/advance-root");
    f.fs.sync().unwrap();
    assert!(chunks.has_pack_location(&hash).unwrap());
    let staged = spill.store();
    assert_eq!(chunks.written.load(Ordering::Relaxed), 0);
    assert_eq!(
        f.fs.commit_raw_page_spill(staged, &id, None).unwrap(),
        Some(4096)
    );
    f.fs.sync().unwrap();
    f.reopen();
    assert_eq!(f.fs.read(target, 0, 4096, &id, false).unwrap(), page);
}

#[test]
fn page_overwrites_layer_on_cold_v4_without_reading_the_legacy_group() {
    use crate::overlay_keys::{is_page, page_key, GROUP_BYTES, PAGE_BYTES};

    let (mut f, backend, ino) = group_pack_fixture();
    let root = Identity::root();
    let mut expected = vec![1; CHUNK];
    expected[..GROUP_BYTES].fill(23);
    expected[GROUP_BYTES..GROUP_BYTES + PAGE_BYTES].fill(29);
    f.fs.write(ino, 0, &expected[..GROUP_BYTES], &root, None)
        .unwrap();
    f.fs.write(
        ino,
        GROUP_BYTES as u64,
        &expected[GROUP_BYTES..GROUP_BYTES + PAGE_BYTES],
        &root,
        None,
    )
    .unwrap();
    f.fs.sync().unwrap();
    let legacy = durable_checkpoint(&f);
    assert_eq!(legacy.schema, 4);
    let legacy_inode = &legacy.tree.inodes[&ino];
    let legacy_group = &legacy_inode.overlay_groups[&0];
    assert!(legacy.pack_locations.contains_key(legacy_group));

    let mut limits = f.fs.limits.clone();
    limits.page_overwrites = true;
    f.fs = cold_pack_fs(&f, backend.clone());
    assert!(f.fs.recover().unwrap());
    f.fs.limits = limits;
    let range_reads = backend.range_reads.load(Ordering::Relaxed);
    let written = f.fs.chunks.written.load(Ordering::Relaxed);
    let offset = PAGE_BYTES as u64;
    let data = [41; PAGE_BYTES];
    let prepared =
        f.fs.prepare_group_overwrite(ino, offset, data.len(), &root, None)
            .unwrap();
    let committed = prepared.and_then(|target| {
        f.fs.commit_group_overwrite(target.load(&data), &root, None)
            .unwrap()
    });
    let accepted =
        committed.unwrap_or_else(|| f.fs.write(ino, offset, &data, &root, None).unwrap());
    assert_eq!(accepted, PAGE_BYTES);
    assert_eq!(backend.range_reads.load(Ordering::Relaxed), range_reads);
    assert_eq!(
        f.fs.chunks.written.load(Ordering::Relaxed) - written,
        PAGE_BYTES as u64
    );
    let inode = f.fs.inode(ino).unwrap();
    assert_eq!(inode.chunks, legacy_inode.chunks);
    assert_eq!(&inode.overlay_groups[&0], legacy_group);
    let page_hash = inode.overlay_groups[&page_key(offset)].clone();
    assert_eq!(
        f.fs.chunks.get(&page_hash).unwrap().as_slice(),
        &[41; PAGE_BYTES]
    );
    expected[PAGE_BYTES..2 * PAGE_BYTES].fill(41);
    assert_eq!(
        f.fs.read(ino, offset - 2, 4, &root, false).unwrap(),
        [23, 23, 41, 41]
    );
    f.fs.sync().unwrap();
    let mixed = durable_checkpoint(&f);
    assert_eq!(mixed.schema, 5);
    assert_eq!(mixed.pack_locations[&page_hash].len as usize, PAGE_BYTES);
    assert!(f
        .fs
        .plan_peer_read(ino, offset, PAGE_BYTES, &root, None)
        .unwrap()
        .is_none());
    assert!(f
        .fs
        .plan_peer_read(ino, 2 * GROUP_BYTES as u64, PAGE_BYTES, &root, None)
        .unwrap()
        .is_some());

    let mut cold = cold_pack_fs(&f, backend);
    assert!(!cold.limits.page_overwrites);
    assert!(cold.recover().unwrap());
    assert_eq!(cold.read(ino, 0, CHUNK, &root, false).unwrap(), expected);

    for (page, value) in [(0, 51), (2, 52), (3, 53)] {
        let start = page * PAGE_BYTES;
        f.fs.write(ino, start as u64, &[value; PAGE_BYTES], &root, None)
            .unwrap();
        expected[start..start + PAGE_BYTES].fill(value);
    }
    let inode = f.fs.inode(ino).unwrap();
    assert!(!inode.overlay_groups.contains_key(&0));
    assert!(inode.overlay_groups.contains_key(&1));
    assert_eq!(
        inode
            .overlay_groups
            .keys()
            .filter(|&&key| is_page(key))
            .count(),
        4
    );
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), expected);

    // A later multi-page write must supersede tags even if it takes the older
    // group or extent path.
    f.fs.write(ino, offset, &[61; 2 * PAGE_BYTES], &root, None)
        .unwrap();
    expected[PAGE_BYTES..3 * PAGE_BYTES].fill(61);
    assert_eq!(f.fs.read(ino, 0, CHUNK, &root, false).unwrap(), expected);
}

#[test]
fn page_overwrites_keep_pinned_clone_and_snapshot_versions_across_sparse_mutations() {
    use crate::overlay_keys::PAGE_BYTES;

    let (mut f, backend, ino) = group_pack_fixture();
    let root = Identity::root();
    f.fs.write(ino, CHUNK as u64, &vec![2; CHUNK], &root, None)
        .unwrap();
    f.fs.limits.page_overwrites = true;
    let mut original = vec![1; 2 * CHUNK];
    original[CHUNK..].fill(2);
    for (start, value) in [
        (CHUNK - PAGE_BYTES, 4),
        (CHUNK, 5),
        (CHUNK + 2 * PAGE_BYTES, 6),
    ] {
        f.fs.write(ino, start as u64, &[value; PAGE_BYTES], &root, None)
            .unwrap();
        original[start..start + PAGE_BYTES].fill(value);
    }
    f.fs.snapshot("/packed-groups", "page-saved", &root)
        .unwrap();
    let cloned =
        f.fs.clone_tree("snapshot:page-saved", "/page-copy", &root)
            .unwrap()
            .ino;
    f.fs.sync().unwrap();
    let (handle, pinned) = f.fs.pin_read(ino, &root).unwrap();

    let punch = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
    let hole = CHUNK - PAGE_BYTES / 2;
    let mut live = original.clone();
    let end = CHUNK + 3 * PAGE_BYTES / 4;
    f.fs.truncate(ino, end as u64, &root).unwrap();
    f.fs.truncate(ino, (2 * CHUNK) as u64, &root).unwrap();
    live[end..].fill(0);
    assert_eq!(
        f.fs.read(ino, (end - 2) as u64, 4, &root, false).unwrap(),
        [5, 5, 0, 0]
    );
    f.fs.fallocate(ino, hole as u64, PAGE_BYTES as u64, punch, &root)
        .unwrap();
    live[hole..hole + PAGE_BYTES].fill(0);
    assert_eq!(
        f.fs.read(ino, (hole - 2) as u64, PAGE_BYTES + 4, &root, false)
            .unwrap(),
        live[hole - 2..hole + PAGE_BYTES + 2]
    );
    f.fs.sync().unwrap();
    f.fs.gc().unwrap();
    assert_eq!(f.fs.read_version(&pinned, 0, 2 * CHUNK).unwrap(), original);
    drop(pinned);
    f.fs.close(handle, &root).unwrap();
    assert_eq!(durable_checkpoint(&f).schema, 5);

    let mut cold = cold_pack_fs(&f, backend);
    assert!(cold.recover().unwrap());
    assert!(!cold.limits.page_overwrites);
    assert_eq!(cold.read(ino, 0, 2 * CHUNK, &root, false).unwrap(), live);
    assert_eq!(
        cold.read(cloned, 0, 2 * CHUNK, &root, false).unwrap(),
        original
    );
    let restored = cold
        .clone_tree("snapshot:page-saved", "/page-restored", &root)
        .unwrap()
        .ino;
    assert_eq!(
        cold.read(restored, (CHUNK - 2) as u64, 4, &root, false)
            .unwrap(),
        [4, 4, 5, 5]
    );
    cold.write(restored, CHUNK as u64 + 1, b"x", &root, None)
        .unwrap();
    assert_eq!(
        cold.read(restored, CHUNK as u64, 3, &root, false).unwrap(),
        [5, b'x', 5]
    );
    assert_eq!(
        cold.read(cloned, CHUNK as u64, 3, &root, false).unwrap(),
        [5; 3]
    );
}

#[test]
fn page_overwrites_preserve_v4_root_until_the_mixed_v5_root_is_published() {
    use crate::overlay_keys::{GROUP_BYTES, PAGE_BYTES};

    for fail_pointer in [false, true] {
        let (mut f, backend, ino) = group_pack_fixture();
        let root = Identity::root();
        f.fs.write(ino, 0, &[23; GROUP_BYTES], &root, None).unwrap();
        f.fs.sync().unwrap();
        let pointer = backend.get("metadata/current", 64).unwrap();
        let generation = f.fs.durable_generation();
        f.fs.limits.page_overwrites = true;
        f.fs.write(ino, PAGE_BYTES as u64, &[31; PAGE_BYTES], &root, None)
            .unwrap();
        if fail_pointer {
            backend.fail_pointer.store(true, Ordering::Relaxed);
        } else {
            backend.fail_pack.store(true, Ordering::Relaxed);
        }
        assert_eq!(f.fs.sync().unwrap_err().code, libc::EIO);
        assert_eq!(backend.get("metadata/current", 64).unwrap(), pointer);
        assert_eq!(f.fs.durable_generation(), generation);
        let mut old = cold_pack_fs(&f, backend.clone());
        assert!(old.recover().unwrap());
        assert_eq!(
            old.read(ino, 0, GROUP_BYTES, &root, false).unwrap(),
            [23; GROUP_BYTES]
        );

        let packs = pack_put_count(&backend);
        f.fs.sync().unwrap();
        if fail_pointer {
            assert_eq!(pack_put_count(&backend), packs);
        }
        assert_eq!(durable_checkpoint(&f).schema, 5);
        let mut cold = cold_pack_fs(&f, backend);
        assert!(cold.recover().unwrap());
        assert_eq!(
            cold.read(ino, PAGE_BYTES as u64 - 2, 4, &root, false)
                .unwrap(),
            [23, 23, 31, 31]
        );
    }
}

#[test]
fn page_overwrites_recover_standalone_objects_and_reject_invalid_keys() {
    use crate::overlay_keys::{page_key, PAGE_BYTES};

    let (mut f, backend, ino) = group_pack_fixture();
    let root = Identity::root();
    f.fs.limits.checkpoint_group_packs = false;
    f.fs.limits.page_overwrites = true;
    f.fs.write(ino, 0, &[31; PAGE_BYTES], &root, None).unwrap();
    f.fs.sync().unwrap();
    let original = durable_checkpoint(&f);
    assert_eq!(original.schema, 5);
    assert!(original.pack_locations.is_empty());
    let mut cold = cold_pack_fs(&f, backend.clone());
    assert!(cold.recover().unwrap());
    assert_eq!(
        cold.read(ino, 0, PAGE_BYTES, &root, false).unwrap(),
        [31; PAGE_BYTES]
    );

    for (schema, key) in [(3, page_key(0)), (5, page_key(CHUNK as u64)), (5, u64::MAX)] {
        let mut forged = original.clone();
        forged.schema = schema;
        let inode = Arc::make_mut(forged.tree.inodes.get_mut(&ino).unwrap());
        let groups = Arc::make_mut(&mut inode.overlay_groups);
        let hash = groups.remove(&page_key(0)).unwrap();
        groups.insert(key, hash);
        let encoded = serde_json::to_vec(&forged).unwrap();
        let object = storage::digest(&encoded);
        backend
            .put(&format!("metadata/{object}"), &encoded)
            .unwrap();
        backend.put("metadata/current", object.as_bytes()).unwrap();
        let mut cold = cold_pack_fs(&f, backend.clone());
        assert_eq!(cold.recover().unwrap_err().code, libc::EIO);
    }
}

#[test]
fn page_overwrites_pack_a_full_extent_and_read_it_in_bounded_windows() {
    use crate::overlay_keys::PAGE_BYTES;

    let (mut f, backend, ino) = group_pack_fixture();
    let root = Identity::root();
    f.fs.limits.page_overwrites = true;
    let before_bytes = f.fs.chunks.persisted_bytes.load(Ordering::Relaxed);
    let mut expected = vec![0xa5; CHUNK];
    for (index, page) in expected.chunks_exact_mut(PAGE_BYTES).enumerate() {
        page[..2].copy_from_slice(&(index as u16).to_le_bytes());
        f.fs.write(ino, (index * PAGE_BYTES) as u64, page, &root, None)
            .unwrap();
    }
    f.fs.sync().unwrap();
    let checkpoint = durable_checkpoint(&f);
    assert_eq!(checkpoint.schema, 5);
    assert_eq!(checkpoint.pack_locations.len(), CHUNK / PAGE_BYTES);
    assert_eq!(pack_put_count(&backend), 1);
    assert_eq!(
        f.fs.chunks.persisted_bytes.load(Ordering::Relaxed) - before_bytes,
        CHUNK as u64
    );
    let pack = &checkpoint.pack_locations.values().next().unwrap().pack;
    assert_eq!(
        backend.get(&format!("group-packs/{pack}"), CHUNK).unwrap(),
        expected
    );

    let reads = backend.range_reads.load(Ordering::Relaxed);
    let mut cold = cold_pack_fs(&f, backend.clone());
    assert!(cold.recover().unwrap());
    assert_eq!(cold.read(ino, 0, CHUNK, &root, false).unwrap(), expected);
    assert_eq!(backend.range_reads.load(Ordering::Relaxed) - reads, 4);
    assert_eq!(
        cold.chunks
            .pack_read_requested_bytes
            .load(Ordering::Relaxed),
        CHUNK as u64
    );
}

#[test]
fn checkpoint_v4_batches_64_groups_into_two_physical_puts_and_cold_ranges() {
    let (mut f, backend, ino) = group_pack_fixture();
    let expected = write_pack_groups(&mut f, ino, 64);
    let before = f.fs.chunks.persisted_chunks.load(Ordering::Relaxed);
    f.fs.sync().unwrap();
    let checkpoint = durable_checkpoint(&f);
    assert_eq!(checkpoint.schema, 4);
    assert_eq!(checkpoint.pack_locations.len(), 64);
    let mut batches = BTreeMap::<String, usize>::new();
    for (hash, location) in &checkpoint.pack_locations {
        assert_eq!(hash.len(), 64);
        assert_eq!(location.pack.len(), 64);
        assert!(location.len > 0 && (location.offset as u64 + location.len as u64) <= CHUNK as u64);
        *batches.entry(location.pack.clone()).or_default() += 1;
        assert!(
            !f.dir.join("objects/chunks").join(hash).exists(),
            "group is stored in pack, not individual PUT"
        );
    }
    assert_eq!(batches.len(), 2);
    assert!(batches.values().all(|count| *count <= 63));
    for pack in batches.keys() {
        assert!(
            backend
                .get(&format!("group-packs/{pack}"), CHUNK)
                .unwrap()
                .len()
                <= CHUNK
        );
    }
    assert_eq!(pack_put_count(&backend), 2);
    assert_eq!(
        f.fs.chunks.persisted_chunks.load(Ordering::Relaxed) - before,
        2,
        "physical PUT metric must count packs rather than 64 logical groups"
    );
    let mut cold = cold_pack_fs(&f, backend.clone());
    assert!(cold.recover().unwrap());
    assert!(!cold.limits.checkpoint_group_packs && !cold.limits.grouped_overwrites);
    assert_eq!(
        cold.read(ino, 0, CHUNK, &Identity::root(), false).unwrap(),
        expected
    );
    assert_eq!(backend.range_reads.load(Ordering::Relaxed), 2);
    assert_eq!(
        cold.chunks
            .pack_read_requested_bytes
            .load(Ordering::Relaxed),
        checkpoint
            .pack_locations
            .values()
            .map(|location| u64::from(location.len))
            .sum::<u64>()
    );
}

#[test]
fn checkpoint_v4_pack_and_root_failures_keep_prior_root_and_retry_reuses_locations() {
    for fail_root in [false, true] {
        let (mut f, backend, ino) = group_pack_fixture();
        let pointer = backend.get("metadata/current", 64).unwrap();
        let generation = f.fs.durable_generation();
        let expected = write_pack_groups(&mut f, ino, 20);
        if fail_root {
            backend.fail_pointer.store(true, Ordering::Relaxed);
        } else {
            backend.fail_pack.store(true, Ordering::Relaxed);
        }
        assert_eq!(f.fs.sync().unwrap_err().code, libc::EIO);
        assert_eq!(backend.get("metadata/current", 64).unwrap(), pointer);
        assert_eq!(f.fs.durable_generation(), generation);
        let mut old = cold_pack_fs(&f, backend.clone());
        assert!(old.recover().unwrap());
        assert_eq!(
            old.read(ino, 0, 4096, &Identity::root(), false).unwrap(),
            [1; 4096]
        );
        let uploaded = pack_put_count(&backend);
        f.fs.sync().unwrap();
        assert_eq!(durable_checkpoint(&f).schema, 4);
        if fail_root {
            assert_eq!(
                pack_put_count(&backend),
                uploaded,
                "already installed immutable pack reused after failed pointer PUT"
            );
        }
        let mut cold = cold_pack_fs(&f, backend.clone());
        assert!(cold.recover().unwrap());
        assert_eq!(
            cold.read(ino, 0, CHUNK, &Identity::root(), false).unwrap(),
            expected
        );
    }
}

#[test]
fn compressed_checkpoint_preserves_packed_roots_and_pointer_failure_recovery() {
    let (mut f, backend, ino) = group_pack_fixture();
    let id = Identity::root();
    let mut expected = write_pack_groups(&mut f, ino, 64);
    f.fs.sync().unwrap();
    let read_root = |pointer: &[u8]| {
        let hash = std::str::from_utf8(pointer).unwrap();
        backend.get(&format!("metadata/{hash}"), 1 << 20).unwrap()
    };
    let old_pointer = backend.get("metadata/current", 64).unwrap();
    let plain_root = read_root(&old_pointer);
    assert_eq!(
        serde_json::from_slice::<Checkpoint>(&plain_root)
            .unwrap()
            .schema,
        4
    );
    let generation = f.fs.durable_generation();

    f.fs.limits.checkpoint_compression = true;
    f.fs.write(ino, 4096, &[81; 4096], &id, None).unwrap();
    backend.fail_pointer.store(true, Ordering::Relaxed);
    assert_eq!(f.fs.sync().unwrap_err().code, libc::EIO);
    assert_eq!(backend.get("metadata/current", 64).unwrap(), old_pointer);
    assert_eq!(f.fs.durable_generation(), generation);
    let mut cold = cold_pack_fs(&f, backend.clone());
    assert!(cold.recover().unwrap());
    assert_eq!(cold.read(ino, 4096, 4096, &id, false).unwrap(), [1; 4096]);

    let packs = pack_put_count(&backend);
    f.fs.sync().unwrap();
    assert_eq!(pack_put_count(&backend), packs);
    let compressed = read_root(&backend.get("metadata/current", 64).unwrap());
    assert!(compressed.starts_with(b"DTFSZ001"));
    assert!(compressed.len() < plain_root.len());
    let checkpoint: Checkpoint = crate::checkpoint_codec::decode(&compressed, 1 << 20).unwrap();
    assert_eq!(checkpoint.schema, 4);
    assert_eq!(checkpoint.pack_locations.len(), 64);
    let mut cold = cold_pack_fs(&f, backend.clone());
    assert!(!cold.limits.checkpoint_compression);
    assert!(cold.recover().unwrap());
    expected[4096..8192].fill(81);
    assert_eq!(cold.read(ino, 0, CHUNK, &id, false).unwrap(), expected);

    f.fs.limits.checkpoint_compression = false;
    f.fs.write(ino, 4096, &[82; 4096], &id, None).unwrap();
    f.fs.sync().unwrap();
    assert_eq!(durable_checkpoint(&f).schema, 4);
}

#[test]
fn checkpoint_v4_old_pack_alias_and_pinned_view_survive_locator_pruning() {
    let (mut f, backend, ino) = group_pack_fixture();
    write_pack_groups(&mut f, ino, 2);
    f.fs.sync().unwrap();
    let old_hash = f.fs.inode(ino).unwrap().overlay_groups[&0].clone();
    let encoded = f.fs.chunks.get(&old_hash).unwrap().as_ref().clone();
    let alias = f.file("/old-pack-as-file");
    f.fs.write(alias, 0, &encoded, &Identity::root(), None)
        .unwrap();
    let (handle, view) = f.fs.pin_read(ino, &Identity::root()).unwrap();
    f.fs.write(ino, 0, &vec![9; CHUNK], &Identity::root(), None)
        .unwrap();
    f.fs.sync().unwrap();
    f.fs.gc().unwrap();
    assert_eq!(f.fs.read_version(&view, 0, 2).unwrap(), [21, 21]);
    let checkpoint = durable_checkpoint(&f);
    assert!(
        checkpoint.pack_locations.contains_key(&old_hash),
        "live base alias of an older durable group still needs its locator"
    );
    assert!(!f.dir.join("objects/chunks").join(&old_hash).exists());
    drop(view);
    f.fs.close(handle, &Identity::root()).unwrap();
    let mut cold = cold_pack_fs(&f, backend);
    assert!(cold.recover().unwrap());
    assert_eq!(
        cold.read(alias, 0, encoded.len(), &Identity::root(), false)
            .unwrap(),
        encoded
    );
    assert_eq!(
        cold.read(ino, 0, 2, &Identity::root(), false).unwrap(),
        [9, 9]
    );
}

#[test]
fn checkpoint_v4_corrupt_pack_range_and_invalid_locator_are_rejected() {
    let (mut f, backend, ino) = group_pack_fixture();
    write_pack_groups(&mut f, ino, 1);
    f.fs.sync().unwrap();
    let mut checkpoint = durable_checkpoint(&f);
    let location = checkpoint.pack_locations.values().next().unwrap().clone();
    let key = format!("group-packs/{}", location.pack);
    let original = backend.get(&key, CHUNK).unwrap();
    let mut corrupt = original.clone();
    corrupt[location.offset as usize] ^= 0x55;
    backend.inner.put(&key, &corrupt).unwrap();
    let mut cold = cold_pack_fs(&f, backend.clone());
    assert!(cold.recover().unwrap());
    assert_eq!(
        cold.read(ino, 0, 4096, &Identity::root(), false)
            .unwrap_err()
            .code,
        libc::EIO
    );
    backend.inner.put(&key, &original).unwrap();
    checkpoint
        .pack_locations
        .values_mut()
        .next()
        .unwrap()
        .offset = u32::MAX;
    let bytes = serde_json::to_vec(&checkpoint).unwrap();
    let hash = storage::digest(&bytes);
    backend
        .inner
        .put(&format!("metadata/{hash}"), &bytes)
        .unwrap();
    backend
        .inner
        .put("metadata/current", hash.as_bytes())
        .unwrap();
    let mut invalid = cold_pack_fs(&f, backend);
    assert!(
        invalid.recover().is_err(),
        "valid metadata hash must not hide an out-of-bounds locator"
    );
}

#[test]
fn checkpoint_v4_locator_cap_preserves_old_aliases_and_spills_new_groups() {
    let (mut f, backend, ino) = group_pack_fixture();
    let mut limits = f.fs.limits.clone();
    limits.metadata_bytes = 8192;
    let chunks = Arc::new(
        Chunks::new(
            f.dir.join("bounded-pack-cache"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    f.fs = fs::Fs::new(chunks, limits).unwrap();
    assert!(f.fs.recover().unwrap());
    let root = Identity::root();
    write_pack_groups(&mut f, ino, 10);
    f.fs.sync().unwrap();
    let first = durable_checkpoint(&f);
    assert_eq!(first.schema, 4);
    assert_eq!(first.pack_locations.len(), 10);
    let hashes: Vec<_> =
        f.fs.inode(ino)
            .unwrap()
            .overlay_groups
            .values()
            .cloned()
            .collect();
    let alias = f.file("/all-old-packed-aliases");
    let mut aliases = Vec::new();
    for (index, hash) in hashes.iter().enumerate() {
        let bytes = f.fs.chunks.get(hash).unwrap().as_ref().clone();
        let offset = index as u64 * CHUNK as u64;
        f.fs.write(alias, offset, &bytes, &root, None).unwrap();
        assert_eq!(&f.fs.inode(alias).unwrap().chunks[&(index as u64)], hash);
        aliases.push((offset, bytes));
    }
    // Replacing the source releases all ten group refs but its old content
    // remains reachable as ordinary short base chunks in the sparse alias.
    let mut expected = vec![9; CHUNK];
    f.fs.write(ino, 0, &expected, &root, None).unwrap();
    assert!(f.fs.inode(ino).unwrap().overlay_groups.is_empty());
    for group in 0..10 {
        let start = group * 16384;
        expected[start..start + 4096].fill((group + 81) as u8);
        f.fs.write(
            ino,
            start as u64,
            &expected[start..start + 4096],
            &root,
            None,
        )
        .unwrap();
    }
    assert_eq!(f.fs.inode(ino).unwrap().overlay_groups.len(), 10);
    let second_hashes: Vec<_> =
        f.fs.inode(ino)
            .unwrap()
            .overlay_groups
            .values()
            .cloned()
            .collect();
    f.fs.sync().unwrap();
    let second = durable_checkpoint(&f);
    assert_eq!(second.schema, 4);
    assert_eq!(second.pack_locations.len(), 16);
    for hash in &hashes {
        assert!(
            second.pack_locations.contains_key(hash),
            "old durable alias locator must be retained"
        );
        assert!(!f.dir.join("objects/chunks").join(hash).exists());
    }
    let mut standalone = 0;
    for hash in &second_hashes {
        if !second.pack_locations.contains_key(hash) {
            standalone += 1;
            assert!(
                f.dir.join("objects/chunks").join(hash).is_file(),
                "overflow group must have a standalone durable object"
            );
        }
    }
    assert_eq!(standalone, 4);
    let mut cold = cold_pack_fs(&f, backend);
    assert!(cold.recover().unwrap());
    assert_eq!(cold.read(ino, 0, CHUNK, &root, false).unwrap(), expected);
    for (offset, bytes) in aliases {
        assert_eq!(
            cold.read(alias, offset, bytes.len(), &root, false).unwrap(),
            bytes
        );
        if offset < 9 * CHUNK as u64 {
            assert_eq!(
                cold.read(alias, offset + bytes.len() as u64, 7, &root, false)
                    .unwrap(),
                [0; 7]
            );
        }
    }
}

#[test]
fn metadata_put_counters_count_successful_objects_and_failed_pointer_retry_exactly() {
    let mut f = Fixture::new();
    let backend = Arc::new(RecordingBackend {
        inner: FileBackend::new(f.dir.join("objects")).unwrap(),
        chunk_puts: Mutex::default(),
        fail_pointer: AtomicBool::new(false),
        fail_chunk: AtomicBool::new(false),
    });
    let limits = Limits::default();
    let chunks = Arc::new(
        Chunks::new(
            f.dir.join("cache"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    f.fs = fs::Fs::new(chunks, limits).unwrap();
    let root = Identity::root();
    let ino = f.file("/metadata-counters");
    f.fs.write(ino, 0, b"first", &root, None).unwrap();
    assert_eq!(
        f.fs.chunks.metadata_persisted_puts.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        f.fs.chunks.metadata_persisted_bytes.load(Ordering::Relaxed),
        0
    );
    f.fs.sync().unwrap();
    let old_pointer = backend.get("metadata/current", 64).unwrap();
    let old_hash = std::str::from_utf8(&old_pointer).unwrap();
    let old_bytes = backend
        .get(&format!("metadata/{old_hash}"), 1 << 20)
        .unwrap()
        .len() as u64;
    assert_eq!(
        f.fs.chunks.metadata_persisted_puts.load(Ordering::Relaxed),
        2
    );
    assert_eq!(
        f.fs.chunks.metadata_persisted_bytes.load(Ordering::Relaxed),
        old_bytes + 64
    );
    assert_eq!(f.fs.chunks.persisted_chunks.load(Ordering::Relaxed), 1);
    assert_eq!(f.fs.chunks.persisted_bytes.load(Ordering::Relaxed), 5);
    f.fs.sync().unwrap();
    assert_eq!(
        f.fs.chunks.metadata_persisted_puts.load(Ordering::Relaxed),
        2,
        "already durable sync does not issue metadata PUTs"
    );
    let old_generation = f.fs.durable_generation();
    f.fs.write(ino, 0, b"second-content", &root, None).unwrap();
    backend.fail_pointer.store(true, Ordering::Relaxed);
    assert_eq!(f.fs.sync().unwrap_err().code, libc::EIO);
    assert_eq!(backend.get("metadata/current", 64).unwrap(), old_pointer);
    assert_eq!(f.fs.durable_generation(), old_generation);
    let new_files: Vec<_> = std::fs::read_dir(f.dir.join("objects/metadata"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name().unwrap() != "current" && path.file_name().unwrap() != old_hash
        })
        .collect();
    assert_eq!(
        new_files.len(),
        1,
        "failed root publication leaves exactly one successful new metadata object"
    );
    let new_bytes = std::fs::read(&new_files[0]).unwrap().len() as u64;
    assert_eq!(
        f.fs.chunks.metadata_persisted_puts.load(Ordering::Relaxed),
        3
    );
    assert_eq!(
        f.fs.chunks.metadata_persisted_bytes.load(Ordering::Relaxed),
        old_bytes + 64 + new_bytes,
        "failed pointer PUT must not add its 64-byte payload"
    );
    f.fs.sync().unwrap();
    assert_ne!(backend.get("metadata/current", 64).unwrap(), old_pointer);
    assert_eq!(
        f.fs.chunks.metadata_persisted_puts.load(Ordering::Relaxed),
        5
    );
    assert_eq!(
        f.fs.chunks.metadata_persisted_bytes.load(Ordering::Relaxed),
        old_bytes + 64 + 2 * new_bytes + 64
    );
    // Compare separate content counters with the backend's actual chunk PUTs,
    // without assuming whether content retries themselves are deduplicated.
    let puts = backend.chunk_puts.lock().unwrap();
    let data_count: usize = puts.values().sum();
    let data_bytes: u64 = puts
        .iter()
        .map(|(hash, count)| {
            backend.get(&format!("chunks/{hash}"), CHUNK).unwrap().len() as u64 * *count as u64
        })
        .sum();
    assert_eq!(
        f.fs.chunks.persisted_chunks.load(Ordering::Relaxed),
        data_count as u64
    );
    assert_eq!(
        f.fs.chunks.persisted_bytes.load(Ordering::Relaxed),
        data_bytes
    );
}

fn checkpoint_page_delta_fixture() -> (Fixture, Arc<GroupPackBackend>, u64) {
    let (mut fixture, backend, ino) = group_pack_fixture();
    let limits = Limits {
        packed_overwrites: true,
        grouped_overwrites: true,
        page_overwrites: true,
        checkpoint_group_packs: true,
        checkpoint_page_deltas: true,
        ..Limits::default()
    };
    let chunks = Arc::new(
        Chunks::new(
            fixture.dir.join("page-delta-cache"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    fixture.fs = fs::Fs::new(chunks, limits).unwrap();
    assert!(fixture.fs.recover().unwrap());
    (fixture, backend, ino)
}

fn write_raw_delta_page(fs: &mut fs::Fs, ino: u64, offset: u64, value: u8) {
    use crate::overlay_keys::PAGE_BYTES;

    let root = Identity::root();
    let data = [value; PAGE_BYTES];
    let fs::RawPageWrite::Spill(spill) = fs
        .begin_raw_page_write(ino, offset, &data, &root, None)
        .unwrap()
    else {
        panic!("expected a raw page spill in the disk-only fixture");
    };
    assert_eq!(
        fs.commit_raw_page_spill(spill.store(), &root, None)
            .unwrap(),
        Some(PAGE_BYTES)
    );
}

fn current_checkpoint_blob(backend: &dyn Backend) -> Vec<u8> {
    let pointer = backend.get("metadata/current", 64).unwrap();
    let hash = std::str::from_utf8(&pointer).unwrap();
    let blob = backend.get(&format!("metadata/{hash}"), CHUNK).unwrap();
    assert_eq!(storage::digest(&blob), hash);
    blob
}

#[test]
fn checkpoint_page_delta_preserves_same_page_writes_after_capture() {
    use crate::overlay_keys::PAGE_BYTES;

    let (mut fixture, backend, ino) = checkpoint_page_delta_fixture();
    let root = Identity::root();
    write_raw_delta_page(&mut fixture.fs, ino, 0, 2);
    let mut first = fixture.fs.prepare_checkpoint().unwrap().unwrap();
    let first_generation = first.generation();
    let first_stat = fixture.fs.stat(ino).unwrap();

    write_raw_delta_page(&mut fixture.fs, ino, 0, 3);
    let second_generation = fixture.fs.tree.generation;
    assert!(second_generation > first_generation);
    let captured_path = fixture
        .dir
        .join("page-delta-cache")
        .join(storage::digest(&[2; PAGE_BYTES]));
    assert!(captured_path.is_file());
    fixture.fs.gc().unwrap();
    assert!(captured_path.is_file());
    first.persist().unwrap();
    fixture.fs.finish_checkpoint(first_generation, true);
    assert_eq!(fixture.fs.durable_generation(), first_generation);
    assert!(current_checkpoint_blob(backend.as_ref()).starts_with(b"DTFSD001"));

    let mut cold = cold_pack_fs(&fixture, backend.clone());
    assert!(cold.recover().unwrap());
    assert_eq!(cold.durable_generation(), first_generation);
    assert_eq!(cold.stat(ino).unwrap().mtime_ns, first_stat.mtime_ns);
    assert_eq!(
        cold.read(ino, 0, PAGE_BYTES + 1, &root, false).unwrap(),
        [[2; PAGE_BYTES].as_slice(), &[1]].concat()
    );
    assert_eq!(
        fixture.fs.read(ino, 0, PAGE_BYTES, &root, false).unwrap(),
        [3; PAGE_BYTES]
    );

    fixture.fs.sync().unwrap();
    assert_eq!(fixture.fs.durable_generation(), second_generation);
    assert!(current_checkpoint_blob(backend.as_ref()).starts_with(b"DTFSD001"));
    let mut cold = cold_pack_fs(&fixture, backend);
    assert!(cold.recover().unwrap());
    assert_eq!(cold.durable_generation(), second_generation);
    assert_eq!(
        cold.read(ino, 0, PAGE_BYTES + 1, &root, false).unwrap(),
        [[3; PAGE_BYTES].as_slice(), &[1]].concat()
    );
}

#[test]
fn checkpoint_page_delta_reuses_superseded_pack_after_gc() {
    use crate::checkpoint_delta::CheckpointDelta;
    use crate::overlay_keys::PAGE_BYTES;

    let (mut fixture, backend, ino) = checkpoint_page_delta_fixture();
    let root = Identity::root();
    fixture.file("/anchor-padding");
    fixture.fs.sync().unwrap();
    let current_delta = || {
        CheckpointDelta::decode(&current_checkpoint_blob(backend.as_ref()), CHUNK)
            .unwrap()
            .unwrap()
    };

    let digest_a = storage::digest(&[2; PAGE_BYTES]);
    let digest_b = storage::digest(&[3; PAGE_BYTES]);
    write_raw_delta_page(&mut fixture.fs, ino, 0, 2);
    fixture.fs.sync().unwrap();
    let first = current_delta();
    assert_eq!(first.depth, 1);
    let locator = &first.pack_locations[&digest_a];
    assert_eq!(locator.len as usize, PAGE_BYTES);

    write_raw_delta_page(&mut fixture.fs, ino, 0, 3);
    fixture.fs.sync().unwrap();
    let second = current_delta();
    assert_eq!(second.depth, 2);
    assert!(second.pack_locations.contains_key(&digest_b));
    assert_eq!(fixture.fs.gc().unwrap(), PAGE_BYTES as u64);

    let data_puts = fixture.fs.chunks.persisted_chunks.load(Ordering::Relaxed);
    assert_eq!(pack_put_count(&backend), 2);
    write_raw_delta_page(&mut fixture.fs, ino, 0, 2);
    fixture.fs.sync().unwrap();
    let replay = current_delta();
    assert_eq!(replay.depth, 3);
    assert_eq!(replay.pack_locations.get(&digest_a), Some(locator));
    assert_eq!(
        fixture.fs.chunks.persisted_chunks.load(Ordering::Relaxed),
        data_puts,
        "republishing an existing packed digest requires no data PUT"
    );

    let mut expected = vec![1; CHUNK];
    expected[..PAGE_BYTES].fill(2);
    let expected_digest = storage::digest(&expected);
    let assert_cold_recovery = |fixture: &Fixture| {
        let mut cold = cold_pack_fs(fixture, backend.clone());
        assert!(cold.recover().unwrap());
        assert_eq!(
            cold.chunks.pack_location(&digest_a).unwrap().as_ref(),
            Some(locator)
        );
        assert_eq!(
            storage::digest(&cold.read(ino, 0, CHUNK, &root, false).unwrap()),
            expected_digest
        );
    };
    assert_cold_recovery(&fixture);

    fixture.file("/force-full-checkpoint");
    fixture.fs.sync().unwrap();
    let full = durable_checkpoint(&fixture);
    assert_eq!(full.schema, 5);
    assert_eq!(full.pack_locations.get(&digest_a), Some(locator));
    assert!(!full.pack_locations.contains_key(&digest_b));
    assert_cold_recovery(&fixture);
}

#[test]
fn checkpoint_page_delta_pointer_failure_keeps_old_root_and_retry_captures_all_writes() {
    use crate::overlay_keys::PAGE_BYTES;

    let (mut fixture, backend, ino) = checkpoint_page_delta_fixture();
    let root = Identity::root();
    write_raw_delta_page(&mut fixture.fs, ino, 0, 2);
    fixture.fs.sync().unwrap();
    assert!(current_checkpoint_blob(backend.as_ref()).starts_with(b"DTFSD001"));
    let old_pointer = backend.get("metadata/current", 64).unwrap();
    let old_generation = fixture.fs.durable_generation();
    let metadata_puts = fixture
        .fs
        .chunks
        .metadata_persisted_puts
        .load(Ordering::Relaxed);

    write_raw_delta_page(&mut fixture.fs, ino, 0, 3);
    let mut failed = fixture.fs.prepare_checkpoint().unwrap().unwrap();
    write_raw_delta_page(&mut fixture.fs, ino, PAGE_BYTES as u64, 4);
    backend.fail_pointer.store(true, Ordering::Relaxed);
    assert_eq!(failed.persist().unwrap_err().code, libc::EIO);
    fixture.fs.finish_checkpoint(failed.generation(), false);
    assert_eq!(fixture.fs.durable_generation(), old_generation);
    assert_eq!(backend.get("metadata/current", 64).unwrap(), old_pointer);
    assert_eq!(
        fixture
            .fs
            .chunks
            .metadata_persisted_puts
            .load(Ordering::Relaxed),
        metadata_puts + 1,
        "the immutable delta was written before its pointer PUT failed"
    );
    let mut cold = cold_pack_fs(&fixture, backend.clone());
    assert!(cold.recover().unwrap());
    assert_eq!(cold.durable_generation(), old_generation);
    assert_eq!(
        cold.read(ino, 0, 2 * PAGE_BYTES, &root, false).unwrap(),
        [[2; PAGE_BYTES], [1; PAGE_BYTES]].concat()
    );

    fixture.fs.sync().unwrap();
    assert_eq!(fixture.fs.durable_generation(), fixture.fs.tree.generation);
    assert_ne!(backend.get("metadata/current", 64).unwrap(), old_pointer);
    assert_eq!(durable_checkpoint(&fixture).schema, 5);
    let mut cold = cold_pack_fs(&fixture, backend);
    assert!(cold.recover().unwrap());
    assert_eq!(
        cold.read(ino, 0, 2 * PAGE_BYTES, &root, false).unwrap(),
        [[3; PAGE_BYTES], [4; PAGE_BYTES]].concat()
    );
}

#[test]
fn checkpoint_page_delta_folds_at_depth_cap_and_keeps_original_anchor() {
    use crate::checkpoint_delta::{CheckpointDelta, MAX_DEPTH};
    use crate::overlay_keys::PAGE_BYTES;

    let (mut fixture, backend, ino) = checkpoint_page_delta_fixture();
    let root = Identity::root();
    fixture.file("/fold-anchor-padding");
    fixture.fs.sync().unwrap();
    let anchor = String::from_utf8(backend.get("metadata/current", 64).unwrap()).unwrap();
    let anchor_generation = fixture.fs.durable_generation();
    let anchor_blob = current_checkpoint_blob(backend.as_ref());
    let mut previous_pointer = anchor.clone();
    let mut previous_generation = anchor_generation;
    let mut expected = vec![1; CHUNK];

    for commit in 0..18u8 {
        let page = usize::from(commit % 2);
        let value = commit + 2;
        let start = page * PAGE_BYTES;
        write_raw_delta_page(&mut fixture.fs, ino, start as u64, value);
        expected[start..start + PAGE_BYTES].fill(value);
        fixture.fs.sync().unwrap();

        let delta = CheckpointDelta::decode(&current_checkpoint_blob(backend.as_ref()), CHUNK)
            .unwrap()
            .unwrap();
        let depth = commit % MAX_DEPTH + 1;
        assert_eq!(delta.depth, depth);
        assert_eq!(delta.generation, fixture.fs.durable_generation());
        if depth == 1 {
            assert_eq!(delta.parent, anchor);
            assert_eq!(delta.base_generation, anchor_generation);
            if commit != 0 {
                assert_eq!(delta.inodes[&ino].pages.len(), 2);
                assert_eq!(delta.pack_locations.len(), 2);
            }
        } else {
            assert_eq!(delta.parent, previous_pointer);
            assert_eq!(delta.base_generation, previous_generation);
        }
        previous_pointer = String::from_utf8(backend.get("metadata/current", 64).unwrap()).unwrap();
        previous_generation = delta.generation;

        if depth == 1 || commit == 17 {
            let mut cold = cold_pack_fs(&fixture, backend.clone());
            assert!(cold.recover().unwrap());
            assert_eq!(cold.durable_generation(), delta.generation);
            assert_eq!(cold.read(ino, 0, CHUNK, &root, false).unwrap(), expected);
        }
    }
    assert_eq!(pack_put_count(&backend), 18);
    assert_eq!(
        backend.get(&format!("metadata/{anchor}"), CHUNK).unwrap(),
        anchor_blob
    );
}

#[test]
fn checkpoint_page_delta_failed_fold_pointer_keeps_old_root_and_retries_full() {
    use crate::checkpoint_delta::{CheckpointDelta, MAX_DEPTH};
    use crate::overlay_keys::PAGE_BYTES;
    use std::collections::BTreeSet;

    let (mut fixture, backend, ino) = checkpoint_page_delta_fixture();
    let root = Identity::root();
    let anchor = String::from_utf8(backend.get("metadata/current", 64).unwrap()).unwrap();
    let anchor_generation = fixture.fs.durable_generation();
    for value in 2..MAX_DEPTH + 2 {
        write_raw_delta_page(&mut fixture.fs, ino, 0, value);
        fixture.fs.sync().unwrap();
    }
    let old_pointer = backend.get("metadata/current", 64).unwrap();
    let old_generation = fixture.fs.durable_generation();
    let old_objects: BTreeSet<_> = backend.puts.lock().unwrap().keys().cloned().collect();
    let old = CheckpointDelta::decode(&current_checkpoint_blob(backend.as_ref()), CHUNK)
        .unwrap()
        .unwrap();
    assert_eq!(old.depth, MAX_DEPTH);

    write_raw_delta_page(&mut fixture.fs, ino, 0, 10);
    let mut failed = fixture.fs.prepare_checkpoint().unwrap().unwrap();
    write_raw_delta_page(&mut fixture.fs, ino, PAGE_BYTES as u64, 11);
    backend.fail_pointer.store(true, Ordering::Relaxed);
    assert_eq!(failed.persist().unwrap_err().code, libc::EIO);
    fixture.fs.finish_checkpoint(failed.generation(), false);
    assert_eq!(fixture.fs.durable_generation(), old_generation);
    assert_eq!(backend.get("metadata/current", 64).unwrap(), old_pointer);

    let new_metadata: Vec<_> = backend
        .puts
        .lock()
        .unwrap()
        .keys()
        .filter(|key| key.starts_with("metadata/") && !old_objects.contains(*key))
        .cloned()
        .collect();
    assert_eq!(new_metadata.len(), 1);
    let orphan = CheckpointDelta::decode(&backend.get(&new_metadata[0], CHUNK).unwrap(), CHUNK)
        .unwrap()
        .unwrap();
    assert_eq!(orphan.depth, 1);
    assert_eq!(orphan.parent, anchor);
    assert_eq!(orphan.base_generation, anchor_generation);
    assert_eq!(orphan.generation, failed.generation());
    assert_eq!(orphan.inodes[&ino].pages.len(), 1);

    let mut cold = cold_pack_fs(&fixture, backend.clone());
    assert!(cold.recover().unwrap());
    assert_eq!(cold.durable_generation(), old_generation);
    assert_eq!(
        cold.read(ino, 0, 2 * PAGE_BYTES, &root, false).unwrap(),
        [[9; PAGE_BYTES], [1; PAGE_BYTES]].concat()
    );

    fixture.fs.sync().unwrap();
    assert_eq!(fixture.fs.durable_generation(), fixture.fs.tree.generation);
    assert_ne!(backend.get("metadata/current", 64).unwrap(), old_pointer);
    assert_eq!(durable_checkpoint(&fixture).schema, 5);
    let mut cold = cold_pack_fs(&fixture, backend);
    assert!(cold.recover().unwrap());
    assert_eq!(
        cold.read(ino, 0, 2 * PAGE_BYTES, &root, false).unwrap(),
        [[10; PAGE_BYTES], [11; PAGE_BYTES]].concat()
    );
}

#[test]
fn checkpoint_page_delta_falls_back_if_staging_advanced_next_inode() {
    use crate::overlay_keys::PAGE_BYTES;

    let (mut fixture, backend, ino) = checkpoint_page_delta_fixture();
    let root = Identity::root();
    let generation = fixture.fs.tree.generation;
    let (staged, _handle) = fixture.fs.create_stage("/new-file", &root).unwrap();
    assert_eq!(fixture.fs.tree.generation, generation);
    write_raw_delta_page(&mut fixture.fs, ino, 0, 2);
    fixture.fs.sync().unwrap();
    let checkpoint = durable_checkpoint(&fixture);
    assert_eq!(checkpoint.schema, 5);
    assert_eq!(checkpoint.tree.next_ino, staged + 1);

    let mut cold = cold_pack_fs(&fixture, backend);
    assert!(cold.recover().unwrap());
    assert_eq!(cold.inode(staged).unwrap_err().code, libc::ENOENT);
    assert_eq!(
        cold.create("/after-recover", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino,
        staged + 1
    );
    assert_eq!(
        cold.read(ino, 0, PAGE_BYTES, &root, false).unwrap(),
        [2; PAGE_BYTES]
    );
}

#[test]
fn checkpoint_page_delta_falls_back_when_larger_than_its_full_anchor() {
    use crate::overlay_keys::PAGE_BYTES;

    let (mut fixture, backend, ino) = checkpoint_page_delta_fixture();
    let root = Identity::root();
    fixture.fs.limits.checkpoint_compression = true;
    fixture
        .fs
        .create("/anchor", Kind::File, 0o600, &root, None)
        .unwrap();
    fixture.fs.sync().unwrap();
    assert!(current_checkpoint_blob(backend.as_ref()).starts_with(b"DTFSZ001"));

    let mut expected = Vec::new();
    for (page, value) in (2..=9).enumerate() {
        write_raw_delta_page(&mut fixture.fs, ino, (page * PAGE_BYTES) as u64, value);
        expected.extend_from_slice(&[value; PAGE_BYTES]);
    }
    fixture.fs.sync().unwrap();
    assert!(current_checkpoint_blob(backend.as_ref()).starts_with(b"DTFSZ001"));

    let mut cold = cold_pack_fs(&fixture, backend);
    assert!(cold.recover().unwrap());
    assert_eq!(
        cold.read(ino, 0, expected.len(), &root, false).unwrap(),
        expected
    );
}

#[test]
fn checkpoint_page_delta_coalesces_group_removal_without_changing_snapshot() {
    use crate::overlay_keys::{GROUP_BYTES, PAGE_BYTES};

    let (mut fixture, backend, ino) = checkpoint_page_delta_fixture();
    let root = Identity::root();
    fixture
        .fs
        .write(ino, 0, &[2; GROUP_BYTES], &root, None)
        .unwrap();
    fixture
        .fs
        .snapshot("/packed-groups", "before-pages", &root)
        .unwrap();
    assert_eq!(durable_checkpoint(&fixture).schema, 4);
    for (index, value) in [3, 4, 5, 6, 7].into_iter().enumerate() {
        let offset = index.min(3) * PAGE_BYTES;
        write_raw_delta_page(&mut fixture.fs, ino, offset as u64, value);
    }
    fixture.fs.sync().unwrap();
    assert!(current_checkpoint_blob(backend.as_ref()).starts_with(b"DTFSD001"));

    let mut cold = cold_pack_fs(&fixture, backend);
    assert!(cold.recover().unwrap());
    let groups = &cold.inode(ino).unwrap().overlay_groups;
    assert_eq!(groups.len(), 4);
    assert!(!groups.contains_key(&0));
    assert_eq!(
        cold.read(ino, 0, GROUP_BYTES, &root, false).unwrap(),
        [
            [3; PAGE_BYTES],
            [4; PAGE_BYTES],
            [5; PAGE_BYTES],
            [7; PAGE_BYTES]
        ]
        .concat()
    );
    let clone = cold
        .clone_tree("snapshot:before-pages", "/legacy-view", &root)
        .unwrap();
    assert_eq!(
        cold.read(clone.ino, 0, GROUP_BYTES, &root, false).unwrap(),
        [2; GROUP_BYTES]
    );
}

#[test]
fn rename_over_target_stays_openable_until_zombie_grace() {
    let mut limits = Limits::default();
    limits.zombie_grace_ms = 60_000;
    let mut f = Fixture::with_limits(limits);
    let root = Identity::root();
    let source = f.file("/a");
    let target = f.file("/b");
    f.fs.write(target, 0, b"old", &root, None).unwrap();
    f.fs.rename("/a", "/b", 0, &root).unwrap();
    // The replaced target is unreachable (nlink 0) but must stay openable by
    // inode during the grace window: overlay copy-up reopens it by ino.
    assert!(f.fs.inode(target).is_ok());
    let fh = f.fs.open(target, libc::O_RDONLY, &root).unwrap();
    assert_eq!(f.fs.zombie_graced_opens(), 1);
    assert_eq!(
        f.fs.read(target, 0, 8, &root, true).unwrap(),
        b"old".to_vec()
    );
    f.fs.close(fh, &root).unwrap();
    assert!(
        f.fs.inode(target).is_ok(),
        "zombie survives close within grace"
    );
    let reaped =
        f.fs.reap_expired_zombies(std::time::Instant::now() + Duration::from_secs(61));
    assert_eq!(reaped, 1);
    assert!(f.fs.inode(target).is_err(), "grace expiry reaps the zombie");
    assert!(f.fs.inode(source).is_ok(), "rename source stays valid");
    assert_eq!(f.fs.zombie_reaped(), 1);
}

#[test]
fn unlink_with_open_handle_zombies_after_last_close() {
    let mut limits = Limits::default();
    limits.zombie_grace_ms = 60_000;
    let mut f = Fixture::with_limits(limits);
    let root = Identity::root();
    let ino = f.file("/c");
    f.fs.write(ino, 0, b"data", &root, None).unwrap();
    let fh = f.fs.open(ino, libc::O_RDWR, &root).unwrap();
    f.fs.unlink("/c", false, &root).unwrap();
    assert!(f.fs.inode(ino).is_ok(), "open handle keeps the inode");
    f.fs.write(ino, 0, b"more", &root, Some(fh)).unwrap();
    f.fs.close(fh, &root).unwrap();
    assert!(
        f.fs.inode(ino).is_ok(),
        "final close enters zombie grace instead of reaping"
    );
    assert_eq!(f.fs.zombie_active(), 1);
    let reaped =
        f.fs.reap_expired_zombies(std::time::Instant::now() + Duration::from_secs(61));
    assert_eq!(reaped, 1);
    assert!(f.fs.inode(ino).is_err());
}

#[test]
fn zero_zombie_grace_keeps_immediate_reap() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let ino = f.file("/d");
    f.fs.unlink("/d", false, &root).unwrap();
    assert!(
        f.fs.inode(ino).is_err(),
        "no handles and no grace: immediate reap"
    );
    assert_eq!(f.fs.zombie_active(), 0);
    assert_eq!(f.fs.zombie_reaped(), 0);
}

#[test]
fn hot_counter_charges_logical_reads_and_prefetch_stays_unmetered() {
    let mut f = Fixture::new();
    let ino = f.file("/hot");
    let id = Identity::root();
    f.fs.write(ino, 0, b"hello", &id, None).unwrap();
    let hot = Arc::new(crate::hot::HotCounts::new(4096, Duration::from_secs(600)));
    f.fs.set_hot_counts(hot.clone());
    assert_eq!(f.fs.read(ino, 0, 5, &id, false).unwrap().as_slice(), b"hello");
    // Both reads happen inside the same minute: the per-file 1-minute dedup
    // records one counted read while both marks stay visible.
    assert_eq!(hot.recent(ino), 1);
    assert_eq!(hot.reads(), 1);
    assert_eq!(hot.counted(), 1);
    let lease = f.fs.prepare_read(ino, 0, 5, &id, None).unwrap();
    assert_eq!(lease.read().unwrap().as_slice(), b"hello");
    assert_eq!(hot.recent(ino), 1);
    assert_eq!(hot.reads(), 2);
    assert_eq!(hot.counted(), 1);
    // Mount-prefetch reads use the unmetered path and never feed themselves.
    let lease = f.fs.prepare_read_unmetered(ino, 0, 5, &id, None).unwrap();
    assert_eq!(lease.read().unwrap().as_slice(), b"hello");
    assert_eq!(hot.recent(ino), 1);
    assert_eq!(hot.reads(), 2);
    assert_eq!(hot.counted(), 1);
}

/// Walk one directory through the DTF1 READDIR_COOKIE(39) cursor the way the
/// kernel client does: resume after the last cookie of the previous page.
fn cookie_scan(fs: &fs::Fs, ino: u64, budget: usize, id: &Identity) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut after = 0u64;
    loop {
        let page = fs.list_cookie_page(ino, after, budget, id).unwrap();
        if page.is_empty() {
            return out;
        }
        for (name, _stat, cookie) in page {
            assert!(cookie > after, "cursor must advance monotonically");
            after = cookie;
            out.push((name, cookie));
        }
    }
}

#[test]
fn readdir_cookie_pagination_survives_create_and_unlink_between_pages() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let dir = f
        .fs
        .create("/d", Kind::Dir, 0o755, &root, None)
        .unwrap()
        .ino;
    for i in 0..10 {
        f.file(&format!("/d/e{i:03}"));
    }
    // The ordered cookie index is populated lazily at the first cookie
    // readdir; a plain listing alone must not create it.
    assert!(!f.fs.cookie_index_ready(dir).unwrap());
    f.fs.ensure_cookie_index(dir).unwrap();
    assert!(f.fs.cookie_index_ready(dir).unwrap());
    f.fs.ensure_cookie_index(dir).unwrap(); // idempotent
    // Three entries per page: 4-byte count + (4 len + 64 stat + 8 cookie +
    // 4-byte name) each.
    let budget = 4 + 3 * (4 + 64 + 8 + 4);
    let first = f.fs.list_cookie_page(dir, 0, budget, &root).unwrap();
    let first_names: Vec<&str> = first.iter().map(|(name, _, _)| name.as_str()).collect();
    assert_eq!(first_names, ["e000", "e001", "e002"]);
    let cursor = first[2].2;
    // Between two getdents calls: unlink one entry that was already returned
    // and one that never was, then create entries on both sides of the name
    // order. The name-index cursor of legacy READDIR(4) would now skip a
    // surviving entry; the cookie cursor must not.
    f.fs.unlink("/d/e000", false, &root).unwrap();
    f.fs.unlink("/d/e005", false, &root).unwrap();
    f.file("/d/a-new");
    f.file("/d/z-new");
    let mut seen: Vec<String> = first.into_iter().map(|(name, _, _)| name).collect();
    let mut after = cursor;
    loop {
        let page = f.fs.list_cookie_page(dir, after, budget, &root).unwrap();
        if page.is_empty() {
            break;
        }
        for (name, _stat, cookie) in page {
            assert!(cookie > after);
            after = cookie;
            seen.push(name);
        }
    }
    assert!(!seen.iter().any(|name| name == "e005"), "e005 was deleted");
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), seen.len(), "an entry was replayed: {seen:?}");
    let mut expected: Vec<String> = (0..10)
        .map(|i| format!("e{i:03}"))
        .filter(|name| name != "e005")
        .collect();
    expected.push("a-new".into());
    expected.push("z-new".into());
    expected.sort();
    assert_eq!(unique, expected);
    // Legacy READDIR(4) still walks the name-sorted index, unaffected by the
    // cookie index above.
    let legacy = f.fs.list_page(dir, 0, 4096, &root).unwrap();
    let legacy_names: Vec<&str> = legacy.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        legacy_names,
        [
            "a-new", "e001", "e002", "e003", "e004", "e006", "e007", "e008", "e009", "z-new"
        ]
    );
}

#[test]
fn readdir_cookie_restart_stale_cursor_and_unknown_cookie_are_not_errors() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let dir = f
        .fs
        .create("/d", Kind::Dir, 0o755, &root, None)
        .unwrap()
        .ino;
    for name in ["a", "b", "c", "d"] {
        f.file(&format!("/d/{name}"));
    }
    f.fs.ensure_cookie_index(dir).unwrap();
    let all = cookie_scan(&f.fs, dir, 4096, &root);
    let names: Vec<&str> = all.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["a", "b", "c", "d"]);
    let cookies: Vec<u64> = all.iter().map(|(_, cookie)| *cookie).collect();
    assert_eq!(cookies, [1, 2, 3, 4]);
    // offset 0 restarts the walk from the beginning.
    assert_eq!(cookie_scan(&f.fs, dir, 4096, &root), all);
    // Resume-after: strictly greater cookies only.
    let tail = f.fs.list_cookie_page(dir, cookies[1], 4096, &root).unwrap();
    let tail_names: Vec<&str> = tail.iter().map(|(name, _, _)| name.as_str()).collect();
    assert_eq!(tail_names, ["c", "d"]);
    // Unknown cookie past the end of the directory: empty page, not an error.
    assert!(f
        .fs
        .list_cookie_page(dir, u64::MAX, 4096, &root)
        .unwrap()
        .is_empty());
    // Stale cookie whose dirent was deleted: the walk resumes after the gap
    // and neither errors nor replays the deleted entry.
    f.fs.unlink("/d/b", false, &root).unwrap();
    let stale = f.fs.list_cookie_page(dir, cookies[1], 4096, &root).unwrap();
    let stale_names: Vec<&str> = stale.iter().map(|(name, _, _)| name.as_str()).collect();
    assert_eq!(stale_names, ["c", "d"]);
}

#[test]
fn readdir_cookie_empty_directory_then_first_entry() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let dir = f
        .fs
        .create("/empty", Kind::Dir, 0o755, &root, None)
        .unwrap()
        .ino;
    f.fs.ensure_cookie_index(dir).unwrap();
    assert!(f
        .fs
        .list_cookie_page(dir, 0, 4096, &root)
        .unwrap()
        .is_empty());
    f.file("/empty/only");
    let page = f.fs.list_cookie_page(dir, 0, 4096, &root).unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].0, "only");
    assert!(page[0].2 >= 1);
    assert!(f
        .fs
        .list_cookie_page(dir, page[0].2, 4096, &root)
        .unwrap()
        .is_empty());
}

#[test]
fn readdir_cookie_rename_within_directory_creates_a_new_dirent() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let dir = f
        .fs
        .create("/d", Kind::Dir, 0o755, &root, None)
        .unwrap()
        .ino;
    for name in ["a", "b", "c", "d"] {
        f.file(&format!("/d/{name}"));
    }
    f.fs.ensure_cookie_index(dir).unwrap();
    let budget = 4 + 2 * (4 + 64 + 8 + 1);
    let first = f.fs.list_cookie_page(dir, 0, budget, &root).unwrap();
    let first_names: Vec<&str> = first.iter().map(|(name, _, _)| name.as_str()).collect();
    assert_eq!(first_names, ["a", "b"]);
    let cursor = first[1].2;
    // Rename an already-returned and a not-yet-returned entry within the
    // same directory. Each rename is a dirent delete + create, like the
    // kernel server.
    f.fs.rename("/d/b", "/d/bb", 0, &root).unwrap();
    f.fs.rename("/d/c", "/d/cc", 0, &root).unwrap();
    let mut seen: Vec<String> = first.into_iter().map(|(name, _, _)| name).collect();
    let mut after = cursor;
    loop {
        let page = f.fs.list_cookie_page(dir, after, budget, &root).unwrap();
        if page.is_empty() {
            break;
        }
        for (name, _stat, cookie) in page {
            assert!(cookie > after);
            after = cookie;
            seen.push(name);
        }
    }
    // `d` existed for the whole scan and must not be skipped by the rename
    // churn; `bb`/`cc` are fresh dirents (a rename may or may not surface to
    // an in-flight scan, but here their cookies are newer than the cursor).
    assert_eq!(seen, ["a", "b", "d", "bb", "cc"]);
}

#[test]
fn readdir_cookie_large_directory_paginates_in_assignment_order() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let dir = f
        .fs
        .create("/big", Kind::Dir, 0o755, &root, None)
        .unwrap()
        .ino;
    for i in 0..10_000 {
        f.file(&format!("/big/f{i:05}"));
    }
    f.fs.ensure_cookie_index(dir).unwrap();
    let all = cookie_scan(&f.fs, dir, 64 * 1024, &root);
    assert_eq!(all.len(), 10_000);
    let unique: BTreeMap<&str, u64> = all
        .iter()
        .map(|(name, cookie)| (name.as_str(), *cookie))
        .collect();
    assert_eq!(unique.len(), 10_000);
    assert!(all.windows(2).all(|pair| pair[0].1 < pair[1].1));
    // The lazy index stamps the entries that predate the first scan in name
    // order, so the walk starts at f00000 and ends at f09999.
    assert_eq!(all[0].0, "f00000");
    assert_eq!(all[9_999].0, "f09999");
    // A cursor in the middle resumes exactly after that entry, page by page.
    let mid = 5_000;
    let mut rest = Vec::new();
    let mut after = all[mid].1;
    loop {
        let page = f
            .fs
            .list_cookie_page(dir, after, 64 * 1024, &root)
            .unwrap();
        if page.is_empty() {
            break;
        }
        for (name, _stat, cookie) in page {
            assert!(cookie > after);
            after = cookie;
            rest.push(name);
        }
    }
    assert_eq!(rest.len(), 10_000 - mid - 1);
    assert_eq!(rest[0], all[mid + 1].0);
}

#[test]
fn readdir_cookie_respects_the_directory_listing_gate() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let dir = f
        .fs
        .create("/d", Kind::Dir, 0o755, &root, None)
        .unwrap()
        .ino;
    for name in ["a", "b", "c"] {
        f.file(&format!("/d/{name}"));
    }
    // WIRE.md: the oversized-directory threshold runs server-side and a
    // client must not bypass it through another protocol.
    f.fs.list_limit_set("/d", 2, &root).unwrap();
    assert_eq!(
        f.fs.ensure_cookie_index(dir).unwrap_err().code,
        libc::EOVERFLOW
    );
    assert_eq!(
        f.fs.list_cookie_page(dir, 0, 4096, &root).unwrap_err().code,
        libc::EOVERFLOW
    );
    f.fs.list_limit_set("/d", 3, &root).unwrap();
    f.fs.ensure_cookie_index(dir).unwrap();
    assert_eq!(
        f.fs.list_cookie_page(dir, 0, 4096, &root).unwrap().len(),
        3
    );
}

#[test]
fn readdir_cookie_assignments_survive_checkpoint_restart() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let dir = f
        .fs
        .create("/d", Kind::Dir, 0o755, &root, None)
        .unwrap()
        .ino;
    for name in ["a", "b", "c"] {
        f.file(&format!("/d/{name}"));
    }
    f.fs.ensure_cookie_index(dir).unwrap();
    let all = cookie_scan(&f.fs, dir, 4096, &root);
    let cursor = all[1].1; // cookie of "b"
    f.file("/d/late");
    f.fs.sync().unwrap();
    f.reopen();
    // Only the cookie assignment is durable; the ordered index is derived
    // state and is rebuilt lazily after the restore.
    assert!(!f.fs.cookie_index_ready(dir).unwrap());
    f.fs.ensure_cookie_index(dir).unwrap();
    let tail = f.fs.list_cookie_page(dir, cursor, 4096, &root).unwrap();
    let tail_names: Vec<&str> = tail.iter().map(|(name, _, _)| name.as_str()).collect();
    assert_eq!(
        tail_names,
        ["c", "late"],
        "no replay of a/b and no skip after the restart"
    );
    let rebuilt = cookie_scan(&f.fs, dir, 4096, &root);
    let before: Vec<(String, u64)> = all.clone();
    let mut expected = before;
    expected.push(("late".into(), 4));
    assert_eq!(rebuilt, expected);
}

#[test]
fn readdir_cookie_hard_link_gets_its_own_stable_cookie() {
    let mut f = Fixture::new();
    let root = Identity::root();
    let dir = f
        .fs
        .create("/d", Kind::Dir, 0o755, &root, None)
        .unwrap()
        .ino;
    let orig = f.file("/d/orig");
    f.fs.ensure_cookie_index(dir).unwrap();
    let first = f.fs.list_cookie_page(dir, 0, 4096, &root).unwrap();
    assert_eq!(first.len(), 1);
    let orig_cookie = first[0].2;
    f.fs.link(orig, "/d/alias", &root).unwrap();
    let page = f
        .fs
        .list_cookie_page(dir, orig_cookie, 4096, &root)
        .unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].0, "alias");
    assert!(page[0].2 > orig_cookie);
    assert_eq!(page[0].1.ino, orig);
    let alias_cookie = page[0].2;
    // Deleting one link drops only that dirent's cookie.
    f.fs.unlink("/d/orig", false, &root).unwrap();
    let page = f.fs.list_cookie_page(dir, 0, 4096, &root).unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].0, "alias");
    assert_eq!(page[0].2, alias_cookie);
}

/// A08 integration: two independent `Fs` instances (separate caches) share
/// one backend and race to publish. Exactly one pointer move may win, the
/// loser fails closed, and a fresh reader recovers exactly the winner's tree.
#[test]
fn two_fs_instances_racing_to_publish_converge_on_one_root() {
    let dir = std::env::temp_dir().join(format!(
        "dtfs-fencing-race-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let backend: Arc<dyn Backend> = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
    let limits = Limits::default();
    let open = |cache: &str| -> fs::Fs {
        let chunks = Arc::new(
            Chunks::new(
                dir.join(cache),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        fs::Fs::new(chunks, limits.clone()).unwrap()
    };
    let root = Identity::root();
    let mut base = open("cache-base");
    assert!(!base.recover().unwrap());
    base.create("/base", Kind::File, 0o644, &root, None)
        .unwrap();
    base.sync().unwrap();
    let base_generation = base.durable_generation();
    assert!(base_generation > 1);

    let mut left = open("cache-left");
    let mut right = open("cache-right");
    assert!(left.recover().unwrap());
    assert!(right.recover().unwrap());
    let race = |mut space: fs::Fs, path: &'static str| {
        let root = Identity::root();
        space.create(path, Kind::File, 0o644, &root, None).unwrap();
        space
            .sync()
            .map(|()| space.durable_generation())
            .map_err(|error| error.code)
    };
    let (left_result, right_result) = std::thread::scope(|scope| {
        let left_handle = scope.spawn(move || race(left, "/left"));
        let right_handle = scope.spawn(move || race(right, "/right"));
        (left_handle.join().unwrap(), right_handle.join().unwrap())
    });
    assert!(
        left_result.is_ok() ^ right_result.is_ok(),
        "exactly one racing writer may publish: {left_result:?} {right_result:?}"
    );
    let (winner, loser, loser_code) = match (&left_result, &right_result) {
        (Ok(_), Err(code)) => ("/left", "/right", *code),
        (Err(code), Ok(_)) => ("/right", "/left", *code),
        _ => unreachable!("checked exclusivity"),
    };
    assert!(
        matches!(loser_code, libc::EEXIST | libc::ESTALE),
        "loser must fail closed, got errno {loser_code}"
    );
    let winner_generation = left_result
        .or(right_result)
        .expect("one publication succeeded");
    assert!(winner_generation > base_generation);

    // The shared pointer names the winner's root: a fresh reader recovers the
    // base namespace plus exactly one of the two racing files.
    let mut reader = open("cache-reader");
    assert!(reader.recover().unwrap());
    assert_eq!(reader.durable_generation(), winner_generation);
    assert!(reader.resolve("/base", &root).is_ok());
    assert!(reader.resolve(winner, &root).is_ok());
    assert_eq!(
        reader.resolve(loser, &root).unwrap_err().code,
        libc::ENOENT,
        "the losing writer's root must never be published"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A08 integration (counterexample): an `Fs` that published generation G and
/// then watched another `Fs` publish a newer root must refuse to move the
/// pointer backwards. The newer root and its generation survive untouched.
/// Runs against both the conditional backend and an unconditional wrapper
/// (epoch fallback) to prove the refusal is not a CAS-only property.
#[test]
fn recovered_old_writer_cannot_overwrite_the_newer_durable_root() {
    struct NoConditional(FileBackend);
    impl Backend for NoConditional {
        fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
            self.0.get(key, max)
        }
        fn put(&self, key: &str, value: &[u8]) -> Result<()> {
            self.0.put(key, value)
        }
        fn name(&self) -> &str {
            "no-conditional"
        }
    }

    for (tag, conditional) in [("conditional", true), ("epoch", false)] {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-fencing-stale-{tag}-{}-{}",
            std::process::id(),
            RUN.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend: Arc<dyn Backend> = if conditional {
            Arc::new(FileBackend::new(dir.join("objects")).unwrap())
        } else {
            Arc::new(NoConditional(
                FileBackend::new(dir.join("objects")).unwrap(),
            ))
        };
        let limits = Limits::default();
        let open = |cache: &str| -> fs::Fs {
            let chunks = Arc::new(
                Chunks::new(
                    dir.join(cache),
                    backend.clone(),
                    limits.hot_bytes,
                    limits.disk_bytes,
                )
                .unwrap(),
            );
            fs::Fs::new(chunks, limits.clone()).unwrap()
        };
        let root = Identity::root();
        let mut old = open("cache-old");
        assert!(!old.recover().unwrap());
        old.create("/old", Kind::File, 0o644, &root, None)
            .unwrap();
        old.sync().unwrap();
        let old_generation = old.durable_generation();
        let old_pointer = backend.get("metadata/current", 64).unwrap();

        let mut newer = open("cache-newer");
        assert!(newer.recover().unwrap());
        newer
            .create("/newer-a", Kind::File, 0o644, &root, None)
            .unwrap();
        newer
            .create("/newer-b", Kind::File, 0o644, &root, None)
            .unwrap();
        newer.sync().unwrap();
        let new_pointer = backend.get("metadata/current", 64).unwrap();
        assert_ne!(new_pointer, old_pointer, "{tag}");
        assert!(newer.durable_generation() > old_generation, "{tag}");

        // The old writer still carries its pre-recovery state and tries to
        // publish over the newer root.
        old.create("/stale", Kind::File, 0o644, &root, None)
            .unwrap();
        let error = old.sync().unwrap_err();
        assert!(
            matches!(error.code, libc::ESTALE | libc::EEXIST),
            "{tag}: unexpected errno {} ({})",
            error.code,
            error.message
        );
        assert_eq!(
            backend.get("metadata/current", 64).unwrap(),
            new_pointer,
            "{tag}: pointer must not move"
        );
        assert_eq!(old.durable_generation(), old_generation, "{tag}");
        assert!(
            old.fencing().counters().fenced.load(Ordering::Relaxed) >= 1,
            "{tag}: the refusal is counted"
        );

        let mut reader = open("cache-reader");
        assert!(reader.recover().unwrap());
        assert!(reader.resolve("/newer-a", &root).is_ok(), "{tag}");
        assert_eq!(
            reader.resolve("/stale", &root).unwrap_err().code,
            libc::ENOENT,
            "{tag}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn foreground_stage_timeout_is_bounded_and_retryable() {
    // A05 server dual path: the staging write is a background lane. Holding
    // the disk-mutation gate simulates a suspended data disk; the foreground
    // must answer with a retryable errno inside its bound and recover exactly.
    let mut fixture = Fixture::with_limits(Limits {
        stage_timeout_ms: 300,
        ..Limits::default()
    });
    let root = Identity::root();
    let ino = fixture.file("/bounded");
    let data = vec![0x5a; CHUNK];
    let chunks = Arc::clone(&fixture.fs.chunks);
    let disk = chunks.lock_disk_for_test();
    let started = std::time::Instant::now();
    let error = fixture.fs.write(ino, 0, &data, &root, None).unwrap_err();
    let waited = started.elapsed();
    drop(disk);
    assert_eq!(error.code, libc::EAGAIN, "{}", error.message);
    assert!(
        waited >= Duration::from_millis(200),
        "returned before the configured bound: {waited:?}"
    );
    assert!(
        waited < Duration::from_secs(5),
        "foreground write stalled unbounded: {waited:?}"
    );
    assert!(chunks.stage_timeouts.load(Ordering::Relaxed) >= 1);
    assert!(chunks.stage_slow_waits.load(Ordering::Relaxed) >= 1);

    // The retry runs on the healthy disk and preserves the happy path.
    assert_eq!(
        fixture.fs.write(ino, 0, &data, &root, None).unwrap(),
        data.len()
    );
    assert_eq!(fixture.fs.read(ino, 0, CHUNK, &root, false).unwrap(), data);
    assert_eq!(chunks.disk_used(), CHUNK as u64);
}

#[test]
fn staged_rewrite_dedups_from_memory_and_skips_the_stage_wait() {
    // A clean resident entry is already backed by disk or the durable
    // backend; rewriting the same bytes must not reach the stage lane again.
    let mut fixture = Fixture::new();
    let root = Identity::root();
    let ino = fixture.file("/dedup");
    let data = vec![0x37; CHUNK];
    fixture.fs.write(ino, 0, &data, &root, None).unwrap();
    let chunks = Arc::clone(&fixture.fs.chunks);
    assert_eq!(chunks.disk_used(), CHUNK as u64);
    let _ = storage::take_dedup_hit_bytes();
    fixture.fs.write(ino, 0, &data, &root, None).unwrap();
    assert_eq!(storage::take_dedup_hit_bytes(), CHUNK as u64);
    assert_eq!(chunks.disk_used(), CHUNK as u64);
    assert_eq!(chunks.stage_timeouts.load(Ordering::Relaxed), 0);
}

#[test]
fn failing_cache_dir_returns_bounded_error_without_fake_success() {
    // A71-style fault injection at the real staging path: the cache
    // directory is replaced by a regular file, so every staging write fails
    // with ENOTDIR. The foreground must surface that error boundedly and
    // must never ack a write whose chunk was not staged.
    let mut fixture = Fixture::new();
    let root = Identity::root();
    let ino = fixture.file("/failing");
    let chunks = Arc::clone(&fixture.fs.chunks);
    std::fs::remove_dir_all(fixture.dir.join("cache")).unwrap();
    std::fs::write(fixture.dir.join("cache"), b"not a directory").unwrap();
    let started = std::time::Instant::now();
    let error = fixture
        .fs
        .write(ino, 0, &vec![0x11; CHUNK], &root, None)
        .unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "failing cache_dir stalled the foreground: {:?}",
        started.elapsed()
    );
    assert!(
        matches!(error.code, libc::ENOTDIR | libc::EEXIST),
        "unexpected errno {} ({})",
        error.code,
        error.message
    );
    assert_eq!(fixture.fs.stat(ino).unwrap().size, 0);
    assert_eq!(chunks.disk_used(), 0);
    assert_eq!(chunks.stage_timeouts.load(Ordering::Relaxed), 0);
}

#[test]
fn lazy_digest_xattr_computes_raw_32b_sha256_and_invalidates_on_mutation() {
    use crate::model::DIGEST_XATTR;
    use sha2::{Digest as _, Sha256};

    let mut fixture = Fixture::new();
    let root = Identity::root();
    let ino = fixture.file("/bazel_input.cc");
    let payload = b"int answer(void) { return 42; }\n";
    fixture.fs.write(ino, 0, payload, &root, None).unwrap();

    // Zero background hashing before first demand: xattrs map is empty.
    assert!(!fixture.fs.inode(ino).unwrap().xattrs.contains_key(DIGEST_XATTR));

    let stat_before = fixture.fs.stat(ino).unwrap();
    let gen_before = fixture.fs.inode(ino).unwrap().generation;

    // First getxattr computes raw 32-byte SHA256 and materializes into xattrs
    // without mutating mtime/ctime/generation.
    let got = fixture
        .fs
        .xattr_or_lazy_digest(ino, DIGEST_XATTR, &root)
        .unwrap();
    let expected = Sha256::digest(payload).to_vec();
    assert_eq!(got.len(), 32);
    assert_eq!(got, expected);
    assert!(fixture.fs.inode(ino).unwrap().xattrs.contains_key(DIGEST_XATTR));
    assert_eq!(fixture.fs.stat(ino).unwrap().mtime_ns, stat_before.mtime_ns);
    assert_eq!(fixture.fs.inode(ino).unwrap().generation, gen_before);

    // Metadata-only chmod preserves user.sha256.
    fixture
        .fs
        .setattr(ino, Some(0o640), None, None, None, None, &root)
        .unwrap();
    assert!(fixture.fs.inode(ino).unwrap().xattrs.contains_key(DIGEST_XATTR));

    // Any content write immediately drops user.sha256, and next query
    // lazily recomputes the updated 32-byte digest.
    let updated = b"int answer(void) { return 99; }\n";
    fixture.fs.write(ino, 0, updated, &root, None).unwrap();
    assert!(!fixture.fs.inode(ino).unwrap().xattrs.contains_key(DIGEST_XATTR));
    let got2 = fixture
        .fs
        .xattr_or_lazy_digest(ino, DIGEST_XATTR, &root)
        .unwrap();
    assert_eq!(got2, Sha256::digest(updated).to_vec());

    // Directories never synthesize user.sha256.
    let dir_ino = fixture
        .fs
        .create("/sub", Kind::Dir, 0o755, &root, None)
        .unwrap()
        .ino;
    assert_eq!(
        fixture
            .fs
            .xattr_or_lazy_digest(dir_ino, DIGEST_XATTR, &root)
            .unwrap_err()
            .code,
        libc::ENODATA
    );
}

#[test]
fn set_xattr_digest_preserves_ctime_and_mtime_while_other_xattr_bumps_ctime() {
    use crate::model::DIGEST_XATTR;

    let mut fixture = Fixture::new();
    let root = Identity::root();
    let ino = fixture.file("/shallow_preserve.txt");
    fixture.fs.write(ino, 0, b"shallow-commit-sha\n", &root, None).unwrap();

    let stat_before = fixture.fs.stat(ino).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2));
    fixture
        .fs
        .set_xattr(ino, DIGEST_XATTR, Some(vec![0xab; 32]), 0, &root)
        .unwrap();
    let stat_after_digest = fixture.fs.stat(ino).unwrap();
    assert_eq!(stat_after_digest.ctime_ns, stat_before.ctime_ns);
    assert_eq!(stat_after_digest.mtime_ns, stat_before.mtime_ns);

    std::thread::sleep(std::time::Duration::from_millis(2));
    fixture
        .fs
        .set_xattr(ino, "user.other", Some(b"v".to_vec()), 0, &root)
        .unwrap();
    let stat_after_other = fixture.fs.stat(ino).unwrap();
    assert!(stat_after_other.ctime_ns > stat_after_digest.ctime_ns);
}

#[test]
fn fast_cow_clone_preserves_nested_dirs_hardlinks_and_wanted_map() {
    let mut fixture = Fixture::new();
    let root = Identity::root();
    fixture
        .fs
        .create("/src", Kind::Dir, 0o755, &root, None)
        .unwrap();
    fixture
        .fs
        .create("/src/sub", Kind::Dir, 0o755, &root, None)
        .unwrap();
    let f1 = fixture.file("/src/a.txt");
    fixture.fs.write(f1, 0, b"hello-cow", &root, None).unwrap();
    fixture.fs.link(f1, "/src/sub/a_hard.txt", &root).unwrap();
    assert_eq!(fixture.fs.stat(f1).unwrap().nlink, 2);

    let snap = fixture.fs.snapshot_deferred("/src", "s1", &root).unwrap();
    let mut wanted = std::collections::BTreeSet::new();
    wanted.insert(f1);
    let (cloned_stat, remap, _) = fixture
        .fs
        .clone_snapshot_tree_with_map(&snap, "/dst", &root, &wanted)
        .unwrap();
    assert_eq!(cloned_stat.nlink, 3);
    let new_f1 = remap[&f1];
    assert_eq!(fixture.fs.stat(new_f1).unwrap().nlink, 2);
    let new_hard = fixture.fs.resolve("/dst/sub/a_hard.txt", &root).unwrap();
    assert_eq!(new_f1, new_hard);
    assert_eq!(
        fixture.fs.read(new_f1, 0, 9, &root, false).unwrap(),
        b"hello-cow"
    );
}

#[test]
#[ignore]
fn bench_1m_warm_cow_clone_under_1s() {
    let mut limits = Limits::default();
    limits.memory_bytes = 8 << 30;
    limits.metadata_bytes = 2 << 30;
    limits.max_inodes = 10_000_000;
    let mut fixture = Fixture::with_limits(limits);
    let root = Identity::root();
    fixture
        .fs
        .create("/m1", Kind::Dir, 0o755, &root, None)
        .unwrap();
    for d in 0..1_000 {
        let dir_path = format!("/m1/d{d:04}");
        fixture
            .fs
            .create(&dir_path, Kind::Dir, 0o755, &root, None)
            .unwrap();
        for f in 0..999 {
            let file_path = format!("{dir_path}/f{f:03}");
            fixture
                .fs
                .create(&file_path, Kind::File, 0o644, &root, None)
                .unwrap();
        }
    }
    let snap = fixture.fs.snapshot_deferred("/m1", "snap1m", &root).unwrap();
    let empty_wanted = std::collections::BTreeSet::new();
    // Warm run
    let _ = fixture
        .fs
        .clone_snapshot_tree_with_map(&snap, "/warm0", &root, &empty_wanted)
        .unwrap();
    let mut samples_ms = Vec::new();
    for i in 1..=5 {
        let t0 = std::time::Instant::now();
        let _ = fixture
            .fs
            .clone_snapshot_tree_with_map(&snap, &format!("/clone{i}"), &root, &empty_wanted)
            .unwrap();
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        samples_ms.push(ms);
    }
    samples_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p99_ms = *samples_ms.last().unwrap();
    eprintln!("1M warm COW clone samples (ms): {samples_ms:?}, max={p99_ms:.2}ms");
    assert!(
        p99_ms < 1000.0,
        "1M warm COW clone exceeded 1000ms budget: {p99_ms:.2}ms"
    );
}

#[test]
fn zombie_reap_stays_o1_with_50k_live_handles_and_500_zombies() {
    let mut limits = Limits::default();
    limits.memory_bytes = 2 << 30;
    limits.metadata_bytes = 512 << 20;
    limits.max_inodes = 200_000;
    limits.max_handles = 100_000;
    limits.zombie_grace_ms = 5;
    let mut f = Fixture::with_limits(limits);
    let root = Identity::root();
    // Create one long-lived file with 50,000 open/dup handles to populate the handle table.
    let busy_ino = f.file("/busy");
    let base_fh = f.fs.open(busy_ino, libc::O_RDONLY, &root).unwrap();
    let mut extra_fhs = Vec::with_capacity(49_999);
    for _ in 0..49_999 {
        extra_fhs.push(f.fs.dup_handle(base_fh, libc::O_RDONLY, &root).unwrap());
    }
    assert_eq!(f.fs.handles_live(), 50_000);
    // Unlink 500 distinct files with zero open handles to create 500 zombies,
    // plus one zombie that still holds an open handle (must NOT be reaped).
    let pinned_ino = f.file("/z-pinned");
    let pinned_fh = f.fs.open(pinned_ino, libc::O_RDONLY, &root).unwrap();
    f.fs.unlink("/z-pinned", false, &root).unwrap();
    for i in 0..500 {
        let path = format!("/z-{i:04}");
        f.file(&path);
        f.fs.unlink(&path, false, &root).unwrap();
    }
    assert_eq!(f.fs.zombie_active(), 500);
    std::thread::sleep(std::time::Duration::from_millis(15));
    let t0 = std::time::Instant::now();
    let reaped = f.fs.reap_expired_zombies(std::time::Instant::now());
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(reaped, 500);
    assert_eq!(f.fs.zombie_active(), 0);
    assert!(
        elapsed_ms < 200.0,
        "reap_expired_zombies(50k handles, 500 zombies) took {elapsed_ms:.2}ms (expected < 200ms)"
    );
    // Pinned zombie must survive while handle is open, then become zombie & reap on close.
    assert!(f.fs.inode(pinned_ino).is_ok());
    f.fs.close(pinned_fh, &root).unwrap();
    assert_eq!(f.fs.zombie_active(), 1);
    std::thread::sleep(std::time::Duration::from_millis(10));
    assert_eq!(f.fs.reap_expired_zombies(std::time::Instant::now()), 1);
    assert!(f.fs.inode(pinned_ino).is_err());
    // Close all 50,000 handles and unlink /busy so handle_counts drains cleanly.
    for fh in extra_fhs {
        f.fs.close(fh, &root).unwrap();
    }
    f.fs.close(base_fh, &root).unwrap();
    assert_eq!(f.fs.handles_live(), 0);
    f.fs.unlink("/busy", false, &root).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(10));
    assert_eq!(f.fs.reap_expired_zombies(std::time::Instant::now()), 1);
}

#[test]
fn commit_data_batch_distinguishes_reaped_unlinked_inode_from_pending_create() {
    use crate::direct::{DirectCommitBatchRequest, DirectMtimeMode, DirectWriteCommit};

    let mut f = Fixture::new();
    let root = Identity::root();
    let ino = f.file("/ephemeral-writeback");
    let data = vec![0x77u8; 4096];
    let dg = crate::storage::digest(&data);

    // Unlink and reap the inode (zombie_grace == 0 in default Fixture removes immediately).
    f.fs.unlink("/ephemeral-writeback", false, &root).unwrap();
    assert!(f.fs.inode(ino).is_err());

    let never_created_ino = 9_999_999_999u64;
    let req = DirectCommitBatchRequest {
        mount_id: 1,
        claim_epoch: 0,
        lease_id: None,
        packs: Vec::new(),
        standalone_digests: vec![dg.clone()],
        writes: vec![
            DirectWriteCommit {
                ino,
                chunk_index: 0,
                chunk_len: data.len() as u32,
                file_size: data.len() as u64,
                exact_size: false,
                digest: dg.clone(),
                mtime_mode: DirectMtimeMode::Now,
                mtime_ns: 0,
            },
            DirectWriteCommit {
                ino: never_created_ino,
                chunk_index: 0,
                chunk_len: data.len() as u32,
                file_size: data.len() as u64,
                exact_size: false,
                digest: dg,
                mtime_mode: DirectMtimeMode::Now,
                mtime_ns: 0,
            },
        ],
    };
    let reply = f.fs.commit_data_batch(&req, &root).unwrap();
    assert_eq!(reply.results.len(), 2);
    // Reaped inode: `errno == ENOENT`, `unlinked == true`, NOT counted as an error (`failed`).
    assert_eq!(reply.results[0].ino, ino);
    assert_eq!(reply.results[0].errno, libc::ENOENT);
    assert!(reply.results[0].unlinked);
    // Never-created inode (J_CREATE race): `errno == ENOENT`, `unlinked == false`, counted in `failed`.
    assert_eq!(reply.results[1].ino, never_created_ino);
    assert_eq!(reply.results[1].errno, libc::ENOENT);
    assert!(!reply.results[1].unlinked);
    assert_eq!(reply.failed, 1);
}

#[test]
fn wave5_reap_expired_zombies_bounded_chunks_and_o1_idle_check() {
    let mut limits = Limits::default();
    limits.max_inodes = 16_000;
    limits.zombie_grace_ms = 60_000;
    let mut f = Fixture::with_limits(limits);
    let root = Identity::root();

    let mut inos = Vec::with_capacity(2_000);
    for i in 0..2_000 {
        let path = format!("/wz-{i:04}");
        let ino = f.file(&path);
        f.fs.unlink(&path, false, &root).unwrap();
        inos.push(ino);
    }
    assert_eq!(f.fs.zombie_active(), 2_000);

    // Unexpired clock: O(1) pre-check returns false and bounded reap does no work.
    let now = std::time::Instant::now();
    assert!(!f.fs.has_expired_zombies(now));
    let (reaped, has_more, dropped) = f.fs.reap_expired_zombies_bounded(now, 256);
    assert_eq!(reaped, 0);
    assert!(!has_more);
    assert!(dropped.is_empty());
    assert_eq!(f.fs.zombie_active(), 2_000);

    // Pin one zombie with a graced open; it must be skipped without looping infinitely.
    let pinned_ino = inos[0];
    let pinned_fh = f.fs.open(pinned_ino, libc::O_RDONLY, &root).unwrap();

    // Advance synthetic clock past grace: bounded reap drains exact 256-inode chunks.
    let future = now + Duration::from_secs(61);
    assert!(f.fs.has_expired_zombies(future));
    let mut total_reaped = 0usize;
    let mut chunks = 0usize;
    loop {
        let (reaped, more, dropped) = f.fs.reap_expired_zombies_bounded(future, 256);
        assert!(reaped <= 256);
        assert_eq!(dropped.len(), reaped);
        total_reaped += reaped;
        chunks += 1;
        if !more {
            break;
        }
        assert!(chunks <= 16, "bounded reap should finish in ~8 chunks, got {chunks}");
    }
    assert_eq!(total_reaped, 1_999);
    assert_eq!(chunks, 8);
    assert_eq!(f.fs.zombie_active(), 1);
    assert!(!f.fs.has_expired_zombies(future));
    assert!(f.fs.inode(pinned_ino).is_ok());

    // Closing the graced handle re-enqueues the pinned zombie (synthetic clock
    // hasn't elapsed in wall time yet), so the next sweep reaps it cleanly.
    f.fs.close(pinned_fh, &root).unwrap();
    assert_eq!(f.fs.zombie_active(), 1);
    assert!(f.fs.has_expired_zombies(future));
    let (reaped, more, dropped) = f.fs.reap_expired_zombies_bounded(future, 256);
    assert_eq!(reaped, 1);
    assert!(!more);
    assert_eq!(dropped.len(), 1);
    assert_eq!(f.fs.zombie_active(), 0);
    assert!(f.fs.inode(pinned_ino).is_err());
    assert_eq!(f.fs.zombie_reaped(), 2_000);
}
