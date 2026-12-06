//! Unit and scale tests for the 10-billion (100亿) two-tier cold-metadata engine (`DTFSC003`).

use crate::{
    checkpoint_codec,
    checkpoint_segments::{CheckpointManifestV3, DirBlockRef, L1DirBlock, VERSION_V3, WRITE_MINOR_V3},
    direct::{
        DirectCommitBatchRequest, DirectMtimeMode, DirectObjectLoc, DirectPackCommit,
        DirectPackMember, DirectReadPlanItem, DirectWriteCommit,
    },
    fs::{derive_live_backend_data_keys_off_lock, Fs},
    gc,
    model::{Identity, Kind, Limits, PackedLocation, INODE_PAGE_SHIFT},
    page_codec,
    paged_inodes::{ColdPageDirectory, INODES_PER_L1_DIR, PAGES_PER_L1_DIR},
    storage::{
        digest, Backend, Chunks, ConditionalPut, FileBackend, ListedObject, ObjectVersion,
        PutPrecondition,
    },
    Result,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::Instant;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "dtfs-cold-{tag}-{}-{}-{}",
            std::process::id(),
            crate::now_ns(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Transparent `Backend` wrapper that counts `metadata/pg/*`, `metadata/pd/*`,
/// and `metadata/pr/*` GETs and PUTs to prove O(dirty_pages) uploads and zero
/// cold-page loads on boot/GC.
struct CountingBackend {
    inner: Arc<dyn Backend>,
    name_override: Option<&'static str>,
    pg_puts: AtomicU64,
    pd_puts: AtomicU64,
    pr_puts: AtomicU64,
    pg_gets: AtomicU64,
    pd_gets: AtomicU64,
    pr_gets: AtomicU64,
}

impl CountingBackend {
    fn new(inner: Arc<dyn Backend>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            name_override: None,
            pg_puts: AtomicU64::new(0),
            pd_puts: AtomicU64::new(0),
            pr_puts: AtomicU64::new(0),
            pg_gets: AtomicU64::new(0),
            pd_gets: AtomicU64::new(0),
            pr_gets: AtomicU64::new(0),
        })
    }

    fn new_as_s3(inner: Arc<dyn Backend>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            name_override: Some("s3"),
            pg_puts: AtomicU64::new(0),
            pd_puts: AtomicU64::new(0),
            pr_puts: AtomicU64::new(0),
            pg_gets: AtomicU64::new(0),
            pd_gets: AtomicU64::new(0),
            pr_gets: AtomicU64::new(0),
        })
    }

    fn reset(&self) {
        self.pg_puts.store(0, Ordering::Relaxed);
        self.pd_puts.store(0, Ordering::Relaxed);
        self.pr_puts.store(0, Ordering::Relaxed);
        self.pg_gets.store(0, Ordering::Relaxed);
        self.pd_gets.store(0, Ordering::Relaxed);
        self.pr_gets.store(0, Ordering::Relaxed);
    }

    fn pg_puts(&self) -> u64 {
        self.pg_puts.load(Ordering::Relaxed)
    }

    fn pd_puts(&self) -> u64 {
        self.pd_puts.load(Ordering::Relaxed)
    }

    fn pr_puts(&self) -> u64 {
        self.pr_puts.load(Ordering::Relaxed)
    }

    fn pg_gets(&self) -> u64 {
        self.pg_gets.load(Ordering::Relaxed)
    }

    fn pr_gets(&self) -> u64 {
        self.pr_gets.load(Ordering::Relaxed)
    }
}

impl Backend for CountingBackend {
    fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
        if key.starts_with("metadata/pg/") {
            self.pg_gets.fetch_add(1, Ordering::Relaxed);
        } else if key.starts_with("metadata/pd/") {
            self.pd_gets.fetch_add(1, Ordering::Relaxed);
        } else if key.starts_with("metadata/pr/") {
            self.pr_gets.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.get(key, max)
    }
    fn get_prefix(&self, key: &str, len: usize) -> Result<Vec<u8>> {
        self.inner.get_prefix(key, len)
    }
    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.inner.get_range(key, offset, len)
    }
    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        if key.starts_with("metadata/pg/") {
            self.pg_puts.fetch_add(1, Ordering::Relaxed);
        } else if key.starts_with("metadata/pd/") {
            self.pd_puts.fetch_add(1, Ordering::Relaxed);
        } else if key.starts_with("metadata/pr/") {
            self.pr_puts.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.put(key, value)
    }
    fn put_owned(&self, key: &str, value: Vec<u8>) -> Result<()> {
        if key.starts_with("metadata/pg/") {
            self.pg_puts.fetch_add(1, Ordering::Relaxed);
        } else if key.starts_with("metadata/pd/") {
            self.pd_puts.fetch_add(1, Ordering::Relaxed);
        } else if key.starts_with("metadata/pr/") {
            self.pr_puts.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.put_owned(key, value)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }
    fn delete_batch(&self, keys: &[String]) -> Result<()> {
        self.inner.delete_batch(keys)
    }
    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list_prefix(prefix)
    }
    fn list_prefix_meta(&self, prefix: &str) -> Result<Vec<ListedObject>> {
        self.inner.list_prefix_meta(prefix)
    }
    fn get_versioned(&self, key: &str, max: usize) -> Result<(Vec<u8>, Option<ObjectVersion>)> {
        self.inner.get_versioned(key, max)
    }
    fn put_conditional(
        &self,
        key: &str,
        value: Vec<u8>,
        condition: PutPrecondition<'_>,
    ) -> Result<ConditionalPut> {
        self.inner.put_conditional(key, value, condition)
    }
    fn name(&self) -> &str {
        self.name_override.unwrap_or_else(|| self.inner.name())
    }
}

/// Fault-loader helper simulating `dtfs-server`'s cold page fetch & install loop.
fn load_fault_pages(fs: &mut Fs, backend: &dyn Backend, fault_pages: &[(u64, String)]) {
    for (page_id, digest_hex) in fault_pages {
        let cold_ref = fs
            .cold_page_ref(*page_id)
            .expect("faulted page must exist in cold directory");
        assert_eq!(cold_ref.digest, *digest_hex);
        let key = page_codec::page_object_key(digest_hex);
        let raw = backend.get(&key, page_codec::PAGE_DECODE_MAX_BYTES).unwrap();
        let (decoded_pid, inodes) =
            page_codec::decode_page_zstd(&raw, Some(digest_hex)).unwrap();
        assert_eq!(decoded_pid, *page_id);
        let gen_before = fs.tree_generation();
        assert!(fs.install_loaded_page(*page_id, cold_ref, inodes));
        assert_eq!(
            fs.tree_generation(),
            gen_before,
            "install_loaded_page must not bump tree.generation"
        );
    }
}

/// Build a valid packed blob for `items` (`(ino, payload)`) and upload to `group-packs/<pack>`.
fn build_and_upload_pack(
    backend: &dyn Backend,
    items: &[(u64, Vec<u8>)],
) -> (DirectPackCommit, Vec<DirectWriteCommit>) {
    let mut blob = Vec::new();
    let mut members = Vec::with_capacity(items.len());
    let mut writes = Vec::with_capacity(items.len());
    for (ino, payload) in items {
        let offset = blob.len() as u32;
        let len = payload.len() as u32;
        let d = digest(payload);
        blob.extend_from_slice(payload);
        members.push(DirectPackMember {
            id: d.clone(),
            offset,
            len,
        });
        writes.push(DirectWriteCommit {
            ino: *ino,
            chunk_index: 0,
            chunk_len: len,
            file_size: u64::from(len),
            exact_size: true,
            digest: d,
            mtime_mode: DirectMtimeMode::Now,
            mtime_ns: 0,
        });
    }
    let pack_digest = digest(&blob);
    backend
        .put_owned(&format!("group-packs/{pack_digest}"), blob)
        .unwrap();
    (
        DirectPackCommit {
            pack: pack_digest,
            members,
        },
        writes,
    )
}

#[test]
fn test_1_inline_packed_chunks_break_enospc_and_survive_cold_eviction_and_recovery() {
    let tmp = TempDir::new("inline-packs");
    let backend: Arc<dyn Backend> = Arc::new(FileBackend::new(tmp.0.join("objects")).unwrap());
    let root = Identity::root();

    // Tiny metadata_bytes = 2 MiB -> legacy pack_location_limit = 4096 entries.
    // Cold mode must allow > 6,000 packed small files without ENOSPC!
    let limits = Limits {
        memory_bytes: 256 << 20,
        hot_bytes: 32 << 20,
        inflight_bytes: 16 << 20,
        metadata_bytes: 2 << 20,
        max_inodes: 10_000_000_000,
        cold_metadata_enabled: true,
        hot_inode_pages_max: 2,
        metadata_store_bytes: 0,
        durable_dedup_window_max: 0,
        ..Limits::default()
    };
    limits.validate().unwrap();

    let chunks = Arc::new(
        Chunks::new(
            tmp.0.join("cache1"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    let mut fs = Fs::new(chunks, limits.clone()).unwrap();
    let dir = fs.create("/small", Kind::Dir, 0o755, &root, None).unwrap();

    // Create 10,000 small files (> 4096 legacy pack_index cap, spanning 3 inode pages)
    // across 100 packs of 100 files each.
    let mut tracked: Vec<(u64, String, Vec<u8>, u32)> = Vec::new();
    let mut created_inos = Vec::with_capacity(10_000);
    for i in 0..10_000u64 {
        let name = format!("f-{i:05}");
        let st = fs
            .create_node_at(dir.ino, &name, Kind::File, 0o644, 0, None, &root, None)
            .unwrap();
        created_inos.push(st.ino);
    }

    for (batch_idx, chunk_inos) in created_inos.chunks(100).enumerate() {
        let items: Vec<(u64, Vec<u8>)> = chunk_inos
            .iter()
            .enumerate()
            .map(|(j, &ino)| {
                let payload =
                    format!("pack-{batch_idx:03}-item-{j:03}-ino-{ino}-payload").into_bytes();
                (ino, payload)
            })
            .collect();
        let (pack, writes) = build_and_upload_pack(backend.as_ref(), &items);
        if batch_idx == 0 || batch_idx == 50 || batch_idx == 99 {
            tracked.push((
                items[0].0,
                pack.pack.clone(),
                items[0].1.clone(),
                pack.members[0].offset,
            ));
        }
        let reply = fs
            .commit_data_batch(
                &DirectCommitBatchRequest {
                    mount_id: 1,
                    claim_epoch: 1,
                    lease_id: None,
                    packs: vec![pack],
                    standalone_digests: Vec::new(),
                    writes,
                },
                &root,
            )
            .expect("cold mode must never hit ENOSPC on pack_index");
        assert_eq!(reply.committed, 100);
        assert_eq!(reply.failed, 0);
    }

    // pack_index stayed strictly bounded below 4096 despite 6,000 unique packed digests!
    assert!(
        fs.chunks.pack_location_count().unwrap() <= 4096,
        "pack_index must stay bounded by LRU limit"
    );

    // Checkpoint DTFSC003 and verify clean eviction down to <= 2 hot pages.
    fs.sync().unwrap();
    let stats = fs.cold_meta_stats();
    assert_eq!(stats.hot_pages, 2);
    assert_eq!(stats.cold_pages, 1, "3 total pages with hot_inode_pages_max=2 must evict 1 page");
    assert_eq!(stats.total_inodes, 10_002); // root + /small + 10000 files

    // Simulate full restart recovery into a fresh Fs whose Chunks::pack_index is EMPTY.
    let chunks2 = Arc::new(
        Chunks::new(
            tmp.0.join("cache2"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    let mut fs2 = Fs::new(chunks2, limits.clone()).unwrap();
    assert!(fs2.recover().unwrap());
    assert_eq!(fs2.checkpoint_read_format(), 3);
    assert_eq!(
        fs2.chunks.pack_location_count().unwrap(),
        0,
        "recovered DTFSC003 server starts with empty global pack_index"
    );
    assert_eq!(fs2.cold_meta_stats().hot_pages, 1);

    // Query direct read plan for both first file (page 0) and last file (page 1, cold!).
    for (ino, expected_pack, expected_bytes, expected_offset) in &tracked {
        let req = vec![DirectReadPlanItem {
            ino: *ino,
            offset: 0,
            size: expected_bytes.len(),
        }];
        let plans = match fs2.get_direct_read_plan_batch(&req, &root) {
            Ok(p) => p,
            Err(e) if e.is_page_fault() => {
                load_fault_pages(&mut fs2, backend.as_ref(), e.fault_pages());
                fs2.get_direct_read_plan_batch(&req, &root).unwrap()
            }
            Err(e) => panic!("unexpected error: {e}"),
        };
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].errno, 0);
        assert_eq!(plans[0].extents.len(), 1);
        match plans[0].extents[0].base.as_ref().unwrap() {
            DirectObjectLoc::Packed {
                digest: d,
                pack,
                pack_offset,
                pack_len,
            } => {
                assert_eq!(*d, digest(expected_bytes));
                assert_eq!(pack, expected_pack);
                assert_eq!(*pack_offset, *expected_offset);
                assert_eq!(*pack_len as usize, expected_bytes.len());
            }
            other => panic!("expected DirectObjectLoc::Packed from inline inode.packed_chunks, got {other:?}"),
        }
        // Even non-direct Fs::read() reads exact bytes with EMPTY pack_index!
        let got = fs2.read(*ino, 0, expected_bytes.len(), &root, false).unwrap();
        assert_eq!(&got, expected_bytes);
    }

    // Verify overwriting / truncating clears stale inline packed_chunks.
    let (target_ino, _, _, _) = tracked[1];
    assert!(fs2.inode(target_ino).unwrap().packed_chunks.contains_key(&0));
    fs2.truncate(target_ino, 0, &root).unwrap();
    assert!(fs2.inode(target_ino).unwrap().packed_chunks.is_empty());

    // Verify legacy mode (cold_metadata_enabled = false, hot_inode_pages_max = 0)
    // STILL enforces ENOSPC when pack_index exceeds metadata budget!
    let legacy_limits = Limits {
        memory_bytes: 256 << 20,
        hot_bytes: 32 << 20,
        inflight_bytes: 16 << 20,
        metadata_bytes: 4096, // 4096 / 512 = 8 pack entries max!
        max_inodes: 1000,
        ..Limits::default()
    };
    let legacy_chunks = Arc::new(
        Chunks::new(
            tmp.0.join("cache-legacy"),
            backend.clone(),
            legacy_limits.hot_bytes,
            legacy_limits.disk_bytes,
        )
        .unwrap(),
    );
    let mut legacy_fs = Fs::new(legacy_chunks, legacy_limits).unwrap();
    let f = legacy_fs
        .create("/legacy", Kind::File, 0o644, &root, None)
        .unwrap();
    let mut legacy_items = Vec::new();
    for i in 0..12u64 {
        legacy_items.push((f.ino, format!("legacy-member-{i}").into_bytes()));
    }
    let (legacy_pack, _) = build_and_upload_pack(backend.as_ref(), &legacy_items);
    let err = legacy_fs
        .commit_data_batch(
            &DirectCommitBatchRequest {
                mount_id: 1,
                claim_epoch: 1,
                lease_id: None,
                packs: vec![legacy_pack],
                standalone_digests: Vec::new(),
                writes: Vec::new(),
            },
            &root,
        )
        .unwrap_err();
    assert_eq!(err.code, libc::ENOSPC);
}

#[test]
fn test_2_hot_cold_eviction_80k_inodes_fault_and_o_dirty_pages_incremental_checkpoint() {
    let tmp = TempDir::new("evict-80k");
    let raw_backend: Arc<dyn Backend> =
        Arc::new(FileBackend::new(tmp.0.join("objects")).unwrap());
    let counting = CountingBackend::new(raw_backend);
    let backend: Arc<dyn Backend> = counting.clone();
    let root = Identity::root();

    let limits = Limits {
        memory_bytes: 512 << 20,
        hot_bytes: 64 << 20,
        inflight_bytes: 32 << 20,
        metadata_bytes: 64 << 20,
        max_inodes: 200_000,
        cold_metadata_enabled: true,
        hot_inode_pages_max: 4,
        ..Limits::default()
    };
    let chunks = Arc::new(
        Chunks::new(
            tmp.0.join("cache"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    let mut fs = Fs::new(chunks, limits).unwrap();
    let dir = fs.create("/many", Kind::Dir, 0o755, &root, None).unwrap();

    // Create 82,000 files across 21 4096-inode pages (pages 0..=20).
    const TOTAL_FILES: u64 = 82_000;
    let mut sample_by_page: BTreeMap<u64, u64> = BTreeMap::new();
    for i in 0..TOTAL_FILES {
        let st = fs
            .create_node_at(
                dir.ino,
                &format!("k{i:06}"),
                Kind::File,
                0o644,
                0,
                None,
                &root,
                None,
            )
            .unwrap();
        let pid = st.ino >> INODE_PAGE_SHIFT;
        sample_by_page.entry(pid).or_insert(st.ino);
    }
    assert!(sample_by_page.len() >= 20, "expected >= 20 distinct inode pages");

    // Attach packed content to one representative file in each page.
    let pack_items: Vec<(u64, Vec<u8>)> = sample_by_page
        .values()
        .map(|&ino| (ino, format!("content-for-ino-{ino}").into_bytes()))
        .collect();
    let (pack, writes) = build_and_upload_pack(backend.as_ref(), &pack_items);
    let reply = fs
        .commit_data_batch(
            &DirectCommitBatchRequest {
                mount_id: 1,
                claim_epoch: 1,
                lease_id: None,
                packs: vec![pack],
                standalone_digests: Vec::new(),
                writes,
            },
            &root,
        )
        .unwrap();
    assert_eq!(reply.committed, sample_by_page.len());

    // Initial DTFSC003 checkpoint uploads all 21 pages and evicts down to <= 4 hot pages.
    fs.sync().unwrap();
    let stats = fs.cold_meta_stats();
    assert_eq!(stats.hot_pages, 4, "must evict down to hot_inode_pages_max=4");
    assert_eq!(stats.cold_pages, (sample_by_page.len() as u64) - 4);
    assert_eq!(stats.dirty_pages, 0);
    assert_eq!(stats.total_inodes, TOTAL_FILES + 2);
    assert!(stats.evictions_total >= 16);

    // Pick a cold page (find first page in sample_by_page that is currently cold).
    let (&cold_pid, &cold_ino) = sample_by_page
        .iter()
        .find(|(&pid, _)| fs.cold_page_ref(pid).is_some())
        .expect("must have at least one cold page");

    // Accessing the cold file via stat() triggers a typed page fault!
    let err = fs.stat(cold_ino).unwrap_err();
    assert!(err.is_page_fault());
    assert_eq!(err.fault_pages().len(), 1);
    assert_eq!(err.fault_pages()[0].0, cold_pid);

    // Accessing via get_direct_read_plan_batch() ALSO triggers a batch page fault!
    let err2 = fs
        .get_direct_read_plan_batch(
            &[DirectReadPlanItem {
                ino: cold_ino,
                offset: 0,
                size: 64,
            }],
            &root,
        )
        .unwrap_err();
    assert!(err2.is_page_fault());
    assert_eq!(err2.fault_pages()[0].0, cold_pid);

    // Load the cold page, install without bumping generation, and retry!
    load_fault_pages(&mut fs, backend.as_ref(), err.fault_pages());
    let expected_bytes = format!("content-for-ino-{cold_ino}").into_bytes();
    assert_eq!(fs.stat(cold_ino).unwrap().size, expected_bytes.len() as u64);
    assert_eq!(
        fs.read(cold_ino, 0, expected_bytes.len(), &root, false)
            .unwrap(),
        expected_bytes
    );

    // Mutate ONLY that 1 cold file -> marks ONLY 1 page dirty!
    let updated_bytes = format!("updated-cold-ino-{cold_ino}").into_bytes();
    let (pack2, writes2) = build_and_upload_pack(backend.as_ref(), &[(cold_ino, updated_bytes.clone())]);
    let reply2 = fs
        .commit_data_batch(
            &DirectCommitBatchRequest {
                mount_id: 1,
                claim_epoch: 1,
                lease_id: None,
                packs: vec![pack2],
                standalone_digests: Vec::new(),
                writes: writes2,
            },
            &root,
        )
        .unwrap();
    assert_eq!(reply2.committed, 1);
    assert_eq!(fs.cold_meta_stats().dirty_pages, 1);

    // Next checkpoint MUST upload ONLY that 1 dirty L0 page (O(dirty_pages))!
    counting.reset();
    let mut task = fs.prepare_checkpoint().unwrap().expect("must have dirty work");
    let (res, timings) = task.persist_timed();
    res.unwrap();
    fs.commit_checkpoint(task.generation(), true);

    assert_eq!(timings.pages_put, 1, "must encode/upload ONLY the 1 dirty page");
    assert_eq!(counting.pg_puts(), 1, "BOS must receive ONLY 1 metadata/pg PUT");
    assert_eq!(counting.pd_puts(), 1, "BOS must receive ONLY 1 metadata/pd PUT");
    assert_eq!(fs.cold_meta_stats().hot_pages, 4);
    assert_eq!(fs.cold_meta_stats().dirty_pages, 0);

    // Creating a new file when `next_ino`'s page was evicted faults cleanly with ZERO partial mutation.
    let next_ino_before = fs.tree().next_ino;
    let next_page = next_ino_before >> INODE_PAGE_SHIFT;
    if fs.cold_page_ref(next_page).is_some() {
        let create_err = fs
            .create_node_at(dir.ino, "after-evict", Kind::File, 0o644, 0, None, &root, None)
            .unwrap_err();
        assert!(create_err.is_page_fault());
        assert_eq!(create_err.fault_pages()[0].0, next_page);
        assert_eq!(
            fs.tree().next_ino,
            next_ino_before,
            "page fault during create must not advance next_ino"
        );
        load_fault_pages(&mut fs, backend.as_ref(), create_err.fault_pages());
        let st = fs
            .create_node_at(dir.ino, "after-evict", Kind::File, 0o644, 0, None, &root, None)
            .unwrap();
        assert_eq!(st.ino, next_ino_before);
    }
}

#[test]
fn test_3_cold_boot_recovery_fail_closed_gc_and_bounded_durable_chunks() {
    let tmp = TempDir::new("boot-and-gc");
    let raw_backend: Arc<dyn Backend> =
        Arc::new(FileBackend::new(tmp.0.join("objects")).unwrap());
    let counting = CountingBackend::new(raw_backend);
    let backend: Arc<dyn Backend> = counting.clone();
    let root = Identity::root();

    let limits = Limits {
        memory_bytes: 256 << 20,
        hot_bytes: 32 << 20,
        inflight_bytes: 16 << 20,
        metadata_bytes: 16 << 20,
        max_inodes: 100_000,
        cold_metadata_enabled: true,
        hot_inode_pages_max: 2,
        durable_dedup_window_max: 262_144,
        ..Limits::default()
    };
    let chunks = Arc::new(
        Chunks::new(
            tmp.0.join("cache1"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    let mut fs = Fs::new(chunks, limits.clone()).unwrap();
    let dir = fs.create("/gc", Kind::Dir, 0o755, &root, None).unwrap();

    // Create 36,000 files across 9 pages (pages 0..=8) and attach packs to files on pages 0, 4, 8.
    let mut page_files: BTreeMap<u64, u64> = BTreeMap::new();
    for i in 0..36_000u64 {
        let st = fs
            .create_node_at(
                dir.ino,
                &format!("g{i:05}"),
                Kind::File,
                0o644,
                0,
                None,
                &root,
                None,
            )
            .unwrap();
        let pid = st.ino >> INODE_PAGE_SHIFT;
        if matches!(pid, 0 | 4 | 8) {
            page_files.entry(pid).or_insert(st.ino);
        }
    }
    let mut live_pack_digests = BTreeSet::new();
    for (&pid, &ino) in &page_files {
        let payload = format!("gc-protected-page-{pid}-ino-{ino}").into_bytes();
        let (pack, writes) = build_and_upload_pack(backend.as_ref(), &[(ino, payload)]);
        live_pack_digests.insert(pack.pack.clone());
        let reply = fs
            .commit_data_batch(
                &DirectCommitBatchRequest {
                    mount_id: 1,
                    claim_epoch: 1,
                    lease_id: None,
                    packs: vec![pack],
                    standalone_digests: Vec::new(),
                    writes,
                },
                &root,
            )
            .unwrap();
        assert_eq!(reply.committed, 1);
    }
    // Also add one standalone file on page 8.
    let standalone_ino = *page_files.get(&8).unwrap() + 1;
    let standalone_bytes = b"standalone-cold-chunk-payload".to_vec();
    let standalone_digest = digest(&standalone_bytes);
    backend
        .put_owned(&format!("chunks/{standalone_digest}"), standalone_bytes.clone())
        .unwrap();
    fs.commit_data_batch(
        &DirectCommitBatchRequest {
            mount_id: 1,
            claim_epoch: 1,
            lease_id: None,
            packs: Vec::new(),
            standalone_digests: vec![standalone_digest.clone()],
            writes: vec![DirectWriteCommit {
                ino: standalone_ino,
                chunk_index: 0,
                chunk_len: standalone_bytes.len() as u32,
                file_size: standalone_bytes.len() as u64,
                exact_size: true,
                digest: standalone_digest.clone(),
                mtime_mode: DirectMtimeMode::Now,
                mtime_ns: 0,
            }],
        },
        &root,
    )
    .unwrap();

    fs.sync().unwrap();
    let expected_total_inodes = fs.cold_meta_stats().total_inodes;
    let expected_logical_bytes = fs.logical_used();

    // Plant unreferenced orphan data pack & orphan metadata objects.
    let orphan_pack_key = format!("group-packs/{}", "f".repeat(64));
    backend.put(&orphan_pack_key, b"orphan-pack").unwrap();
    let orphan_pg_key = format!("metadata/pg/{}", "e".repeat(64));
    backend.put(&orphan_pg_key, b"orphan-pg").unwrap();
    let orphan_pd_key = format!("metadata/pd/{}", "d".repeat(64));
    backend.put(&orphan_pd_key, b"orphan-pd").unwrap();
    let orphan_root_key = format!("metadata/{}", "c".repeat(64));
    backend.put(&orphan_root_key, b"orphan-root").unwrap();

    // Restart recovery into fresh Fs -> MUST load ONLY page 0 into hot RAM!
    counting.reset();
    let chunks2 = Arc::new(
        Chunks::new(
            tmp.0.join("cache2"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    let mut cold_fs = Fs::new(chunks2, limits.clone()).unwrap();
    let boot_started = Instant::now();
    assert!(cold_fs.recover().unwrap());
    let boot_elapsed = boot_started.elapsed();
    let stats = cold_fs.cold_meta_stats();
    assert_eq!(cold_fs.checkpoint_read_format(), 3);
    assert_eq!(stats.hot_pages, 1, "cold boot must load ONLY page 0");
    assert!(stats.cold_pages >= 8, "remaining pages must stay cold on boot");
    assert_eq!(counting.pg_gets(), 1, "boot must fetch ONLY page 0 from BOS");
    assert_eq!(stats.total_inodes, expected_total_inodes);
    assert_eq!(cold_fs.logical_used(), expected_logical_bytes);
    assert!(
        boot_elapsed.as_secs() < 5,
        "cold boot should be fast, took {boot_elapsed:?}"
    );

    // Fail-closed GC checks: reset pg_gets so we prove ZERO cold pages are fetched!
    counting.reset();
    assert_eq!(
        cold_fs.live_chunk_set_checked().unwrap_err().code,
        libc::EOPNOTSUPP,
        "legacy full-inode chunk walk must fail closed with EOPNOTSUPP when cold pages exist"
    );

    let safe_digests = cold_fs.cold_safe_live_pack_digests().unwrap();
    assert_eq!(
        counting.pg_gets(),
        0,
        "cold_safe_live_pack_digests must NOT fetch any cold pages from BOS"
    );
    for pack_d in &live_pack_digests {
        assert!(
            safe_digests.contains(pack_d),
            "live cold pack {pack_d} must be preserved"
        );
    }
    assert!(
        safe_digests.contains(&standalone_digest),
        "live cold standalone chunk must be preserved"
    );

    // Data GC sweep via both on-lock and off-lock APIs preserves live cold packs and sweeps orphan!
    let live_data_on = cold_fs.live_backend_data_keys().unwrap();
    let live_data_off =
        derive_live_backend_data_keys_off_lock(&cold_fs.snapshot_live_data_inputs()).unwrap();
    assert_eq!(counting.pg_gets(), 0, "data GC must NOT load any cold pages");
    for pack_d in &live_pack_digests {
        let key = format!("group-packs/{pack_d}");
        assert!(live_data_on.contains(&key));
        assert!(live_data_off.contains(&key));
    }
    let listed_packs = backend.list_prefix("group-packs/").unwrap();
    let data_plan = gc::plan_sweep(&live_data_off, &listed_packs, 100).unwrap();
    assert_eq!(data_plan.delete, vec![orphan_pack_key.clone()]);
    backend.delete_batch(&data_plan.delete).unwrap();

    // Metadata GC sweep preserves all live metadata/pg/*, metadata/pd/*, metadata/pr/*, and root, sweeping orphans!
    let live_meta = gc::metadata_live_keys(backend.as_ref(), 64 << 20).unwrap();
    assert!(live_meta.contains("metadata/current"));
    assert!(
        live_meta.iter().any(|k| k.starts_with("metadata/pd/")),
        "metadata_live_keys must protect DTFSC003 L1 dir blocks"
    );
    assert!(
        live_meta.iter().any(|k| k.starts_with("metadata/pr/")),
        "metadata_live_keys must protect DTFSC003 DTFSPR01 pack shards"
    );
    assert!(
        live_meta.iter().filter(|k| k.starts_with("metadata/pg/")).count() >= 9,
        "metadata_live_keys must protect all live DTFSC003 L0 pages"
    );
    let meta_report = gc::sweep_metadata_prefix(backend.as_ref(), &live_meta, 64, false).unwrap();
    assert_eq!(
        meta_report.deleted, 3,
        "must sweep exactly the 3 orphan metadata objects"
    );
    assert!(!backend.exists(&orphan_pg_key).unwrap());
    assert!(!backend.exists(&orphan_pd_key).unwrap());
    assert!(!backend.exists(&orphan_root_key).unwrap());

    // After both Data GC and Metadata GC, cold page 8 still fault-loads and reads cleanly!
    let cold8_ino = *page_files.get(&8).unwrap();
    let err = cold_fs.stat(cold8_ino).unwrap_err();
    assert!(err.is_page_fault());
    load_fault_pages(&mut cold_fs, backend.as_ref(), err.fault_pages());
    let expected8 = format!("gc-protected-page-8-ino-{cold8_ino}").into_bytes();
    assert_eq!(
        cold_fs.read(cold8_ino, 0, expected8.len(), &root, false).unwrap(),
        expected8
    );
    assert_eq!(
        cold_fs
            .read(standalone_ino, 0, standalone_bytes.len(), &root, false)
            .unwrap(),
        standalone_bytes
    );

    // Bounded DurableChunks stays within cap even on fresh cold boot.
    assert!(cold_fs.durable_chunks_len() <= 262_144);
}

#[test]
fn test_4_ten_billion_inode_page_directory_scale_memory_and_latency() {
    // 10,000,000,000 inodes / 4096 inodes per L0 page = 2,441,406 full pages + 1 tail page of 1,024 inodes.
    const TARGET_INODES: u64 = 10_000_000_000;
    const FULL_PAGES: u64 = TARGET_INODES / 4096; // 2,441,406
    const TAIL_INODES: u16 = (TARGET_INODES % 4096) as u16; // 1,024
    const TOTAL_PAGES: u64 = FULL_PAGES + 1; // 2,441,407
    assert_eq!(FULL_PAGES * 4096 + u64::from(TAIL_INODES), TARGET_INODES);
    assert_eq!(PAGES_PER_L1_DIR, 4096);
    assert_eq!(INODES_PER_L1_DIR, 16_777_216);

    let build_started = Instant::now();
    let mut dir = ColdPageDirectory::new();
    for page_id in 0..TOTAL_PAGES {
        let mut raw_digest = [0u8; 32];
        raw_digest[..8].copy_from_slice(&page_id.to_le_bytes());
        raw_digest[8..16].copy_from_slice(&(page_id.wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes());
        let count = if page_id < FULL_PAGES { 4096 } else { TAIL_INODES };
        dir.insert_compact_no_packs(page_id, raw_digest, 65_536, count, u64::from(count) * 1024);
    }
    let build_elapsed = build_started.elapsed();

    assert_eq!(dir.total_inodes(), TARGET_INODES);
    assert_eq!(dir.page_count(), TOTAL_PAGES);
    // 596 full L1 blocks (596 * 4096 = 2,441,216 pages) + 1 tail L1 block (191 pages) = 597 L1 blocks.
    let expected_l1_blocks = TOTAL_PAGES.div_ceil(PAGES_PER_L1_DIR) as usize;
    assert_eq!(expected_l1_blocks, 597);
    assert_eq!(dir.l1_block_count(), expected_l1_blocks);

    // Memory footprint MUST stay strictly under 200 MiB (~117 MiB expected!).
    let mem_bytes = dir.estimated_memory_bytes();
    let mem_mib = mem_bytes as f64 / (1024.0 * 1024.0);
    assert!(
        mem_bytes < 200 * 1024 * 1024,
        "10B-inode L1->L0 directory must stay < 200 MiB, measured {mem_mib:.2} MiB"
    );

    // Measure 10,000 random-stride lookups across the full 10B inode range.
    let lookup_started = Instant::now();
    for i in 0..10_000u64 {
        let probe_pid = (i.wrapping_mul(244_141)) % TOTAL_PAGES;
        let d = dir.page_digest(probe_pid).expect("page must exist");
        assert_eq!(d.len(), 64);
    }
    let lookup_elapsed = lookup_started.elapsed();
    assert!(
        lookup_elapsed.as_millis() < 500,
        "10,000 lookups at 10B scale took {lookup_elapsed:?}"
    );

    // Measure COW clone + single dirty page update latency (O(L1 blocks) clone + O(1) slot COW!).
    let update_started = Instant::now();
    let snap = dir.clone();
    let mut updated_digest = [0xABu8; 32];
    updated_digest[0] = 0x42;
    let hot_pid = 1_234_567u64;
    dir.insert_compact_no_packs(hot_pid, updated_digest, 70_000, 4096, 4096 * 2048);
    let update_elapsed = update_started.elapsed();
    assert_ne!(dir.page_digest(hot_pid), snap.page_digest(hot_pid));
    assert_eq!(dir.page_digest(0), snap.page_digest(0));
    assert!(
        update_elapsed.as_millis() < 50,
        "COW clone + dirty page update at 10B scale took {update_elapsed:?}"
    );

    // Verify 1 full L1DirBlock + 597-block CheckpointManifestV3 encode/decode round-trip cleanly.
    let l1_0 = L1DirBlock {
        v: VERSION_V3,
        dir_id: 0,
        pages: dir.dir_entries(0),
        pack_shards: BTreeMap::new(),
    };
    assert_eq!(l1_0.pages.len(), 4096);
    let l1_encoded = checkpoint_codec::encode_v3(&l1_0, 16 << 20).unwrap();
    let l1_decoded: L1DirBlock = checkpoint_codec::decode_v3(&l1_encoded, 16 << 20).unwrap();
    assert_eq!(l1_decoded.pages.len(), 4096);
    assert_eq!(l1_decoded.dir_id, 0);

    let dir_refs: Vec<DirBlockRef> = (0..expected_l1_blocks as u64)
        .map(|did| DirBlockRef {
            dir_id: did,
            digest: format!("{did:064x}"),
            page_count: if did + 1 < expected_l1_blocks as u64 {
                4096
            } else {
                (TOTAL_PAGES % PAGES_PER_L1_DIR) as u32
            },
            inode_count: INODES_PER_L1_DIR,
            logical_bytes: INODES_PER_L1_DIR * 1024,
            bytes: l1_encoded.len() as u64,
        })
        .collect();
    let manifest = CheckpointManifestV3 {
        v: VERSION_V3,
        minor: WRITE_MINOR_V3,
        schema: 1,
        generation: 42,
        next_ino: TARGET_INODES + 2,
        root: 1,
        total_inodes: TARGET_INODES,
        logical_file_bytes: TARGET_INODES * 1024,
        dir_blocks: dir_refs,
        snapshots: BTreeMap::new(),
        quotas: BTreeMap::new(),
        list_limits: BTreeMap::new(),
        dialect: None,
    };
    let manifest_bytes = checkpoint_codec::encode_v3(&manifest, 4 << 20).unwrap();
    assert!(
        manifest_bytes.len() < 128 * 1024,
        "10B-inode DTFSC003 manifest must be tiny (<128 KiB), got {} B",
        manifest_bytes.len()
    );
    let manifest_back: CheckpointManifestV3 =
        checkpoint_codec::decode_v3(&manifest_bytes, 4 << 20).unwrap();
    assert_eq!(manifest_back.total_inodes, TARGET_INODES);
    assert_eq!(manifest_back.dir_blocks.len(), expected_l1_blocks);

    eprintln!(
        "10B-inode scale summary: pages={TOTAL_PAGES} l1_blocks={expected_l1_blocks} \
         mem={mem_mib:.2}MiB build={build_elapsed:?} 10k_lookups={lookup_elapsed:?} \
         cow_update={update_elapsed:?} manifest_gz={}B l1_0_gz={}B",
        manifest_bytes.len(),
        l1_encoded.len()
    );
}

#[test]
fn test_5_limits_json_compat_and_10b_max_inodes() {
    let legacy: Limits = serde_json::from_value(serde_json::json!({
        "memory_bytes": 1u64 << 30,
        "hot_bytes": 128u64 << 20,
        "inflight_bytes": 64u64 << 20,
        "metadata_bytes": 128u64 << 20,
        "disk_bytes": 1u64 << 30,
        "logical_bytes": 1u64 << 30,
        "max_inodes": 100000,
        "max_handles": 8192,
        "max_snapshots": 128,
        "list_entries": 100000,
        "max_request_bytes": 8u64 << 20,
    }))
    .unwrap();
    assert!(!legacy.cold_metadata_enabled);
    assert_eq!(legacy.hot_inode_pages_max, 0);
    assert_eq!(legacy.metadata_store_bytes, 0);
    assert_eq!(legacy.durable_dedup_window_max, 0);
    assert!(!legacy.cold_mode());
    assert!(legacy.effective_durable_dedup_window().is_none());

    let ten_billion = Limits {
        max_inodes: 10_000_000_000,
        cold_metadata_enabled: true,
        hot_inode_pages_max: 2048,
        metadata_store_bytes: 0,
        durable_dedup_window_max: 0,
        ..Limits::default()
    };
    ten_billion.validate().unwrap();
    assert!(ten_billion.cold_mode());
    assert_eq!(ten_billion.effective_durable_dedup_window(), Some(262_144));

    // Verify PackedLocation inline on Inode round-trips with empty omission.
    let mut node = crate::model::Inode::new(42, Kind::File, 0o644, &Identity::root());
    let json_empty = serde_json::to_string(&node).unwrap();
    assert!(!json_empty.contains("packed_chunks"));
    Arc::make_mut(&mut node.packed_chunks).insert(
        0,
        PackedLocation {
            pack: "a".repeat(64),
            offset: 4096,
            len: 512,
        },
    );
    let json_packed = serde_json::to_string(&node).unwrap();
    assert!(json_packed.contains("packed_chunks"));
    let back: crate::model::Inode = serde_json::from_str(&json_packed).unwrap();
    assert_eq!(back, node);
}

#[test]
fn deferred_cold_page_eviction_keeps_maps_alive_until_off_lock_drop() {
    let tmp = TempDir::new("deferred-evict");
    let backend = Arc::new(FileBackend::new(tmp.0.join("obj")).unwrap());
    let root = Identity::root();
    let limits = Limits {
        memory_bytes: 256 << 20,
        hot_bytes: 32 << 20,
        inflight_bytes: 16 << 20,
        metadata_bytes: 4 << 20,
        max_inodes: 100_000,
        cold_metadata_enabled: true,
        hot_inode_pages_max: 2,
        metadata_store_bytes: 0,
        durable_dedup_window_max: 0,
        ..Limits::default()
    };
    let chunks = Arc::new(
        Chunks::new(
            tmp.0.join("cache"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );
    let mut fs = Fs::new(chunks, limits).unwrap();
    let dir = fs.create("/d", Kind::Dir, 0o755, &root, None).unwrap();
    // Create 9,000 files -> spans 3 pages (0, 1, 2).
    for i in 0..9_000u64 {
        fs.create_node_at(dir.ino, &format!("f-{i:05}"), Kind::File, 0o644, 0, None, &root, None)
            .unwrap();
    }
    assert_eq!(fs.hot_page_count(), 3);

    // Prepare + encode + publish checkpoint, drop task so `fs` holds the sole page Arcs.
    let mut ckpt = fs.prepare_checkpoint().unwrap().unwrap();
    let mut timings = crate::fs::CheckpointTimings::default();
    let pending = ckpt.encode_timed(&mut timings).unwrap().unwrap();
    ckpt.publish(pending, &mut timings).unwrap();
    let ckpt_gen = ckpt.generation();
    drop(ckpt);

    // Weak pointers to pages 1 and 2 before `finish_checkpoint_defer_drop`.
    let weak_p1 = Arc::downgrade(fs.tree.inodes.page(1).expect("page 1 hot"));
    let weak_p2 = Arc::downgrade(fs.tree.inodes.page(2).expect("page 2 hot"));
    assert_eq!(weak_p1.strong_count(), 1);
    assert_eq!(weak_p2.strong_count(), 1);

    let evictions_before = fs.cold_evictions_total();
    let deferred = fs
        .finish_checkpoint_defer_drop(ckpt_gen, true)
        .expect("checkpoint finish must return deferred drops including evicted pages");
    assert_eq!(fs.hot_page_count(), 2);
    assert_eq!(fs.cold_evictions_total(), evictions_before + 1);
    let evicted_weak = if fs.cold_page_ref(1).is_some() {
        &weak_p1
    } else {
        assert!(fs.cold_page_ref(2).is_some());
        &weak_p2
    };
    assert!(
        evicted_weak.strong_count() >= 1,
        "evicted page map must stay alive in deferred drop bundle until dropped off-lock"
    );
    drop(deferred);
    assert_eq!(
        evicted_weak.strong_count(),
        0,
        "evicted page map must be freed once deferred bundle drops off-lock"
    );

    // Verify direct `evict_cold_pages_to_deferred(1)` also defers drop cleanly.
    let remaining_pid = if fs.tree.inodes.page(1).is_some() { 1 } else { 2 };
    let weak_rem = Arc::downgrade(fs.tree.inodes.page(remaining_pid).unwrap());
    assert_eq!(weak_rem.strong_count(), 1);
    let detached = fs.evict_cold_pages_to_deferred(1);
    assert_eq!(detached.len(), 1);
    assert_eq!(fs.hot_page_count(), 1);
    assert_eq!(weak_rem.strong_count(), 1);
    drop(detached);
    assert_eq!(weak_rem.strong_count(), 0);
}

#[test]
fn test_6_high_fanout_full_l1_4096_pages_700_packs_per_page_no_enomem() {
    // Reproduces the exact 4M+ / 10B-scale small-file multi-mount workload where
    // 700 unique BOS packs per 4096-inode page blew past the 64 MiB L1DirBlock
    // JSON budget at 1,096 pages (~67.9 MiB). With sharded `DTFSPR01` pack
    // summaries, a FULL 4,096-page L1 block (16,777,216 inodes, 2,867,200 pack
    // refs!) stays well under 1 MiB forever.
    const PAGES_IN_L1: u64 = 4096;
    const PACKS_PER_PAGE: u64 = 700;
    const SHARDS_IN_L1: u64 = PAGES_IN_L1 / page_codec::PACK_SHARD_PAGES; // 64
    assert_eq!(SHARDS_IN_L1, 64);

    let tmp = TempDir::new("high-fanout-4096");
    let raw_backend: Arc<dyn Backend> =
        Arc::new(FileBackend::new(tmp.0.join("objects")).unwrap());
    let counting = CountingBackend::new_as_s3(raw_backend);
    let backend: Arc<dyn Backend> = counting.clone();

    let mut pack_shards: BTreeMap<u64, String> = BTreeMap::new();
    let mut max_shard_bytes = 0usize;
    let mut total_shard_bytes = 0usize;
    let mut shard_blobs: BTreeMap<u64, (Vec<u8>, String)> = BTreeMap::new();

    let splitmix64 = |mut x: u64| -> u64 {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^ (x >> 31)
    };
    let shards_started = Instant::now();
    for shard_id in 0..SHARDS_IN_L1 {
        let mut shard_pages: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        let base_pid = shard_id << page_codec::PACK_SHARD_SHIFT;
        for local in 0..page_codec::PACK_SHARD_PAGES {
            let pid = base_pid + local;
            let mut digests = Vec::with_capacity(PACKS_PER_PAGE as usize);
            for p in 0..PACKS_PER_PAGE {
                // Full 256-bit high-entropy hex digests matching real SHA-256 compressibility.
                let seed = (pid << 16) | p;
                let w0 = splitmix64(seed);
                let w1 = splitmix64(w0);
                let w2 = splitmix64(w1);
                let w3 = splitmix64(w2);
                digests.push(format!("{w0:016x}{w1:016x}{w2:016x}{w3:016x}"));
            }
            shard_pages.insert(pid, digests);
        }
        let (pr_bytes, pr_digest) = page_codec::encode_pack_shard(shard_id, &shard_pages).unwrap();
        max_shard_bytes = max_shard_bytes.max(pr_bytes.len());
        total_shard_bytes += pr_bytes.len();
        assert!(
            pr_bytes.len() < 2 * 1024 * 1024,
            "DTFSPR01 shard {shard_id} (64 pages x 700 packs) must be < 2 MiB, got {} B",
            pr_bytes.len()
        );
        backend
            .put(&page_codec::pack_shard_object_key(&pr_digest), &pr_bytes)
            .unwrap();
        pack_shards.insert(shard_id, pr_digest.clone());
        shard_blobs.insert(shard_id, (pr_bytes, pr_digest));
    }
    let shards_encode_dur = shards_started.elapsed();

    // Verify fast zero-intermediate-map decoding recovers all 44,800 packs on sample shards.
    let mut sample_set = std::collections::HashSet::new();
    let (sample_bytes, sample_digest) = &shard_blobs[&0];
    let dec_started = Instant::now();
    let sid = page_codec::decode_pack_shard_digests_into(
        sample_bytes,
        Some(sample_digest),
        &mut sample_set,
    )
    .unwrap();
    let one_shard_dec_dur = dec_started.elapsed();
    assert_eq!(sid, 0);
    assert_eq!(sample_set.len(), (page_codec::PACK_SHARD_PAGES * PACKS_PER_PAGE) as usize);

    // Build full 4,096-page L1DirBlock with lean ColdPageRefs + 64 pack_shards.
    let mut lean_pages = BTreeMap::new();
    for pid in 0..PAGES_IN_L1 {
        lean_pages.insert(
            pid,
            page_codec::ColdPageRef {
                digest: format!("{pid:064x}"),
                compressed_len: 120_000,
                inode_count: 4096,
                logical_bytes: 4096 * 4096,
                pack_digests: Vec::new(),
            },
        );
    }
    let l1_block = L1DirBlock {
        v: VERSION_V3,
        dir_id: 0,
        pages: lean_pages,
        pack_shards: pack_shards.clone(),
    };
    let l1_json = serde_json::to_vec(&l1_block).unwrap();
    let l1_enc_started = Instant::now();
    let l1_encoded = checkpoint_codec::encode_v3(&l1_block, 64 << 20).unwrap();
    let l1_enc_dur = l1_enc_started.elapsed();
    assert!(
        l1_json.len() < 1024 * 1024,
        "full 4096-page L1DirBlock uncompressed JSON must be < 1 MiB, got {} B",
        l1_json.len()
    );
    assert!(
        l1_encoded.len() < 512 * 1024,
        "full 4096-page L1DirBlock encoded size must be < 512 KiB, got {} B",
        l1_encoded.len()
    );

    let l1_decoded: L1DirBlock = checkpoint_codec::decode_v3(&l1_encoded, 64 << 20).unwrap();
    assert_eq!(l1_decoded.pages.len(), 4096);
    assert_eq!(l1_decoded.pack_shards.len(), 64);

    // Load into ColdPageDirectory: verify RAM drops inline packs completely!
    let mut cold_dir = ColdPageDirectory::new();
    cold_dir.insert_l1_block(&l1_decoded).unwrap();
    assert_eq!(cold_dir.page_count(), 4096);
    assert_eq!(cold_dir.inline_pack_ref_count(), 0);
    assert_eq!(cold_dir.all_pack_shard_digests().len(), 64);
    let dir_mem = cold_dir.estimated_memory_bytes();
    assert!(
        dir_mem < 512 * 1024,
        "ColdPageDirectory for full 4096-page L1 block must stay < 512 KiB in RAM, got {dir_mem} B"
    );

    // End-to-end DTFSC003 checkpoint on a 4,096-page Fs (page 0 hot + 4,095 pages cold + 64 shards):
    // dirty page 0 with 700 unique packs and run full prepare -> encode -> publish -> finish!
    let limits = Limits {
        memory_bytes: 512 << 20,
        hot_bytes: 32 << 20,
        inflight_bytes: 16 << 20,
        metadata_bytes: 64 << 20,
        max_inodes: 100_000_000,
        cold_metadata_enabled: true,
        hot_inode_pages_max: 4,
        ..Limits::default()
    };
    let chunks = Arc::new(
        Chunks::new(
            tmp.0.join("cache"),
            backend.clone(),
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap(),
    );

    // Put a valid page 0 on BOS and build a valid DTFSC003 root so we can recover() cleanly.
    let root = Identity::root();
    let mut page0_map = BTreeMap::new();
    let root_node = crate::model::Inode::new(1, Kind::Dir, 0o755, &root);
    page0_map.insert(1u64, Arc::new(root_node));
    let (p0_bytes, mut p0_ref) = page_codec::encode_page_zstd(0, &page0_map).unwrap();
    backend
        .put(&page_codec::page_object_key(&p0_ref.digest), &p0_bytes)
        .unwrap();
    p0_ref.pack_digests.clear();

    let mut boot_l1 = l1_block;
    boot_l1.pages.insert(0, p0_ref);
    let boot_l1_bytes = checkpoint_codec::encode_v3(&boot_l1, 64 << 20).unwrap();
    let boot_l1_digest = digest(&boot_l1_bytes);
    backend
        .put(&page_codec::dir_block_object_key(&boot_l1_digest), &boot_l1_bytes)
        .unwrap();
    let boot_manifest = CheckpointManifestV3 {
        v: VERSION_V3,
        minor: WRITE_MINOR_V3,
        schema: 1,
        generation: 100,
        next_ino: 2,
        root: 1,
        total_inodes: 1 + 4095 * 4096,
        logical_file_bytes: 4095 * 4096 * 4096,
        dir_blocks: vec![DirBlockRef {
            dir_id: 0,
            digest: boot_l1_digest,
            page_count: 4096,
            inode_count: 1 + 4095 * 4096,
            logical_bytes: 4095 * 4096 * 4096,
            bytes: boot_l1_bytes.len() as u64,
        }],
        snapshots: BTreeMap::new(),
        quotas: BTreeMap::new(),
        list_limits: BTreeMap::new(),
        dialect: None,
    };
    let boot_manifest_bytes = checkpoint_codec::encode_v3(&boot_manifest, 64 << 20).unwrap();
    let boot_manifest_digest = digest(&boot_manifest_bytes);
    backend
        .put(&format!("metadata/{boot_manifest_digest}"), &boot_manifest_bytes)
        .unwrap();
    backend
        .put("metadata/current", boot_manifest_digest.as_bytes())
        .unwrap();

    let mut fs = Fs::new(chunks, limits).unwrap();
    // Stage shard 0 locally as on a warm production server (meta-stage worker is started by Fs::new).
    fs.chunks
        .stage_metadata_blob(&shard_blobs[&0].1, &shard_blobs[&0].0);
    assert!(fs.recover().unwrap());
    assert_eq!(fs.cold_meta_stats().cold_pages, 4095);
    assert_eq!(fs.tree.inodes.cold_directory().inline_pack_ref_count(), 0);

    // Dirty page 0 by creating a file with an inline packed chunk and run incremental checkpoint!
    let f = fs.create("/hot0", Kind::File, 0o644, &root, None).unwrap();
    let (pack, writes) = build_and_upload_pack(backend.as_ref(), &[(f.ino, b"hot-pack-0".to_vec())]);
    fs.commit_data_batch(
        &DirectCommitBatchRequest {
            mount_id: 1,
            claim_epoch: 1,
            lease_id: None,
            packs: vec![pack],
            standalone_digests: Vec::new(),
            writes,
        },
        &root,
    )
    .unwrap();

    counting.reset();
    let cap_started = Instant::now();
    let mut task = fs.prepare_checkpoint().unwrap().expect("dirty work");
    let cap_dur = cap_started.elapsed();
    let (res, timings) = task.persist_timed();
    res.unwrap();
    fs.commit_checkpoint(task.generation(), true);

    assert_eq!(counting.pg_puts(), 1, "must upload ONLY dirty page 0");
    assert_eq!(counting.pr_puts(), 1, "must upload ONLY dirty shard 0");
    assert_eq!(counting.pr_gets(), 0, "warm staged shard 0 must avoid BOS GET on checkpoint");
    assert_eq!(counting.pd_puts(), 1, "must upload ONLY L1 dir block 0");
    assert_eq!(fs.tree.inodes.cold_directory().inline_pack_ref_count(), 0);
    // Verify published L1 block on BOS stays < 1 MiB.
    let new_root_hex = String::from_utf8(backend.get("metadata/current", 128).unwrap()).unwrap();
    let new_manifest: CheckpointManifestV3 = checkpoint_codec::decode_v3(
        &backend.get(&format!("metadata/{new_root_hex}"), 64 << 20).unwrap(),
        64 << 20,
    )
    .unwrap();
    assert_eq!(new_manifest.dir_blocks.len(), 1);
    assert!(
        new_manifest.dir_blocks[0].bytes < 512 * 1024,
        "published 4096-page L1DirBlock must stay < 512 KiB, got {} B",
        new_manifest.dir_blocks[0].bytes
    );

    eprintln!(
        "4096-page x 700-pack/page (2,867,200 pack refs) scale summary:\n\
         \x20 l1_json={} B l1_encoded={} B l1_enc={:?} dir_ram={} B\n\
         \x20 64_shards_total={} B max_shard={} B 64_shards_enc={:?} 1_shard_dec={:?}\n\
         \x20 live_ckpt capture={:?} encode={:?} seg_enc={:?}",
        l1_json.len(),
        l1_encoded.len(),
        l1_enc_dur,
        dir_mem,
        total_shard_bytes,
        max_shard_bytes,
        shards_encode_dur,
        one_shard_dec_dur,
        cap_dur,
        timings.encode,
        timings.segment_encode,
    );
}

#[test]
fn test_7_legacy_inline_pack_digests_backward_compat_and_incremental_shard_migration() {
    let tmp = TempDir::new("legacy-compat");
    let raw_backend: Arc<dyn Backend> =
        Arc::new(FileBackend::new(tmp.0.join("objects")).unwrap());
    let counting = CountingBackend::new(raw_backend);
    let backend: Arc<dyn Backend> = counting.clone();
    let root = Identity::root();

    // Hand-craft a legacy DTFSC003 checkpoint (pack_shards EMPTY, inline ColdPageRef.pack_digests populated)
    // spanning 2 pack shards inside L1 dir_id=0:
    //   - shard 0: page 0 (root + file f0 -> pack_p0) and page 1 (file f1 -> pack_p1)
    //   - shard 1: page 64 (file f64 -> pack_p64)
    let ino_f0 = 2u64; // page 0
    let ino_f1 = (1u64 << INODE_PAGE_SHIFT) + 5; // page 1 (shard 0)
    let ino_f64 = (64u64 << INODE_PAGE_SHIFT) + 7; // page 64 (shard 1)

    let (pack_p0, _) = build_and_upload_pack(backend.as_ref(), &[(ino_f0, b"legacy-p0".to_vec())]);
    let (pack_p1, _) = build_and_upload_pack(backend.as_ref(), &[(ino_f1, b"legacy-p1".to_vec())]);
    let (pack_p64, _) =
        build_and_upload_pack(backend.as_ref(), &[(ino_f64, b"legacy-p64".to_vec())]);

    let make_packed_file = |ino: u64, name: &str, pack: &DirectPackCommit| -> Arc<crate::model::Inode> {
        let mut node = crate::model::Inode::new(ino, Kind::File, 0o644, &root);
        node.parent = 1;
        node.name = name.to_owned();
        node.stat.size = u64::from(pack.members[0].len);
        Arc::make_mut(&mut node.chunks).insert(0, pack.members[0].id.clone());
        Arc::make_mut(&mut node.packed_chunks).insert(
            0,
            PackedLocation {
                pack: pack.pack.clone(),
                offset: pack.members[0].offset,
                len: pack.members[0].len,
            },
        );
        Arc::new(node)
    };

    let mut root_node = crate::model::Inode::new(1, Kind::Dir, 0o755, &root);
    Arc::make_mut(&mut root_node.children).insert("f0".to_owned(), ino_f0);
    Arc::make_mut(&mut root_node.children).insert("f1".to_owned(), ino_f1);
    Arc::make_mut(&mut root_node.children).insert("f64".to_owned(), ino_f64);

    let mut p0_inodes = BTreeMap::new();
    p0_inodes.insert(1, Arc::new(root_node));
    p0_inodes.insert(ino_f0, make_packed_file(ino_f0, "f0", &pack_p0));
    let mut p1_inodes = BTreeMap::new();
    p1_inodes.insert(ino_f1, make_packed_file(ino_f1, "f1", &pack_p1));
    let mut p64_inodes = BTreeMap::new();
    p64_inodes.insert(ino_f64, make_packed_file(ino_f64, "f64", &pack_p64));

    let (p0_bytes, p0_ref) = page_codec::encode_page_zstd(0, &p0_inodes).unwrap();
    let (p1_bytes, p1_ref) = page_codec::encode_page_zstd(1, &p1_inodes).unwrap();
    let (p64_bytes, p64_ref) = page_codec::encode_page_zstd(64, &p64_inodes).unwrap();
    assert_eq!(p0_ref.pack_digests, vec![pack_p0.pack.clone()]);
    assert_eq!(p1_ref.pack_digests, vec![pack_p1.pack.clone()]);
    assert_eq!(p64_ref.pack_digests, vec![pack_p64.pack.clone()]);

    backend.put(&page_codec::page_object_key(&p0_ref.digest), &p0_bytes).unwrap();
    backend.put(&page_codec::page_object_key(&p1_ref.digest), &p1_bytes).unwrap();
    backend.put(&page_codec::page_object_key(&p64_ref.digest), &p64_bytes).unwrap();

    // Legacy L1DirBlock JSON without `pack_shards` field at all (tests #[serde(default)] too!).
    let mut legacy_pages = BTreeMap::new();
    legacy_pages.insert(0, p0_ref);
    legacy_pages.insert(1, p1_ref);
    legacy_pages.insert(64, p64_ref);
    let legacy_l1_json = serde_json::json!({
        "v": VERSION_V3,
        "dir_id": 0,
        "pages": legacy_pages,
    });
    let legacy_l1_bytes = checkpoint_codec::encode_v3(&legacy_l1_json, 16 << 20).unwrap();
    let legacy_l1_digest = digest(&legacy_l1_bytes);
    backend
        .put(&page_codec::dir_block_object_key(&legacy_l1_digest), &legacy_l1_bytes)
        .unwrap();

    let legacy_manifest = CheckpointManifestV3 {
        v: VERSION_V3,
        minor: WRITE_MINOR_V3,
        schema: 1,
        generation: 10,
        next_ino: ino_f64 + 1,
        root: 1,
        total_inodes: 4,
        logical_file_bytes: 28,
        dir_blocks: vec![DirBlockRef {
            dir_id: 0,
            digest: legacy_l1_digest,
            page_count: 3,
            inode_count: 4,
            logical_bytes: 28,
            bytes: legacy_l1_bytes.len() as u64,
        }],
        snapshots: BTreeMap::new(),
        quotas: BTreeMap::new(),
        list_limits: BTreeMap::new(),
        dialect: None,
    };
    let legacy_manifest_bytes = checkpoint_codec::encode_v3(&legacy_manifest, 16 << 20).unwrap();
    let legacy_manifest_digest = digest(&legacy_manifest_bytes);
    backend
        .put(&format!("metadata/{legacy_manifest_digest}"), &legacy_manifest_bytes)
        .unwrap();
    backend
        .put("metadata/current", legacy_manifest_digest.as_bytes())
        .unwrap();

    let limits = Limits {
        memory_bytes: 256 << 20,
        hot_bytes: 32 << 20,
        inflight_bytes: 16 << 20,
        metadata_bytes: 16 << 20,
        max_inodes: 1_000_000,
        cold_metadata_enabled: true,
        hot_inode_pages_max: 2,
        ..Limits::default()
    };
    let chunks1 = Arc::new(
        Chunks::new(tmp.0.join("cache1"), backend.clone(), limits.hot_bytes, limits.disk_bytes)
            .unwrap(),
    );
    let mut fs1 = Fs::new(chunks1, limits.clone()).unwrap();
    assert!(fs1.recover().unwrap());
    assert_eq!(fs1.checkpoint_read_format(), 3);
    assert!(fs1.tree.inodes.cold_directory().pack_shard_digest(0).is_none());
    assert!(fs1.tree.inodes.cold_directory().pack_shard_digest(1).is_none());
    assert_eq!(fs1.tree.inodes.cold_directory().inline_pack_ref_count(), 2); // pages 1 and 64 cold

    // Verify cold_safe_live_pack_digests + off-lock data GC retain all 3 legacy packs with 0 pg GETs!
    counting.reset();
    let safe1 = fs1.cold_safe_live_pack_digests().unwrap();
    let off1 = derive_live_backend_data_keys_off_lock(&fs1.snapshot_live_data_inputs()).unwrap();
    assert_eq!(counting.pg_gets(), 0);
    for p in [&pack_p0.pack, &pack_p1.pack, &pack_p64.pack] {
        assert!(safe1.contains(p), "legacy pack {p} missing from cold_safe_live_pack_digests");
        assert!(off1.contains(&format!("group-packs/{p}")));
    }

    // Now fault page 1 (in shard 0) and overwrite f1 with a new pack; leave page 0 clean hot and page 64 cold untouched!
    let err = fs1.stat(ino_f1).unwrap_err();
    assert!(err.is_page_fault());
    load_fault_pages(&mut fs1, backend.as_ref(), err.fault_pages());
    let (pack_p1_new, writes_p1_new) =
        build_and_upload_pack(backend.as_ref(), &[(ino_f1, b"migrated-p1-new".to_vec())]);
    fs1.commit_data_batch(
        &DirectCommitBatchRequest {
            mount_id: 1,
            claim_epoch: 1,
            lease_id: None,
            packs: vec![pack_p1_new.clone()],
            standalone_digests: Vec::new(),
            writes: writes_p1_new,
        },
        &root,
    )
    .unwrap();

    counting.reset();
    fs1.sync().unwrap();
    assert_eq!(counting.pg_puts(), 1, "only dirty page 1 uploaded");
    assert_eq!(counting.pr_puts(), 1, "only dirty shard 0 migrated to DTFSPR01");
    assert!(fs1.tree.inodes.cold_directory().pack_shard_digest(0).is_some());
    assert!(fs1.tree.inodes.cold_directory().pack_shard_digest(1).is_none());
    // Only untouched legacy shard 1 (page 64) retains an inline pack_ref in RAM!
    assert_eq!(fs1.tree.inodes.cold_directory().inline_pack_ref_count(), 1);

    // Inspect published L1DirBlock on BOS directly:
    let cur_hex = String::from_utf8(backend.get("metadata/current", 128).unwrap()).unwrap();
    let cur_manifest: CheckpointManifestV3 = checkpoint_codec::decode_v3(
        &backend.get(&format!("metadata/{cur_hex}"), 16 << 20).unwrap(),
        16 << 20,
    )
    .unwrap();
    let cur_l1: L1DirBlock = checkpoint_codec::decode_v3(
        &backend
            .get(
                &page_codec::dir_block_object_key(&cur_manifest.dir_blocks[0].digest),
                16 << 20,
            )
            .unwrap(),
        16 << 20,
    )
    .unwrap();
    assert!(cur_l1.pack_shards.contains_key(&0), "dirty shard 0 must be in pack_shards");
    assert!(!cur_l1.pack_shards.contains_key(&1), "untouched legacy shard 1 must remain unmigrated");
    assert!(cur_l1.pages[&0].pack_digests.is_empty(), "migrated shard 0 page 0 must be lean");
    assert!(cur_l1.pages[&1].pack_digests.is_empty(), "migrated shard 0 page 1 must be lean");
    assert_eq!(
        cur_l1.pages[&64].pack_digests,
        vec![pack_p64.pack.clone()],
        "untouched legacy shard 1 page 64 must preserve inline pack_digests"
    );

    // Cold-boot a fresh Fs from the partially-migrated checkpoint and verify GC!
    let chunks2 = Arc::new(
        Chunks::new(tmp.0.join("cache2"), backend.clone(), limits.hot_bytes, limits.disk_bytes)
            .unwrap(),
    );
    let mut fs2 = Fs::new(chunks2, limits).unwrap();
    assert!(fs2.recover().unwrap());
    counting.reset();
    let safe2 = fs2.cold_safe_live_pack_digests().unwrap();
    let off2 = derive_live_backend_data_keys_off_lock(&fs2.snapshot_live_data_inputs()).unwrap();
    assert_eq!(counting.pg_gets(), 0);
    for p in [&pack_p0.pack, &pack_p1_new.pack, &pack_p64.pack] {
        assert!(safe2.contains(p), "live pack {p} must be retained after partial migration");
        assert!(off2.contains(&format!("group-packs/{p}")));
    }
    assert!(
        !safe2.contains(&pack_p1.pack),
        "replaced old pack_p1 should no longer be referenced in migrated shard 0"
    );
}

#[test]
fn test_8_pack_shards_metadata_gc_data_gc_local_cache_and_fail_closed() {
    let tmp = TempDir::new("pr-gc-failclosed");
    let raw_backend: Arc<dyn Backend> =
        Arc::new(FileBackend::new(tmp.0.join("objects")).unwrap());
    // Named "s3" so Chunks::stage_metadata_blob & read_staged_metadata exercise local NVMe caching!
    let counting = CountingBackend::new_as_s3(raw_backend);
    let backend: Arc<dyn Backend> = counting.clone();
    let root = Identity::root();

    let limits = Limits {
        memory_bytes: 256 << 20,
        hot_bytes: 32 << 20,
        inflight_bytes: 16 << 20,
        metadata_bytes: 16 << 20,
        max_inodes: 1_000_000,
        cold_metadata_enabled: true,
        hot_inode_pages_max: 2,
        ..Limits::default()
    };
    let chunks1 = Arc::new(
        Chunks::new(tmp.0.join("cache1"), backend.clone(), limits.hot_bytes, limits.disk_bytes)
            .unwrap(),
    );
    let mut fs1 = Fs::new(chunks1, limits.clone()).unwrap();
    let dir = fs1.create("/d", Kind::Dir, 0o755, &root, None).unwrap();

    // Create files spanning shard 0 (pages 0, 1) and shard 1 (page 64).
    let f0 = fs1
        .create_node_at(dir.ino, "f0", Kind::File, 0o644, 0, None, &root, None)
        .unwrap();
    fs1.lease_inodes(4096).unwrap(); // pushes next_ino past page 0 -> page 1
    let f1 = fs1
        .create_node_at(dir.ino, "f1", Kind::File, 0o644, 0, None, &root, None)
        .unwrap();
    assert_eq!(f1.ino >> INODE_PAGE_SHIFT, 1);
    fs1.lease_inodes_from(1, 64 << INODE_PAGE_SHIFT).unwrap(); // pushes next_ino to page 64 (shard 1)
    let f64 = fs1
        .create_node_at(dir.ino, "f64", Kind::File, 0o644, 0, None, &root, None)
        .unwrap();
    assert_eq!(f64.ino >> INODE_PAGE_SHIFT, 64);

    let (pack0, w0) = build_and_upload_pack(backend.as_ref(), &[(f0.ino, b"s0-p0".to_vec())]);
    let (pack1_v1, w1) = build_and_upload_pack(backend.as_ref(), &[(f1.ino, b"s0-p1-v1".to_vec())]);
    let (pack64, w64) = build_and_upload_pack(backend.as_ref(), &[(f64.ino, b"s1-p64".to_vec())]);
    for (p, w) in [(pack0.clone(), w0), (pack1_v1.clone(), w1), (pack64.clone(), w64)] {
        fs1.commit_data_batch(
            &DirectCommitBatchRequest {
                mount_id: 1,
                claim_epoch: 1,
                lease_id: None,
                packs: vec![p],
                standalone_digests: Vec::new(),
                writes: w,
            },
            &root,
        )
        .unwrap();
    }
    fs1.sync().unwrap();

    let old_pr0 = fs1
        .tree
        .inodes
        .cold_directory()
        .pack_shard_digest(0)
        .expect("shard 0 must be persisted");
    let pr1 = fs1
        .tree
        .inodes
        .cold_directory()
        .pack_shard_digest(1)
        .expect("shard 1 must be persisted");
    assert_eq!(fs1.cold_meta_stats().cold_pages, 1); // 3 pages total, hot_max=2 -> 1 evicted

    // Mutate f1 (faulting page 1 if evicted) -> Checkpoint 2 supersedes old_pr0 with new_pr0 while keeping pr1!
    if let Err(e) = fs1.stat(f1.ino) {
        assert!(e.is_page_fault());
        load_fault_pages(&mut fs1, backend.as_ref(), e.fault_pages());
    }
    let (pack1_v2, w1_v2) =
        build_and_upload_pack(backend.as_ref(), &[(f1.ino, b"s0-p1-v2".to_vec())]);
    fs1.commit_data_batch(
        &DirectCommitBatchRequest {
            mount_id: 1,
            claim_epoch: 1,
            lease_id: None,
            packs: vec![pack1_v2.clone()],
            standalone_digests: Vec::new(),
            writes: w1_v2,
        },
        &root,
    )
    .unwrap();
    fs1.sync().unwrap();

    let new_pr0 = fs1
        .tree
        .inodes
        .cold_directory()
        .pack_shard_digest(0)
        .expect("shard 0 updated");
    assert_ne!(new_pr0, old_pr0);
    assert_eq!(
        fs1.tree.inodes.cold_directory().pack_shard_digest(1).as_deref(),
        Some(pr1.as_str())
    );

    // Plant an orphan metadata/pr/* and an orphan group-packs/*.
    let orphan_pr_key = page_codec::pack_shard_object_key(&"f".repeat(64));
    backend.put(&orphan_pr_key, b"orphan-pr").unwrap();
    let orphan_pack_key = format!("group-packs/{}", "e".repeat(64));
    backend.put(&orphan_pack_key, b"orphan-data-pack").unwrap();

    // 1. metadata-gc: retains live new_pr0 + pr1, reaps obsolete old_pr0 + orphan_pr_key!
    let live_meta = gc::metadata_live_keys(backend.as_ref(), 64 << 20).unwrap();
    let new_pr0_key = page_codec::pack_shard_object_key(&new_pr0);
    let old_pr0_key = page_codec::pack_shard_object_key(&old_pr0);
    let pr1_key = page_codec::pack_shard_object_key(&pr1);
    assert!(live_meta.contains(&new_pr0_key));
    assert!(live_meta.contains(&pr1_key));
    assert!(!live_meta.contains(&old_pr0_key));
    assert!(!live_meta.contains(&orphan_pr_key));
    let meta_rep = gc::sweep_metadata_prefix(backend.as_ref(), &live_meta, 128, false).unwrap();
    assert!(meta_rep.deleted >= 2);
    assert!(backend.exists(&new_pr0_key).unwrap());
    assert!(backend.exists(&pr1_key).unwrap());
    assert!(!backend.exists(&old_pr0_key).unwrap(), "obsolete pack shard must be reaped");
    assert!(!backend.exists(&orphan_pr_key).unwrap(), "orphan pack shard must be reaped");

    // 2. Warm local NVMe hit on fs1: data-gc does ZERO metadata/pg/* AND ZERO metadata/pr/* BOS GETs!
    // Give the async meta-stage worker a brief moment if needed, or verify staged files exist.
    assert!(fs1.chunks.read_staged_metadata(&new_pr0).is_some());
    assert!(fs1.chunks.read_staged_metadata(&pr1).is_some());
    counting.reset();
    let safe_warm = fs1.cold_safe_live_pack_digests().unwrap();
    let off_warm =
        derive_live_backend_data_keys_off_lock(&fs1.snapshot_live_data_inputs()).unwrap();
    assert_eq!(counting.pg_gets(), 0, "must NEVER fetch cold pages for data-gc");
    assert_eq!(counting.pr_gets(), 0, "warm local NVMe staged shards must avoid BOS GETs");
    for p in [&pack0.pack, &pack1_v2.pack, &pack64.pack] {
        assert!(safe_warm.contains(p));
        assert!(off_warm.contains(&format!("group-packs/{p}")));
    }

    // 3. Cold boot into empty local cache2: 1st data-gc fetches ONLY 2 metadata/pr/* (0 metadata/pg/*)
    //    and warms cache2; 2nd data-gc does 0 BOS GETs!
    let chunks2 = Arc::new(
        Chunks::new(tmp.0.join("cache2"), backend.clone(), limits.hot_bytes, limits.disk_bytes)
            .unwrap(),
    );
    let mut fs2 = Fs::new(chunks2, limits).unwrap();
    assert!(fs2.recover().unwrap());
    assert_eq!(fs2.cold_meta_stats().hot_pages, 1);
    assert_eq!(fs2.cold_meta_stats().cold_pages, 2);

    counting.reset();
    let off_cold_1 =
        derive_live_backend_data_keys_off_lock(&fs2.snapshot_live_data_inputs()).unwrap();
    assert_eq!(counting.pg_gets(), 0);
    assert_eq!(counting.pr_gets(), 2, "cold cache fetches both live DTFSPR01 shards once");
    for p in [&pack0.pack, &pack1_v2.pack, &pack64.pack] {
        assert!(off_cold_1.contains(&format!("group-packs/{p}")));
    }
    let listed_packs = backend.list_prefix("group-packs/").unwrap();
    let sweep = gc::plan_sweep(&off_cold_1, &listed_packs, 100).unwrap();
    assert!(sweep.delete.contains(&orphan_pack_key));
    assert!(sweep.delete.contains(&format!("group-packs/{}", pack1_v1.pack)));
    for p in [&pack0.pack, &pack1_v2.pack, &pack64.pack] {
        assert!(!sweep.delete.contains(&format!("group-packs/{p}")));
    }

    // 2nd off-lock data-gc hits local staged NVMe cache2 -> 0 BOS GETs!
    counting.reset();
    let off_cold_2 =
        derive_live_backend_data_keys_off_lock(&fs2.snapshot_live_data_inputs()).unwrap();
    assert_eq!(counting.pg_gets(), 0);
    assert_eq!(counting.pr_gets(), 0, "BOS miss must have staged shards to local NVMe");
    assert_eq!(off_cold_2, off_cold_1);

    // 4. Fail-closed verification: corrupting OR deleting a live metadata/pr/* aborts data-gc!
    fs2.chunks.remove_staged_metadata(&pr1);
    let orig_pr1_bytes = backend.get(&pr1_key, page_codec::PAGE_DECODE_MAX_BYTES).unwrap();
    let mut corrupt_pr1 = orig_pr1_bytes.clone();
    *corrupt_pr1.last_mut().unwrap() ^= 0xAA;
    backend.put(&pr1_key, &corrupt_pr1).unwrap();
    assert_eq!(
        fs2.cold_safe_live_pack_digests().unwrap_err().code,
        libc::EIO,
        "corrupt metadata/pr/* must fail closed with EIO"
    );
    assert_eq!(
        derive_live_backend_data_keys_off_lock(&fs2.snapshot_live_data_inputs())
            .unwrap_err()
            .code,
        libc::EIO,
        "off-lock data-gc must fail closed with EIO on corrupt metadata/pr/*"
    );

    // Deleting metadata/pr/* must fail closed with ENOENT!
    backend.delete_batch(&[pr1_key.clone()]).unwrap();
    assert_eq!(
        fs2.cold_safe_live_pack_digests().unwrap_err().code,
        libc::ENOENT,
        "missing metadata/pr/* must fail closed with ENOENT"
    );
    assert_eq!(
        derive_live_backend_data_keys_off_lock(&fs2.snapshot_live_data_inputs())
            .unwrap_err()
            .code,
        libc::ENOENT,
        "off-lock data-gc must fail closed with ENOENT on missing metadata/pr/*"
    );
}
