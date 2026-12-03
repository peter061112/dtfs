//! Header-only control fields for a binary read or write request.
use super::{raw_extent_upload::RawExtentUploads, Timings};
use dtfs_core::{
    fs::{RawExtentData, RawPageWrite},
    model::{Identity, CHUNK},
    Error, Result,
};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    sync::{atomic::Ordering, Arc},
};

pub const PATH: &str = "/api/v1/data";
pub const MIME: &str = "application/octet-stream";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Read,
    Write,
}

#[derive(Clone, Copy, Debug)]
pub struct DataRequest {
    pub operation: Operation,
    pub inode: u64,
    pub handle: Option<u64>,
    pub offset: u64,
    pub size: usize,
}

fn number(headers: &BTreeMap<String, String>, key: &str) -> Result<u64> {
    headers
        .get(key)
        .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Error::new(libc::EINVAL, format!("invalid {key}")))
}

pub(super) fn reservation_bytes(payload: usize) -> Result<u64> {
    // A batch holds its full input and reuses the active item's scratch.
    // The separate hot cache budget covers cached chunks.
    (payload as u64)
        .checked_add(4 * dtfs_core::model::CHUNK as u64 + 65536)
        .ok_or_else(|| Error::new(libc::E2BIG, "raw request reservation overflow"))
}

impl DataRequest {
    pub fn parse(headers: &BTreeMap<String, String>, body_len: usize, max: usize) -> Result<Self> {
        if headers.get("content-type").map(String::as_str) != Some(MIME)
            || !headers.contains_key("content-length")
        {
            return Err(Error::new(libc::EINVAL, "binary data framing required"));
        }
        let operation = match headers.get("x-dtfs-io").map(String::as_str) {
            Some("read") => Operation::Read,
            Some("write") => Operation::Write,
            _ => return Err(Error::new(libc::EINVAL, "invalid data operation")),
        };
        let inode = number(headers, "x-dtfs-inode")?;
        let handle = headers
            .contains_key("x-dtfs-handle")
            .then(|| number(headers, "x-dtfs-handle"))
            .transpose()?
            .filter(|handle| *handle != 0);
        let offset = number(headers, "x-dtfs-offset")?;
        let size = number(headers, "x-dtfs-size")?;
        if size > max as u64 {
            return Err(Error::new(libc::EFBIG, "data request exceeds bound"));
        }
        let size = size as usize;
        let expected_len = if operation == Operation::Write {
            size
        } else {
            0
        };
        if body_len != expected_len {
            return Err(Error::new(libc::EINVAL, "binary body length mismatch"));
        }
        Ok(Self {
            operation,
            inode,
            handle,
            offset,
            size,
        })
    }
}

pub(super) fn write<'a>(
    io: DataRequest,
    data: Vec<u8>,
    user: &Identity,
    timings: &Timings,
    uploads: Option<&RawExtentUploads>,
    acquire: impl FnMut() -> Result<super::FsWriteGuard<'a>>,
) -> Result<usize> {
    write_with_mtime(
        io,
        data,
        dtfs_core::model::WriteMtime::Now,
        user,
        timings,
        uploads,
        acquire,
    )
}

pub(super) fn write_with_mtime<'a>(
    io: DataRequest,
    data: Vec<u8>,
    mtime: dtfs_core::model::WriteMtime,
    user: &Identity,
    timings: &Timings,
    uploads: Option<&RawExtentUploads>,
    acquire: impl FnMut() -> Result<super::FsWriteGuard<'a>>,
) -> Result<usize> {
    write_impl(
        io,
        Cow::Owned(data),
        mtime,
        user,
        timings,
        uploads,
        acquire,
        true,
    )
}

pub(super) fn write_batch_item<'a>(
    io: DataRequest,
    data: &[u8],
    user: &Identity,
    timings: &Timings,
    acquire: impl FnMut() -> Result<super::FsWriteGuard<'a>>,
) -> Result<usize> {
    // Keep the existing per-item page path and its single admission.
    write_impl(
        io,
        Cow::Borrowed(data),
        dtfs_core::model::WriteMtime::Now,
        user,
        timings,
        None,
        acquire,
        false,
    )
}

fn write_impl<'a>(
    io: DataRequest,
    mut data: Cow<'_, [u8]>,
    mtime: dtfs_core::model::WriteMtime,
    user: &Identity,
    timings: &Timings,
    uploads: Option<&RawExtentUploads>,
    mut acquire: impl FnMut() -> Result<super::FsWriteGuard<'a>>,
    spill_outside_lock: bool,
) -> Result<usize> {
    let shared = match &mut data {
        Cow::Owned(bytes)
            if spill_outside_lock && bytes.len() == CHUNK && io.offset % CHUNK as u64 == 0 =>
        {
            // Keep the receive allocation available to the fallback after a
            // staged write, and share its ownership with the hot cache.
            Some(Arc::new(std::mem::take(bytes)))
        }
        _ => None,
    };
    let data = shared.as_deref().map_or(data.as_ref(), Vec::as_slice);
    let extent = shared.as_ref().and_then(|bytes| {
        let _hash_timing = timings.raw_extent_hash.timer();
        RawExtentData::from_shared(io.offset, bytes)
    });
    let mut fs = acquire()?;
    let _write_timing = timings.raw_write.timer();
    if let Some(extent) = extent {
        if let Some(prepared) =
            fs.prepare_raw_extent_write(io.inode, io.offset, extent, user, io.handle)?
        {
            drop(fs);
            let staged = {
                let _stage_timing = timings.raw_extent_stage.timer();
                prepared.store()
            };
            if staged.used_volatile() {
                timings
                    .raw_extent_volatile_stages
                    .fetch_add(1, Ordering::Relaxed);
            }
            let upload_digest = uploads
                .and_then(|_| staged.volatile_digest())
                .map(str::to_owned);
            // The same deadline and write admission apply after the local I/O.
            fs = acquire()?;
            if let Some(written) =
                fs.with_write_mtime(mtime, |fs| fs.commit_raw_extent_write(staged, user, io.handle))?
            {
                drop(fs);
                if let Some((uploads, digest)) = uploads.zip(upload_digest) {
                    uploads.submit(digest);
                }
                return Ok(written);
            }
        }
    }
    if spill_outside_lock {
        match fs.with_write_mtime(mtime, |fs| {
            fs.begin_raw_page_write(io.inode, io.offset, data, user, io.handle)
        })? {
            RawPageWrite::Finished(written) => return Ok(written),
            RawPageWrite::Spill(spill) => {
                drop(fs);
                let staged = {
                    let _spill_timing = timings.raw_page_spill.timer();
                    spill.store()
                };
                // A local spill prepares bytes only. The same admission path must
                // still authorize the write before the namespace can change.
                fs = acquire()?;
                if let Some(written) =
                    fs.with_write_mtime(mtime, |fs| fs.commit_raw_page_spill(staged, user, io.handle))?
                {
                    return Ok(written);
                }
            }
            RawPageWrite::Fallback => {}
        }
    }
    if let Some(plan) =
        fs.prepare_group_overwrite(io.inode, io.offset, data.len(), user, io.handle)?
    {
        drop(fs);
        let loaded = {
            let _prepare_timing = timings.raw_group_prepare.timer();
            plan.load(data)
        };
        // Reacquire write admission before committing. The wait lane also
        // checks its deadline here, while the operation can still be rejected.
        fs = acquire()?;
        if let Some(written) =
            fs.with_write_mtime(mtime, |fs| fs.commit_group_overwrite(loaded, user, io.handle))?
        {
            return Ok(written);
        }
    }
    if let Some(plan) =
        fs.prepare_raw_group_compaction(io.inode, io.offset, data.len(), user, io.handle)?
    {
        drop(fs);
        let loaded = {
            let _timing = timings.raw_group_compaction_load.timer();
            plan.load()
        };
        fs = acquire()?;
        fs.commit_raw_group_compaction(loaded, io.inode, io.offset, data.len(), user, io.handle)?;
    }
    if let Some(plan) = fs.prepare_raw_group_fallback(io.inode, io.offset, data, user, io.handle)? {
        drop(fs);
        let loaded = {
            let _timing = timings.raw_group_fallback_load.timer();
            plan.load()
        };
        // The synthesized extent is safe only against the pinned version.
        // Reacquire normal admission before validating it and publishing.
        fs = acquire()?;
        if let Some(written) =
            fs.with_write_mtime(mtime, |fs| fs.commit_raw_group_fallback(loaded, user, io.handle))?
        {
            return Ok(written);
        }
    }
    fs.with_write_mtime(mtime, |fs| {
        fs.write_without_group_compaction(io.inode, io.offset, data, user, io.handle)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtfs_core::{
        model::{Kind, Limits},
        storage::{Backend, Chunks, FileBackend},
    };
    use std::{
        cell::Cell,
        path::PathBuf,
        sync::{atomic::Ordering, mpsc, Arc, Mutex},
        time::{Duration, Instant},
    };

    type ReadGate = (mpsc::SyncSender<()>, mpsc::Receiver<()>);

    struct GatedBackend {
        inner: FileBackend,
        gate: Mutex<Option<ReadGate>>,
    }

    impl Backend for GatedBackend {
        fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
            if key.starts_with("group-packs/") {
                let gate = self.gate.lock().unwrap().take();
                if let Some((started, resume)) = gate {
                    started.send(()).unwrap();
                    resume
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|_| Error::new(libc::ETIMEDOUT, "group read gate timed out"))?;
                }
            }
            self.inner.get(key, max)
        }

        fn put(&self, key: &str, value: &[u8]) -> Result<()> {
            self.inner.put(key, value)
        }

        fn name(&self) -> &str {
            "gated-file"
        }
    }

    struct ColdGroup {
        root: PathBuf,
        backend: Arc<GatedBackend>,
        fs: super::super::FsCell,
        io: DataRequest,
    }

    impl ColdGroup {
        fn new(user: &Identity) -> Self {
            Self::with_limits(
                user,
                Limits {
                    packed_overwrites: true,
                    grouped_overwrites: true,
                    volatile_packed_writes: true,
                    checkpoint_group_packs: true,
                    ..Limits::default()
                },
            )
        }

        fn with_limits(user: &Identity, limits: Limits) -> Self {
            Self::configured(user, limits, |_, _| {})
        }

        fn configured(
            user: &Identity,
            limits: Limits,
            seed: impl FnOnce(&mut dtfs_core::fs::Fs, u64),
        ) -> Self {
            let root =
                std::env::temp_dir().join(format!("dtfs-raw-group-{}", rand::random::<u64>()));
            std::fs::create_dir(&root).unwrap();
            let backend = Arc::new(GatedBackend {
                inner: FileBackend::new(root.join("objects")).unwrap(),
                gate: Mutex::new(None),
            });
            let open = |cache| {
                let chunks = Chunks::new(
                    root.join(cache),
                    backend.clone(),
                    limits.hot_bytes,
                    limits.disk_bytes,
                )
                .unwrap();
                dtfs_core::fs::Fs::new(Arc::new(chunks), limits.clone()).unwrap()
            };
            let mut warm = open("warm");
            let inode = warm
                .create("/test", Kind::File, 0o600, user, None)
                .unwrap()
                .ino;
            warm.write(inode, 0, &vec![1; CHUNK], user, None).unwrap();
            warm.write(inode, 0, &[2; 4096], user, None).unwrap();
            seed(&mut warm, inode);
            warm.sync().unwrap();
            drop(warm);
            let mut cold = open("cold");
            assert!(cold.recover().unwrap());
            let handle = Some(cold.open(inode, libc::O_WRONLY, user).unwrap());
            Self {
                root,
                backend,
                fs: super::super::FsCell::new(cold),
                io: DataRequest {
                    operation: Operation::Write,
                    inode,
                    handle,
                    offset: 0,
                    size: 4096,
                },
            }
        }

        fn page_spill(user: &Identity) -> Self {
            Self::with_limits(
                user,
                Limits {
                    packed_overwrites: true,
                    grouped_overwrites: true,
                    page_overwrites: true,
                    volatile_packed_writes: true,
                    checkpoint_group_packs: true,
                    hot_bytes: CHUNK as u64,
                    ..Limits::default()
                },
            )
        }
    }

    impl Drop for ColdGroup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn saturated_raw_target_pack_get_does_not_hold_the_namespace() {
        const GROUP: u64 = 16 << 10;
        let user = Identity::root();
        let fixture = ColdGroup::configured(
            &user,
            Limits {
                packed_overwrites: true,
                grouped_overwrites: true,
                checkpoint_group_packs: true,
                compact_group_overwrites: true,
                metadata_bytes: 48 * 768,
                ..Limits::default()
            },
            |fs, inode| {
                for group in 1..48u64 {
                    fs.write(inode, group * GROUP, &[3; 4096], &user, None)
                        .unwrap();
                }
            },
        );
        // Every reference belongs to this target extent, so there is no
        // independent donor to compact before the ordinary fallback.
        let io = DataRequest {
            offset: 48 * GROUP,
            ..fixture.io
        };
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = mpsc::sync_channel(1);
        *fixture.backend.gate.lock().unwrap() = Some((started_tx, resume_rx));
        let timings = Timings::default();
        std::thread::scope(|scope| {
            let pending = scope.spawn(|| {
                write(io, vec![7; 4096], &user, &timings, None, || {
                    let fs = fixture.fs.lock()?;
                    fs.admit_write()?;
                    Ok(fs)
                })
            });
            started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let fs = fixture
                .fs
                .try_lock()
                .expect("target pack GET must not hold the Fs lock");
            assert_eq!(fs.stat(io.inode).unwrap().size, CHUNK as u64);
            drop(fs);
            resume_tx.send(()).unwrap();
            assert_eq!(pending.join().unwrap().unwrap(), 4096);
        });
        assert_eq!(
            timings
                .raw_group_fallback_load
                .count
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            timings
                .raw_group_compaction_load
                .count
                .load(Ordering::Relaxed),
            0
        );
        let fs = fixture.fs.lock().unwrap();
        assert_eq!(fs.group_overwrite_stats().full_fallbacks, 1);
        assert_eq!(
            fs.read(io.inode, 47 * GROUP, 4096, &user, false).unwrap(),
            [3; 4096]
        );
        assert_eq!(
            fs.read(io.inode, io.offset, 4096, &user, false).unwrap(),
            [7; 4096]
        );
    }

    #[test]
    fn cold_group_write_releases_fs_lock_and_preserves_an_intervening_page() {
        let user = Identity::root();
        let fixture = ColdGroup::new(&user);
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = mpsc::sync_channel(1);
        *fixture.backend.gate.lock().unwrap() = Some((started_tx, resume_rx));
        let timings = Timings::default();
        std::thread::scope(|scope| {
            let pending = scope.spawn(|| {
                write(fixture.io, vec![3; 4096], &user, &timings, None, || {
                    fixture.fs.lock()
                })
            });
            started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let mut fs = fixture
                .fs
                .try_lock()
                .expect("backend GET must not hold the Fs lock");
            fs.write(fixture.io.inode, 4096, &[4; 4096], &user, fixture.io.handle)
                .unwrap();
            drop(fs);
            resume_tx.send(()).unwrap();
            assert_eq!(pending.join().unwrap().unwrap(), 4096);
        });
        let fs = fixture.fs.lock().unwrap();
        let data = fs.read(fixture.io.inode, 0, 8192, &user, false).unwrap();
        assert_eq!(&data[..4096], &[3; 4096]);
        assert_eq!(&data[4096..], &[4; 4096]);
        assert_eq!(timings.raw_group_prepare.count.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn expired_reacquisition_cannot_publish_loaded_group() {
        let user = Identity::root();
        let fixture = ColdGroup::new(&user);
        let timings = Timings::default();
        let acquisitions = Cell::new(0);
        let generation = fixture.fs.lock().unwrap().tree().generation;
        let err = write(fixture.io, vec![3; 4096], &user, &timings, None, || {
            acquisitions.set(acquisitions.get() + 1);
            let deadline = if acquisitions.get() == 1 {
                Instant::now() + Duration::from_secs(5)
            } else {
                Instant::now()
            };
            super::super::raw_wait::admitted_fs(&fixture.fs, deadline)
        })
        .unwrap_err();
        assert_eq!(err.code, libc::EAGAIN);
        assert_eq!(acquisitions.get(), 2);
        assert_eq!(timings.raw_group_prepare.count.load(Ordering::Relaxed), 1);
        let fs = fixture.fs.lock().unwrap();
        assert_eq!(fs.tree().generation, generation);
        assert_eq!(
            fs.read(fixture.io.inode, 0, 4096, &user, false).unwrap(),
            [2; 4096]
        );
    }

    #[test]
    fn spilled_page_bytes_wait_for_reacquired_write_admission() {
        let user = Identity::root();
        for reject in [false, true] {
            let fixture = ColdGroup::page_spill(&user);
            let timings = Timings::default();
            let acquisitions = Cell::new(0);
            let (generation, disk) = {
                let fs = fixture.fs.lock().unwrap();
                (fs.tree().generation, fs.chunks.disk_used())
            };
            let result = write(fixture.io, vec![3; 4096], &user, &timings, None, || {
                let attempt = acquisitions.get() + 1;
                acquisitions.set(attempt);
                if attempt == 2 {
                    let fs = fixture
                        .fs
                        .try_lock()
                        .expect("page spill must release the Fs lock");
                    assert_eq!(fs.tree().generation, generation);
                    assert_eq!(fs.chunks.disk_used(), disk + 4096);
                    assert_eq!(
                        fs.read(fixture.io.inode, 0, 4096, &user, false).unwrap(),
                        [2; 4096]
                    );
                }
                let deadline = if attempt == 2 && reject {
                    Instant::now()
                } else {
                    Instant::now() + Duration::from_secs(5)
                };
                super::super::raw_wait::admitted_fs(&fixture.fs, deadline)
            });
            assert_eq!(acquisitions.get(), 2);
            assert_eq!(timings.raw_page_spill.count.load(Ordering::Relaxed), 1);
            assert_eq!(timings.raw_group_prepare.count.load(Ordering::Relaxed), 0);
            let fs = fixture.fs.lock().unwrap();
            let data = fs.read(fixture.io.inode, 0, 4096, &user, false).unwrap();
            if reject {
                assert_eq!(result.unwrap_err().code, libc::EAGAIN);
                assert_eq!(fs.tree().generation, generation);
                assert_eq!(data, [2; 4096]);
            } else {
                assert_eq!(result.unwrap(), 4096);
                assert_eq!(fs.tree().generation, generation + 1);
                assert_eq!(data, [3; 4096]);
            }
        }
    }

    #[test]
    fn staged_extent_stays_unpublished_until_reacquired_write_admission() {
        let user = Identity::root();
        for reject in [false, true] {
            let fixture = ColdGroup::new(&user);
            let io = DataRequest {
                size: CHUNK,
                ..fixture.io
            };
            let data = vec![3; CHUNK];
            let timings = Timings::default();
            let acquisitions = Cell::new(0);
            let (generation, disk) = {
                let fs = fixture.fs.lock().unwrap();
                (fs.tree().generation, fs.chunks.disk_used())
            };
            let result = write(io, data.clone(), &user, &timings, None, || {
                let attempt = acquisitions.get() + 1;
                acquisitions.set(attempt);
                if attempt == 2 {
                    let fs = fixture
                        .fs
                        .try_lock()
                        .expect("extent staging must release the Fs lock");
                    assert_eq!(fs.tree().generation, generation);
                    assert_eq!(fs.chunks.disk_used(), disk + CHUNK as u64);
                    assert_eq!(fs.gc().unwrap(), 0, "GC must retain the staged extent");
                    assert_eq!(fs.read(io.inode, 0, 4096, &user, false).unwrap(), [2; 4096]);
                }
                let deadline = if attempt == 2 && reject {
                    Instant::now()
                } else {
                    Instant::now() + Duration::from_secs(5)
                };
                super::super::raw_wait::admitted_fs(&fixture.fs, deadline)
            });
            assert_eq!(acquisitions.get(), 2);
            assert_eq!(timings.raw_extent_hash.count.load(Ordering::Relaxed), 1);
            assert_eq!(timings.raw_extent_stage.count.load(Ordering::Relaxed), 1);
            assert_eq!(timings.raw_page_spill.count.load(Ordering::Relaxed), 0);
            let fs = fixture.fs.lock().unwrap();
            if reject {
                assert_eq!(result.unwrap_err().code, libc::EAGAIN);
                assert_eq!(fs.tree().generation, generation);
                assert_eq!(fs.read(io.inode, 0, 4096, &user, false).unwrap(), [2; 4096]);
            } else {
                assert_eq!(result.unwrap(), CHUNK);
                assert_eq!(fs.tree().generation, generation + 1);
                assert_eq!(fs.read(io.inode, 0, CHUNK, &user, false).unwrap(), data);
            }
        }
    }

    #[test]
    fn aligned_volatile_write_retains_the_receive_allocation() {
        let user = Identity::root();
        let fixture = ColdGroup::new(&user);
        fixture.fs.lock().unwrap().limits.volatile_raw_extents = true;
        let io = DataRequest {
            size: CHUNK,
            ..fixture.io
        };
        let payload = vec![7; CHUNK];
        let pointer = payload.as_ptr();
        let hash = dtfs_core::storage::digest(&payload);
        let timings = Timings::default();
        assert_eq!(
            write(io, payload, &user, &timings, None, || { fixture.fs.lock() }).unwrap(),
            CHUNK
        );
        let fs = fixture.fs.lock().unwrap();
        assert_eq!(fs.chunks.get(&hash).unwrap().as_ptr(), pointer);
        assert_eq!(fs.chunks.disk_used(), 0);
        assert_eq!(
            timings.raw_extent_volatile_stages.load(Ordering::Relaxed),
            1
        );
    }

    #[test]
    fn aligned_append_keeps_the_single_admission_path() {
        let user = Identity::root();
        let fixture = ColdGroup::new(&user);
        let handle = fixture
            .fs
            .lock()
            .unwrap()
            .open(fixture.io.inode, libc::O_WRONLY | libc::O_APPEND, &user)
            .unwrap();
        let io = DataRequest {
            handle: Some(handle),
            size: CHUNK,
            ..fixture.io
        };
        let data = vec![3; CHUNK];
        let timings = Timings::default();
        let acquisitions = Cell::new(0);
        assert_eq!(
            write(io, data.clone(), &user, &timings, None, || {
                acquisitions.set(acquisitions.get() + 1);
                fixture.fs.lock()
            })
            .unwrap(),
            CHUNK
        );
        assert_eq!(acquisitions.get(), 1);
        assert_eq!(timings.raw_extent_stage.count.load(Ordering::Relaxed), 0);
        let fs = fixture.fs.lock().unwrap();
        assert_eq!(fs.read(io.inode, 0, 4096, &user, false).unwrap(), [2; 4096]);
        assert_eq!(
            fs.read(io.inode, CHUNK as u64, CHUNK, &user, false)
                .unwrap(),
            data
        );
    }

    #[test]
    fn batched_page_spill_keeps_one_admission_and_preserves_other_bytes() {
        let user = Identity::root();
        let fixture = ColdGroup::page_spill(&user);
        let timings = Timings::default();
        let acquisitions = Cell::new(0);
        let (generation, disk) = {
            let fs = fixture.fs.lock().unwrap();
            (fs.tree().generation, fs.chunks.disk_used())
        };
        let written = write_batch_item(fixture.io, &[3; 4096], &user, &timings, || {
            acquisitions.set(acquisitions.get() + 1);
            let fs = fixture.fs.lock()?;
            fs.admit_write()?;
            assert_eq!(fs.tree().generation, generation);
            assert_eq!(fs.chunks.disk_used(), disk);
            assert_eq!(
                fs.read(fixture.io.inode, 0, 4096, &user, false).unwrap(),
                [2; 4096]
            );
            Ok(fs)
        })
        .unwrap();
        assert_eq!(written, 4096);
        assert_eq!(acquisitions.get(), 1);
        assert_eq!(timings.raw_page_spill.count.load(Ordering::Relaxed), 0);
        let fs = fixture.fs.lock().unwrap();
        assert_eq!(fs.tree().generation, generation + 1);
        assert_eq!(fs.chunks.disk_used(), disk + 4096);
        let bytes = fs.read(fixture.io.inode, 0, 8192, &user, false).unwrap();
        assert_eq!(&bytes[..4096], &[3; 4096]);
        assert_eq!(&bytes[4096..], &[1; 4096]);
    }

    #[test]
    fn framing_is_bounded_and_read_cannot_carry_a_body() {
        let mut headers = BTreeMap::from([
            ("content-type".into(), MIME.into()),
            ("content-length".into(), "0".into()),
            ("x-dtfs-io".into(), "read".into()),
            ("x-dtfs-inode".into(), "7".into()),
            ("x-dtfs-handle".into(), "0".into()),
            ("x-dtfs-offset".into(), "4096".into()),
            ("x-dtfs-size".into(), "4096".into()),
        ]);
        let read = DataRequest::parse(&headers, 0, 4096).unwrap();
        assert_eq!(read.operation, Operation::Read);
        assert_eq!(read.handle, None);
        assert_eq!(read.offset, 4096);
        assert_eq!(
            DataRequest::parse(&headers, 1, 4096).unwrap_err().code,
            libc::EINVAL
        );
        assert_eq!(
            DataRequest::parse(&headers, 0, 4095).unwrap_err().code,
            libc::EFBIG
        );
        headers.insert("x-dtfs-io".into(), "write".into());
        headers.insert("content-length".into(), "4096".into());
        assert_eq!(
            DataRequest::parse(&headers, 4095, 4096).unwrap_err().code,
            libc::EINVAL
        );
        assert_eq!(
            DataRequest::parse(&headers, 4096, 4096).unwrap().operation,
            Operation::Write
        );
    }
}
