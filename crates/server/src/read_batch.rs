//! Independent file reads over a bounded binary authority request.
use super::{account, send_response, FsCell, Request, State};
use dtfs_core::{
    fs::ReadLease,
    model::{Identity, CHUNK},
    Error, Result,
};
use std::{
    net::TcpStream,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

pub(super) const PATH: &str = "/api/v1/read-batch";
pub(super) const MAGIC: &[u8; 8] = b"DTFRB001";
pub(super) const MAX_ITEMS: usize = 32;
const LEASE_WINDOW: usize = 8;
const REQUEST_RECORD: usize = 28;
pub(super) const REPLY_RECORD: usize = 8;
pub(super) const BATCH_EXECUTION_WINDOW: Duration = Duration::from_secs(30);
pub(super) const MAX_BODY_BYTES: usize = MAGIC.len() + MAX_ITEMS * REQUEST_RECORD;

struct Item {
    inode: u64,
    handle: Option<u64>,
    offset: u64,
    size: usize,
}

struct Batch {
    items: Vec<Item>,
    payload_bound: usize,
    largest_item: usize,
}

struct Reply {
    bytes: Vec<u8>,
    failures: u64,
}

impl Batch {
    fn parse(body: &[u8]) -> Result<Self> {
        if body.len() > MAX_BODY_BYTES {
            return Err(Error::new(libc::EFBIG, "read batch body exceeds bound"));
        }
        let records = body
            .strip_prefix(MAGIC)
            .filter(|records| !records.is_empty() && records.len() % REQUEST_RECORD == 0)
            .ok_or_else(|| Error::new(libc::EINVAL, "invalid read batch framing"))?;
        let mut items = Vec::new();
        items
            .try_reserve_exact(records.len() / REQUEST_RECORD)
            .map_err(|_| Error::new(libc::ENOMEM, "read batch items"))?;
        let mut payload_bound = 0usize;
        let mut largest_item = 0;
        for row in records.chunks_exact(REQUEST_RECORD) {
            let size = u32::from_le_bytes(row[24..28].try_into().unwrap()) as usize;
            payload_bound = payload_bound
                .checked_add(size)
                .filter(|total| *total <= CHUNK)
                .ok_or_else(|| Error::new(libc::EFBIG, "read batch payload exceeds bound"))?;
            largest_item = largest_item.max(size);
            let handle = u64::from_le_bytes(row[8..16].try_into().unwrap());
            items.push(Item {
                inode: u64::from_le_bytes(row[..8].try_into().unwrap()),
                handle: (handle != 0).then_some(handle),
                offset: u64::from_le_bytes(row[16..24].try_into().unwrap()),
                size,
            });
        }
        Ok(Self {
            items,
            payload_bound,
            largest_item,
        })
    }

    fn reply_framing_bytes(&self) -> usize {
        MAGIC.len() + self.items.len() * REPLY_RECORD
    }

    fn reply_bound(&self) -> usize {
        self.payload_bound + self.reply_framing_bytes()
    }

    fn reservation_bytes(&self) -> u64 {
        // The aggregate frame lives alongside one active lease reply. Carry
        // the same scratch allowance as a single raw read for its chunk loads.
        (self.reply_bound() + self.largest_item + 4 * CHUNK) as u64
    }

    fn prepare(items: &[Item], fs: &FsCell, id: &Identity) -> Result<Vec<Result<ReadLease>>> {
        let mut leases = Vec::new();
        leases
            .try_reserve_exact(items.len())
            .map_err(|_| Error::new(libc::ENOMEM, "read batch leases"))?;
        let mut fs = fs.lock()?;
        for item in items {
            leases.push(fs.prepare_read(item.inode, item.offset, item.size, id, item.handle));
        }
        Ok(leases)
    }

    fn reply(
        &self,
        fs: &FsCell,
        id: &Identity,
        deadline: Instant,
        timings: &super::Timings,
    ) -> Result<Reply> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(self.reply_bound())
            .map_err(|_| Error::new(libc::ENOMEM, "read batch reply"))?;
        bytes.extend_from_slice(MAGIC);
        let mut failures = 0;
        // Capture one window under the namespace lock, then release every
        // lease in that window before acquiring the next. Items are independent.
        for items in self.items.chunks(LEASE_WINDOW) {
            let prepare_started = Instant::now();
            let leases = Self::prepare(items, fs, id)?;
            timings
                .raw_read_batch_prepare
                .record(prepare_started.elapsed());
            let data_started = Instant::now();
            failures += Self::append_items(&mut bytes, items, leases, deadline);
            timings.raw_read_batch_data.record(data_started.elapsed());
        }
        Ok(Reply { bytes, failures })
    }

    fn append_items(
        bytes: &mut Vec<u8>,
        items: &[Item],
        leases: Vec<Result<ReadLease>>,
        deadline: Instant,
    ) -> u64 {
        debug_assert_eq!(items.len(), leases.len());
        let mut failures = 0;
        for (item, lease) in items.iter().zip(leases) {
            let result = lease.and_then(|lease| {
                // A slow read retains its existing backend timeout. Do not
                // start another backend read after this batch's window.
                if Instant::now() >= deadline {
                    return Err(Error::new(libc::ETIMEDOUT, "read batch deadline exceeded"));
                }
                let data = lease.read()?;
                if data.len() > item.size {
                    return Err(Error::new(libc::EIO, "read batch item exceeds bound"));
                }
                Ok(data)
            });
            failures += u64::from(append_reply_item(bytes, result));
        }
        failures
    }
}

pub(super) fn wire_errno(error: &Error) -> u32 {
    // Pressure is retryable EBUSY; ENOMEM must not leak to clients.
    if error.code == libc::ENOMEM {
        libc::EBUSY as u32
    } else if (1..=4095).contains(&error.code) {
        error.code as u32
    } else {
        libc::EIO as u32
    }
}

pub(super) fn append_reply_item(bytes: &mut Vec<u8>, result: Result<impl AsRef<[u8]>>) -> bool {
    let (errno, data) = match &result {
        Ok(data) => (0, data.as_ref()),
        Err(error) => (wire_errno(error), &[][..]),
    };
    bytes.extend_from_slice(&errno.to_le_bytes());
    bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
    bytes.extend_from_slice(data);
    errno != 0
}

pub(super) fn handle(
    state: &State,
    request: &Request,
    stream: &mut TcpStream,
    keep_alive: bool,
) -> Result<()> {
    let deadline = Instant::now() + BATCH_EXECUTION_WINDOW;
    let user = account(state, request)?;
    if request.headers.get("content-type").map(String::as_str) != Some(super::raw_io::MIME)
        || !request.headers.contains_key("content-length")
    {
        return Err(Error::new(
            libc::EINVAL,
            "binary read batch framing required",
        ));
    }
    let batch = Batch::parse(&request.body)?;
    if !batch.items.is_empty() {
        let mut inos: Vec<u64> = batch.items.iter().map(|item| item.inode).collect();
        inos.sort_unstable();
        inos.dedup();
        state.prefetch_inodes_faultable(&inos)?;
    }
    let _reservation = state.inflight.reserve(batch.reservation_bytes())?;
    let started = Instant::now();
    let depth = state.raw_read_inflight.fetch_add(1, Ordering::Relaxed) + 1;
    state
        .raw_read_inflight_peak
        .fetch_max(depth, Ordering::Relaxed);
    let reply = batch.reply(&state.fs, &user.id, deadline, &state.timings);
    state.raw_read_inflight.fetch_sub(1, Ordering::Relaxed);
    state.timings.raw_read_total.record(started.elapsed());
    let reply = reply?;
    state
        .timings
        .raw_read_batches
        .fetch_add(1, Ordering::Relaxed);
    state
        .timings
        .raw_read_batch_items
        .fetch_add(batch.items.len() as u64, Ordering::Relaxed);
    state.errors.fetch_add(reply.failures, Ordering::Relaxed);
    state.rpc_read_bytes.fetch_add(
        (reply.bytes.len() - batch.reply_framing_bytes()) as u64,
        Ordering::Relaxed,
    );
    send_response(stream, 200, super::raw_io::MIME, &reply.bytes, keep_alive).map_err(|error| {
        Error::new(
            libc::EPIPE,
            format!("HTTP read batch response failed: {error}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtfs_core::{
        model::{Kind, Limits},
        storage::{Chunks, FileBackend},
    };
    use std::{path::PathBuf, sync::Arc};

    fn request(rows: &[(u64, u64, u64, u32)]) -> Vec<u8> {
        let mut frame = MAGIC.to_vec();
        for &(inode, handle, offset, size) in rows {
            frame.extend_from_slice(&inode.to_le_bytes());
            frame.extend_from_slice(&handle.to_le_bytes());
            frame.extend_from_slice(&offset.to_le_bytes());
            frame.extend_from_slice(&size.to_le_bytes());
        }
        frame
    }

    fn entry(frame: &mut Vec<u8>, errno: u32, data: &[u8]) {
        frame.extend_from_slice(&errno.to_le_bytes());
        frame.extend_from_slice(&(data.len() as u32).to_le_bytes());
        frame.extend_from_slice(data);
    }

    #[test]
    fn batch_rejects_malformed_and_oversized_frames_before_execution() {
        let valid = request(&[(7, 2, 3, CHUNK as u32), (9, 0, u64::MAX, 0)]);
        let batch = Batch::parse(&valid).unwrap();
        assert_eq!(batch.items[0].inode, 7);
        assert_eq!(batch.items[0].handle, Some(2));
        assert_eq!(batch.items[0].offset, 3);
        assert_eq!(batch.items[1].handle, None);
        assert_eq!(batch.items[1].offset, u64::MAX);
        assert_eq!(batch.reply_bound(), CHUNK + 24);
        assert_eq!(batch.reservation_bytes(), (6 * CHUNK + 24) as u64);
        assert_eq!(
            Batch::parse(&request(&[(7, 0, 0, 0); MAX_ITEMS]))
                .unwrap()
                .items
                .len(),
            MAX_ITEMS
        );

        let mut wrong_magic = valid.clone();
        wrong_magic[0] = b'X';
        for bad in [&wrong_magic[..], &valid[..valid.len() - 1], &MAGIC[..], &[]] {
            assert!(Batch::parse(bad).is_err_and(|e| e.code == libc::EINVAL));
        }
        for bad in [
            request(&[(7, 0, 0, CHUNK as u32 + 1)]),
            request(&[(7, 0, 0, CHUNK as u32), (7, 0, 0, 1)]),
            request(&[(7, 0, 0, 0); MAX_ITEMS + 1]),
        ] {
            assert!(Batch::parse(&bad).is_err_and(|e| e.code == libc::EFBIG));
        }
    }

    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn batch_reads_captured_bytes_and_returns_independent_authorization_errors() {
        let path = std::env::temp_dir().join(format!("dtfs-read-batch-{}", rand::random::<u64>()));
        std::fs::create_dir(&path).unwrap();
        let root = Directory(path);
        let limits = Limits {
            max_handles: LEASE_WINDOW,
            ..Limits::default()
        };
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let chunks = Chunks::new(
            root.0.join("cache"),
            backend,
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap();
        let mut fs = dtfs_core::fs::Fs::new(Arc::new(chunks), limits).unwrap();
        let root_id = Identity::root();
        let user = Identity {
            uid: 100,
            gid: 100,
            groups: vec![],
        };
        let readable = fs
            .create("/readable", Kind::File, 0o644, &root_id, None)
            .unwrap()
            .ino;
        fs.write(readable, 0, b"abcd", &root_id, None).unwrap();
        let private = fs
            .create("/private", Kind::File, 0o600, &root_id, None)
            .unwrap()
            .ino;
        fs.write(private, 0, b"hidden", &root_id, None).unwrap();
        let handle = fs.open(readable, libc::O_RDONLY, &user).unwrap();
        let fs = FsCell::new(fs);
        let batch = Batch::parse(&request(&[
            (readable, handle, 1, 2),
            (private, 0, 0, 6),
            (readable, 0, 3, 10),
            (private, handle, 0, 1),
            (readable, 0, u64::MAX, 1),
            (readable, handle, 1, 2),
        ]))
        .unwrap();
        let leases = Batch::prepare(&batch.items, &fs, &user).unwrap();
        // Data work runs after the namespace lock has been released and keeps
        // the versions captured by the individual leases.
        fs.try_lock()
            .unwrap()
            .write(readable, 0, b"zzzz", &root_id, None)
            .unwrap();
        let mut bytes = MAGIC.to_vec();
        let failures = Batch::append_items(
            &mut bytes,
            &batch.items,
            leases,
            Instant::now() + BATCH_EXECUTION_WINDOW,
        );
        let mut expected = MAGIC.to_vec();
        entry(&mut expected, 0, b"bc");
        entry(&mut expected, libc::EACCES as u32, b"");
        entry(&mut expected, 0, b"d");
        entry(&mut expected, libc::EBADF as u32, b"");
        entry(&mut expected, 0, b"");
        entry(&mut expected, 0, b"bc");
        assert_eq!(bytes, expected);
        assert_eq!(failures, 2);
        assert_eq!(bytes.len() - batch.reply_framing_bytes(), 5);

        // The filesystem allows only eight live leases. A full batch still
        // succeeds because earlier windows release theirs before the next one.
        let full = Batch::parse(&request(&[(readable, handle, 0, 1); MAX_ITEMS])).unwrap();
        let reply = full
            .reply(
                &fs,
                &user,
                Instant::now() + BATCH_EXECUTION_WINDOW,
                &crate::Timings::default(),
            )
            .unwrap();
        let mut all = MAGIC.to_vec();
        for _ in 0..MAX_ITEMS {
            entry(&mut all, 0, b"z");
        }
        assert_eq!(reply.bytes, all);
        assert_eq!(reply.failures, 0);

        let single = Batch::parse(&request(&[(readable, handle, 0, 4)])).unwrap();
        let reply = single
            .reply(&fs, &user, Instant::now(), &crate::Timings::default())
            .unwrap();
        let mut timed_out = MAGIC.to_vec();
        entry(&mut timed_out, libc::ETIMEDOUT as u32, b"");
        assert_eq!(reply.bytes, timed_out);
        assert_eq!(reply.failures, 1);
    }
}
