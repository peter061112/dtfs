//! Independent bounded writes with a complete frame validated before mutation.
use super::{
    admit_write, peer_write, raw_io, raw_wait, read_batch, send_response, strict_claims_active,
    transport_claim_gate, FsWriteGuard, Request, State, Timings,
};
use dtfs_core::{model::Identity, Error, Result};
use std::{
    net::TcpStream,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

pub(super) const PATH: &str = "/api/v1/write-batch";
const MAGIC: &[u8; 8] = b"DTFWB001";
const MAX_ITEMS: usize = 32;
const MAX_ITEM_BYTES: usize = 16 * 1024;
const MAX_PAYLOAD_BYTES: usize = 512 * 1024;
const REQUEST_RECORD: usize = 28;
const REPLY_RECORD: usize = 8;
const EXECUTION_WINDOW: Duration = Duration::from_secs(30);
const REPLY_WINDOW: Duration = Duration::from_secs(1);
const SPILL_WINDOW_ITEMS: usize = 8;
const HOT_WINDOW_ITEMS: usize = 8;
pub(super) const MAX_BODY_BYTES: usize =
    MAGIC.len() + MAX_ITEMS * REQUEST_RECORD + MAX_PAYLOAD_BYTES;

struct Item<'a> {
    io: raw_io::DataRequest,
    data: &'a [u8],
}

struct Reply {
    bytes: Vec<u8>,
    items: u64,
    successes: u64,
    written: u64,
}

impl Reply {
    fn new(items: usize) -> Result<Self> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(MAGIC.len() + items * REPLY_RECORD)
            .map_err(|_| Error::new(libc::ENOMEM, "write batch reply"))?;
        bytes.extend_from_slice(MAGIC);
        Ok(Self {
            bytes,
            items: items as u64,
            successes: 0,
            written: 0,
        })
    }

    fn append(&mut self, item: &Item<'_>, result: Result<usize>) {
        self.append_size(item.io.size, result);
    }

    fn append_size(&mut self, size: usize, result: Result<usize>) {
        let (errno, written) = match result {
            Ok(written) if written <= size => {
                self.successes += 1;
                self.written += written as u64;
                (0, written as u32)
            }
            Ok(_) => (libc::EIO as u32, 0),
            Err(error) => (read_batch::wire_errno(&error), 0),
        };
        self.bytes.extend_from_slice(&errno.to_le_bytes());
        self.bytes.extend_from_slice(&written.to_le_bytes());
    }
}

fn framing_error() -> Error {
    Error::new(libc::EINVAL, "invalid write batch framing")
}

fn parse(body: &[u8], max_item: usize) -> Result<Vec<Item<'_>>> {
    if body.len() > MAX_BODY_BYTES {
        return Err(Error::new(libc::EFBIG, "write batch body exceeds bound"));
    }
    let mut remaining = body
        .strip_prefix(MAGIC)
        .filter(|body| !body.is_empty())
        .ok_or_else(framing_error)?;
    let mut items = Vec::new();
    items
        .try_reserve_exact(MAX_ITEMS.min(remaining.len() / (REQUEST_RECORD + 1)))
        .map_err(|_| Error::new(libc::ENOMEM, "write batch items"))?;
    let mut payload = 0usize;
    while !remaining.is_empty() {
        if items.len() == MAX_ITEMS {
            return Err(Error::new(
                libc::EFBIG,
                "write batch item count exceeds bound",
            ));
        }
        let (header, tail) = remaining
            .split_at_checked(REQUEST_RECORD)
            .ok_or_else(framing_error)?;
        let size = u32::from_le_bytes(header[24..28].try_into().unwrap()) as usize;
        if size == 0 {
            return Err(framing_error());
        }
        if size > max_item.min(MAX_ITEM_BYTES) {
            return Err(Error::new(libc::EFBIG, "write batch item exceeds bound"));
        }
        payload = payload
            .checked_add(size)
            .filter(|&total| total <= MAX_PAYLOAD_BYTES)
            .ok_or_else(|| Error::new(libc::EFBIG, "write batch payload exceeds bound"))?;
        let (data, next) = tail.split_at_checked(size).ok_or_else(framing_error)?;
        let handle = u64::from_le_bytes(header[8..16].try_into().unwrap());
        items.push(Item {
            io: raw_io::DataRequest {
                operation: raw_io::Operation::Write,
                inode: u64::from_le_bytes(header[..8].try_into().unwrap()),
                handle: (handle != 0).then_some(handle),
                offset: u64::from_le_bytes(header[16..24].try_into().unwrap()),
                size,
            },
            data,
        });
        remaining = next;
    }
    Ok(items)
}

fn execute(
    body: &[u8],
    max_item: usize,
    mut write: impl FnMut(raw_io::DataRequest, &[u8]) -> Result<usize>,
) -> Result<Reply> {
    let items = parse(body, max_item)?;
    let mut reply = Reply::new(items.len())?;
    for item in &items {
        reply.append(item, write(item.io, item.data));
    }
    Ok(reply)
}

/// Inodes touched by a batch frame, for the strict exclusive-claim gate.
pub(super) fn inodes(body: &[u8], max_item: usize) -> Result<Vec<u64>> {
    let items = parse(body, max_item)?;
    let mut out = Vec::with_capacity(items.len());
    for item in &items {
        out.push(item.io.inode);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn check_direct_deadline(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(Error::new(libc::ETIMEDOUT, "write batch deadline exceeded"));
    }
    Ok(())
}

struct SpillWindows<'a> {
    user: &'a Identity,
    timings: &'a Timings,
    deadline: Instant,
    windows: &'a AtomicU64,
    items: &'a AtomicU64,
}

impl SpillWindows<'_> {
    fn legacy<'fs>(
        &self,
        items: &[Item<'_>],
        reply: &mut Reply,
        mut acquire: impl FnMut() -> Result<FsWriteGuard<'fs>>,
    ) {
        for item in items {
            reply.append(
                item,
                raw_io::write_batch_item(item.io, item.data, self.user, self.timings, &mut acquire),
            );
        }
    }

    fn execute<'fs>(
        &self,
        body: &[u8],
        max_item: usize,
        mut acquire: impl FnMut() -> Result<FsWriteGuard<'fs>>,
    ) -> Result<Reply> {
        // Decode every record and reserve the complete response before any
        // admission, staging or namespace mutation.
        let items = parse(body, max_item)?;
        let mut reply = Reply::new(items.len())?;
        let first = match acquire() {
            Ok(fs) => fs,
            Err(error) => {
                reply.append(&items[0], Err(error));
                self.legacy(&items[1..], &mut reply, acquire);
                return Ok(reply);
            }
        };
        let needs_window = first.raw_page_spill_window_needed().unwrap_or(false);
        let mut initial = Some(first);
        let mut remaining = items.as_slice();
        while let Some(first) = remaining.first() {
            let guard = initial.take().map_or_else(&mut acquire, Ok);
            let consumed = match guard {
                Ok(fs) if needs_window => {
                    self.execute_window(remaining, &mut reply, fs, &mut acquire)
                }
                Ok(fs) => self.execute_hot_window(remaining, &mut reply, fs, &mut acquire),
                Err(error) => {
                    reply.append(first, Err(error));
                    1
                }
            };
            remaining = &remaining[consumed..];
        }
        Ok(reply)
    }

    fn execute_hot_window<'fs>(
        &self,
        items: &[Item<'_>],
        reply: &mut Reply,
        mut fs: FsWriteGuard<'fs>,
        acquire: &mut impl FnMut() -> Result<FsWriteGuard<'fs>>,
    ) -> usize {
        let limit = items.len().min(HOT_WINDOW_ITEMS);
        let mut consumed = 0;
        let mut committed = 0;
        for item in &items[..limit] {
            if Instant::now() >= self.deadline || (consumed != 0 && fs.admit_write().is_err()) {
                break;
            }
            let started = Instant::now();
            let result = match fs.try_write_raw_hot_page(
                item.io.inode,
                item.io.offset,
                item.data,
                self.user,
                item.io.handle,
            ) {
                Ok(Some(written)) => {
                    committed += 1;
                    Ok(written)
                }
                Ok(None) => break,
                Err(error) => Err(error),
            };
            reply.append(item, result);
            self.timings.raw_write.record(started.elapsed());
            consumed += 1;
        }

        // A first-item miss can use the original admission. After any handled
        // item, release the shared guard before invoking a possibly slow write.
        let mut initial = (consumed == 0).then_some(fs);
        if committed != 0 {
            self.timings
                .raw_batch_hot_windows
                .fetch_add(1, Ordering::Relaxed);
            self.timings
                .raw_batch_hot_window_items
                .fetch_add(committed, Ordering::Relaxed);
        }
        if consumed < limit {
            self.legacy(&items[consumed..=consumed], reply, || {
                if Instant::now() >= self.deadline {
                    drop(initial.take());
                }
                initial.take().map_or_else(&mut *acquire, Ok)
            });
            consumed += 1;
        }
        consumed
    }

    fn execute_window<'fs>(
        &self,
        items: &[Item<'_>],
        reply: &mut Reply,
        mut fs: FsWriteGuard<'fs>,
        acquire: &mut impl FnMut() -> Result<FsWriteGuard<'fs>>,
    ) -> usize {
        let started = Instant::now();
        let max = items.len().min(SPILL_WINDOW_ITEMS);
        let mut prepared = Vec::new();
        let mut staged = Vec::new();
        if prepared.try_reserve_exact(max).is_ok() && staged.try_reserve_exact(max).is_ok() {
            for item in &items[..max] {
                if Instant::now() >= self.deadline {
                    break;
                }
                let Ok(Some(spill)) = fs.prepare_raw_batch_page_write(
                    item.io.inode,
                    item.io.offset,
                    item.data,
                    self.user,
                    item.io.handle,
                ) else {
                    break;
                };
                prepared.push(spill);
            }
        }
        if prepared.len() < 2 {
            drop(prepared);
            let mut initial = (Instant::now() < self.deadline).then_some(fs);
            self.legacy(&items[..1], reply, || {
                initial.take().map_or_else(&mut *acquire, Ok)
            });
            return 1;
        }
        let count = prepared.len();
        drop(fs);
        for spill in prepared {
            if Instant::now() >= self.deadline {
                break;
            }
            let _spill_timing = self.timings.raw_page_spill.timer();
            staged.push(spill.store());
        }

        let mut consumed = 0;
        if !staged.is_empty() {
            self.windows.fetch_add(1, Ordering::Relaxed);
            self.items.fetch_add(staged.len() as u64, Ordering::Relaxed);
            match acquire() {
                Ok(mut fs) => {
                    for (item, spill) in items.iter().zip(staged) {
                        if Instant::now() >= self.deadline || fs.admit_write().is_err() {
                            break;
                        }
                        let result =
                            match fs.commit_raw_page_spill(spill, self.user, item.io.handle) {
                                Ok(Some(written)) => Ok(written),
                                Err(error) => Err(error),
                                Ok(None) => break,
                            };
                        reply.append(item, result);
                        self.timings.raw_write.record(started.elapsed());
                        consumed += 1;
                    }
                }
                Err(error) => {
                    reply.append(&items[0], Err(error));
                    self.timings.raw_write.record(started.elapsed());
                    consumed = 1;
                }
            }
        }

        // Namespace rechecks can invalidate a previously eligible record. End
        // the window at that position and resume the normal admission path in
        // order. A recorded success or errno is never replayed.
        self.legacy(&items[consumed..count], reply, acquire);
        count
    }
}

pub(super) fn respond(
    state: &State,
    request: &Request,
    user: &Identity,
    stream: &mut TcpStream,
    keep_alive: bool,
    wait_deadline: Option<Instant>,
) -> Result<()> {
    let deadline = wait_deadline.unwrap_or_else(|| Instant::now() + EXECUTION_WINDOW);
    let result = (|| -> Result<()> {
        if request.method != "POST"
            || request.headers.get("content-type").map(String::as_str) != Some(raw_io::MIME)
            || !request.headers.contains_key("content-length")
        {
            return Err(framing_error());
        }
        // A21: one guard per frame, bounded by the frame's data bytes.
        let inbound = parse(&request.body, state.max_body)?
            .iter()
            .map(|item| item.data.len() as u64)
            .sum();
        let _dedup = crate::DedupGuard::new(state, user.uid, 0, inbound);
        let targets = inodes(&request.body, state.max_body)?;
        state.prefetch_inodes_faultable(&targets)?;
        if strict_claims_active(state)? {
            state.fs_read_faultable(|fs| transport_claim_gate(state, fs, user, &targets))?;
        }
        let mut acquire = || {
            if wait_deadline.is_some() {
                return raw_wait::acquire_write(state, deadline);
            }
            check_direct_deadline(deadline)?;
            let fs = state.fs.lock()?;
            check_direct_deadline(deadline)?;
            admit_write(state, &fs, "write_batch", 0)?;
            Ok(fs)
        };
        let reply = if state.raw_batch_spill_window {
            SpillWindows {
                user,
                timings: &state.timings,
                deadline,
                windows: &state.raw_batch_spill_windows,
                items: &state.raw_batch_spill_window_items,
            }
            .execute(&request.body, state.max_body, &mut acquire)?
        } else {
            execute(&request.body, state.max_body, |io, data| {
                raw_io::write_batch_item(io, data, user, &state.timings, &mut acquire)
            })?
        };
        state.raw_write_batches.fetch_add(1, Ordering::Relaxed);
        state
            .raw_write_batch_items
            .fetch_add(reply.items, Ordering::Relaxed);
        state
            .rpc_writes
            .fetch_add(reply.successes, Ordering::Relaxed);
        state
            .rpc_write_bytes
            .fetch_add(reply.written, Ordering::Relaxed);
        let failures = reply.items - reply.successes;
        state.raw_io_errors.fetch_add(failures, Ordering::Relaxed);
        state.errors.fetch_add(failures, Ordering::Relaxed);
        // An execution deadline stops mutations. Allow a bounded response even
        // when the final items must report that they were never admitted.
        let _response_timing = state.timings.raw_response.timer();
        stream
            .set_write_timeout(Some(REPLY_WINDOW))
            .map_err(response_error)?;
        send_response(stream, 200, raw_io::MIME, &reply.bytes, keep_alive)
            .map_err(response_error)?;
        state.raw_io_requests.fetch_add(1, Ordering::Relaxed);
        Ok(())
    })();
    result.inspect_err(|_| {
        state.raw_io_errors.fetch_add(1, Ordering::Relaxed);
    })
}

pub(super) fn respond_peer_pack(
    state: &State,
    writes: &peer_write::Writes,
    body: &[u8],
    user: &Identity,
    stream: &mut TcpStream,
    keep_alive: bool,
) -> Result<()> {
    if user.uid != 0 {
        return Err(Error::new(
            libc::EACCES,
            "peer page commit requires root bearer",
        ));
    }
    let commit: peer_write::PagePackCommit = serde_json::from_slice(body)?;
    writes.verify_page_pack(&commit)?;
    let targets: Vec<u64> = commit.writes.iter().map(|item| item.ino).collect();
    state.prefetch_inodes_faultable(&targets)?;
    if strict_claims_active(state)? {
        state.fs_read_faultable(|fs| transport_claim_gate(state, fs, user, &targets))?;
    }
    let (stored_pack, first_page) = commit.receipt.stored_pack();
    let mut reply = Reply::new(commit.writes.len())?;
    let deadline = Instant::now() + EXECUTION_WINDOW;
    let mut deferred = false;
    let mut failures = 0;
    for window in commit.writes.chunks(HOT_WINDOW_ITEMS) {
        let mut admission = if deferred {
            None
        } else {
            Some(check_direct_deadline(deadline).and_then(|()| {
                let fs = state.fs.lock()?;
                check_direct_deadline(deadline)?;
                admit_write(state, &fs, "write_batch", 0)?;
                Ok(fs)
            }))
        };
        for item in window {
            let result = if deferred {
                Ok(None)
            } else {
                check_direct_deadline(deadline).and_then(|()| {
                    let fs = admission
                        .as_mut()
                        .expect("window admission")
                        .as_mut()
                        .map_err(|error| error.clone())?;
                    fs.commit_peer_page(
                        item.ino,
                        item.offset,
                        user,
                        item.fh,
                        &commit.receipt.pages[item.page_index],
                        stored_pack,
                        first_page + item.page_index,
                    )
                })
            };
            let result = match result {
                Ok(Some(written)) => {
                    writes.committed_page(written);
                    Ok(written)
                }
                Ok(None) => {
                    // The client can submit the explicitly untouched suffix.
                    deferred = true;
                    Err(Error::new(
                        libc::EOPNOTSUPP,
                        "peer page suffix requires ordinary write",
                    ))
                }
                Err(error) => {
                    failures += 1;
                    // Only the deferred suffix uses the wire fallback marker.
                    if error.code == libc::EOPNOTSUPP {
                        Err(Error::new(libc::EIO, "peer page commit failed"))
                    } else {
                        Err(error)
                    }
                }
            };
            reply.append_size(peer_write::PAGE_BYTES, result);
        }
    }
    state
        .rpc_writes
        .fetch_add(reply.successes, Ordering::Relaxed);
    state.raw_io_errors.fetch_add(failures, Ordering::Relaxed);
    state.errors.fetch_add(failures, Ordering::Relaxed);
    writes.completed_page_batch();
    stream
        .set_write_timeout(Some(REPLY_WINDOW))
        .map_err(response_error)?;
    send_response(stream, 200, raw_io::MIME, &reply.bytes, keep_alive).map_err(response_error)?;
    state.raw_io_requests.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn response_error(error: std::io::Error) -> Error {
    Error::new(
        libc::EPIPE,
        format!("HTTP write batch response failed: {error}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FsCell;
    use dtfs_core::{
        model::{Kind, Limits, CHUNK},
        storage::{Chunks, FileBackend},
    };
    use std::{cell::Cell, path::PathBuf, sync::Arc};

    fn request(items: &[(u64, u64, u64, &[u8])]) -> Vec<u8> {
        let mut frame = MAGIC.to_vec();
        for &(inode, handle, offset, data) in items {
            frame.extend_from_slice(&inode.to_le_bytes());
            frame.extend_from_slice(&handle.to_le_bytes());
            frame.extend_from_slice(&offset.to_le_bytes());
            frame.extend_from_slice(&(data.len() as u32).to_le_bytes());
            frame.extend_from_slice(data);
        }
        frame
    }

    #[test]
    fn validates_every_item_before_first_write() {
        let valid = request(&[(7, 2, 3, b"ab"), (9, 0, u64::MAX, b"c")]);
        let items = parse(&valid, 2).unwrap();
        assert_eq!(items[0].io.inode, 7);
        assert_eq!(items[0].io.handle, Some(2));
        assert_eq!(items[0].io.offset, 3);
        assert_eq!(items[0].data, b"ab");
        assert_eq!(items[1].io.handle, None);
        assert_eq!(items[1].io.offset, u64::MAX);
        let mut wrong_magic = valid.clone();
        wrong_magic[0] = b'X';
        let mut trailing = valid.clone();
        trailing.push(0);
        for malformed in [
            &wrong_magic[..],
            &valid[..valid.len() - 1],
            &trailing,
            MAGIC,
            &[],
        ] {
            assert!(execute(malformed, MAX_ITEM_BYTES, |_, _| panic!(
                "mutated bad frame"
            ))
            .is_err_and(|error| error.code == libc::EINVAL));
        }
        assert!(parse(&request(&[(7, 0, 0, b"")]), MAX_ITEM_BYTES)
            .is_err_and(|error| error.code == libc::EINVAL));
        assert!(parse(&valid, 1).is_err_and(|error| error.code == libc::EFBIG));
        let large = vec![1; MAX_ITEM_BYTES + 1];
        assert!(parse(&request(&[(7, 0, 0, &large)]), large.len())
            .is_err_and(|error| error.code == libc::EFBIG));
        assert!(parse(
            &request(&[(7, 0, 0, b"x".as_slice()); MAX_ITEMS + 1]),
            MAX_ITEM_BYTES
        )
        .is_err_and(|error| error.code == libc::EFBIG));
        let largest = vec![1; MAX_ITEM_BYTES];
        let full = request(&[(7, 0, 0, largest.as_slice()); MAX_ITEMS]);
        assert_eq!(full.len(), MAX_BODY_BYTES);
        assert_eq!(parse(&full, MAX_ITEM_BYTES).unwrap().len(), MAX_ITEMS);
    }

    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const PAGE: usize = 4096;

    fn page_fixture() -> (Directory, FsCell, u64, u64) {
        page_fixture_with_hot_bytes(CHUNK)
    }

    fn page_fixture_with_hot_bytes(hot_bytes: usize) -> (Directory, FsCell, u64, u64) {
        let root =
            std::env::temp_dir().join(format!("dtfs-write-window-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let directory = Directory(root);
        let limits = Limits {
            packed_overwrites: true,
            grouped_overwrites: true,
            page_overwrites: true,
            volatile_packed_writes: true,
            hot_bytes: hot_bytes as u64,
            ..Limits::default()
        };
        let backend = Arc::new(FileBackend::new(directory.0.join("objects")).unwrap());
        let chunks = Chunks::new(
            directory.0.join("cache"),
            backend,
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap();
        let mut fs = dtfs_core::fs::Fs::new(Arc::new(chunks), limits).unwrap();
        let root = Identity::root();
        let target = fs
            .create("/target", Kind::File, 0o666, &root, None)
            .unwrap()
            .ino;
        let denied = fs
            .create("/denied", Kind::File, 0o600, &root, None)
            .unwrap()
            .ino;
        fs.write(target, 0, &vec![1; CHUNK], &root, None).unwrap();
        (directory, FsCell::new(fs), target, denied)
    }

    fn results(reply: &Reply) -> Vec<(u32, u32)> {
        reply.bytes[MAGIC.len()..]
            .chunks_exact(REPLY_RECORD)
            .map(|record| {
                (
                    u32::from_le_bytes(record[..4].try_into().unwrap()),
                    u32::from_le_bytes(record[4..].try_into().unwrap()),
                )
            })
            .collect()
    }

    #[test]
    fn hot_page_windows_bound_lock_hold_and_preserve_item_order() {
        let (_directory, fs, target, denied) = page_fixture_with_hot_bytes(2 * CHUNK);
        let user = Identity {
            uid: 100,
            gid: 100,
            groups: vec![],
        };
        let (before, append, read_only) = {
            let mut fs = fs.lock().unwrap();
            let append = fs
                .open(target, libc::O_WRONLY | libc::O_APPEND, &user)
                .unwrap();
            let read_only = fs.open(target, libc::O_RDONLY, &user).unwrap();
            (fs.tree().generation, append, read_only)
        };
        let timings = Timings::default();
        let windows = AtomicU64::new(0);
        let items = AtomicU64::new(0);
        let writer = SpillWindows {
            user: &user,
            timings: &timings,
            deadline: Instant::now() + Duration::from_secs(5),
            windows: &windows,
            items: &items,
        };
        let body = request(&[
            (target, 0, 0, &[3; PAGE]),
            (denied, 0, 0, &[99; PAGE]),
            (target, read_only, 0, &[99; PAGE]),
            (target, 0, 0, &[4; PAGE]),
            (target, 0, PAGE as u64, &[5; PAGE]),
            (target, 0, (2 * PAGE) as u64, &[6; PAGE]),
            (target, 0, (3 * PAGE) as u64, &[7; PAGE]),
            (target, 0, (4 * PAGE) as u64, &[8; PAGE]),
            (target, 0, (5 * PAGE) as u64, &[9; PAGE]),
            (target, append, 0, &[10; PAGE]),
            (target, 0, (7 * PAGE) as u64, &[11; PAGE]),
            (target, 0, 0, &[12; PAGE]),
        ]);
        let mut acquisitions = Vec::new();
        let reply = writer
            .execute(&body, MAX_ITEM_BYTES, || {
                let guard = fs
                    .try_lock()
                    .expect("previous window must release its guard");
                acquisitions.push(guard.tree().generation);
                guard.admit_write()?;
                Ok(guard)
            })
            .unwrap();
        assert_eq!(acquisitions, [before, before + 6, before + 7, before + 8]);
        let mut expected = [(0, PAGE as u32); 12];
        expected[1] = (libc::EACCES as u32, 0);
        expected[2] = (libc::EBADF as u32, 0);
        assert_eq!(results(&reply), expected);
        assert_eq!(
            (reply.items, reply.successes, reply.written),
            (12, 10, 10 * PAGE as u64)
        );
        assert_eq!(timings.raw_batch_hot_windows.load(Ordering::Relaxed), 3);
        assert_eq!(
            timings.raw_batch_hot_window_items.load(Ordering::Relaxed),
            9
        );
        assert_eq!(windows.load(Ordering::Relaxed), 0);
        assert_eq!(items.load(Ordering::Relaxed), 0);
        let fs = fs.lock().unwrap();
        assert_eq!(fs.tree().generation, before + 10);
        assert_eq!(fs.stat(denied).unwrap().size, 0);
        assert_eq!(fs.stat(target).unwrap().size, (CHUNK + PAGE) as u64);
        let actual = fs.read(target, 0, 8 * PAGE, &user, false).unwrap();
        for (page, value) in actual.chunks_exact(PAGE).zip([12, 5, 6, 7, 8, 9, 1, 11]) {
            assert_eq!(page, [value; PAGE]);
        }
        assert_eq!(
            fs.read(target, CHUNK as u64, PAGE, &user, false).unwrap(),
            [10; PAGE]
        );
        assert_eq!(
            fs.chunks.written.load(Ordering::Relaxed),
            (CHUNK + PAGE) as u64
        );
    }

    #[test]
    fn hot_page_window_releases_lock_on_pressure_and_resumes_on_dedup() {
        let (_directory, fs, target, _denied) = page_fixture_with_hot_bytes(CHUNK + PAGE);
        let root = Identity::root();
        let timings = Timings::default();
        let windows = AtomicU64::new(0);
        let items = AtomicU64::new(0);
        let writer = SpillWindows {
            user: &root,
            timings: &timings,
            deadline: Instant::now() + Duration::from_secs(5),
            windows: &windows,
            items: &items,
        };
        let body = request(&[
            (target, 0, 0, &[3; PAGE]),
            (target, 0, PAGE as u64, &[4; PAGE]),
            (target, 0, (2 * PAGE) as u64, &[3; PAGE]),
        ]);
        let before = fs.lock().unwrap().tree().generation;
        let mut acquisitions = Vec::new();
        let reply = writer
            .execute(&body, MAX_ITEM_BYTES, || {
                let guard = fs
                    .try_lock()
                    .expect("pressure fallback must reacquire the lock");
                acquisitions.push((guard.tree().generation, guard.chunks.disk_used()));
                guard.admit_write()?;
                Ok(guard)
            })
            .unwrap();
        assert_eq!(
            acquisitions,
            [
                (before, CHUNK as u64),
                (before + 1, CHUNK as u64),
                (before + 2, (CHUNK + PAGE) as u64),
            ]
        );
        assert_eq!(results(&reply), [(0, PAGE as u32); 3]);
        assert_eq!(timings.raw_batch_hot_windows.load(Ordering::Relaxed), 2);
        assert_eq!(
            timings.raw_batch_hot_window_items.load(Ordering::Relaxed),
            2
        );
        assert_eq!(windows.load(Ordering::Relaxed), 0);
        assert_eq!(items.load(Ordering::Relaxed), 0);
        let fs = fs.lock().unwrap();
        assert_eq!(fs.tree().generation, before + 3);
        assert_eq!(fs.chunks.volatile_used().unwrap(), PAGE as u64);
        assert_eq!(
            fs.chunks.written.load(Ordering::Relaxed),
            (CHUNK + PAGE) as u64
        );
        let actual = fs.read(target, 0, 3 * PAGE, &root, false).unwrap();
        assert_eq!(actual, [[3; PAGE], [4; PAGE], [3; PAGE]].concat());
    }

    #[test]
    fn page_windows_keep_order_limits_and_ineligible_boundary() {
        let (_directory, fs, target, denied) = page_fixture();
        let user = Identity {
            uid: 100,
            gid: 100,
            groups: vec![],
        };
        let timings = Timings::default();
        let windows = AtomicU64::new(0);
        let spill_items = AtomicU64::new(0);
        let deadline = Instant::now() + Duration::from_secs(5);
        let writer = SpillWindows {
            user: &user,
            timings: &timings,
            deadline,
            windows: &windows,
            items: &spill_items,
        };
        let before = fs.lock().unwrap().tree().generation;
        let data: [[u8; PAGE]; 9] = std::array::from_fn(|i| [5 + i as u8; PAGE]);
        let mut records = vec![
            (target, 0, 0, &[3; PAGE][..]),
            (target, 0, 0, &[4; PAGE][..]),
            (denied, 0, 0, &[9; PAGE][..]),
        ];
        for (i, bytes) in data.iter().enumerate() {
            records.push((target, 0, ((i + 1) * PAGE) as u64, bytes));
        }
        let wire = request(&records);
        let acquisitions = Cell::new(0);
        let reply = writer
            .execute(&wire, MAX_ITEM_BYTES, || {
                acquisitions.set(acquisitions.get() + 1);
                let guard = fs
                    .try_lock()
                    .expect("window must release the filesystem lock");
                if acquisitions.get() == 2 {
                    assert_eq!(guard.tree().generation, before);
                    assert_eq!(guard.chunks.disk_used(), (CHUNK + 2 * PAGE) as u64);
                    assert_eq!(
                        guard.read(target, 0, PAGE, &user, false).unwrap(),
                        [1; PAGE]
                    );
                }
                guard.admit_write()?;
                Ok(guard)
            })
            .unwrap();
        assert_eq!(acquisitions.get(), 6);
        assert_eq!(windows.load(Ordering::Relaxed), 2);
        assert_eq!(spill_items.load(Ordering::Relaxed), 10);
        assert_eq!(timings.raw_page_spill.count.load(Ordering::Relaxed), 10);
        let mut expected = vec![(0, PAGE as u32); records.len()];
        expected[2] = (libc::EACCES as u32, 0);
        assert_eq!(results(&reply), expected);
        let fs = fs.lock().unwrap();
        assert_eq!(fs.tree().generation, before + 11);
        assert_eq!(fs.stat(denied).unwrap().size, 0);
        let actual = fs.read(target, 0, 10 * PAGE, &user, false).unwrap();
        assert_eq!(&actual[..PAGE], &[4; PAGE]);
        for (got, expected) in actual[PAGE..].chunks_exact(PAGE).zip(data) {
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn page_window_rechecks_after_spill_and_keeps_lane_errors() {
        let root = Identity::root();
        for expired_errno in [None, Some(libc::EAGAIN), Some(libc::ETIMEDOUT)] {
            let (_directory, fs, target, _denied) = page_fixture();
            let timings = Timings::default();
            let windows = AtomicU64::new(0);
            let spill_items = AtomicU64::new(0);
            let writer = SpillWindows {
                user: &root,
                timings: &timings,
                deadline: Instant::now() + Duration::from_secs(5),
                windows: &windows,
                items: &spill_items,
            };
            let before = fs.lock().unwrap().tree().generation;
            let wire = request(&[
                (target, 0, 0, &[8; PAGE]),
                (target, 0, PAGE as u64, &[9; PAGE]),
            ]);
            let acquisitions = Cell::new(0);
            let reply = writer
                .execute(&wire, MAX_ITEM_BYTES, || {
                    let count = acquisitions.get() + 1;
                    acquisitions.set(count);
                    if count > 1 {
                        if let Some(errno) = expired_errno {
                            return Err(Error::new(errno, "reacquire expired"));
                        }
                    }
                    let mut guard = fs.lock()?;
                    if count == 2 {
                        // Both stages are now stale because the legacy page path
                        // must extend the file after this truncation.
                        guard.truncate(target, 0, &root)?;
                    }
                    Ok(guard)
                })
                .unwrap();
            assert_eq!(windows.load(Ordering::Relaxed), 1);
            assert_eq!(spill_items.load(Ordering::Relaxed), 2);
            let fs = fs.lock().unwrap();
            let actual = fs.read(target, 0, 2 * PAGE, &root, false).unwrap();
            if let Some(errno) = expired_errno {
                assert_eq!(acquisitions.get(), 3);
                assert_eq!(results(&reply), [(errno as u32, 0); 2]);
                assert_eq!(fs.tree().generation, before);
                assert_eq!(actual, [1; 2 * PAGE]);
            } else {
                assert_eq!(acquisitions.get(), 4);
                assert_eq!(results(&reply), [(0, PAGE as u32); 2]);
                assert_eq!(fs.tree().generation, before + 3);
                assert_eq!(&actual[..PAGE], &[8; PAGE]);
                assert_eq!(&actual[PAGE..], &[9; PAGE]);
            }
        }
    }

    #[test]
    fn ordered_items_preserve_append_handle_and_independent_errors() {
        let root = std::env::temp_dir().join(format!("dtfs-write-batch-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let directory = Directory(root);
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(directory.0.join("objects")).unwrap());
        let chunks = Chunks::new(
            directory.0.join("cache"),
            backend,
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap();
        let mut fs = dtfs_core::fs::Fs::new(Arc::new(chunks), limits).unwrap();
        let owner = Identity::root();
        let user = Identity {
            uid: 100,
            gid: 100,
            groups: vec![],
        };
        let target = fs
            .create("/target", Kind::File, 0o666, &owner, None)
            .unwrap()
            .ino;
        let denied = fs
            .create("/denied", Kind::File, 0o600, &owner, None)
            .unwrap()
            .ino;
        let handle = fs
            .open(target, libc::O_WRONLY | libc::O_APPEND, &user)
            .unwrap();
        let fs = FsCell::new(fs);
        let timings = super::super::Timings::default();
        let body = request(&[
            (target, handle, u64::MAX, b"ab"),
            (denied, 0, 0, b"private"),
            (target, handle, 0, b"cd"),
            (denied, handle, 0, b"wrong handle"),
            (target, 0, 1, b"!"),
        ]);
        let reply = execute(&body, MAX_ITEM_BYTES, |io, data| {
            raw_io::write_batch_item(io, data, &user, &timings, || fs.lock())
        })
        .unwrap();
        let mut expected = MAGIC.to_vec();
        for (errno, written) in [
            (0, 2u32),
            (libc::EACCES, 0),
            (0, 2),
            (libc::EBADF, 0),
            (0, 1),
        ] {
            expected.extend_from_slice(&(errno as u32).to_le_bytes());
            expected.extend_from_slice(&written.to_le_bytes());
        }
        assert_eq!(reply.bytes, expected);
        assert_eq!((reply.items, reply.successes, reply.written), (5, 3, 5));
        assert_eq!(
            fs.lock()
                .unwrap()
                .read(target, 0, 4, &owner, false)
                .unwrap(),
            b"a!cd"
        );
        assert_eq!(fs.lock().unwrap().stat(denied).unwrap().size, 0);
        let expired = execute(&body, MAX_ITEM_BYTES, |io, data| {
            raw_io::write_batch_item(io, data, &user, &timings, || {
                check_direct_deadline(Instant::now())?;
                panic!("mutated expired item")
            })
        })
        .unwrap();
        assert_eq!(
            (expired.items, expired.successes, expired.written),
            (5, 0, 0)
        );
        assert!(
            expired.bytes[MAGIC.len()..]
                .chunks_exact(REPLY_RECORD)
                .all(|item| item[..4] == (libc::ETIMEDOUT as u32).to_le_bytes()
                    && item[4..] == [0; 4])
        );
    }
}
