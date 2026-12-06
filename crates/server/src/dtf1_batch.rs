//! DTF1 native batch frames: opcode 31 `READ_BATCH` and opcode 32
//! `WRITE_BATCH`, frozen 2026-11-11 (`kernel/WIRE.md`, `kernel/dtf1_proto.h`).
//!
//! Request payload: `count:be32` (1..=32) followed by 28-byte records
//! `{ino:be64, fh:be64, offset:be64, size:be32}`; `WRITE_BATCH` interleaves
//! each record's data immediately after the record. Reply payload: one 8-byte
//! record `{errno:be32, length:be32}` per item, in request order; successful
//! `READ_BATCH` items append `length` bytes of data after their record.
//!
//! Items execute independently: one item's errno never changes another's
//! outcome, and a frame-level malformed request fails before any mutation.
//! Writes run through the same hot+spill pipeline as HTTP raw writes (metadata
//! prepare under the authority lock, chunk/disk/backend I/O outside it), so
//! kernel and FUSE clients share one write path (audit 2026-11-11).
use super::{native, State};
use dtfs_core::{model::Identity, Error, Result};
use std::{sync::atomic::Ordering, time::Instant};

pub const MAX_ITEMS: usize = 32;
pub const RECORD_BYTES: usize = 28;
pub const REPLY_BYTES: usize = 8;
pub const HEADER_BYTES: usize = 4;
/// Read leases prepared under one authority-lock window.
const READ_WINDOW_ITEMS: usize = 8;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Item {
    pub ino: u64,
    pub fh: u64,
    pub offset: u64,
    pub size: usize,
}

#[derive(Debug)]
pub struct WriteItem<'a> {
    pub item: Item,
    pub data: &'a [u8],
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn be64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(
        bytes[at..at + 8]
            .try_into()
            .expect("fixed batch record bounds"),
    )
}

fn item_at(record: &[u8], size: usize) -> Item {
    Item {
        ino: be64(record, 0),
        fh: be64(record, 8),
        offset: be64(record, 16),
        size,
    }
}

fn count(body: &[u8]) -> Result<usize> {
    if body.len() < HEADER_BYTES {
        return Err(Error::new(libc::EINVAL, "short batch header"));
    }
    if body.len() > native::MAX_PAYLOAD {
        return Err(Error::new(libc::EMSGSIZE, "batch payload exceeds 1MiB"));
    }
    let count = be32(body, 0) as usize;
    if count == 0 || count > MAX_ITEMS {
        return Err(Error::new(
            libc::EINVAL,
            format!("batch item count outside 1..={MAX_ITEMS}"),
        ));
    }
    Ok(count)
}

fn item_size(raw: u32) -> Result<usize> {
    let size = raw as usize;
    if size == 0 {
        return Err(Error::new(libc::EINVAL, "batch item size must be nonzero"));
    }
    if size > native::MAX_PAYLOAD {
        return Err(Error::new(libc::EMSGSIZE, "batch item exceeds 1MiB"));
    }
    Ok(size)
}

pub fn parse_read(body: &[u8]) -> Result<Vec<Item>> {
    let count = count(body)?;
    if body.len() != HEADER_BYTES + count * RECORD_BYTES {
        return Err(Error::new(libc::EINVAL, "read batch record length"));
    }
    let mut items = Vec::new();
    items
        .try_reserve_exact(count)
        .map_err(|_| Error::new(libc::ENOMEM, "read batch items"))?;
    // The reply frame must fit the 1 MiB payload bound: records plus data.
    let mut reply = count * REPLY_BYTES;
    for record in body[HEADER_BYTES..].chunks_exact(RECORD_BYTES) {
        let item = item_at(record, item_size(be32(record, 24))?);
        reply = reply
            .checked_add(item.size)
            .filter(|total| *total <= native::MAX_PAYLOAD)
            .ok_or_else(|| Error::new(libc::EMSGSIZE, "read batch reply exceeds 1MiB"))?;
        items.push(item);
    }
    Ok(items)
}

pub fn parse_write(body: &[u8]) -> Result<Vec<WriteItem<'_>>> {
    let count = count(body)?;
    let mut remaining = &body[HEADER_BYTES..];
    let mut items = Vec::new();
    items
        .try_reserve_exact(count)
        .map_err(|_| Error::new(libc::ENOMEM, "write batch items"))?;
    for _ in 0..count {
        if remaining.len() < RECORD_BYTES {
            return Err(Error::new(libc::EINVAL, "write batch record length"));
        }
        let (record, tail) = remaining.split_at(RECORD_BYTES);
        let size = item_size(be32(record, 24))?;
        if tail.len() < size {
            return Err(Error::new(libc::EINVAL, "write batch item data truncated"));
        }
        let (data, next) = tail.split_at(size);
        items.push(WriteItem {
            item: item_at(record, size),
            data,
        });
        remaining = next;
    }
    if !remaining.is_empty() {
        return Err(Error::new(libc::EINVAL, "write batch trailing bytes"));
    }
    Ok(items)
}

/// Per-connection duplicate `request_id` guard for batch frames. A duplicate
/// frame is rejected before execution; the connection stays usable.
#[derive(Default)]
pub struct BatchIds {
    last: Option<u64>,
}

impl BatchIds {
    pub fn accept(&mut self, request_id: u64) -> Result<()> {
        if self.last == Some(request_id) {
            return Err(Error::new(libc::EINVAL, "duplicate batch request_id"));
        }
        self.last = Some(request_id);
        Ok(())
    }
}

fn wire_errno(error: &Error) -> u32 {
    // Pressure is retryable EBUSY on the wire; ENOMEM is reserved for startup
    // configuration failures and must never reach a client.
    if error.code == libc::ENOMEM {
        libc::EBUSY as u32
    } else if (1..=4095).contains(&error.code) {
        error.code as u32
    } else {
        libc::EIO as u32
    }
}

fn push_success(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn push_error(out: &mut Vec<u8>, error: &Error) {
    out.extend_from_slice(&wire_errno(error).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
}

fn set_record(out: &mut [u8], index: usize, errno: u32, length: usize) {
    let at = index * REPLY_BYTES;
    out[at..at + 4].copy_from_slice(&errno.to_be_bytes());
    out[at + 4..at + 8].copy_from_slice(&(length as u32).to_be_bytes());
}

#[allow(dead_code)]
pub fn read(state: &State, body: &[u8], id: &Identity, deadline: Instant) -> Result<Vec<u8>> {
    read_for_mount(state, body, id, 0, deadline)
}

pub fn read_for_mount(
    state: &State,
    body: &[u8],
    id: &Identity,
    mount: u64,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let items = parse_read(body)?;
    if state.coherence.active_single_writers() > 0 {
        let mut seen = std::collections::BTreeSet::new();
        for item in &items {
            if item.ino != 0 && seen.insert(item.ino) {
                state.coherence.ensure_coherent_access_blocking(
                    &state.fs,
                    mount,
                    item.ino,
                    &state.sync_recall_gate,
                )?;
            }
        }
    }
    Ok(execute_read(state, &items, id, deadline))
}

pub fn write(
    state: &State,
    body: &[u8],
    mtime: dtfs_core::model::WriteMtime,
    id: &Identity,
    mount: u64,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let items = parse_write(body)?;
    if state.coherence.active_single_writers() > 0 {
        let mut seen = std::collections::BTreeSet::new();
        for item in &items {
            if item.item.ino != 0 && seen.insert(item.item.ino) {
                state.coherence.ensure_coherent_access_blocking(
                    &state.fs,
                    mount,
                    item.item.ino,
                    &state.sync_recall_gate,
                )?;
            }
        }
    }
    Ok(execute_write(state, &items, mtime, id, mount, deadline))
}

fn execute_read(state: &State, items: &[Item], id: &Identity, deadline: Instant) -> Vec<u8> {
    state
        .native_read_requests
        .fetch_add(items.len() as u64, Ordering::Relaxed);
    let mut out = Vec::with_capacity(items.len() * REPLY_BYTES);
    let mut index = 0;
    while index < items.len() {
        if Instant::now() >= deadline {
            for _ in &items[index..] {
                push_error(
                    &mut out,
                    &Error::new(libc::ETIMEDOUT, "read batch deadline exceeded"),
                );
            }
            break;
        }
        let end = (index + READ_WINDOW_ITEMS).min(items.len());
        let leases = {
            let mut fs = match native::fs_until(state, deadline) {
                Ok(fs) => fs,
                Err(error) => {
                    for _ in &items[index..] {
                        push_error(&mut out, &error);
                    }
                    break;
                }
            };
            let mut leases = Vec::with_capacity(end - index);
            for item in &items[index..end] {
                leases.push(fs.prepare_read(
                    item.ino,
                    item.offset,
                    item.size,
                    id,
                    (item.fh != 0).then_some(item.fh),
                ));
            }
            leases
        };
        for (item, lease) in items[index..end].iter().zip(leases) {
            let data = lease.and_then(|lease| {
                if Instant::now() >= deadline {
                    return Err(Error::new(libc::ETIMEDOUT, "read batch deadline exceeded"));
                }
                let data = lease.read()?;
                if data.len() > item.size {
                    return Err(Error::new(libc::EIO, "read batch item exceeds bound"));
                }
                Ok(data)
            });
            match data {
                Ok(data) => {
                    state
                        .native_read_bytes
                        .fetch_add(data.len() as u64, Ordering::Relaxed);
                    state
                        .rpc_read_bytes
                        .fetch_add(data.len() as u64, Ordering::Relaxed);
                    push_success(&mut out, &data);
                }
                Err(error) => push_error(&mut out, &error),
            }
        }
        index = end;
    }
    out
}

/// One DTF1 write item through the exact HTTP raw pipeline: metadata prepare
/// under the authority lock, chunk read/hash/local-spill/backend I/O outside
/// it (hot page, extent stage, group overwrite load). This removes the
/// structural kernel-vs-FUSE write gap (audit 2026-11-11 FATAL-1/HIGH-1).
fn pipeline_write(
    state: &State,
    item: Item,
    data: &[u8],
    mtime: dtfs_core::model::WriteMtime,
    id: &Identity,
    mount: u64,
) -> Result<usize> {
    // A21: attribute this item's dedup hits and inbound bytes to (uid, mount).
    let _dedup = super::DedupGuard::new(state, id.uid, mount, data.len() as u64);
    if super::strict_claims_active(state)? {
        state.fs_read_faultable(|fs| {
            super::transport_claim_gate_for(state, fs, id, mount, &[item.ino])
        })?;
    }
    state.prefetch_inodes_faultable(&[item.ino])?;
    super::raw_io::write_with_mtime(
        super::raw_io::DataRequest {
            operation: super::raw_io::Operation::Write,
            inode: item.ino,
            handle: (item.fh != 0).then_some(item.fh),
            offset: item.offset,
            size: data.len(),
        },
        data.to_vec(),
        mtime,
        id,
        &state.timings,
        None,
        || {
            let fs = state.fs.lock()?;
            super::admit_write(state, &fs, "dtf1_batch", 0)?;
            Ok(fs)
        },
    )
}

pub(crate) fn write_single(
    state: &State,
    ino: u64,
    fh: u64,
    offset: u64,
    body: &[u8],
    mtime: dtfs_core::model::WriteMtime,
    id: &Identity,
    mount: u64,
) -> Result<Vec<u8>> {
    let item = Item {
        ino,
        fh,
        offset,
        size: body.len(),
    };
    let written = pipeline_write(state, item, body, mtime, id, mount)?;
    let new_gen = state
        .fs
        .read()
        .ok()
        .and_then(|fs| fs.inode(ino).ok().map(|n| n.generation))
        .unwrap_or(0);
    state.coherence.emit_data_changed(mount, ino, new_gen);
    Ok((written as u64).to_be_bytes().to_vec())
}

fn execute_write(
    state: &State,
    items: &[WriteItem<'_>],
    mtime: dtfs_core::model::WriteMtime,
    id: &Identity,
    mount: u64,
    deadline: Instant,
) -> Vec<u8> {
    state
        .native_write_requests
        .fetch_add(items.len() as u64, Ordering::Relaxed);
    let mut out = vec![0u8; items.len() * REPLY_BYTES];
    let mut changed_inodes = std::collections::BTreeSet::new();
    for (slot, item) in items.iter().enumerate() {
        if Instant::now() >= deadline {
            for rest in slot..items.len() {
                set_record(&mut out, rest, libc::ETIMEDOUT as u32, 0);
            }
            break;
        }
        match pipeline_write(state, item.item, item.data, mtime, id, mount) {
            Ok(written) if written <= item.data.len() => {
                set_record(&mut out, slot, 0, written);
                state
                    .native_write_bytes
                    .fetch_add(written as u64, Ordering::Relaxed);
                state
                    .rpc_write_bytes
                    .fetch_add(written as u64, Ordering::Relaxed);
                state.rpc_writes.fetch_add(1, Ordering::Relaxed);
                if item.item.ino != 0 {
                    changed_inodes.insert(item.item.ino);
                }
            }
            Ok(_) => set_record(&mut out, slot, libc::EIO as u32, 0),
            Err(error) => {
                if error.code == libc::EBUSY {
                    state.native_reject_ebusy.fetch_add(1, Ordering::Relaxed);
                }
                set_record(&mut out, slot, wire_errno(&error), 0);
            }
        }
    }
    if !changed_inodes.is_empty() {
        let gens: Vec<(u64, u64)> = state
            .fs
            .read()
            .ok()
            .map(|fs| {
                changed_inodes
                    .iter()
                    .map(|&ino| (ino, fs.inode(ino).map(|n| n.generation).unwrap_or(0)))
                    .collect()
            })
            .unwrap_or_else(|| changed_inodes.into_iter().map(|ino| (ino, 0)).collect());
        for (ino, new_gen) in gens {
            state.coherence.emit_data_changed(mount, ino, new_gen);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claim;
    use dtfs_core::{
        model::{Kind, Limits, CHUNK},
        storage::{Chunks, FileBackend},
    };
    use std::{path::PathBuf, sync::Arc, time::Duration};

    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Fixture {
        _directory: Directory,
        state: State,
        target: u64,
        denied: u64,
        handle: u64,
        denied_handle: u64,
    }

    fn fixture() -> Fixture {
        fixture_with(claim::Enforcement::Advisory, |_| {})
    }

    fn fixture_with(
        enforcement: claim::Enforcement,
        configure: impl FnOnce(&mut crate::claim::Registry),
    ) -> Fixture {
        let root = std::env::temp_dir().join(format!("dtfs-dtf1-batch-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let directory = Directory(root);
        let limits = Limits {
            packed_overwrites: true,
            grouped_overwrites: true,
            page_overwrites: true,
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
        let mut fs = dtfs_core::fs::Fs::new(Arc::new(chunks), limits.clone()).unwrap();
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
        fs.write(target, 0, &vec![1u8; CHUNK], &owner, None)
            .unwrap();
        let denied = fs
            .create("/denied", Kind::File, 0o600, &owner, None)
            .unwrap()
            .ino;
        let handle = fs.open(target, libc::O_RDWR, &user).unwrap();
        let denied_handle = fs.open(denied, libc::O_RDONLY, &owner).unwrap();
        let state = crate::test_support::state(fs, &limits);
        {
            let mut registry = state.claims.lock().unwrap();
            *registry = claim::Registry::new(enforcement);
            configure(&mut registry);
        }
        Fixture {
            _directory: directory,
            state,
            target,
            denied,
            handle,
            denied_handle,
        }
    }

    fn read_frame(rows: &[(u64, u64, u64, u32)]) -> Vec<u8> {
        let mut frame = (rows.len() as u32).to_be_bytes().to_vec();
        for &(ino, fh, offset, size) in rows {
            frame.extend_from_slice(&ino.to_be_bytes());
            frame.extend_from_slice(&fh.to_be_bytes());
            frame.extend_from_slice(&offset.to_be_bytes());
            frame.extend_from_slice(&size.to_be_bytes());
        }
        frame
    }

    fn write_frame(items: &[(u64, u64, u64, &[u8])]) -> Vec<u8> {
        let mut frame = (items.len() as u32).to_be_bytes().to_vec();
        for &(ino, fh, offset, data) in items {
            frame.extend_from_slice(&ino.to_be_bytes());
            frame.extend_from_slice(&fh.to_be_bytes());
            frame.extend_from_slice(&offset.to_be_bytes());
            frame.extend_from_slice(&(data.len() as u32).to_be_bytes());
            frame.extend_from_slice(data);
        }
        frame
    }

    fn records(reply: &[u8]) -> Vec<(u32, u32)> {
        reply
            .chunks_exact(REPLY_BYTES)
            .map(|record| (be32(record, 0), be32(record, 4)))
            .collect()
    }

    #[test]
    fn read_batch_rejects_zero_thirty_three_and_record_length_mismatch() {
        let empty = read_frame(&[]);
        assert_eq!(parse_read(&empty).unwrap_err().code, libc::EINVAL);
        let full = vec![(1u64, 0u64, 0u64, 1u32); MAX_ITEMS];
        assert_eq!(parse_read(&read_frame(&full)).unwrap().len(), MAX_ITEMS);
        let over = vec![(1u64, 0u64, 0u64, 1u32); MAX_ITEMS + 1];
        assert_eq!(
            parse_read(&read_frame(&over)).unwrap_err().code,
            libc::EINVAL
        );
        let mut trailing = read_frame(&[(1, 0, 0, 1)]);
        trailing.push(0);
        assert_eq!(parse_read(&trailing).unwrap_err().code, libc::EINVAL);
        let truncated = read_frame(&[(1, 0, 0, 1), (1, 0, 0, 1)]);
        assert_eq!(
            parse_read(&truncated[..truncated.len() - 1])
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        assert_eq!(
            parse_read(&[0, 0, 0, 1]).unwrap_err().code,
            libc::EINVAL,
            "missing record"
        );
        // Item sizes: zero is invalid; more than 1 MiB is oversized.
        assert_eq!(
            parse_read(&read_frame(&[(1, 0, 0, 0)])).unwrap_err().code,
            libc::EINVAL
        );
        assert_eq!(
            parse_read(&read_frame(&[(1, 0, 0, native::MAX_PAYLOAD as u32 + 1)]))
                .unwrap_err()
                .code,
            libc::EMSGSIZE
        );
        // The reply (records + data) must fit the 1 MiB payload bound.
        assert_eq!(
            parse_read(&read_frame(&[
                (1, 0, 0, native::MAX_PAYLOAD as u32),
                (1, 0, 0, native::MAX_PAYLOAD as u32),
            ]))
            .unwrap_err()
            .code,
            libc::EMSGSIZE
        );
    }

    #[test]
    fn batch_rejects_oversized_payload() {
        let mut body = vec![0u8; native::MAX_PAYLOAD + 1];
        body[..4].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(parse_read(&body).unwrap_err().code, libc::EMSGSIZE);
        assert_eq!(parse_write(&body).unwrap_err().code, libc::EMSGSIZE);
    }

    #[test]
    fn write_batch_parses_interleaved_records_and_rejects_truncation() {
        let body = write_frame(&[(7, 2, 3, b"ab"), (9, 0, u64::MAX, b"cde")]);
        let items = parse_write(&body).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].item.size, 2);
        assert_eq!(items[0].data, b"ab");
        assert_eq!(items[1].item.offset, u64::MAX);
        assert_eq!(items[1].data, b"cde");
        // Truncated data.
        let truncated = &body[..body.len() - 1];
        assert_eq!(parse_write(truncated).unwrap_err().code, libc::EINVAL);
        // Missing record.
        let mut short = (1u32).to_be_bytes().to_vec();
        short.extend_from_slice(&[0u8; RECORD_BYTES - 1]);
        assert_eq!(parse_write(&short).unwrap_err().code, libc::EINVAL);
        // More records claimed than present.
        let mut extra = (3u32).to_be_bytes().to_vec();
        extra.extend_from_slice(&body[HEADER_BYTES..]);
        assert_eq!(parse_write(&extra).unwrap_err().code, libc::EINVAL);
        // Trailing bytes after the last item.
        let mut trailing = body.clone();
        trailing.push(0);
        assert_eq!(parse_write(&trailing).unwrap_err().code, libc::EINVAL);
        // Zero-size item.
        let zero = write_frame(&[(7, 0, 0, b"")]);
        assert_eq!(parse_write(&zero).unwrap_err().code, libc::EINVAL);
    }

    #[test]
    fn duplicate_batch_request_id_is_rejected_once() {
        let mut ids = BatchIds::default();
        ids.accept(11).unwrap();
        assert_eq!(ids.accept(11).unwrap_err().code, libc::EINVAL);
        ids.accept(12).unwrap();
        assert_eq!(ids.accept(11).unwrap(), ());
    }

    #[test]
    fn read_batch_returns_per_item_errno_and_data_in_order() {
        let fixture = fixture();
        let user = Identity {
            uid: 100,
            gid: 100,
            groups: vec![],
        };
        let frame = read_frame(&[
            (fixture.target, fixture.handle, 1, 2),
            (fixture.denied, 0, 0, 4),
            (fixture.denied, 9999, 0, 4),
            (fixture.target, fixture.handle, 0, 3),
            (fixture.target, 0, u64::MAX, 1),
        ]);
        let reply = read(&fixture.state, &frame, &user, deadline()).unwrap();
        let mut expected = Vec::new();
        push_success(&mut expected, &[1, 1]);
        push_error(&mut expected, &Error::new(libc::EACCES, ""));
        push_error(&mut expected, &Error::new(libc::EBADF, ""));
        push_success(&mut expected, &[1, 1, 1]);
        push_success(&mut expected, &[]);
        assert_eq!(reply, expected);
        // Data rides after each successful record; only the reply bytes above
        // define the framing.
        assert_eq!(be32(&reply, 0), 0);
        assert_eq!(be32(&reply, 4), 2);
        assert_eq!(fixture.state.native_read_bytes.load(Ordering::Relaxed), 5);
    }

    #[test]
    fn write_batch_executes_in_order_and_reports_independent_errno() {
        let fixture = fixture();
        let root = Identity::root();
        let user = Identity {
            uid: 100,
            gid: 100,
            groups: vec![],
        };
        let frame = write_frame(&[
            (fixture.target, fixture.handle, 0, b"ab"),
            (fixture.denied, 0, 0, b"private"),
            (fixture.denied, fixture.denied_handle, 0, b"readonly"),
            (fixture.target, fixture.handle, 2, b"cde"),
            (fixture.target, 0, 6, b"!"),
        ]);
        let reply = write(
            &fixture.state,
            &frame,
            dtfs_core::model::WriteMtime::Now,
            &user,
            1,
            deadline(),
        )
        .unwrap();
        assert_eq!(
            records(&reply),
            vec![
                (0, 2),
                (libc::EACCES as u32, 0),
                (libc::EACCES as u32, 0),
                (0, 3),
                (0, 1),
            ]
        );
        let fs = fixture.state.fs.lock().unwrap();
        assert_eq!(
            fs.read(fixture.target, 0, 7, &root, false).unwrap(),
            b"abcde\x01!"
        );
    }

    #[test]
    fn write_batch_hot_window_shares_one_lock_across_items() {
        let fixture = fixture();
        let root = Identity::root();
        let before = fixture.state.fs.lock().unwrap().tree().generation;
        let pages: Vec<Vec<u8>> = (0..7).map(|i| vec![i as u8 + 2; 4096]).collect();
        let mut items: Vec<(u64, u64, u64, &[u8])> = pages
            .iter()
            .enumerate()
            .map(|(i, data)| (fixture.target, 0, (i * 4096) as u64, data.as_slice()))
            .collect();
        items.push((fixture.denied, 0, 0, b"x"));
        let frame = write_frame(&items);
        let reply = write(
            &fixture.state,
            &frame,
            dtfs_core::model::WriteMtime::Now,
            &root,
            1,
            deadline(),
        )
        .unwrap();
        let mut expected = vec![(0u32, 4096u32); pages.len()];
        expected.push((0, 1));
        assert_eq!(records(&reply), expected);
        let fs = fixture.state.fs.lock().unwrap();
        assert_eq!(fs.tree().generation, before + items.len() as u64);
        let data = fs.read(fixture.target, 0, 7 * 4096, &root, false).unwrap();
        for (i, page) in data.chunks_exact(4096).enumerate() {
            assert_eq!(page, vec![i as u8 + 2; 4096]);
        }
    }

    #[test]
    fn write_batch_deadline_and_busy_report_without_mutation() {
        let fixture = fixture();
        let root = Identity::root();
        let before = fixture.state.fs.lock().unwrap().tree().generation;
        let frame = write_frame(&[(fixture.target, 0, 0, b"zz")]);
        let reply = write(
            &fixture.state,
            &frame,
            dtfs_core::model::WriteMtime::Now,
            &root,
            1,
            Instant::now(),
        )
        .unwrap();
        assert_eq!(records(&reply), vec![(libc::ETIMEDOUT as u32, 0)]);
        assert_eq!(fixture.state.fs.lock().unwrap().tree().generation, before);
    }

    #[test]
    fn strict_claim_blocks_unclaimed_batch_writer() {
        let fixture = fixture_with(claim::Enforcement::Strict, |registry| {
            registry.set_allow_root(true)
        });
        let root_inode = fixture.state.fs.lock().unwrap().tree().root;
        {
            let fs = fixture.state.fs.lock().unwrap();
            fixture
                .state
                .claims
                .lock()
                .unwrap()
                .grant(
                    &*fs,
                    Identity::root().uid,
                    7,
                    root_inode,
                    claim::EXCLUSIVE,
                    Instant::now(),
                )
                .unwrap();
        }
        let frame = write_frame(&[(fixture.target, 0, 0, b"zz")]);
        let reply = write(
            &fixture.state,
            &frame,
            dtfs_core::model::WriteMtime::Now,
            &Identity::root(),
            8,
            deadline(),
        )
        .unwrap();
        assert_eq!(records(&reply), vec![(libc::EACCES as u32, 0)]);
        // The claim owner may still write.
        let reply = write(
            &fixture.state,
            &frame,
            dtfs_core::model::WriteMtime::Now,
            &Identity::root(),
            7,
            deadline(),
        )
        .unwrap();
        assert_eq!(records(&reply), vec![(0, 2)]);
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    #[test]
    fn s_p0_6_batch_write_emits_data_changed_and_recalls_single_writer() {
        let mut fixture = fixture();
        fixture.state.coherence = Arc::new(crate::coherence::CoherenceHub::with_timeouts(
            Duration::from_millis(30),
            Duration::from_secs(60),
        ));
        let root = Identity::root();

        // 1. write_single emits InodeDataChanged coherence event.
        let seq0 = fixture.state.coherence.current_seq();
        write_single(
            &fixture.state,
            fixture.target,
            0,
            0,
            b"hi",
            dtfs_core::model::WriteMtime::Now,
            &root,
            10,
        )
        .unwrap();
        let evs = fixture.state.coherence.poll_events(99, seq0);
        assert!(
            evs.events.iter().any(|e| {
                e.kind == dtfs_core::direct::CoherenceEventKind::InodeDataChanged
                    && e.ino == fixture.target
            }),
            "write_single must emit InodeDataChanged"
        );

        // 2. Grant SingleWriter lease to mount 10; WRITE_BATCH from mount 20 recalls it AND emits DataChanged.
        fixture
            .state
            .coherence
            .register_or_renew_lease(
                &fixture.state.fs,
                &dtfs_core::direct::CoherenceLeaseRequest {
                    mount_id: 10,
                    root_ino: 1,
                    client_kind: dtfs_core::direct::CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                0,
            )
            .unwrap();
        assert_eq!(fixture.state.coherence.active_single_writers(), 1);
        let seq1 = fixture.state.coherence.current_seq();
        let wframe = write_frame(&[(fixture.target, 0, 0, b"xy")]);
        let wreply = write(
            &fixture.state,
            &wframe,
            dtfs_core::model::WriteMtime::Now,
            &root,
            20,
            deadline(),
        )
        .unwrap();
        assert_eq!(records(&wreply), vec![(0, 2)]);
        assert_eq!(
            fixture.state.coherence.active_single_writers(),
            0,
            "WRITE_BATCH from another mount must recall SingleWriter lease"
        );
        let evs2 = fixture.state.coherence.poll_events(99, seq1);
        assert!(evs2.events.iter().any(|e| {
            e.kind == dtfs_core::direct::CoherenceEventKind::InodeDataChanged
                && e.ino == fixture.target
        }));

        // 3. Fresh hub for READ_BATCH recall: grant SingleWriter lease to mount 30; READ_BATCH from mount 40 recalls it.
        fixture.state.coherence = Arc::new(crate::coherence::CoherenceHub::with_timeouts(
            Duration::from_millis(30),
            Duration::from_secs(60),
        ));
        fixture
            .state
            .coherence
            .register_or_renew_lease(
                &fixture.state.fs,
                &dtfs_core::direct::CoherenceLeaseRequest {
                    mount_id: 30,
                    root_ino: 1,
                    client_kind: dtfs_core::direct::CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                0,
            )
            .unwrap();
        assert_eq!(fixture.state.coherence.active_single_writers(), 1);
        let rframe = read_frame(&[(fixture.target, 0, 0, 2)]);
        let _rreply = read_for_mount(&fixture.state, &rframe, &root, 40, deadline()).unwrap();
        assert_eq!(
            fixture.state.coherence.active_single_writers(),
            0,
            "READ_BATCH from another mount must recall SingleWriter lease"
        );
    }
}
