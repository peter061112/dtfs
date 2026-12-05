//! DTF1 metadata batch (opcode 35, capability bit 3).
//!
//! UC-032 A4: small-file workloads paid 4-5 metadata round trips per file
//! (create/open, write, close, setattr). This opcode coalesces a bounded,
//! ordered sequence of existing DTF1 operations into one frame. Items keep the
//! exact per-opcode payload semantics; the only addition is a batch-local slot
//! reference so create -> write/fsync/close/setattr sequences do not need the
//! inode or handle the client cannot know before the reply.
//!
//! Wire layout (big-endian, packed; capability `DTFS_CAP_META_BATCH = 1 << 3`,
//! advertised through CAPS(34); the kernel lane publishes the same layout in
//! `kernel/dtf1_proto.h`):
//!
//! ```text
//! be32 count                      1..=32 items
//! be32 bodies_len                 total item-payload bytes
//! item[count] (56 bytes each):
//!   u8   opcode                   allowed: 2,5,6,8,10,11,12,13,14,15,16,18,26,30
//!   u8   flags                    bit0: fh field is a batch slot reference
//!   u16  reserved                 zero
//!   u32  reserved2                zero
//!   u64  ino
//!   u64  fh
//!   u64  offset
//!   u64  size
//!   u32  op_flags                 request `flags` field for that opcode
//!   u32  body_len
//!   u32  body_off                 offset into the bodies section
//!   u32  reserved3                zero
//! bodies[bodies_len]              per-op payload (name/data/setattr/...)
//! ```
//!
//! Reply payload:
//!
//! ```text
//! be32 count
//! per item: be32 errno; be32 len; bytes[len]
//! ```
//!
//! A failed item does not abort the rest (same rule as READ/WRITE_BATCH). Slot
//! references may only point at an earlier successful CREATE_OPEN(30) item:
//! opcodes 8/10/11/18 resolve inode+handle from it, opcode 2 resolves the
//! inode. With the slot flag set, `fh = (1 << 63) | slot_index`.
//!
//! Plane contract: a WRITE item carries its bytes inline in this frame, so the
//! same bytes must not also travel through the DTF1-D/raw data plane -- either
//! inline here or via the data plane, never both. Item order is sequential
//! inside one frame; across frames or planes the client completes this frame
//! before issuing a later write for the same inode. The handle returned in the
//! CREATE_OPEN reply is authoritative; a client-local pre-commit handle maps to
//! it after the frame returns, while slot references cover in-frame use.
use super::native::{execute_before, Request};
use super::State;
use dtfs_core::{model::Identity, Error, Result};
use std::{sync::atomic::Ordering, time::Instant};

/// CAPS bit granted when this opcode is available.
pub const CAP_META_BATCH: u32 = 1 << 3;
pub const MAX_ITEMS: usize = 32;
pub const ITEM_BYTES: usize = 56;
pub const HEADER_BYTES: usize = 8;
pub const REPLY_OVERHEAD: usize = 8;
pub const REPLY_ITEM_MAX: usize = 76;
const SLOT_FLAG: u8 = 1 << 0;
const SLOT_TAG: u64 = 1 << 63;
const SLOT_MASK: u64 = 0xffff;
/// Opcodes accepted as batch items. Their request/response payloads are the
/// ordinary single-op formats.
const OPCODES: [u16; 14] = [2, 5, 6, 8, 10, 11, 12, 13, 14, 15, 16, 18, 26, 30];
/// Opcodes that may use a batch-local slot reference.
const SLOT_OPCODES: [u16; 5] = [2, 8, 10, 11, 18];

/// Namespace/handle metadata ops counted for the batch hit ratio. Data ops
/// (READ/WRITE) and fsync are excluded; fsync stays its own barrier.
pub(super) fn is_meta_single(op: u16) -> bool {
    matches!(op, 5 | 6 | 8 | 11 | 12 | 13 | 14 | 15 | 16 | 26 | 30)
}

pub(super) fn is_meta_request(op: u16) -> bool {
    op == 35 || is_meta_single(op)
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

#[derive(Debug, Clone, Copy)]
struct Item {
    op: u16,
    flags: u8,
    ino: u64,
    fh: u64,
    offset: u64,
    size: u64,
    op_flags: u32,
    body_off: usize,
    body_len: usize,
}

impl Item {
    fn slot(&self) -> Option<usize> {
        (self.flags & SLOT_FLAG != 0).then_some((self.fh & SLOT_MASK) as usize)
    }
}

#[derive(Debug)]
struct Batch<'a> {
    items: Vec<Item>,
    bodies: &'a [u8],
}

impl Batch<'_> {
    fn parse(body: &[u8]) -> Result<Batch<'_>> {
        if body.len() < HEADER_BYTES {
            return Err(Error::new(libc::EINVAL, "meta batch header"));
        }
        let count = read_u32(body, 0) as usize;
        let bodies_len = read_u32(body, 4) as usize;
        if !(1..=MAX_ITEMS).contains(&count) {
            return Err(Error::new(
                libc::EINVAL,
                format!("meta batch item count must be 1..={MAX_ITEMS}"),
            ));
        }
        let items_len = count
            .checked_mul(ITEM_BYTES)
            .ok_or_else(|| Error::new(libc::EINVAL, "meta batch size overflow"))?;
        let expected = HEADER_BYTES
            .checked_add(items_len)
            .and_then(|n| n.checked_add(bodies_len))
            .ok_or_else(|| Error::new(libc::EINVAL, "meta batch size overflow"))?;
        if expected != body.len() {
            return Err(Error::new(libc::EINVAL, "meta batch framing"));
        }
        if bodies_len > super::native::MAX_PAYLOAD - HEADER_BYTES - items_len {
            return Err(Error::new(libc::EMSGSIZE, "meta batch payload bound"));
        }
        let bodies = &body[HEADER_BYTES + items_len..];
        let mut items = Vec::with_capacity(count);
        for index in 0..count {
            let record = &body[HEADER_BYTES + index * ITEM_BYTES..][..ITEM_BYTES];
            let op = record[0] as u16;
            let flags = record[1];
            if record[2] != 0 || record[3] != 0 {
                return Err(Error::new(libc::EINVAL, "meta batch item reserved"));
            }
            if !OPCODES.contains(&op) {
                return Err(Error::new(
                    libc::EINVAL,
                    format!("meta batch opcode {op} not allowed"),
                ));
            }
            if flags & !SLOT_FLAG != 0 || read_u32(record, 4) != 0 || read_u32(record, 52) != 0 {
                return Err(Error::new(libc::EINVAL, "meta batch item flags"));
            }
            let body_off = read_u32(record, 48) as usize;
            let body_len = read_u32(record, 44) as usize;
            body_off
                .checked_add(body_len)
                .filter(|end| *end <= bodies_len)
                .ok_or_else(|| Error::new(libc::EINVAL, "meta batch item body range"))?;
            items.push(Item {
                op,
                flags,
                ino: read_u64(record, 8),
                fh: read_u64(record, 16),
                offset: read_u64(record, 24),
                size: read_u64(record, 32),
                op_flags: read_u32(record, 40),
                body_off,
                body_len,
            });
        }
        Ok(Batch { items, bodies })
    }

    fn body(&self, item: &Item) -> &[u8] {
        &self.bodies[item.body_off..item.body_off + item.body_len]
    }
}

fn push_error(out: &mut Vec<u8>, error: &Error) {
    // Never leak ENOMEM per item; pressure is a retryable EBUSY.
    let errno = if error.code == libc::ENOMEM {
        libc::EBUSY as u32
    } else if (1..=4095).contains(&error.code) {
        error.code as u32
    } else {
        libc::EIO as u32
    };
    out.extend_from_slice(&errno.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
}

/// Execute one metadata batch. Items run in order; a failed item records its
/// errno and the following items continue. Handles created/closed by the batch
/// are tracked against the mount lease in one pass after execution.
pub(super) fn execute(
    state: &State,
    body: &[u8],
    id: &Identity,
    mount: u64,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let batch = Batch::parse(body)?;
    let count = batch.items.len();
    state.meta_batch_requests.fetch_add(1, Ordering::Relaxed);
    // Same mount-isolation rule as a single request: a non-slot handle must
    // belong to this mount. One lease lookup covers the whole frame.
    let mut mount_ok = [false; MAX_ITEMS];
    {
        let mounts = super::lock(&state.native_mounts)?;
        let handles = mounts
            .get(&(id.uid, mount))
            .map(|lease| &lease.handles)
            .ok_or_else(|| Error::new(libc::ESTALE, "native mount ended"))?;
        for (index, item) in batch.items.iter().enumerate() {
            mount_ok[index] = item.slot().is_some()
                || item.fh == 0
                || !matches!(item.op, 8 | 10 | 11 | 18)
                || handles.contains(&item.fh);
        }
    }
    // Framing errors (slot tag/order/opcode) are rejected before any item runs.
    for (index, item) in batch.items.iter().enumerate() {
        if let Some(slot) = item.slot() {
            if !SLOT_OPCODES.contains(&item.op) {
                return Err(Error::new(
                    libc::EINVAL,
                    "meta batch slot flag on non-slot opcode",
                ));
            }
            if item.fh & !SLOT_MASK != SLOT_TAG || slot >= index {
                return Err(Error::new(
                    libc::EINVAL,
                    "meta batch slot must reference an earlier item",
                ));
            }
        }
    }
    let mut slots: Vec<Option<(u64, u64)>> = vec![None; count];
    let mut fresh = [0u64; MAX_ITEMS];
    let mut fresh_len = 0;
    let mut closed = [0u64; MAX_ITEMS];
    let mut closed_len = 0;
    let mut out = Vec::with_capacity(REPLY_OVERHEAD + count * (8 + REPLY_ITEM_MAX));
    out.extend_from_slice(&(count as u32).to_be_bytes());
    let mut meta_items = 0u64;
    let mut item_errors = 0u64;
    let mut close_items = 0u64;
    let mut close_errors = 0u64;
    for (index, item) in batch.items.iter().enumerate() {
        if is_meta_single(item.op) {
            meta_items += 1;
        }
        if item.op == 8 {
            close_items += 1;
        }
        let started = Instant::now();
        let mut target_fh = item.fh;
        let result = if !mount_ok[index] {
            Err(Error::new(libc::EBADF, "handle belongs to another mount"))
        } else if Instant::now() >= deadline {
            Err(Error::new(libc::ETIMEDOUT, "meta batch deadline exceeded"))
        } else {
            let (ino, fh) = match item.slot() {
                Some(slot) => match slots[slot] {
                    Some(created) => created,
                    None => {
                        push_error(&mut out, &Error::new(libc::EBADF, "meta batch slot failed"));
                        item_errors += 1;
                        state.timings.meta_batch_item.record(started.elapsed());
                        continue;
                    }
                },
                None => (item.ino, item.fh),
            };
            target_fh = fh;
            let request = Request {
                op: item.op,
                request_id: 0,
                ino,
                fh,
                offset: item.offset,
                size: item.size,
                flags: item.op_flags,
                len: 0,
            };
            execute_before(state, &request, batch.body(item), id, mount, deadline)
        };
        state.timings.meta_batch_item.record(started.elapsed());
        match result {
            Ok(payload) => {
                if item.op == 30 && payload.len() == 76 {
                    let ino = read_u64(&payload, 0);
                    let fh = read_u64(&payload, 64);
                    slots[index] = Some((ino, fh));
                    if fresh_len < MAX_ITEMS {
                        fresh[fresh_len] = fh;
                        fresh_len += 1;
                    }
                } else if item.op == 8 {
                    // If this CLOSE closed a handle opened earlier in the same
                    // META_BATCH, remove it from `fresh` so net handle quota
                    // accounting does not double-count self-closed handles.
                    if let Some(pos) = fresh[..fresh_len].iter().position(|&fh| fh == target_fh) {
                        fresh_len -= 1;
                        fresh[pos] = fresh[fresh_len];
                    } else if closed_len < MAX_ITEMS {
                        closed[closed_len] = target_fh;
                        closed_len += 1;
                    }
                }
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                out.extend_from_slice(&payload);
            }
            Err(error) => {
                item_errors += 1;
                if item.op == 8 {
                    close_errors += 1;
                }
                push_error(&mut out, &error);
            }
        }
    }
    super::native::record_batch_handles(
        state,
        mount,
        id,
        &fresh[..fresh_len],
        &closed[..closed_len],
    )?;
    state
        .meta_batch_items
        .fetch_add(count as u64, Ordering::Relaxed);
    state
        .meta_batch_meta_items
        .fetch_add(meta_items, Ordering::Relaxed);
    state
        .meta_batch_item_errors
        .fetch_add(item_errors, Ordering::Relaxed);
    state
        .meta_batch_close_items
        .fetch_add(close_items, Ordering::Relaxed);
    state
        .meta_batch_close_errors
        .fetch_add(close_errors, Ordering::Relaxed);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::Request as NativeRequest;
    use dtfs_core::{
        fs::Fs,
        model::{Kind, Limits},
        storage::{Chunks, FileBackend},
    };
    use std::{
        sync::{atomic::AtomicU64, Arc},
        time::Duration,
    };
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    struct Fixture {
        root: std::path::PathBuf,
        state: State,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "dtfs-meta-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&root).unwrap();
            let limits = Limits::default();
            let backend = Arc::new(FileBackend::new(root.join("backend")).unwrap());
            let chunks = Arc::new(
                Chunks::new(
                    root.join("cache"),
                    backend,
                    limits.hot_bytes,
                    limits.disk_bytes,
                )
                .unwrap(),
            );
            let fs = Fs::new(chunks, limits.clone()).unwrap();
            Self {
                root,
                state: crate::test_support::state(fs, &limits),
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }
    fn request() -> NativeRequest {
        NativeRequest {
            op: 35,
            request_id: 1,
            ino: 1,
            fh: 0,
            offset: 0,
            size: 0,
            flags: 0,
            len: 0,
        }
    }
    struct Builder {
        items: Vec<[u8; ITEM_BYTES]>,
        bodies: Vec<u8>,
    }
    impl Builder {
        fn new() -> Self {
            Self {
                items: Vec::new(),
                bodies: Vec::new(),
            }
        }
        #[allow(clippy::too_many_arguments)]
        fn item(
            &mut self,
            op: u16,
            flags: u8,
            ino: u64,
            fh: u64,
            offset: u64,
            size: u64,
            op_flags: u32,
            body: &[u8],
        ) -> &mut Self {
            let body_off = self.bodies.len();
            self.bodies.extend_from_slice(body);
            let mut record = [0u8; ITEM_BYTES];
            record[0] = op as u8;
            record[1] = flags;
            record[8..16].copy_from_slice(&ino.to_be_bytes());
            record[16..24].copy_from_slice(&fh.to_be_bytes());
            record[24..32].copy_from_slice(&offset.to_be_bytes());
            record[32..40].copy_from_slice(&size.to_be_bytes());
            record[40..44].copy_from_slice(&op_flags.to_be_bytes());
            record[44..48].copy_from_slice(&(body.len() as u32).to_be_bytes());
            record[48..52].copy_from_slice(&(body_off as u32).to_be_bytes());
            self.items.push(record);
            self
        }
        fn build(&self) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&(self.items.len() as u32).to_be_bytes());
            out.extend_from_slice(&(self.bodies.len() as u32).to_be_bytes());
            for item in &self.items {
                out.extend_from_slice(item);
            }
            out.extend_from_slice(&self.bodies);
            out
        }
    }
    fn slot(index: usize) -> u64 {
        SLOT_TAG | index as u64
    }
    fn parse_reply(reply: &[u8]) -> Vec<(u32, Vec<u8>)> {
        let count = read_u32(reply, 0) as usize;
        let mut out = Vec::new();
        let mut at = 4;
        for _ in 0..count {
            let errno = read_u32(reply, at);
            let len = read_u32(reply, at + 4) as usize;
            out.push((errno, reply[at + 8..at + 8 + len].to_vec()));
            at += 8 + len;
        }
        assert_eq!(at, reply.len());
        out
    }

    #[test]
    fn framing_rejects_bad_count_and_trailing_bytes() {
        let mut empty = Vec::new();
        empty.extend_from_slice(&0u32.to_be_bytes());
        empty.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(Batch::parse(&empty).unwrap_err().code, libc::EINVAL);
        let mut trailing = Builder::new();
        trailing.item(8, 0, 0, 1, 0, 0, 0, &[]);
        let mut frame = trailing.build();
        frame.push(0);
        assert_eq!(Batch::parse(&frame).unwrap_err().code, libc::EINVAL);
        let mut bad_op = Builder::new();
        bad_op.item(9, 0, 0, 0, 0, 0, 0, &[]);
        assert_eq!(
            Batch::parse(&bad_op.build()).unwrap_err().code,
            libc::EINVAL
        );
    }

    #[test]
    fn create_write_setattr_close_rides_one_frame() {
        let fixture = Fixture::new();
        let id = Identity::root();
        crate::native::register_mount(&fixture.state, 1, &id).unwrap();
        let mut batch = Builder::new();
        batch
            .item(
                30,
                0,
                1,
                0,
                (0u64) << 32,
                0o644,
                (libc::O_CREAT | libc::O_RDWR) as u32,
                b"file",
            )
            .item(10, SLOT_FLAG, 0, slot(0), 0, 0, 0, b"batch payload")
            .item(11, SLOT_FLAG, 0, slot(0), 0, 0, 0, &{
                let mut body = [0u8; 40];
                body[0..4].copy_from_slice(&1u32.to_be_bytes()); // valid = MODE
                body[4..8].copy_from_slice(&0o600u32.to_be_bytes());
                body
            })
            .item(8, SLOT_FLAG, 0, slot(0), 0, 0, 0, &[]);
        let reply = execute(&fixture.state, &batch.build(), &id, 1, deadline()).unwrap();
        let items = parse_reply(&reply);
        assert_eq!(items.len(), 4);
        for (errno, _) in &items {
            assert_eq!(*errno, 0);
        }
        let created = &items[0].1;
        assert_eq!(created.len(), 76);
        let ino = read_u64(created, 0);
        let stat = fixture.state.fs.lock().unwrap().stat(ino).unwrap();
        assert_eq!(stat.mode & 0o777, 0o600);
        let data = fixture
            .state
            .fs
            .lock()
            .unwrap()
            .read(ino, 0, 4096, &id, false)
            .unwrap();
        assert_eq!(data, b"batch payload");
        assert_eq!(fixture.state.meta_batch_requests.load(Ordering::Relaxed), 1);
        assert_eq!(fixture.state.meta_batch_items.load(Ordering::Relaxed), 4);
        assert_eq!(
            fixture.state.meta_batch_meta_items.load(Ordering::Relaxed),
            3
        );
        assert_eq!(
            fixture.state.meta_batch_item_errors.load(Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn slot_must_reference_an_earlier_successful_create() {
        let fixture = Fixture::new();
        let id = Identity::root();
        crate::native::register_mount(&fixture.state, 1, &id).unwrap();
        // A write before any create cannot use slot 0.
        let mut early = Builder::new();
        early.item(10, SLOT_FLAG, 0, slot(0), 0, 0, 0, b"x");
        assert_eq!(
            execute(&fixture.state, &early.build(), &id, 1, deadline())
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        // A failed create leaves its slot unusable for later items.
        let mut failed = Builder::new();
        failed
            .item(
                30,
                0,
                1,
                0,
                0,
                0o644,
                (libc::O_CREAT | libc::O_RDWR) as u32,
                b"",
            )
            .item(10, SLOT_FLAG, 0, slot(0), 0, 0, 0, b"x");
        let reply = execute(&fixture.state, &failed.build(), &id, 1, deadline()).unwrap();
        let items = parse_reply(&reply);
        assert_eq!(items[0].0, libc::EINVAL as u32);
        assert_eq!(items[1].0, libc::EBADF as u32);
        assert_eq!(
            fixture.state.meta_batch_item_errors.load(Ordering::Relaxed),
            2
        );
    }

    #[test]
    fn one_failed_item_does_not_abort_the_batch() {
        let fixture = Fixture::new();
        let id = Identity::root();
        crate::native::register_mount(&fixture.state, 1, &id).unwrap();
        let mut batch = Builder::new();
        batch
            .item(
                30,
                0,
                1,
                0,
                0,
                0o644,
                (libc::O_CREAT | libc::O_RDWR) as u32,
                b"gone",
            )
            .item(12, 0, 1, 0, 0, 0, 0, b"missing")
            .item(
                30,
                0,
                1,
                0,
                0,
                0o644,
                (libc::O_CREAT | libc::O_RDWR) as u32,
                b"kept",
            );
        let reply = execute(&fixture.state, &batch.build(), &id, 1, deadline()).unwrap();
        let items = parse_reply(&reply);
        assert_eq!(items[0].0, 0);
        assert_eq!(items[1].0, libc::ENOENT as u32);
        assert_eq!(items[2].0, 0);
        assert!(fixture
            .state
            .fs
            .lock()
            .unwrap()
            .lookup_child(1, "kept", &id)
            .is_ok());
    }

    #[test]
    fn batch_created_handles_follow_the_mount_lease() {
        let fixture = Fixture::new();
        let id = Identity::root();
        crate::native::register_mount(&fixture.state, 1, &id).unwrap();
        let mut batch = Builder::new();
        batch.item(
            30,
            0,
            1,
            0,
            0,
            0o644,
            (libc::O_CREAT | libc::O_RDWR) as u32,
            b"live",
        );
        let reply = execute(&fixture.state, &batch.build(), &id, 1, deadline()).unwrap();
        let items = parse_reply(&reply);
        let fh = read_u64(&items[0].1, 64);
        let mut r = request();
        r.op = 10;
        r.fh = fh;
        r.ino = read_u64(&items[0].1, 0);
        assert!(crate::native::renew_mount(&fixture.state, 1, &id, &r).is_ok());
        let mut other = request();
        other.op = 10;
        other.fh = fh;
        other.ino = r.ino;
        assert_eq!(
            crate::native::renew_mount(&fixture.state, 2, &id, &other)
                .unwrap_err()
                .code,
            libc::ESTALE
        );
        // After a batch CLOSE the handle no longer satisfies the mount lease.
        // A batch cannot reference a slot created by a previous frame; close by
        // raw handle instead, exactly like a single CLOSE.
        let mut raw_close = Builder::new();
        raw_close.item(8, 0, 0, fh, 0, 0, 0, &[]);
        let reply = execute(&fixture.state, &raw_close.build(), &id, 1, deadline()).unwrap();
        assert_eq!(parse_reply(&reply)[0].0, 0);
        assert_eq!(
            crate::native::renew_mount(&fixture.state, 1, &id, &r)
                .unwrap_err()
                .code,
            libc::EBADF
        );
    }
    #[test]
    fn close_after_create_open_succeeds_in_op35() {
        let fixture = Fixture::new();
        let id = Identity::root();
        crate::native::register_mount(&fixture.state, 1, &id).unwrap();
        let create_flags = (libc::O_CREAT | libc::O_RDWR) as u32;
        // Frame 1: create; the handle is tracked against the mount lease after
        // the frame, exactly like the kernel CREATE_OPEN -> batched CLOSE
        // sequence.
        let mut create = Builder::new();
        create.item(30, 0, 1, 0, 0, 0o644, create_flags, b"batched");
        let reply = execute(&fixture.state, &create.build(), &id, 1, deadline()).unwrap();
        let items = parse_reply(&reply);
        assert_eq!(items[0].0, 0, "create must succeed");
        let created = &items[0].1;
        let ino = read_u64(created, 0);
        let fh = read_u64(created, 64);
        assert!(fixture.state.fs.lock().unwrap().owns_handle(fh, 0));
        // Frame 2: close-only with an explicit fh (kernel close-queue shape).
        let mut close = Builder::new();
        close.item(8, 0, ino, fh, 0, 0, 0, &[]);
        let reply = execute(&fixture.state, &close.build(), &id, 1, deadline()).unwrap();
        assert_eq!(
            parse_reply(&reply)[0].0,
            0,
            "close of an existing handle must succeed"
        );
        assert!(!fixture.state.fs.lock().unwrap().owns_handle(fh, 0));
        assert_eq!(
            fixture.state.fs.lock().unwrap().stat(ino).unwrap().kind,
            Kind::File,
            "linked file stays reachable after close"
        );
        assert_eq!(
            fixture.state.meta_batch_close_items.load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            fixture
                .state
                .meta_batch_close_errors
                .load(Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn close_batch_of_existing_handles_succeeds() {
        let fixture = Fixture::new();
        let id = Identity::root();
        crate::native::register_mount(&fixture.state, 1, &id).unwrap();
        let mut handles = Vec::new();
        for index in 0..MAX_ITEMS {
            let (ino, fh) = {
                let mut fs = fixture.state.fs.lock().unwrap();
                let stat = fs
                    .create(&format!("/f{index}"), Kind::File, 0o644, &id, None)
                    .unwrap();
                let fh = fs.open(stat.ino, libc::O_RDWR, &id).unwrap();
                (stat.ino, fh)
            };
            let mut fake = vec![0u8; 76];
            fake[..8].copy_from_slice(&ino.to_be_bytes());
            fake[64..72].copy_from_slice(&fh.to_be_bytes());
            crate::native::record_handle(
                &fixture.state,
                1,
                &id,
                &NativeRequest {
                    op: 30,
                    request_id: 0,
                    ino: 1,
                    fh: 0,
                    offset: 0,
                    size: 0o644,
                    flags: 0,
                    len: 0,
                },
                &fake,
            )
            .unwrap();
            handles.push((ino, fh));
        }
        let mut batch = Builder::new();
        for (ino, fh) in &handles {
            batch.item(8, 0, *ino, *fh, 0, 0, 0, &[]);
        }
        let reply = execute(&fixture.state, &batch.build(), &id, 1, deadline()).unwrap();
        let items = parse_reply(&reply);
        assert_eq!(items.len(), MAX_ITEMS);
        for (errno, _) in &items {
            assert_eq!(*errno, 0, "every existing-handle close must succeed");
        }
        {
            let fs = fixture.state.fs.lock().unwrap();
            for (_, fh) in &handles {
                assert!(!fs.owns_handle(*fh, 0));
            }
        }
        for (ino, _) in &handles {
            fixture.state.fs.lock().unwrap().stat(*ino).unwrap();
        }
        assert_eq!(
            fixture.state.meta_batch_close_items.load(Ordering::Relaxed),
            MAX_ITEMS as u64
        );
        assert_eq!(
            fixture
                .state
                .meta_batch_close_errors
                .load(Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn close_of_unlinked_file_reaps_only_after_the_last_handle() {
        let fixture = Fixture::new();
        let id = Identity::root();
        crate::native::register_mount(&fixture.state, 1, &id).unwrap();
        let (ino, first, second) = {
            let mut fs = fixture.state.fs.lock().unwrap();
            let stat = fs.create("/gone", Kind::File, 0o644, &id, None).unwrap();
            let first = fs.open(stat.ino, libc::O_RDWR, &id).unwrap();
            let second = fs.open(stat.ino, libc::O_RDWR, &id).unwrap();
            fs.unlink("/gone", false, &id).unwrap();
            (stat.ino, first, second)
        };
        for fh in [first, second] {
            let mut body = vec![0u8; 8];
            body[..8].copy_from_slice(&fh.to_be_bytes());
            crate::native::record_handle(
                &fixture.state,
                1,
                &id,
                &NativeRequest {
                    op: 7,
                    request_id: 0,
                    ino,
                    fh: 0,
                    offset: 0,
                    size: 0,
                    flags: libc::O_RDWR as u32,
                    len: 0,
                },
                &body,
            )
            .unwrap();
        }
        let close_one = |fh: u64| {
            let mut close = Builder::new();
            close.item(8, 0, ino, fh, 0, 0, 0, &[]);
            execute(&fixture.state, &close.build(), &id, 1, deadline()).unwrap()
        };
        assert_eq!(parse_reply(&close_one(first))[0].0, 0);
        // The surviving handle still writes: the inode must not be reaped.
        fixture
            .state
            .fs
            .lock()
            .unwrap()
            .write(ino, 0, b"alive", &id, Some(second))
            .unwrap();
        assert_eq!(parse_reply(&close_one(second))[0].0, 0);
        // Last handle closed: the unlinked inode is reaped and a reopen by ino
        // is ENOENT. Clients must not close their last handle with dirty data.
        assert_eq!(
            fixture
                .state
                .fs
                .lock()
                .unwrap()
                .open(ino, libc::O_RDWR, &id)
                .unwrap_err()
                .code,
            libc::ENOENT
        );
    }

    #[test]
    fn batch_item_cost_profile() {
        let fixture = Fixture::new();
        let id = Identity::root();
        crate::native::register_mount(&fixture.state, 1, &id).unwrap();
        let create_flags = (libc::O_CREAT | libc::O_RDWR) as u32;
        // Single-op baseline: one CREATE_OPEN per frame.
        let mut samples = Vec::with_capacity(200);
        for index in 0..200u32 {
            let mut batch = Builder::new();
            let name = format!("s{index}");
            batch.item(30, 0, 1, 0, 0, 0o644, create_flags, name.as_bytes());
            let started = Instant::now();
            let reply = execute(&fixture.state, &batch.build(), &id, 1, deadline()).unwrap();
            samples.push(started.elapsed());
            assert_eq!(parse_reply(&reply)[0].0, 0);
        }
        samples.sort_unstable();
        let p50 = samples[samples.len() / 2];
        let p99 = samples[samples.len() * 99 / 100];
        eprintln!(
            "meta single create frame: p50={}us p99={}us",
            p50.as_micros(),
            p99.as_micros()
        );
        // One full 32-item batch of creates.
        let mut batch = Builder::new();
        for index in 0..MAX_ITEMS {
            let name = format!("b{index}");
            batch.item(30, 0, 1, 0, 0, 0o644, create_flags, name.as_bytes());
        }
        let frame = batch.build();
        let before_count = fixture
            .state
            .timings
            .meta_batch_item
            .count
            .load(Ordering::Relaxed);
        let before_ns = fixture
            .state
            .timings
            .meta_batch_item
            .nanoseconds
            .load(Ordering::Relaxed);
        let started = Instant::now();
        let reply = execute(&fixture.state, &frame, &id, 1, deadline()).unwrap();
        let elapsed = started.elapsed();
        let items_run = fixture
            .state
            .timings
            .meta_batch_item
            .count
            .load(Ordering::Relaxed)
            .saturating_sub(before_count);
        let item_ns = fixture
            .state
            .timings
            .meta_batch_item
            .nanoseconds
            .load(Ordering::Relaxed)
            .saturating_sub(before_ns);
        let items = parse_reply(&reply);
        for (errno, _) in &items {
            assert_eq!(*errno, 0);
        }
        eprintln!(
            "meta batch create: {} items in {}us, per-item {}us (server item avg {}ns)",
            items.len(),
            elapsed.as_micros(),
            elapsed.as_micros() / items.len() as u128,
            item_ns.checked_div(items_run).unwrap_or(0)
        );
        // The hard <=10us target is a node measurement; this bound only catches
        // pathological regressions in a noisy shared container.
        assert!(elapsed < Duration::from_secs(5));
    }

    #[test]
    fn s_p1_2_meta_batch_close_and_create_open_at_max_handles() {
        let root = std::env::temp_dir().join(format!(
            "dtfs-meta-maxh-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        let limits = Limits {
            max_handles: 2,
            ..Limits::default()
        };
        let backend = Arc::new(FileBackend::new(root.join("backend")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                root.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let fs = Fs::new(chunks, limits.clone()).unwrap();
        let state = crate::test_support::state(fs, &limits);
        let id = Identity::root();
        super::super::native::register_mount(&state, 1, &id).unwrap();
        let create_flags = (libc::O_CREAT | libc::O_RDWR) as u32;

        // Open 2 handles (filling max_handles=2).
        let mut b1 = Builder::new();
        b1.item(30, 0, 1, 0, 0, 0o644, create_flags, b"f1");
        b1.item(30, 0, 1, 0, 0, 0o644, create_flags, b"f2");
        let rep1 = parse_reply(&execute(&state, &b1.build(), &id, 1, deadline()).unwrap());
        assert_eq!(rep1[0].0, 0);
        assert_eq!(rep1[1].0, 0);
        let fh1 = read_u64(&rep1[0].1, 64);

        // At max_handles=2: [CLOSE(fh1), CREATE_OPEN("f3")] must succeed (net 0) without false EMFILE!
        let mut b2 = Builder::new();
        b2.item(8, 0, 0, fh1, 0, 0, 0, &[]);
        b2.item(30, 0, 1, 0, 0, 0o644, create_flags, b"f3");
        let rep2 = parse_reply(&execute(&state, &b2.build(), &id, 1, deadline()).unwrap());
        assert_eq!(rep2[0].0, 0);
        assert_eq!(rep2[1].0, 0);
        let fh3 = read_u64(&rep2[1].1, 64);

        // Close fh3 first, then test [CREATE_OPEN("f4"), CLOSE(slot 0), CREATE_OPEN("f5"), CLOSE(slot 2)]
        // at 1/2 handles: self-closed handles must NOT double-count against max_handles!
        let mut b3 = Builder::new();
        b3.item(8, 0, 0, fh3, 0, 0, 0, &[]);
        b3.item(30, 0, 1, 0, 0, 0o644, create_flags, b"f4");
        b3.item(8, SLOT_FLAG, 0, SLOT_TAG | 1, 0, 0, 0, &[]);
        b3.item(30, 0, 1, 0, 0, 0o644, create_flags, b"f5");
        b3.item(8, SLOT_FLAG, 0, SLOT_TAG | 3, 0, 0, 0, &[]);
        let rep3 = parse_reply(&execute(&state, &b3.build(), &id, 1, deadline()).unwrap());
        for (idx, (errno, _)) in rep3.iter().enumerate() {
            assert_eq!(*errno, 0, "item {idx} failed");
        }
        let tracked = state.native_mounts.lock().unwrap()[&(0, 1)].handles.len();
        assert_eq!(tracked, 1, "only fh2 should remain tracked");
        let _ = std::fs::remove_dir_all(&root);
    }
}
