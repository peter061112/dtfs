//! Metadata batch channel (frozen `MetadataBatch`, additive v1).
//!
//! Coalesces metadata operations that are already concurrent into one gRPC
//! round trip (<=64 items, <=256 KiB encoded). A lone operation is its own
//! batch — there is no timer and no added latency — so sequential callers see
//! the same cost as a single RPC while concurrent bursts share one. File data
//! never travels here: writes stay on the raw data plane, and a per-item
//! errno never poisons the rest of the batch.

use crate::proto::pb;
use crate::{Error, FileStat, FuseClient, Result};
use std::{
    collections::VecDeque,
    sync::{mpsc, Arc, Mutex, MutexGuard},
};

/// Frozen contract bounds: at most 64 operations and 256 KiB encoded.
pub const MAX_BATCH_ITEMS: usize = 64;
pub const MAX_BATCH_BYTES: usize = 256 * 1024;
/// Conservative per-item envelope estimate used for the byte bound.
const ITEM_BASE_BYTES: usize = 128;

/// One metadata operation that can ride in a batch. Writes/reads are absent
/// by contract (data uses the raw plane).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetaOp {
    CreateOpen {
        parent: u64,
        name: Vec<u8>,
        mode: u32,
        flags: u32,
        uid: u32,
        gid: u32,
    },
    Mkdir {
        parent: u64,
        name: Vec<u8>,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    Mknod {
        parent: u64,
        name: Vec<u8>,
        mode: u32,
        rdev: u64,
    },
    Symlink {
        parent: u64,
        name: Vec<u8>,
        target: Vec<u8>,
    },
    Unlink {
        parent: u64,
        name: Vec<u8>,
        directory: bool,
    },
    Rename {
        old_parent: u64,
        old_name: Vec<u8>,
        new_parent: u64,
        new_name: Vec<u8>,
        flags: u32,
    },
    Link {
        ino: u64,
        new_parent: u64,
        new_name: Vec<u8>,
    },
    SetAttr {
        ino: u64,
        fh: u64,
        valid: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        atime_ns: u64,
        mtime_ns: u64,
    },
    Close {
        fh: u64,
    },
}

impl MetaOp {
    fn estimated_len(&self) -> usize {
        let names = match self {
            MetaOp::CreateOpen { name, .. }
            | MetaOp::Mkdir { name, .. }
            | MetaOp::Mknod { name, .. }
            | MetaOp::Unlink { name, .. }
            | MetaOp::Link { new_name: name, .. } => name.len(),
            // A3-34: the symlink target rides in the encoded request; leaving
            // it out let a symlink-heavy burst pass the client-side 256 KiB
            // bound and the server reject the whole batch with E2BIG.
            MetaOp::Symlink { name, target, .. } => name.len() + target.len(),
            MetaOp::Rename {
                old_name, new_name, ..
            } => old_name.len() + new_name.len(),
            MetaOp::SetAttr { .. } | MetaOp::Close { .. } => 0,
        };
        ITEM_BASE_BYTES + names * 3
    }

    pub(crate) fn to_pb(&self, mount: u64) -> pb::MetadataOp {
        let op = match self {
            MetaOp::CreateOpen {
                parent,
                name,
                mode,
                flags,
                uid,
                gid,
            } => pb::metadata_op::Op::CreateOpen(pb::CreateOpenRequest {
                parent: *parent,
                name: name.clone(),
                mode: *mode,
                flags: *flags,
                uid: *uid as u64,
                gid: *gid as u64,
                mount,
            }),
            MetaOp::Mkdir {
                parent,
                name,
                mode,
                uid,
                gid,
            } => pb::metadata_op::Op::Mkdir(pb::MkdirRequest {
                parent: *parent,
                name: name.clone(),
                mode: *mode,
                uid: *uid as u64,
                gid: *gid as u64,
            }),
            MetaOp::Mknod {
                parent,
                name,
                mode,
                rdev,
            } => pb::metadata_op::Op::Mknod(pb::MknodRequest {
                parent: *parent,
                name: name.clone(),
                mode: *mode,
                rdev: *rdev,
            }),
            MetaOp::Symlink {
                parent,
                name,
                target,
            } => pb::metadata_op::Op::Symlink(pb::SymlinkRequest {
                parent: *parent,
                name: name.clone(),
                target: target.clone(),
            }),
            MetaOp::Unlink {
                parent,
                name,
                directory,
            } => pb::metadata_op::Op::Unlink(pb::UnlinkRequest {
                parent: *parent,
                name: name.clone(),
                directory: *directory,
            }),
            MetaOp::Rename {
                old_parent,
                old_name,
                new_parent,
                new_name,
                flags,
            } => pb::metadata_op::Op::Rename(pb::RenameRequest {
                old_parent: *old_parent,
                old_name: old_name.clone(),
                new_parent: *new_parent,
                new_name: new_name.clone(),
                flags: *flags,
            }),
            MetaOp::Link {
                ino,
                new_parent,
                new_name,
            } => pb::metadata_op::Op::Link(pb::LinkRequest {
                ino: *ino,
                new_parent: *new_parent,
                new_name: new_name.clone(),
            }),
            MetaOp::SetAttr {
                ino,
                fh,
                valid,
                mode,
                uid,
                gid,
                size,
                atime_ns,
                mtime_ns,
            } => pb::metadata_op::Op::SetAttr(pb::SetAttrRequest {
                ino: *ino,
                fh: *fh,
                valid: *valid,
                mode: *mode,
                uid: *uid,
                gid: *gid,
                size: *size,
                atime_ns: *atime_ns,
                mtime_ns: *mtime_ns,
            }),
            MetaOp::Close { fh } => pb::metadata_op::Op::Close(pb::CloseRequest { fh: *fh }),
        };
        pb::MetadataOp { op: Some(op) }
    }
}

/// One item's outcome. `errno` is the per-item business result; transport and
/// envelope failures never appear here.
#[derive(Clone, Debug)]
pub struct MetaOutcome {
    pub errno: i32,
    pub message: String,
    pub stat: Option<FileStat>,
    pub fh: u64,
}

struct BatchState {
    queue: VecDeque<(MetaOp, mpsc::SyncSender<Result<MetaOutcome>>)>,
    /// Batch leaders currently dispatching (at most `max_inflight`).
    inflight: usize,
}

/// Coalescing front-end: the first submitter of an idle queue becomes the
/// leader and immediately drains whatever is queued (no timer); it stays the
/// leader while work keeps arriving.
pub struct MetaBatcher {
    client: Arc<FuseClient>,
    /// Upper bound on concurrently dispatching batches. Queued operations
    /// coalesce behind an in-flight batch; the bound keeps one slow batch from
    /// serializing every metadata caller while still batching bursts.
    max_inflight: usize,
    state: Mutex<BatchState>,
}

impl MetaBatcher {
    pub fn new(client: Arc<FuseClient>) -> Arc<Self> {
        Self::with_inflight(client, 4)
    }

    pub fn with_inflight(client: Arc<FuseClient>, max_inflight: usize) -> Arc<Self> {
        Arc::new(Self {
            client,
            max_inflight: max_inflight.max(1),
            state: Mutex::new(BatchState {
                queue: VecDeque::new(),
                inflight: 0,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, BatchState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Submit one operation; the returned receiver yields its own outcome.
    /// Blocks only when this caller becomes the batch leader.
    pub fn submit(self: &Arc<Self>, op: MetaOp) -> mpsc::Receiver<Result<MetaOutcome>> {
        let mut receivers = self.submit_many(vec![op]);
        receivers.pop().expect("one submitted operation")
    }

    /// Submit a whole cohort before leading. The cohort is enqueued first, so
    /// when this caller becomes the leader its `drain` collects the cohort
    /// into as few batch round trips as the contract allows (64 items each).
    /// Serial submitters that used `submit` in a loop dispatched one
    /// single-item RPC per operation; a writeback queue closing a million
    /// released handles needs the cohort form to keep up.
    pub fn submit_many(
        self: &Arc<Self>,
        ops: Vec<MetaOp>,
    ) -> Vec<mpsc::Receiver<Result<MetaOutcome>>> {
        let mut receivers = Vec::with_capacity(ops.len());
        let lead = {
            let mut state = self.lock();
            for op in ops {
                let (tx, rx) = mpsc::sync_channel(1);
                state.queue.push_back((op, tx));
                receivers.push(rx);
            }
            if state.inflight < self.max_inflight {
                state.inflight += 1;
                true
            } else {
                false
            }
        };
        if lead {
            self.drain();
        }
        receivers
    }

    fn drain(&self) {
        loop {
            let batch = {
                let mut state = self.lock();
                let mut batch = Vec::new();
                let mut bytes = 0;
                while batch.len() < MAX_BATCH_ITEMS {
                    let Some((op, _)) = state.queue.front() else {
                        break;
                    };
                    let size = op.estimated_len();
                    if !batch.is_empty() && bytes + size > MAX_BATCH_BYTES {
                        break;
                    }
                    bytes += size;
                    batch.push(state.queue.pop_front().expect("front checked"));
                }
                if batch.is_empty() {
                    state.inflight -= 1;
                    return;
                }
                batch
            };
            self.dispatch(batch);
            // Loop: if work queued while this batch was in flight, keep this
            // slot busy with the next batch (other leaders may exist up to
            // `max_inflight`).
        }
    }

    fn dispatch(&self, batch: Vec<(MetaOp, mpsc::SyncSender<Result<MetaOutcome>>)>) {
        let ops: Vec<MetaOp> = batch.iter().map(|(op, _)| op.clone()).collect();
        match self.client.metadata_batch(ops) {
            Ok(results) if results.len() == batch.len() => {
                for ((_, sender), outcome) in batch.into_iter().zip(results) {
                    let _ = sender.send(Ok(outcome));
                }
            }
            Ok(_) => {
                for (_, sender) in batch {
                    let _ = sender.send(Err(Error::new(
                        libc::EPROTO,
                        "metadata batch reply count mismatch",
                    )));
                }
            }
            Err(error) => {
                for (_, sender) in batch {
                    let _ = sender.send(Err(error.clone()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    fn ops() -> Vec<MetaOp> {
        vec![
            MetaOp::CreateOpen {
                parent: 1,
                name: vec![b'n'; 255],
                mode: 0o644,
                flags: 0,
                uid: 0,
                gid: 0,
            },
            MetaOp::Mkdir {
                parent: 1,
                name: vec![b'n'; 255],
                mode: 0o755,
                uid: 0,
                gid: 0,
            },
            MetaOp::Mknod {
                parent: 1,
                name: vec![b'n'; 255],
                mode: 0o600,
                rdev: 0,
            },
            // A3-34: a near-PATH_MAX target must be charged to the envelope.
            MetaOp::Symlink {
                parent: 1,
                name: b"s".to_vec(),
                target: vec![b't'; 4095],
            },
            MetaOp::Symlink {
                parent: 1,
                name: b"s".to_vec(),
                target: b"t".to_vec(),
            },
            MetaOp::Unlink {
                parent: 1,
                name: vec![b'n'; 255],
                directory: true,
            },
            MetaOp::Rename {
                old_parent: 1,
                old_name: vec![b'a'; 255],
                new_parent: 2,
                new_name: vec![b'b'; 255],
                flags: 0,
            },
            MetaOp::Link {
                ino: 3,
                new_parent: 1,
                new_name: vec![b'n'; 255],
            },
            MetaOp::SetAttr {
                ino: 3,
                fh: 4,
                valid: 7,
                mode: 0o644,
                uid: 0,
                gid: 0,
                size: u64::MAX,
                atime_ns: u64::MAX,
                mtime_ns: u64::MAX,
            },
            MetaOp::Close { fh: 9 },
        ]
    }

    // The estimate is documented as a conservative per-item envelope; it must
    // never be smaller than the wire encoding, or the server's 256 KiB check
    // rejects a batch the client believed was in bounds.
    #[test]
    fn estimated_len_upper_bounds_every_encoded_op() {
        for op in ops() {
            let encoded = op.to_pb(0).encoded_len();
            assert!(
                op.estimated_len() >= encoded,
                "{op:?}: estimate {} < encoded {encoded}",
                op.estimated_len()
            );
        }
    }

    #[test]
    fn symlink_target_counts_toward_the_batch_bound() {
        let target = vec![b't'; 4095];
        let op = MetaOp::Symlink {
            parent: 1,
            name: b"s".to_vec(),
            target: target.clone(),
        };
        assert!(op.estimated_len() >= ITEM_BASE_BYTES + 3 * target.len());
        // 64 such symlinks (the frozen item cap) must no longer pass the
        // client-side byte bound: their wire size exceeds MAX_BATCH_BYTES.
        assert!(op.estimated_len() * MAX_BATCH_ITEMS > MAX_BATCH_BYTES);
    }
}
