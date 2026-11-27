//! Best-effort uploads of aligned RAW extents before the checkpoint barrier.
use dtfs_core::{
    budget::{Budget, Reservation},
    model::CHUNK,
    storage::Chunks,
    Error, Result,
};
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender},
        Arc, Mutex,
    },
};

pub(super) const MAX_WORKERS: usize = 32;
const QUEUE_DEPTH: usize = 256;
const STACK_BYTES: usize = 512 * 1024;
const UPLOAD_SCRATCH_BYTES: u64 = 3 * CHUNK as u64;
// Channel slots, pending set nodes, and one tentative insertion before try_send.
const CONTROL_BYTES: u64 = ((QUEUE_DEPTH + MAX_WORKERS + 1) * 256) as u64;

type Digest = [u8; 64];

#[derive(Default)]
struct Metrics {
    queued: AtomicU64,
    dropped: AtomicU64,
    skipped: AtomicU64,
    uploaded: AtomicU64,
    failed: AtomicU64,
}

struct Work {
    receiver: Mutex<Receiver<Digest>>,
    pending: Mutex<BTreeSet<Digest>>,
    closed: AtomicBool,
    metrics: Metrics,
    _control: Reservation,
}

pub(super) struct RawExtentUploads {
    sender: SyncSender<Digest>,
    work: Arc<Work>,
}

impl RawExtentUploads {
    pub(super) fn new(chunks: Arc<Chunks>, workers: usize, inflight: Arc<Budget>) -> Result<Self> {
        if !(1..=MAX_WORKERS).contains(&workers) {
            return Err(Error::new(
                libc::EINVAL,
                "invalid RAW extent preupload worker count",
            ));
        }
        let control = inflight.reserve(CONTROL_BYTES)?;
        let stacks = (0..workers)
            .map(|_| inflight.reserve(STACK_BYTES as u64))
            .collect::<Result<Vec<_>>>()?;
        let (sender, receiver) = mpsc::sync_channel(QUEUE_DEPTH);
        let work = Arc::new(Work {
            receiver: Mutex::new(receiver),
            pending: Mutex::new(BTreeSet::new()),
            closed: AtomicBool::new(false),
            metrics: Metrics::default(),
            _control: control,
        });
        for (index, stack) in stacks.into_iter().enumerate() {
            let work = Arc::clone(&work);
            let chunks = Arc::clone(&chunks);
            let inflight = Arc::clone(&inflight);
            std::thread::Builder::new()
                .name(format!("dtfs-raw-extent-put-{index}"))
                .stack_size(STACK_BYTES)
                .spawn(move || {
                    let _stack = stack;
                    work.run(&chunks, &inflight);
                })?;
        }
        Ok(Self { sender, work })
    }

    pub(super) fn submit(&self, hash: String) {
        let metrics = &self.work.metrics;
        let Ok(id) = Digest::try_from(hash.as_bytes()) else {
            metrics.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Ok(mut pending) = self.work.pending.try_lock() else {
            metrics.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if !pending.insert(id) {
            metrics.skipped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self.sender.try_send(id).is_ok() {
            metrics.queued.fetch_add(1, Ordering::Relaxed);
        } else {
            pending.remove(&id);
            metrics.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn append_metrics(&self, output: &mut String) {
        let metrics = &self.work.metrics;
        let _ = writeln!(
            output,
            concat!(
                "dtfs_raw_extent_preupload_queued_total {}\n",
                "dtfs_raw_extent_preupload_dropped_total {}\n",
                "dtfs_raw_extent_preupload_skipped_total {}\n",
                "dtfs_raw_extent_preupload_uploaded_total {}\n",
                "dtfs_raw_extent_preupload_failed_total {}",
            ),
            metrics.queued.load(Ordering::Relaxed),
            metrics.dropped.load(Ordering::Relaxed),
            metrics.skipped.load(Ordering::Relaxed),
            metrics.uploaded.load(Ordering::Relaxed),
            metrics.failed.load(Ordering::Relaxed),
        );
    }
}

impl Drop for RawExtentUploads {
    fn drop(&mut self) {
        // The sender then disconnects, waking workers waiting on an empty queue.
        self.work.closed.store(true, Ordering::Release);
    }
}

impl Work {
    fn run(&self, chunks: &Chunks, inflight: &Arc<Budget>) {
        loop {
            let id = {
                let Ok(receiver) = self.receiver.lock() else {
                    return;
                };
                let Ok(id) = receiver.recv() else { return };
                id
            };
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            let hash = std::str::from_utf8(&id).expect("digest came from a String");
            let counter = if let Ok(_scratch) = inflight.reserve(UPLOAD_SCRATCH_BYTES) {
                match chunks.preupload_volatile_extent(hash) {
                    Ok(true) => &self.metrics.uploaded,
                    Ok(false) => &self.metrics.skipped,
                    Err(_) => &self.metrics.failed,
                }
            } else {
                &self.metrics.dropped
            };
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(mut pending) = self.pending.lock() else {
                return;
            };
            pending.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_queue_and_pending_lock_drop_advisory_work() {
        let (sender, receiver) = mpsc::sync_channel(QUEUE_DEPTH);
        let uploads = RawExtentUploads {
            sender,
            work: Arc::new(Work {
                receiver: Mutex::new(receiver),
                pending: Mutex::new(BTreeSet::new()),
                closed: AtomicBool::new(false),
                metrics: Metrics::default(),
                _control: Budget::new(CONTROL_BYTES).reserve(CONTROL_BYTES).unwrap(),
            }),
        };
        // Leave the receiver idle to make saturation deterministic.
        for index in 0..QUEUE_DEPTH {
            uploads.submit(format!("{index:064x}"));
        }
        uploads.submit(format!("{:064x}", 0));
        uploads.submit(format!("{QUEUE_DEPTH:064x}"));
        {
            let pending = uploads.work.pending.lock().unwrap();
            assert_eq!(pending.len(), QUEUE_DEPTH);
            // A caller can also drop advisory work instead of waiting on the set.
            uploads.submit(format!("{:064x}", QUEUE_DEPTH + 1));
        }
        let metrics = &uploads.work.metrics;
        assert_eq!(metrics.queued.load(Ordering::Relaxed), QUEUE_DEPTH as u64);
        assert_eq!(metrics.skipped.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.dropped.load(Ordering::Relaxed), 2);
    }
}
