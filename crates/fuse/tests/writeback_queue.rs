//! Bounded per-inode writeback queue (T7/C8/C11).
//!
//! A fake sink injects EAGAIN/EBUSY/ETIMEDOUT/ENOSPC. The queue must merge
//! ranges, keep per-inode order, block on its byte budget, drain before
//! barriers, retry transient pressure forever, and never produce EIO for it.
use dtfs_client::{Error, Result, MAX_IO};
use dtfs_fuse::{
    EnqueueOutcome, WritebackConfig, WritebackQueue, WritebackSink, WRITEBACK_MIN_BYTES,
    WRITEBACK_QUEUE_BYTES, WRITEBACK_QUEUE_CEILING_BYTES, WRITEBACK_QUEUE_FLOOR_BYTES,
};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{mpsc, Arc, Condvar, Mutex},
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Record {
    ino: u64,
    fh: u64,
    offset: u64,
    data: Vec<u8>,
}

#[derive(Default)]
struct SinkState {
    records: Vec<Record>,
    failures: VecDeque<Error>,
    /// Per-inode injected send errors (checked before the global queue).
    inode_failures: BTreeMap<u64, VecDeque<Error>>,
    /// Close attempts as (writes seen so far, handle), in call order.
    closes: Vec<(usize, u64)>,
    close_failures: VecDeque<i32>,
    partial: Option<usize>,
    overwrite_extra: bool,
    block_remaining: usize,
    entered_count: usize,
    released: bool,
    delay: Option<Duration>,
    active_inodes: BTreeMap<u64, usize>,
    active_total: usize,
    max_per_inode: usize,
    max_total: usize,
}

struct Sink {
    state: Mutex<SinkState>,
    changed: Condvar,
}

impl Sink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SinkState::default()),
            changed: Condvar::new(),
        })
    }

    fn fail(&self, errors: impl IntoIterator<Item = i32>) {
        let mut state = self.state.lock().unwrap();
        for code in errors {
            state.failures.push_back(Error::new(code, "injected"));
        }
    }

    fn partial_next(&self, bytes: usize) {
        self.state.lock().unwrap().partial = Some(bytes);
    }

    fn fail_inode(&self, ino: u64, code: i32) {
        self.state
            .lock()
            .unwrap()
            .inode_failures
            .entry(ino)
            .or_default()
            .push_back(Error::new(code, "injected inode failure"));
    }

    fn close_fail(&self, codes: impl IntoIterator<Item = i32>) {
        let mut state = self.state.lock().unwrap();
        for code in codes {
            state.close_failures.push_back(code);
        }
    }

    fn overwrite_extra_next(&self) {
        self.state.lock().unwrap().overwrite_extra = true;
    }

    fn closes(&self) -> Vec<(usize, u64)> {
        self.state.lock().unwrap().closes.clone()
    }

    fn block_next(&self) {
        self.block_next_n(1);
    }

    fn block_next_n(&self, count: usize) {
        self.state.lock().unwrap().block_remaining = count;
    }

    fn wait_entered_count(&self, count: usize, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut state = self.state.lock().unwrap();
        while state.entered_count < count {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "only {} of {count} sink calls entered",
                state.entered_count
            );
            state = self.changed.wait_timeout(state, remaining).unwrap().0;
        }
    }

    fn max_concurrency(&self) -> (usize, usize) {
        let state = self.state.lock().unwrap();
        (state.max_total, state.max_per_inode)
    }

    fn set_delay(&self, delay: Duration) {
        self.state.lock().unwrap().delay = Some(delay);
    }

    fn wait_entered(&self, timeout: Duration) {
        self.wait_entered_count(1, timeout);
    }

    fn release(&self) {
        let mut state = self.state.lock().unwrap();
        state.released = true;
        self.changed.notify_all();
    }

    fn records(&self) -> Vec<Record> {
        self.state.lock().unwrap().records.clone()
    }

    fn close(&self, fh: u64) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        let seen = state.records.len();
        state.closes.push((seen, fh));
        self.changed.notify_all();
        match state.close_failures.pop_front() {
            Some(code) => Err(Error::new(code, "injected close failure")),
            None => Ok(()),
        }
    }

    fn write(&self, ino: u64, fh: u64, offset: u64, data: &[u8]) -> Result<usize> {
        let delay = self.state.lock().unwrap().delay;
        let mut state = self.state.lock().unwrap();
        if state.block_remaining > 0 {
            state.block_remaining -= 1;
            state.entered_count += 1;
            self.changed.notify_all();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !state.released {
                let remaining = deadline.saturating_duration_since(Instant::now());
                assert!(!remaining.is_zero(), "blocking sink was never released");
                state = self.changed.wait_timeout(state, remaining).unwrap().0;
            }
        }
        if let Some(delay) = delay {
            // Hold the counters across the delay so tests can observe how many
            // frame writes (and per-inode writes) are actually in flight.
            *state.active_inodes.entry(ino).or_insert(0) += 1;
            state.active_total += 1;
            let per_inode = *state.active_inodes.get(&ino).unwrap();
            state.max_per_inode = state.max_per_inode.max(per_inode);
            state.max_total = state.max_total.max(state.active_total);
            drop(state);
            thread::sleep(delay);
            state = self.state.lock().unwrap();
            *state.active_inodes.get_mut(&ino).unwrap() -= 1;
            state.active_total -= 1;
        }
        if let Some(error) = state
            .inode_failures
            .get_mut(&ino)
            .and_then(VecDeque::pop_front)
        {
            return Err(error);
        }
        if let Some(error) = state.failures.pop_front() {
            return Err(error);
        }
        if state.overwrite_extra {
            state.overwrite_extra = false;
            return Ok(data.len() + 1);
        }
        let mut written = data.len();
        if let Some(partial) = state.partial.take() {
            written = partial.min(data.len());
        }
        state.records.push(Record {
            ino,
            fh,
            offset,
            data: data[..written].to_vec(),
        });
        self.changed.notify_all();
        Ok(written)
    }
}

struct SharedSink(Arc<Sink>);

impl WritebackSink for SharedSink {
    fn write(&self, ino: u64, fh: u64, offset: u64, _flags: i32, data: &[u8]) -> Result<usize> {
        self.0.write(ino, fh, offset, data)
    }

    fn close(&self, fh: u64) -> Result<()> {
        self.0.close(fh)
    }
}

fn config(window_ms: u64, budget: usize) -> WritebackConfig {
    WritebackConfig {
        budget_bytes: budget,
        flush_window: Duration::from_millis(window_ms),
        batch_bytes: MAX_IO,
        retry_base: Duration::from_millis(5),
        retry_max: Duration::from_millis(40),
        ..WritebackConfig::default()
    }
}

fn queue(sink: &Arc<Sink>, config: WritebackConfig) -> WritebackQueue {
    WritebackQueue::new(Box::new(SharedSink(sink.clone())), config).unwrap()
}

fn deadline() -> Option<Instant> {
    Some(Instant::now() + Duration::from_secs(3))
}

#[test]
fn merges_contiguous_ranges_and_later_bytes_win_overlaps() {
    let sink = Sink::new();
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    queue.enqueue(7, 42, 0, 0, &[1u8; 4096]).unwrap();
    queue.enqueue(7, 42, 4096, 0, &[2u8; 4096]).unwrap();
    queue.enqueue(7, 42, 0, 0, &[3u8; 4096]).unwrap();
    queue.enqueue(7, 42, 8192, 0, &[4u8; 4096]).unwrap();
    assert_eq!(queue.stats().queued_bytes, 3 * 4096);
    assert_eq!(
        queue.stats().deduplicated_bytes,
        4096,
        "the fully overwritten 4K range is counted once as local dedup"
    );
    queue.drain_inode(7, deadline()).unwrap();
    let records = sink.records();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].offset, 0);
    assert_eq!(records[0].fh, 42);
    let mut expected = vec![3u8; 4096];
    expected.extend([2u8; 4096]);
    expected.extend([4u8; 4096]);
    assert_eq!(records[0].data, expected);
    assert_eq!(queue.stats().queued_bytes, 0);
    assert_eq!(queue.stats().fatal_errno, 0);
}

#[test]
fn admission_waits_until_the_pressure_deadline_then_eagain() {
    let sink = Sink::new();
    sink.block_next();
    let mut config = config(5_000, MAX_IO);
    config.admission_timeout = Duration::from_millis(150);
    let queue = queue(&sink, config);
    queue.enqueue(7, 42, 0, 0, &vec![1u8; MAX_IO]).unwrap();
    sink.wait_entered(Duration::from_secs(2));
    // Wait-first policy A20: the second write blocks on the byte budget for
    // the pressure window, then answers EAGAIN instead of waiting forever or
    // failing instantly.
    let started = Instant::now();
    let error = queue.enqueue(8, 43, 0, 0, &[2u8; 4096]).unwrap_err();
    assert_eq!(error.code, libc::EAGAIN);
    assert!(
        started.elapsed() >= Duration::from_millis(140),
        "admission gave up before the pressure window: {:?}",
        started.elapsed()
    );
    sink.release();
    queue.drain_inode(7, deadline()).unwrap();
}

#[test]
fn keeps_per_inode_offset_order_and_serves_every_inode() {
    let sink = Sink::new();
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    queue.enqueue(100, 1, 0, 0, &[0x10; 4096]).unwrap();
    queue.enqueue(100, 1, 8192, 0, &[0x11; 4096]).unwrap();
    queue.enqueue(200, 2, 0, 0, &[0x20; 4096]).unwrap();
    queue.drain_inode(100, deadline()).unwrap();
    queue.drain_inode(200, deadline()).unwrap();
    let records = sink.records();
    let first: Vec<u64> = records
        .iter()
        .filter(|record| record.ino == 100)
        .map(|record| record.offset)
        .collect();
    assert_eq!(first, vec![0, 8192]);
    assert!(records.iter().any(|record| record.ino == 200));
}

#[test]
fn full_budget_blocks_the_producer_until_bytes_leave() {
    let sink = Sink::new();
    sink.block_next();
    let queue = queue(&sink, config(5_000, MAX_IO));
    queue.enqueue(7, 42, 0, 0, &vec![1u8; MAX_IO]).unwrap();
    sink.wait_entered(Duration::from_secs(2));
    let (done_tx, done_rx) = mpsc::channel();
    let producer_queue = queue.clone();
    let producer = thread::spawn(move || {
        let result = producer_queue.enqueue(7, 42, MAX_IO as u64, 0, &[2u8; 4096]);
        done_tx.send(result).unwrap();
    });
    assert!(
        done_rx.recv_timeout(Duration::from_millis(150)).is_err(),
        "enqueue ignored the byte budget"
    );
    sink.release();
    done_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .unwrap();
    producer.join().unwrap();
    queue.drain_inode(7, deadline()).unwrap();
    let records = sink.records();
    assert_eq!(records.len(), 2);
    assert_eq!((records[0].offset, records[0].data.len()), (0u64, MAX_IO));
    assert_eq!(
        (records[1].offset, records[1].data.len()),
        (MAX_IO as u64, 4096)
    );
}

// A01 F-writeback freeze.write: the dispatcher submit path used by
// `Dtfs::write` (`enqueue_or_defer`) must acknowledge the write from local
// memory while the authority is frozen; only the send worker may block. The
// live probe freezes the server for 3 s and expects the O_DIRECT write to
// complete inside that window.
#[test]
fn dispatcher_enqueue_is_independent_of_a_frozen_sink() {
    let sink = Sink::new();
    sink.block_next();
    let queue = queue(&sink, config(5, 4 * MAX_IO));
    assert!(matches!(
        queue.enqueue_or_defer(7, 42, 0, 0, &[1u8; 4096]),
        EnqueueOutcome::Admitted
    ));
    sink.wait_entered(Duration::from_secs(2));
    // A second inode's write must be admitted well inside the freeze window
    // instead of waiting for the blocked send worker.
    let started = Instant::now();
    assert!(matches!(
        queue.enqueue_or_defer(8, 43, 0, 0, &[2u8; 4096]),
        EnqueueOutcome::Admitted
    ));
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "dispatcher enqueue waited on the frozen sink: {:?}",
        started.elapsed()
    );
    sink.release();
    queue.drain_inode(7, deadline()).unwrap();
    queue.drain_inode(8, deadline()).unwrap();
    let records = sink.records();
    assert!(records
        .iter()
        .any(|record| record.ino == 7 && record.data == [1u8; 4096]));
    assert!(records
        .iter()
        .any(|record| record.ino == 8 && record.data == [2u8; 4096]));
}

#[test]
fn transient_pressure_retries_without_data_loss_or_eio() {
    let sink = Sink::new();
    sink.fail([libc::EAGAIN, libc::EBUSY, libc::ETIMEDOUT, libc::EAGAIN]);
    let queue = queue(&sink, config(20, 4 * MAX_IO));
    queue.enqueue(7, 42, 0, 0, &[9u8; 4096]).unwrap();
    queue.drain_inode(7, deadline()).unwrap();
    let records = sink.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].data, [9u8; 4096]);
    let stats = queue.stats();
    assert!(stats.retries >= 4, "{stats:?}");
    assert_eq!(stats.fatal_errno, 0, "pressure must not become an error");
    assert!(queue.fatal().is_none());
}

#[test]
fn enospc_quarantines_only_that_inode() {
    let sink = Sink::new();
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    sink.fail([libc::ENOSPC]);
    queue.enqueue(7, 42, 0, 0, &[1u8; 4096]).unwrap();
    let error = queue.drain_inode(7, deadline()).unwrap_err();
    assert_eq!(error.code, libc::ENOSPC);
    assert_eq!(
        queue
            .enqueue(7, 42, 8192, 0, &[2u8; 4096])
            .unwrap_err()
            .code,
        libc::ENOSPC
    );
    let stats = queue.stats();
    assert_eq!(stats.failed_inodes, 1);
    assert_eq!(stats.fatal_errno, 0, "a per-inode error is not mount-wide");
    assert_eq!(queue.inode_error(7).unwrap().code, libc::ENOSPC);
    // The quarantined inode retains its acknowledged bytes instead of
    // dropping them silently.
    assert!(stats.queued_bytes >= 4096);
}

#[test]
fn barrier_drain_waits_for_the_inflight_write() {
    let sink = Sink::new();
    sink.block_next();
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    queue.enqueue(7, 42, 0, 0, &[5u8; 4096]).unwrap();
    let (done_tx, done_rx) = mpsc::channel();
    let drain_queue = queue.clone();
    let drain = thread::spawn(move || {
        let result = drain_queue.drain_inode(7, deadline());
        done_tx.send(result).unwrap();
    });
    sink.wait_entered(Duration::from_secs(2));
    assert!(
        done_rx.recv_timeout(Duration::from_millis(100)).is_err(),
        "drain returned while a write was still in flight"
    );
    sink.release();
    done_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .unwrap();
    drain.join().unwrap();
    assert_eq!(sink.records().len(), 1);
}

#[test]
fn partial_writes_resume_at_the_returned_offset() {
    let sink = Sink::new();
    sink.partial_next(2048);
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    queue.enqueue(7, 42, 0, 0, &[7u8; 4096]).unwrap();
    queue.drain_inode(7, deadline()).unwrap();
    let records = sink.records();
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!((records[0].offset, records[0].data.len()), (0, 2048));
    assert_eq!((records[1].offset, records[1].data.len()), (2048, 2048));
    let joined: Vec<u8> = records
        .iter()
        .flat_map(|record| record.data.iter().copied())
        .collect();
    assert_eq!(joined, [7u8; 4096]);
}

#[test]
fn zero_byte_acknowledgements_back_off_instead_of_spinning() {
    let sink = Sink::new();
    sink.partial_next(0);
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    queue.enqueue(7, 42, 0, 0, &[3u8; 4096]).unwrap();
    queue.drain_inode(7, deadline()).unwrap();
    let records = sink.records();
    assert_eq!(records.len(), 2, "{records:?}");
    assert!(records[0].data.is_empty());
    assert_eq!(records[1].data, [3u8; 4096]);
    assert_eq!(queue.stats().retries, 1);
}

#[test]
fn shutdown_under_permanent_pressure_does_not_hang() {
    let sink = Sink::new();
    sink.fail(std::iter::repeat(libc::EAGAIN).take(10_000));
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    queue.enqueue(7, 42, 0, 0, &[1u8; 4096]).unwrap();
    thread::sleep(Duration::from_millis(30));
    queue.shutdown();
    let started = Instant::now();
    drop(queue);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(sink.records().is_empty());
}

#[test]
fn shutdown_flushes_queued_bytes_before_exiting() {
    let sink = Sink::new();
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    queue.enqueue(7, 42, 0, 0, &[8u8; 4096]).unwrap();
    drop(queue);
    assert_eq!(sink.records().len(), 1);
    assert_eq!(sink.records()[0].data, [8u8; 4096]);
}

#[test]
fn queue_geometry_defaults_and_bounds() {
    // In-flight bytes stay at cache/8: 8 MiB for the default 64 MiB cache,
    // 32 MiB for the load-test 256 MiB cache, capped at 64 MiB.
    let default = WritebackConfig::for_client_cache(64 * 1024 * 1024);
    assert_eq!(default.budget_bytes, 8 * 1024 * 1024);
    assert_eq!(default.flush_window, Duration::from_millis(16));
    assert_eq!(default.batch_bytes, 4 * 1024 * 1024);
    assert_eq!(
        WritebackConfig::for_client_cache(256 * 1024 * 1024).budget_bytes,
        32 * 1024 * 1024
    );
    assert_eq!(
        WritebackConfig::for_client_cache(2 * 1024 * 1024 * 1024).budget_bytes,
        WRITEBACK_QUEUE_BYTES
    );
    let tiny = WritebackConfig::for_client_cache(1024);
    assert_eq!(tiny.budget_bytes, WRITEBACK_MIN_BYTES);
    for invalid in [
        WritebackConfig {
            budget_bytes: 1024,
            ..WritebackConfig::default()
        },
        WritebackConfig {
            batch_bytes: 1024,
            ..WritebackConfig::default()
        },
        WritebackConfig {
            retry_base: Duration::ZERO,
            ..WritebackConfig::default()
        },
        WritebackConfig {
            pipeline: 0,
            ..WritebackConfig::default()
        },
        WritebackConfig {
            pipeline: 65,
            ..WritebackConfig::default()
        },
    ] {
        assert_eq!(invalid.validate().unwrap_err().code, libc::EINVAL);
    }
    // A budget smaller than the largest request would deadlock a 1 MiB write.
    assert!(WritebackConfig::default().validate().is_ok());
}

#[test]
fn writeback_queue_mount_option_defaults_unchanged_and_clamps() {
    // Without --writeback-queue-bytes the derived geometry is bit-for-bit
    // unchanged for every cache size.
    for cache in [0, 1024, 64 << 20, 256 << 20, 4 << 30] {
        assert_eq!(
            WritebackConfig::for_client_cache_and_queue(cache, None),
            WritebackConfig::for_client_cache(cache),
            "cache={cache}"
        );
    }
    assert_eq!(
        WritebackConfig::default().budget_bytes,
        WRITEBACK_QUEUE_BYTES
    );
    assert_eq!(WRITEBACK_QUEUE_BYTES, 64 << 20);
    // An explicit cap replaces the cache/8 derivation and is clamped to
    // [1 MiB, 256 MiB]; a sub-4-MiB queue shrinks the coalescing batch to fit.
    let raised = WritebackConfig::for_client_cache_and_queue(64 << 20, Some(192 << 20));
    assert_eq!(raised.budget_bytes, 192 << 20);
    assert_eq!(raised.batch_bytes, 4 << 20);
    assert!(raised.validate().is_ok());
    let over = WritebackConfig::for_client_cache_and_queue(64 << 20, Some(usize::MAX));
    assert_eq!(over.budget_bytes, WRITEBACK_QUEUE_CEILING_BYTES);
    assert!(over.validate().is_ok());
    let under = WritebackConfig::for_client_cache_and_queue(64 << 20, Some(0));
    assert_eq!(under.budget_bytes, WRITEBACK_QUEUE_FLOOR_BYTES);
    assert_eq!(under.batch_bytes, WRITEBACK_QUEUE_FLOOR_BYTES);
    assert!(under.validate().is_ok());
    assert_eq!(dtfs_fuse::clamp_writeback_queue_bytes(3 << 20), 3 << 20);
    // The stats surface carries the effective cap for harnesses (B10 scans
    // the DTFS_FUSE_STATS line for queue_bytes_cap).
    let sink = Sink::new();
    let queue = queue(&sink, config(5_000, 3 << 20));
    assert_eq!(queue.stats().queue_bytes_cap, 3 << 20);
}

#[test]
fn a_large_segment_is_split_into_request_sized_chunks() {
    let sink = Sink::new();
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    // Contiguous 1 MiB enqueues merge into one 2 MiB + 4 KiB segment, which
    // the sender must split at the per-RPC limit while preserving offsets.
    queue.enqueue(7, 42, 0, 0, &vec![0x5A; MAX_IO]).unwrap();
    queue
        .enqueue(7, 42, MAX_IO as u64, 0, &vec![0x5A; MAX_IO])
        .unwrap();
    queue
        .enqueue(7, 42, 2 * MAX_IO as u64, 0, &vec![0x5A; 4096])
        .unwrap();
    queue.drain_inode(7, deadline()).unwrap();
    let records = sink.records();
    let sizes: Vec<usize> = records.iter().map(|record| record.data.len()).collect();
    assert_eq!(sizes, vec![MAX_IO, MAX_IO, 4096]);
    let offsets: Vec<u64> = records.iter().map(|record| record.offset).collect();
    assert_eq!(offsets, vec![0, MAX_IO as u64, 2 * MAX_IO as u64]);
    let joined: Vec<u8> = records
        .iter()
        .flat_map(|record| record.data.iter().copied())
        .collect();
    assert_eq!(joined, vec![0x5A; 2 * MAX_IO + 4096]);
    let stats = queue.stats();
    assert_eq!(stats.frames, 3);
    assert_eq!(stats.bytes, (2 * MAX_IO + 4096) as u64);
    assert_eq!(stats.max_batch_bytes, MAX_IO);
}

#[test]
fn queued_and_inflight_bytes_never_exceed_the_budget() {
    let sink = Sink::new();
    sink.set_delay(Duration::from_millis(2));
    let budget = 2 * 1024 * 1024;
    let queue = queue(&sink, config(5_000, budget));
    let mut producers = Vec::new();
    for worker in 1..=4u64 {
        let producer_queue = queue.clone();
        producers.push(thread::spawn(move || {
            for index in 0..8u64 {
                producer_queue
                    .enqueue(worker, worker, index * 65536, 0, &vec![worker as u8; 65536])
                    .unwrap();
            }
        }));
    }
    let limit = Instant::now() + Duration::from_secs(5);
    while !producers.iter().all(|producer| producer.is_finished()) {
        let stats = queue.stats();
        assert!(
            stats.queued_bytes <= budget,
            "queued bytes exceeded the budget: {stats:?}"
        );
        assert!(
            stats.inflight_bytes <= budget,
            "inflight bytes exceeded the budget: {stats:?}"
        );
        assert!(Instant::now() < limit, "producers never finished");
        thread::sleep(Duration::from_micros(200));
    }
    for producer in producers {
        producer.join().unwrap();
    }
    for ino in 1..=4 {
        queue.drain_inode(ino, deadline()).unwrap();
    }
    let stats = queue.stats();
    assert_eq!(stats.queued_bytes, 0);
    assert_eq!(stats.inflight_bytes, 0);
    assert_eq!(
        sink.records()
            .iter()
            .map(|record| record.data.len())
            .sum::<usize>(),
        4 * 8 * 65536
    );
}

#[test]
fn a_full_budget_backlog_drains_within_the_deadline() {
    let sink = Sink::new();
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    for ino in 1..=4u64 {
        queue
            .enqueue(ino, ino, 0, 0, &vec![ino as u8; MAX_IO])
            .unwrap();
    }
    let started = Instant::now();
    for ino in 1..=4u64 {
        queue.drain_inode(ino, deadline()).unwrap();
    }
    assert!(started.elapsed() < Duration::from_secs(2));
    let stats = queue.stats();
    assert_eq!(stats.queued_bytes, 0);
    assert_eq!(stats.inflight_bytes, 0);
    assert_eq!(stats.bytes, 4 * MAX_IO as u64);
}

#[test]
fn per_inode_barriers_drain_every_queued_byte() {
    let sink = Sink::new();
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    for ino in 1..=6u64 {
        queue
            .enqueue(ino, 100 + ino, ino * 4096, 0, &[ino as u8; 4096])
            .unwrap();
        queue
            .enqueue(ino, 100 + ino, (ino + 1) * 4096, 0, &[ino as u8; 4096])
            .unwrap();
    }
    for ino in 1..=6u64 {
        queue.drain_inode(ino, deadline()).unwrap();
    }
    let stats = queue.stats();
    assert_eq!(stats.queued_bytes, 0);
    assert_eq!(stats.inflight_bytes, 0);
    assert_eq!(sink.records().len(), 6, "contiguous pairs merge per inode");
    assert_eq!(
        sink.records()
            .iter()
            .map(|record| record.data.len())
            .sum::<usize>(),
        6 * 8192
    );
}

#[test]
fn a_failed_inode_does_not_poison_healthy_inodes() {
    let sink = Sink::new();
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    sink.fail_inode(7, libc::EIO);
    queue.enqueue(7, 42, 0, 0, &[1u8; 4096]).unwrap();
    queue.enqueue(8, 43, 0, 0, &[2u8; 4096]).unwrap();
    queue.drain_inode(8, deadline()).unwrap();
    let error = queue.drain_inode(7, deadline()).unwrap_err();
    assert_eq!(error.code, libc::EIO);
    assert_eq!(queue.inode_error(7).unwrap().code, libc::EIO);
    assert!(queue.inode_error(8).is_none());
    // Healthy traffic continues after a sibling inode failed.
    queue.enqueue(8, 43, 4096, 0, &[3u8; 4096]).unwrap();
    queue.drain_inode(8, deadline()).unwrap();
    let records = sink.records();
    assert_eq!(
        records
            .iter()
            .filter(|record| record.ino == 8)
            .map(|record| record.offset)
            .collect::<Vec<_>>(),
        vec![0, 4096]
    );
    assert!(records.iter().all(|record| record.ino != 7));
    let stats = queue.stats();
    assert_eq!(stats.failed_inodes, 1);
    assert_eq!(stats.fatal_errno, 0);
    assert!(
        stats.queued_bytes >= 4096,
        "failed bytes stay queued/reported"
    );
}

#[test]
fn a_protocol_violation_aborts_without_clearing_bytes() {
    let sink = Sink::new();
    sink.overwrite_extra_next();
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    queue.enqueue(7, 42, 0, 0, &[9u8; 4096]).unwrap();
    let error = queue.drain_inode(7, deadline()).unwrap_err();
    assert_eq!(error.code, libc::EPROTO);
    assert_eq!(queue.fatal().unwrap().code, libc::EPROTO);
    assert_eq!(queue.stats().fatal_errno, libc::EPROTO);
    // The sink contract broke; the acknowledged bytes are retained for
    // reporting and new writes fail explicitly.
    assert!(queue.stats().queued_bytes >= 4096);
    assert_eq!(
        queue.enqueue(8, 43, 0, 0, &[1u8; 4096]).unwrap_err().code,
        libc::EPROTO
    );
}

#[test]
fn release_closes_only_after_the_inode_queue_drains() {
    let sink = Sink::new();
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    queue.enqueue(7, 42, 0, 0, &[5u8; 4096]).unwrap();
    queue.close_after_drain(7, 42);
    thread::sleep(Duration::from_millis(50));
    assert!(
        sink.closes().is_empty(),
        "handle closed while acknowledged data was still queued"
    );
    queue.drain_inode(7, deadline()).unwrap();
    let limit = Instant::now() + Duration::from_secs(2);
    while sink.closes().is_empty() && Instant::now() < limit {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        sink.closes(),
        vec![(1, 42)],
        "close must follow the data write"
    );
    assert_eq!(queue.stats().pending_closes, 0);
    assert_eq!(queue.stats().close_errors, 0);
}

#[test]
fn transient_close_failures_are_retried() {
    let sink = Sink::new();
    sink.close_fail([libc::EAGAIN]);
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    queue.close_after_drain(7, 42);
    let limit = Instant::now() + Duration::from_secs(2);
    while sink.closes().len() < 2 && Instant::now() < limit {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(sink.closes().len(), 2, "close was retried after pressure");
    assert_eq!(queue.stats().close_errors, 0);
}

#[test]
fn drain_all_covers_every_inode_and_reports_quarantined_bytes() {
    let sink = Sink::new();
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    for ino in 1..=4u64 {
        queue.enqueue(ino, ino, 0, 0, &[ino as u8; 4096]).unwrap();
    }
    queue
        .drain_all(Some(Instant::now() + Duration::from_secs(2)))
        .unwrap();
    assert_eq!(queue.stats().queued_bytes, 0);
    assert_eq!(sink.records().len(), 4);

    sink.fail_inode(9, libc::EIO);
    queue.enqueue(9, 9, 0, 0, &[9u8; 4096]).unwrap();
    queue.enqueue(10, 10, 0, 0, &[10u8; 4096]).unwrap();
    let error = queue
        .drain_all(Some(Instant::now() + Duration::from_secs(2)))
        .unwrap_err();
    assert_eq!(error.code, libc::EIO);
    // Healthy inode 10 drained before the barrier reported inode 9.
    assert!(sink.records().iter().any(|record| record.ino == 10));
}

#[test]
fn deferred_admissions_keep_dispatcher_order() {
    let sink = Sink::new();
    sink.block_next();
    let queue = queue(&sink, config(5_000, MAX_IO));
    queue.enqueue(7, 42, 0, 0, &vec![1u8; MAX_IO]).unwrap();
    sink.wait_entered(Duration::from_secs(2));
    let (first, first_sequence) =
        match queue.enqueue_or_defer(7, 42, MAX_IO as u64, 0, &[2u8; 4096]) {
            EnqueueOutcome::Deferred { payload, sequence } => (payload, sequence),
            _ => panic!("expected deferral while the budget is full"),
        };
    // Free the in-flight chunk, then present a later write: it must still be
    // deferred so it cannot overtake the outstanding earlier one.
    sink.release();
    let limit = Instant::now() + Duration::from_secs(2);
    while queue.stats().inflight_bytes > 0 && Instant::now() < limit {
        thread::sleep(Duration::from_millis(1));
    }
    let (later, later_sequence) =
        match queue.enqueue_or_defer(7, 42, 2 * MAX_IO as u64, 0, &[3u8; 4096]) {
            EnqueueOutcome::Deferred { payload, sequence } => (payload, sequence),
            _ => panic!("a later write overtook an outstanding deferral"),
        };
    // Admit out of order on purpose: per-inode sequencing must still insert in
    // dispatcher order.
    let later = thread::spawn({
        let queue = queue.clone();
        move || {
            queue
                .enqueue_deferred(7, later_sequence, 42, 2 * MAX_IO as u64, 0, later)
                .unwrap();
        }
    });
    queue
        .enqueue_deferred(7, first_sequence, 42, MAX_IO as u64, 0, first)
        .unwrap();
    later.join().unwrap();
    queue.drain_inode(7, deadline()).unwrap();
    let offsets: Vec<u64> = sink
        .records()
        .iter()
        .filter(|record| record.ino == 7)
        .map(|record| record.offset)
        .collect();
    assert_eq!(offsets, vec![0, MAX_IO as u64, 2 * MAX_IO as u64]);
}

#[test]
fn distinct_inodes_pipeline_while_each_inode_stays_ordered() {
    let sink = Sink::new();
    sink.set_delay(Duration::from_millis(15));
    let queue = queue(&sink, config(5_000, 4 * MAX_IO));
    for ino in 1..=4u64 {
        queue.enqueue(ino, ino, 0, 0, &[ino as u8; 4096]).unwrap();
        queue
            .enqueue(ino, ino, 8192, 0, &[ino as u8; 4096])
            .unwrap();
    }
    queue
        .drain_all(Some(Instant::now() + Duration::from_secs(3)))
        .unwrap();
    let (max_total, max_per_inode) = sink.max_concurrency();
    assert!(
        max_total >= 2,
        "frames from distinct inodes must be in flight together (saw {max_total})"
    );
    assert_eq!(
        max_per_inode, 1,
        "at most one frame per inode may be in flight"
    );
    let records = sink.records();
    for ino in 1..=4u64 {
        let offsets: Vec<u64> = records
            .iter()
            .filter(|record| record.ino == ino)
            .map(|record| record.offset)
            .collect();
        assert_eq!(offsets, vec![0, 8192], "per-inode order for inode {ino}");
    }
}

#[test]
fn the_pipeline_depth_bounds_frames_in_flight() {
    let sink = Sink::new();
    sink.block_next_n(2);
    let config = WritebackConfig {
        pipeline: 2,
        ..config(20, 4 * MAX_IO)
    };
    let queue = queue(&sink, config);
    for ino in 1..=4u64 {
        queue.enqueue(ino, ino, 0, 0, &[ino as u8; 4096]).unwrap();
    }
    // Two send workers blocked; the coordinator must not dispatch a third.
    sink.wait_entered_count(2, Duration::from_secs(2));
    thread::sleep(Duration::from_millis(80));
    {
        let state = sink.state.lock().unwrap();
        assert_eq!(state.entered_count, 2, "pipeline depth exceeded");
    }
    sink.release();
    queue
        .drain_all(Some(Instant::now() + Duration::from_secs(3)))
        .unwrap();
    assert_eq!(sink.records().len(), 4);
}

#[test]
fn range_drain_waits_only_for_overlapping_writes() {
    let sink = Sink::new();
    sink.block_next();
    let queue = queue(&sink, config(20, 4 * MAX_IO));
    queue.enqueue(7, 42, 8192, 0, &[1u8; 4096]).unwrap();
    sink.wait_entered(Duration::from_secs(2));
    // A read of an unrelated range must not wait for the in-flight frame.
    let started = Instant::now();
    queue.drain_range(7, 0, 4096, deadline()).unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "unrelated range waited: {:?}",
        started.elapsed()
    );
    // A read overlapping the in-flight frame must wait for it.
    let drain_queue = queue.clone();
    let (done_tx, done_rx) = mpsc::channel();
    let drain = thread::spawn(move || {
        let result = drain_queue.drain_range(7, 8192, 4096, deadline());
        done_tx.send(result).unwrap();
    });
    assert!(done_rx.recv_timeout(Duration::from_millis(100)).is_err());
    sink.release();
    done_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .unwrap();
    drain.join().unwrap();
    queue.drain_inode(7, deadline()).unwrap();
}
