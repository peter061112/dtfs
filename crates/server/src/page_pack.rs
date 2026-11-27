//! Coalesce concurrent peer page cohorts without holding a lock during PUT.
use dtfs_core::{
    budget::{Budget, Reservation},
    model::CHUNK,
    storage::digest,
    Error, Result,
};
use serde::{Deserialize, Serialize};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc, Condvar, Mutex,
    },
    time::{Duration, Instant},
};

const MAX_COHORTS: usize = 32;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Location {
    pub pack: String,
    pub offset: u64,
}

type Reply = Result<Option<Location>>;

struct Cohort {
    bytes: Vec<u8>,
    digest: String,
    size: usize,
    done: mpsc::SyncSender<Reply>,
}

struct Group {
    cohorts: Vec<Cohort>,
    size: usize,
    until: Instant,
    _assembly: Reservation,
}

impl Group {
    fn new(window: Duration, budget: &Arc<Budget>) -> Result<Self> {
        let assembly = budget.reserve(CHUNK as u64)?;
        let mut cohorts = Vec::new();
        cohorts
            .try_reserve_exact(MAX_COHORTS)
            .map_err(|_| Error::new(libc::ENOMEM, "page pack cohort queue"))?;
        Ok(Self {
            cohorts,
            size: 0,
            until: Instant::now() + window,
            _assembly: assembly,
        })
    }

    fn full(&self) -> bool {
        self.size == CHUNK || self.cohorts.len() == MAX_COHORTS
    }

    fn upload(mut self, put: &mut impl FnMut(&str, Vec<u8>) -> Result<()>) {
        if self.cohorts.len() == 1 {
            let cohort = self.cohorts.pop().expect("singleton group");
            let result = put(&cohort.digest, cohort.bytes).map(|()| None);
            let _ = cohort.done.send(result);
            return;
        }
        let result = (|| {
            let mut body = Vec::new();
            body.try_reserve_exact(self.size)
                .map_err(|_| Error::new(libc::ENOMEM, "shared page pack assembly"))?;
            for cohort in &mut self.cohorts {
                body.extend_from_slice(&std::mem::take(&mut cohort.bytes));
            }
            let hash = digest(&body);
            put(&hash, body)?;
            Ok(hash)
        })();
        let mut offset = 0;
        for cohort in self.cohorts {
            let reply = result
                .as_ref()
                .map(|hash| {
                    Some(Location {
                        pack: hash.clone(),
                        offset,
                    })
                })
                .map_err(Error::clone);
            let _ = cohort.done.send(reply);
            offset += cohort.size as u64;
        }
    }
}

#[derive(Default)]
pub(super) struct Collector {
    active: AtomicUsize,
    pending: Mutex<Option<Group>>,
    changed: Condvar,
}

struct Active<'a>(&'a AtomicUsize);

impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn queue_error() -> Error {
    Error::new(libc::EIO, "peer page pack queue unavailable")
}

impl Collector {
    pub(super) fn upload(
        &self,
        bytes: Vec<u8>,
        digest: &str,
        window: Duration,
        budget: &Arc<Budget>,
        mut put: impl FnMut(&str, Vec<u8>) -> Result<()>,
    ) -> Reply {
        if window.is_zero() {
            return put(digest, bytes).map(|()| None);
        }
        let overlaps = self.active.fetch_add(1, Ordering::Relaxed) != 0;
        let _active = Active(&self.active);
        if !overlaps {
            return put(digest, bytes).map(|()| None);
        }
        let size = bytes.len();
        let mut pending = self.pending.lock().map_err(|_| queue_error())?;
        let lead = pending.is_none();
        if lead {
            let Ok(group) = Group::new(window, budget) else {
                drop(pending);
                return put(digest, bytes).map(|()| None);
            };
            *pending = Some(group);
        }
        let group = pending.as_mut().expect("pending group");
        if group.full() || group.size + size > CHUNK || Instant::now() >= group.until {
            if lead {
                pending.take();
            }
            drop(pending);
            return put(digest, bytes).map(|()| None);
        }
        let (done, received) = mpsc::sync_channel(1);
        group.size += size;
        group.cohorts.push(Cohort {
            bytes,
            digest: digest.to_owned(),
            size,
            done,
        });
        if lead {
            loop {
                let group = pending.as_ref().expect("leader owns pending group");
                let remaining = group.until.saturating_duration_since(Instant::now());
                if group.full() || remaining.is_zero() {
                    break;
                }
                pending = self
                    .changed
                    .wait_timeout(pending, remaining)
                    .map_err(|_| queue_error())?
                    .0;
            }
            let group = pending.take().expect("leader owns pending group");
            drop(pending);
            group.upload(&mut put);
        } else {
            if group.full() {
                self.changed.notify_one();
            }
            drop(pending);
        }
        received
            .recv_timeout(Duration::from_secs(31))
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => {
                    Error::new(libc::ETIMEDOUT, "peer page pack PUT deadline")
                }
                mpsc::RecvTimeoutError::Disconnected => queue_error(),
            })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Barrier, thread};

    fn held_upload(fail: bool) {
        const SIZE: usize = CHUNK / 8;
        let collector = Collector::default();
        let budget = Budget::new(CHUNK as u64);
        let (direct_entered, direct_wait) = mpsc::sync_channel(0);
        let (release_direct, direct_release) = mpsc::sync_channel(0);
        let (shared_entered, shared_wait) = mpsc::sync_channel(1);
        let (release_shared, shared_release) = mpsc::sync_channel(0);
        let shared_release = Mutex::new(shared_release);
        let start_cohorts = Barrier::new(9);
        let (done, results) = mpsc::channel();
        let window = Duration::from_secs(2);
        let timeout = Duration::from_secs(5);
        thread::scope(|scope| {
            let (first_collector, first_budget) = (&collector, &budget);
            let first = scope.spawn(move || {
                let body = vec![0; 4096];
                let hash = digest(&body);
                first_collector.upload(body, &hash, window, first_budget, |stored, bytes| {
                    assert_eq!(digest(&bytes), stored);
                    direct_entered.send(()).unwrap();
                    direct_release.recv_timeout(timeout).unwrap();
                    Ok(())
                })
            });
            direct_wait.recv_timeout(timeout).unwrap();
            for i in 1..=8 {
                let done = done.clone();
                let shared_entered = shared_entered.clone();
                let (start_cohorts, shared_release, collector, budget) =
                    (&start_cohorts, &shared_release, &collector, &budget);
                scope.spawn(move || {
                    let body = vec![i; SIZE];
                    let hash = digest(&body);
                    start_cohorts.wait();
                    let result = collector.upload(body, &hash, window, budget, |stored, bytes| {
                        assert_eq!(bytes.len(), CHUNK);
                        assert_eq!(digest(&bytes), stored);
                        shared_entered.send((stored.to_owned(), bytes)).unwrap();
                        shared_release
                            .lock()
                            .unwrap()
                            .recv_timeout(timeout)
                            .unwrap();
                        if fail {
                            Err(Error::new(libc::EIO, "test PUT failed"))
                        } else {
                            Ok(())
                        }
                    });
                    done.send((i, result)).unwrap();
                });
            }
            start_cohorts.wait();
            let (pack, bytes) = shared_wait.recv_timeout(timeout).unwrap();
            assert!(results.try_recv().is_err());
            assert_eq!(budget.used(), CHUNK as u64);
            release_shared.send(()).unwrap();
            let mut offsets = Vec::new();
            for _ in 0..8 {
                let (i, result) = results.recv_timeout(timeout).unwrap();
                if fail {
                    assert_eq!(result.unwrap_err().code, libc::EIO);
                } else {
                    let location = result.unwrap().expect("shared placement");
                    let offset = location.offset as usize;
                    assert_eq!(location.pack, pack);
                    assert!(bytes[offset..offset + SIZE].iter().all(|byte| *byte == i));
                    offsets.push(offset);
                }
            }
            if !fail {
                offsets.sort_unstable();
                assert_eq!(offsets, (0..CHUNK).step_by(SIZE).collect::<Vec<_>>());
            }
            release_direct.send(()).unwrap();
            assert!(first.join().unwrap().unwrap().is_none());
        });
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn concurrent_cohorts_share_one_held_put_and_keep_offsets() {
        held_upload(false);
    }

    #[test]
    fn failed_shared_put_rejects_every_cohort() {
        held_upload(true);
    }

    #[test]
    fn assembly_budget_pressure_keeps_single_cohort_upload_available() {
        let collector = Collector::default();
        collector.active.store(1, Ordering::Relaxed);
        let budget = Budget::new(CHUNK as u64 - 1);
        let body = vec![9; 4096];
        let hash = digest(&body);
        let result = collector.upload(
            body,
            &hash,
            Duration::from_micros(250),
            &budget,
            |key, bytes| {
                assert_eq!(key, digest(&bytes));
                assert_eq!(bytes.len(), 4096);
                Ok(())
            },
        );
        assert!(result.unwrap().is_none());
        assert_eq!(budget.used(), 0);
        assert!(collector.pending.lock().unwrap().is_none());
    }
}
