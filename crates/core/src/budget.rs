//! Admission reservations are released on every exit path, including unwinding.
use crate::{Error, Result};
use std::{
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Condvar, Mutex,
    },
    time::{Duration, Instant},
};
#[derive(Debug)]
pub struct Budget {
    limit: u64,
    used: AtomicU64,
    peak: AtomicU64,
    /// Threads blocked in `reserve_wait`; reservation drops notify only when
    /// this is nonzero, so the lock-free fast path stays unchanged.
    waiters: AtomicUsize,
    gate: Mutex<()>,
    wake: Condvar,
}
#[derive(Debug)]
pub struct Reservation {
    budget: Arc<Budget>,
    bytes: u64,
}
impl Budget {
    pub fn new(limit: u64) -> Arc<Self> {
        Arc::new(Self {
            limit,
            used: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            waiters: AtomicUsize::new(0),
            gate: Mutex::new(()),
            wake: Condvar::new(),
        })
    }
    pub fn reserve(self: &Arc<Self>, bytes: u64) -> Result<Reservation> {
        let mut old = self.used.load(Ordering::Relaxed);
        loop {
            let next = old
                .checked_add(bytes)
                .filter(|n| *n <= self.limit)
                .ok_or_else(|| Error::new(libc::ENOMEM, "memory admission limit"))?;
            match self
                .used
                .compare_exchange_weak(old, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => {
                    self.peak.fetch_max(next, Ordering::Relaxed);
                    return Ok(Reservation {
                        budget: self.clone(),
                        bytes,
                    });
                }
                Err(v) => old = v,
            }
        }
    }
    /// Reserve within `timeout`, blocking on a condition variable until a
    /// reservation is released. Pressure must surface as EBUSY, never as the
    /// raw ENOMEM that `reserve` returns for admission failure.
    pub fn reserve_wait(self: &Arc<Self>, bytes: u64, timeout: Duration) -> Result<Reservation> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        loop {
            match self.reserve(bytes) {
                Ok(reservation) => return Ok(reservation),
                Err(error) if error.code != libc::ENOMEM => return Err(error),
                Err(_) => {}
            }
            if Instant::now() >= deadline {
                return Err(Error::new(libc::EBUSY, "memory admission wait timed out"));
            }
            // Register under the gate, then re-check: a release either lands
            // before this point (the re-check sees the capacity) or after it
            // (the releaser sees `waiters` and notifies under the same gate).
            let guard = self
                .gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.waiters.fetch_add(1, Ordering::SeqCst);
            if let Ok(reservation) = self.reserve(bytes) {
                self.waiters.fetch_sub(1, Ordering::SeqCst);
                drop(guard);
                return Ok(reservation);
            }
            let _ = self
                .wake
                .wait_timeout(guard, deadline.saturating_duration_since(Instant::now()));
            self.waiters.fetch_sub(1, Ordering::SeqCst);
        }
    }

    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }
    pub fn peak(&self) -> u64 {
        self.peak.load(Ordering::Relaxed)
    }
    pub fn limit(&self) -> u64 {
        self.limit
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
        if self.budget.waiters.load(Ordering::SeqCst) > 0 {
            let _guard = self
                .budget
                .gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.budget.wake.notify_all();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reservation_rollback_and_overflow() {
        let b = Budget::new(64);
        {
            let _r = b.reserve(40).unwrap();
            assert!(b.reserve(25).is_err());
            assert!(b.reserve(u64::MAX).is_err());
            assert_eq!(b.used(), 40);
        }
        assert_eq!(b.used(), 0);
        assert_eq!(b.peak(), 40);
    }
    #[test]
    fn reserve_wait_wakes_when_capacity_is_released() {
        let budget = Budget::new(64);
        let held = budget.reserve(64).unwrap();
        let waiter = {
            let budget = budget.clone();
            std::thread::spawn(move || {
                let reservation = budget.reserve_wait(32, Duration::from_secs(5))?;
                let used = budget.used();
                drop(reservation);
                Ok::<u64, Error>(used)
            })
        };
        std::thread::sleep(Duration::from_millis(20));
        drop(held);
        assert_eq!(waiter.join().unwrap().unwrap(), 32);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn many_waiters_all_succeed_after_release_without_enomem() {
        let budget = Budget::new(64);
        let held = budget.reserve(64).unwrap();
        let waiters: Vec<_> = (0..8)
            .map(|_| {
                let budget = budget.clone();
                std::thread::spawn(move || {
                    budget
                        .reserve_wait(8, Duration::from_secs(5))
                        .map(|reservation| drop(reservation))
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(30));
        drop(held);
        for waiter in waiters {
            waiter.join().unwrap().unwrap();
        }
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn reserve_wait_times_out_as_ebusy_not_enomem() {
        let budget = Budget::new(64);
        let held = budget.reserve(64).unwrap();
        let error = budget
            .reserve_wait(1, Duration::from_millis(30))
            .unwrap_err();
        assert_eq!(error.code, libc::EBUSY);
        drop(held);
        assert!(budget.reserve(64).is_ok());
    }

    #[test]
    fn concurrent_admission() {
        let b = Budget::new(128);
        std::thread::scope(|s| {
            for _ in 0..16 {
                let b = b.clone();
                s.spawn(move || {
                    for _ in 0..1000 {
                        if let Ok(_r) = b.reserve(64) {
                            assert!(b.used() <= 128);
                        }
                    }
                });
            }
        });
        assert_eq!(b.used(), 0);
    }
}
