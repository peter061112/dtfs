//! Opt-in raw write ownership handoff. Waiting never occupies an HTTP worker.
use super::*;
#[cfg(test)]
use std::sync::Condvar;

pub(super) struct Job {
    pub stream: TcpStream,
    pub request: Request,
    pub reservation: dtfs_core::budget::Reservation,
    pub user: Identity,
    pub idle: Option<http_idle::IdlePermit>,
    pub deadline: Instant,
    pub enqueued: Instant,
}

#[cfg(test)]
pub(super) fn admitted<'a, T>(
    mutex: &'a Mutex<T>,
    progress: &Condvar,
    deadline: Instant,
    check: impl Fn(&T) -> Result<()>,
) -> Result<std::sync::MutexGuard<'a, T>> {
    let expired = || Error::new(libc::EAGAIN, "raw write admission deadline exceeded");
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let mut guard = lock(mutex)?;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(expired());
        }
        match check(&guard) {
            Ok(()) => return Ok(guard),
            Err(error) if error.code == libc::EAGAIN => {}
            Err(error) => return Err(error),
        }
        guard = progress
            .wait_timeout(guard, remaining)
            .map_err(|_| Error::new(libc::EIO, "checkpoint progress poisoned"))?
            .0;
    }
}

/// Wait for dirty-age admission without holding the write lock while waiting.
/// The former Condvar release/reacquire is now a bounded poll because the
/// metadata authority is an `RwLock` (std `Condvar` cannot park an RwLock).
fn admitted_cell<'a>(
    fs_cell: &'a FsCell,
    deadline: Instant,
    delayed: &mut Option<Instant>,
) -> Result<FsWriteGuard<'a>> {
    let expired = || Error::new(libc::EAGAIN, "raw write admission deadline exceeded");
    let pause = Duration::from_millis(10);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(expired());
        }
        let fs = fs_cell.lock()?;
        match fs.admit_write() {
            Ok(()) => return Ok(fs),
            Err(error) if error.code == libc::EAGAIN => {
                if delayed.is_none() {
                    *delayed = Some(Instant::now());
                }
                drop(fs);
                std::thread::sleep(pause.min(remaining));
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
pub(super) fn admitted_fs<'a>(fs_cell: &'a FsCell, deadline: Instant) -> Result<FsWriteGuard<'a>> {
    let mut delayed = None;
    admitted_cell(fs_cell, deadline, &mut delayed)
}

pub(super) fn acquire_write(state: &State, deadline: Instant) -> Result<FsWriteGuard<'_>> {
    let admission_started = Instant::now();
    let mut delayed = None;
    let admitted = admitted_cell(&state.fs, deadline, &mut delayed);
    state
        .timings
        .raw_admission
        .record(admission_started.elapsed());
    if admitted.is_ok() {
        if let Some(started) = delayed {
            state
                .timings
                .raw_delayed_admission
                .record(started.elapsed());
        }
    }
    admitted
        .inspect_err(|error| {
            if error.code == libc::EAGAIN {
                state
                    .raw_write_wait_timeouts
                    .fetch_add(1, Ordering::Relaxed);
                state.rpc_dirty_rejections.fetch_add(1, Ordering::Relaxed);
            }
        })
        .map_err(|error| {
            // C11: capacity backpressure surfaces as EBUSY, never as EAGAIN.
            if error.code == libc::EAGAIN {
                Error::new(libc::EBUSY, "dirty-age admission deadline; retry")
            } else {
                error
            }
        })
}

pub(super) fn start(state: Arc<State>, workers: usize) -> Result<mpsc::SyncSender<Job>> {
    let (tx, rx) = mpsc::sync_channel::<Job>(workers * 2);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..workers.min(4) {
        let (state, rx) = (state.clone(), rx.clone());
        let stack_budget = state
            .raw_write_budget
            .as_ref()
            .ok_or_else(|| Error::new(libc::EINVAL, "raw write budget missing"))?
            .reserve(256 * 1024)?;
        std::thread::Builder::new()
            .name("dtfs-raw-write".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let _stack_budget = stack_budget;
                loop {
                    let job = match rx.lock() {
                        Ok(rx) => rx.recv(),
                        Err(_) => return,
                    };
                    let Ok(mut job) = job else {
                        return;
                    };
                    state.raw_write_queue_depth.fetch_sub(1, Ordering::Relaxed);
                    state.timings.raw_queue.record(job.enqueued.elapsed());
                    let result = if job.request.path == write_batch::PATH {
                        write_batch::respond(
                            &state,
                            &job.request,
                            &job.user,
                            &mut job.stream,
                            job.idle.is_some(),
                            Some(job.deadline),
                        )
                    } else {
                        single_reply(&state, &mut job).inspect_err(|_| {
                            state.raw_io_errors.fetch_add(1, Ordering::Relaxed);
                        })
                    };
                    drop(job.request);
                    drop(job.reservation);
                    finish_http(&state, job.stream, job.idle, result);
                }
            })
            .map_err(Error::from)?;
    }
    Ok(tx)
}

fn single_reply(state: &State, job: &mut Job) -> Result<()> {
    let io = job
        .request
        .raw_io
        .ok_or_else(|| Error::new(libc::EINVAL, "missing raw write"))?;
    let written = raw_io::write(
        io,
        std::mem::take(&mut job.request.body),
        &job.user,
        &state.timings,
        state.raw_extent_uploads.as_ref(),
        || acquire_write(state, job.deadline),
    )? as u64;
    state.rpc_write_bytes.fetch_add(written, Ordering::Relaxed);
    state.rpc_writes.fetch_add(1, Ordering::Relaxed);
    state.raw_io_requests.fetch_add(1, Ordering::Relaxed);
    let _response_timing = state.timings.raw_response.timer();
    let remaining = job.deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        // The mutation ran once; never turn this into a retryable admission error.
        return Err(Error::new(
            libc::EPIPE,
            "raw write response deadline exceeded",
        ));
    }
    job.stream
        .set_write_timeout(Some(remaining))
        .map_err(|error| Error::new(libc::EPIPE, error.to_string()))?;
    send_response(
        &mut job.stream,
        200,
        raw_io::MIME,
        &written.to_le_bytes(),
        job.idle.is_some(),
    )
    .map_err(|error| Error::new(libc::EPIPE, error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checkpoint_progress_admits_exactly_once() {
        let mutex = Mutex::new((false, 0));
        let changed = Condvar::new();
        let (observed, waiting) = mpsc::channel();
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                let mut guard = admitted(
                    &mutex,
                    &changed,
                    Instant::now() + Duration::from_secs(2),
                    |s| {
                        if s.0 {
                            Ok(())
                        } else {
                            observed.send(()).unwrap();
                            Err(Error::new(libc::EAGAIN, "dirty"))
                        }
                    },
                )
                .unwrap();
                guard.1 += 1;
            });
            waiting.recv_timeout(Duration::from_secs(1)).unwrap();
            {
                let mut guard = mutex.lock().unwrap();
                guard.0 = true;
            }
            changed.notify_all();
            waiter.join().unwrap();
        });
        assert_eq!(mutex.lock().unwrap().1, 1);
    }
    #[test]
    fn expired_admission_never_mutates_even_if_now_clean() {
        let state = Mutex::new(0);
        assert_eq!(
            admitted(&state, &Condvar::new(), Instant::now(), |_| Ok(()))
                .unwrap_err()
                .code,
            libc::EAGAIN
        );
        assert_eq!(*state.lock().unwrap(), 0);
        assert_eq!(
            admitted(
                &state,
                &Condvar::new(),
                Instant::now() + Duration::from_millis(5),
                |_| Err(Error::new(libc::EAGAIN, "dirty"))
            )
            .unwrap_err()
            .code,
            libc::EAGAIN
        );
        assert_eq!(*state.lock().unwrap(), 0);
    }
    #[test]
    fn fixed_queue_rejects_overflow_without_consuming_original() {
        let (tx, rx) = mpsc::sync_channel(2);
        tx.try_send(1).unwrap();
        tx.try_send(2).unwrap();
        assert!(matches!(tx.try_send(3), Err(mpsc::TrySendError::Full(3))));
        assert_eq!(rx.recv().unwrap(), 1);
        assert_eq!(rx.recv().unwrap(), 2);
    }
}
