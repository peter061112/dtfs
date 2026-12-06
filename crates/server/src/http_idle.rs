//! Bounded HTTP/1.1 idle connection recycling.
//!
//! Workers reserve a permit *before* advertising keep-alive. Only after a fully
//! framed response has been written successfully may that permit park the stream.
//! The recycler neither reads an HTTP request nor executes/retries application
//! work: MSG_PEEK preserves the first byte for the next ordinary worker.
//!
//! The caller must preserve its parser's buffered bytes or decline keep-alive
//! when it has over-read a subsequent frame. A bare TcpStream cannot recover
//! bytes already consumed into a discarded BufReader.
use std::{
    io,
    net::TcpStream,
    sync::{
        mpsc::{SyncSender, TrySendError},
        Arc,
    },
    time::Duration,
};
use tokio::{
    net::TcpStream as AsyncTcpStream,
    runtime::{Builder, Handle, Runtime},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{sleep, timeout, Instant},
};

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(5);
const ADMISSION_RETRY: Duration = Duration::from_millis(5);
pub(crate) const MAX_IDLE_CONNECTIONS: usize = 16384;

struct Shared {
    target: SyncSender<TcpStream>,
    budget: Arc<Semaphore>,
    idle_timeout: Duration,
    admission_timeout: Duration,
    retry_interval: Duration,
    #[cfg(test)]
    queue_full_observed: std::sync::atomic::AtomicUsize,
}

/// Owns one Tokio I/O thread; active HTTP handlers remain in the existing pool.
/// The limit includes reserved responses, idle sockets and ready sockets waiting
/// for worker admission, so queue backpressure cannot create an unbounded pool.
pub struct IdleConnections {
    runtime: Runtime,
    shared: Arc<Shared>,
}

/// An exclusive place in the bounded idle pool. Dropping a permit on any parse,
/// handler or response-write failure returns the reservation without recycling.
pub struct IdlePermit {
    handle: Handle,
    shared: Arc<Shared>,
    reservation: OwnedSemaphorePermit,
}

/// Listener decision: readable sockets retain the existing worker admission
/// and overload response; silent sockets never enter the HTTP worker queue.
pub enum FreshAdmission {
    Ready(TcpStream),
    Parked,
    Full(TcpStream),
}

impl IdleConnections {
    pub fn new(target: SyncSender<TcpStream>, limit: usize) -> io::Result<Self> {
        Self::with_timeouts(
            target,
            limit,
            IDLE_TIMEOUT,
            ADMISSION_TIMEOUT,
            ADMISSION_RETRY,
        )
    }

    fn with_timeouts(
        target: SyncSender<TcpStream>,
        limit: usize,
        idle_timeout: Duration,
        admission_timeout: Duration,
        retry_interval: Duration,
    ) -> io::Result<Self> {
        if limit == 0
            || limit > MAX_IDLE_CONNECTIONS
            || idle_timeout.is_zero()
            || admission_timeout.is_zero()
            || retry_interval.is_zero()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid HTTP idle pool limits",
            ));
        }
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("dtfs-http-idle")
            .enable_io()
            .enable_time()
            .build()?;
        let shared = Arc::new(Shared {
            target,
            budget: Arc::new(Semaphore::new(limit)),
            idle_timeout,
            admission_timeout,
            retry_interval,
            #[cfg(test)]
            queue_full_observed: std::sync::atomic::AtomicUsize::new(0),
        });
        Ok(Self { runtime, shared })
    }

    /// Inspect without consuming bytes. Fresh and reused idle connections share
    /// the same fixed permit budget, timeout and reactor. Authentication and
    /// HTTP framing remain exclusively in the ordinary parser/handler.
    pub fn admit_fresh(&self, stream: TcpStream) -> io::Result<FreshAdmission> {
        stream.set_nonblocking(true)?;
        let mut first = [0u8; 1];
        let readiness = stream.peek(&mut first);
        stream.set_nonblocking(false)?;
        match readiness {
            Ok(0) => Ok(FreshAdmission::Parked), // EOF: drop without scheduling.
            Ok(_) => Ok(FreshAdmission::Ready(stream)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => match self.try_reserve() {
                Some(permit) => {
                    permit.park(stream);
                    Ok(FreshAdmission::Parked)
                }
                None => Ok(FreshAdmission::Full(stream)),
            },
            Err(error) => Err(error),
        }
    }

    /// Nonblocking. If no slot is available, the caller must advertise
    /// `Connection: close` on this response and close normally afterwards.
    pub fn try_reserve(&self) -> Option<IdlePermit> {
        let reservation = self.shared.budget.clone().try_acquire_owned().ok()?;
        Some(IdlePermit {
            handle: self.runtime.handle().clone(),
            shared: self.shared.clone(),
            reservation,
        })
    }
}

impl IdlePermit {
    /// Returns immediately. The response must already be completely written.
    /// No socket is replayed after a worker receives it: successful try_send
    /// transfers ownership once and terminates this task.
    pub fn park(self, stream: TcpStream) {
        let handle = self.handle.clone();
        handle.spawn(async move {
            let _reservation = self.reservation;
            if stream.set_nonblocking(true).is_err() {
                return;
            }
            let socket = match AsyncTcpStream::from_std(stream) {
                Ok(socket) => socket,
                Err(_) => return,
            };
            let mut first = [0u8; 1];
            match timeout(self.shared.idle_timeout, socket.peek(&mut first)).await {
                Ok(Ok(count)) if count != 0 => (),
                // Peer EOF, I/O error, or an idle timeout: no application work
                // was consumed or scheduled. The socket and permit are dropped.
                _ => return,
            }
            let mut stream = match socket.into_std() {
                Ok(stream) => stream,
                Err(_) => return,
            };
            if stream.set_nonblocking(false).is_err() {
                return;
            }
            let deadline = Instant::now() + self.shared.admission_timeout;
            loop {
                match self.shared.target.try_send(stream) {
                    Ok(()) => return,
                    Err(TrySendError::Disconnected(_stream)) => return,
                    Err(TrySendError::Full(waiting)) => {
                        // A POST may already be on the wire. Keep the exact
                        // unread connection while backpressured; never create
                        // a replacement request or block an HTTP worker.
                        stream = waiting;
                        #[cfg(test)]
                        self.shared
                            .queue_full_observed
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            // Admission failed before any HTTP request parsing
                            // or application execution. Close; do not retry POST.
                            return;
                        }
                        sleep(self.shared.retry_interval.min(remaining)).await;
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{atomic::Ordering, mpsc},
        thread,
        time::Instant as WallInstant,
    };

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        peer.set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        (peer, server)
    }

    fn wait_until(mut condition: impl FnMut() -> bool) {
        let deadline = WallInstant::now() + Duration::from_secs(2);
        while !condition() {
            assert!(
                WallInstant::now() < deadline,
                "idle recycler state transition timed out"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn short_pool(
        target: SyncSender<TcpStream>,
        idle: Duration,
        admission: Duration,
    ) -> IdleConnections {
        IdleConnections::with_timeouts(target, 1, idle, admission, Duration::from_millis(1))
            .unwrap()
    }

    #[test]
    fn reservations_are_bounded_and_released_on_error_paths() {
        let (tx, _rx) = mpsc::sync_channel(1);
        assert!(IdleConnections::new(tx.clone(), 0).is_err());
        let idle = IdleConnections::new(tx, 2).unwrap();
        let first = idle.try_reserve().unwrap();
        let second = idle.try_reserve().unwrap();
        assert!(idle.try_reserve().is_none());
        drop(first);
        assert!(idle.try_reserve().is_some());
        drop(second);
        assert_eq!(idle.shared.budget.available_permits(), 2);
    }

    #[test]
    fn readiness_peek_preserves_the_entire_next_post() {
        let (tx, rx) = mpsc::sync_channel(1);
        let idle = IdleConnections::new(tx, 1).unwrap();
        let (mut peer, server) = pair();
        idle.try_reserve().unwrap().park(server);
        let request = b"POST /api/v1/rpc HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc";
        peer.write_all(request).unwrap();
        let mut admitted = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        admitted
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut observed = vec![0; request.len()];
        admitted.read_exact(&mut observed).unwrap();
        assert_eq!(observed, request);
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        wait_until(|| idle.shared.budget.available_permits() == 1);
    }

    #[test]
    fn full_worker_queue_retains_unread_post_until_capacity_returns() {
        let (tx, rx) = mpsc::sync_channel(1);
        let (_occupant_peer, occupant) = pair();
        tx.send(occupant).unwrap();
        let idle = short_pool(tx, Duration::from_secs(2), Duration::from_secs(1));
        let (mut peer, server) = pair();
        idle.try_reserve().unwrap().park(server);
        peer.write_all(b"POST bytes must not disappear").unwrap();
        wait_until(|| idle.shared.queue_full_observed.load(Ordering::Relaxed) > 0);
        assert!(idle.try_reserve().is_none());
        drop(rx.recv_timeout(Duration::from_secs(2)).unwrap());
        let mut admitted = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        admitted
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut actual = [0u8; 29];
        admitted.read_exact(&mut actual).unwrap();
        assert_eq!(&actual, b"POST bytes must not disappear");
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
    }

    #[test]
    fn idle_expiry_closes_without_occupying_worker_queue() {
        let (tx, rx) = mpsc::sync_channel(1);
        let idle = short_pool(tx, Duration::from_millis(30), Duration::from_secs(1));
        let (mut peer, server) = pair();
        idle.try_reserve().unwrap().park(server);
        wait_until(|| idle.shared.budget.available_permits() == 1);
        assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0);
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
    }

    #[test]
    fn admission_deadline_releases_socket_without_replaying_a_post() {
        let (tx, rx) = mpsc::sync_channel(1);
        let (_occupant_peer, occupant) = pair();
        tx.send(occupant).unwrap();
        let idle = short_pool(tx, Duration::from_secs(2), Duration::from_millis(40));
        let (mut peer, server) = pair();
        idle.try_reserve().unwrap().park(server);
        peer.write_all(b"POST queued once").unwrap();
        wait_until(|| idle.shared.queue_full_observed.load(Ordering::Relaxed) > 0);
        wait_until(|| idle.shared.budget.available_permits() == 1);
        drop(rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        match peer.read(&mut [0u8; 1]) {
            Ok(0) => (),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                ) =>
            {
                ()
            }
            other => panic!("expected closed non-executed connection, got {other:?}"),
        }
    }

    #[test]
    fn peer_eof_releases_reservation_without_dispatch() {
        let (tx, rx) = mpsc::sync_channel(1);
        let idle = IdleConnections::new(tx, 1).unwrap();
        let (peer, server) = pair();
        idle.try_reserve().unwrap().park(server);
        drop(peer);
        wait_until(|| idle.shared.budget.available_permits() == 1);
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
    }
    #[test]
    fn silent_fresh_connections_leave_workers_free_and_preserve_later_request() {
        let (tx, rx) = mpsc::sync_channel(1);
        let pool = IdleConnections::with_timeouts(
            tx.clone(),
            2,
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_millis(1),
        )
        .unwrap();
        let (mut silent, first) = pair();
        let (_other_peer, second) = pair();
        assert!(matches!(
            pool.admit_fresh(first).unwrap(),
            FreshAdmission::Parked
        ));
        assert!(matches!(
            pool.admit_fresh(second).unwrap(),
            FreshAdmission::Parked
        ));
        assert!(
            matches!(
                rx.recv_timeout(Duration::from_millis(20)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ),
            "silent sockets must not occupy either queue or worker"
        );
        assert_eq!(pool.shared.budget.available_permits(), 0);
        let (_excess_peer, excess) = pair();
        assert!(
            matches!(pool.admit_fresh(excess).unwrap(), FreshAdmission::Full(_)),
            "full idle budget returns original socket to listener's 503 path"
        );

        let request = b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n";
        let (mut ready_peer, ready) = pair();
        ready_peer.write_all(request).unwrap();
        ready.set_nonblocking(true).unwrap();
        wait_until(|| ready.peek(&mut [0u8; 1]).is_ok_and(|n| n > 0));
        let FreshAdmission::Ready(ready) = pool.admit_fresh(ready).unwrap() else {
            panic!("readable fast path must bypass full idle pool");
        };
        tx.try_send(ready).unwrap();
        let mut worker = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let mut body = vec![0; request.len()];
        worker.read_exact(&mut body).unwrap();
        assert_eq!(body, request);
        worker.write_all(b"served").unwrap();
        let mut reply = [0; 6];
        ready_peer.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"served");

        silent.write_all(request).unwrap();
        let mut worker = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        worker.read_exact(&mut body).unwrap();
        assert_eq!(
            body, request,
            "peek must preserve the first complete request"
        );
        wait_until(|| pool.shared.budget.available_permits() == 1);
        assert!(
            matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)),
            "one ownership transfer, no replay"
        );
    }

    #[test]
    fn fresh_silent_expiry_releases_bounded_resources() {
        let (tx, rx) = mpsc::sync_channel(1);
        let pool = short_pool(tx, Duration::from_millis(25), Duration::from_millis(25));
        let (mut peer, stream) = pair();
        assert!(matches!(
            pool.admit_fresh(stream).unwrap(),
            FreshAdmission::Parked
        ));
        wait_until(|| pool.shared.budget.available_permits() == 1);
        assert!(rx.try_recv().is_err());
        assert!(
            matches!(peer.read(&mut [0u8; 1]), Ok(0)),
            "expired socket closes without parsing"
        );
    }

    #[test]
    fn supports_4096_idle_connection_budget() {
        let (tx, _rx) = mpsc::sync_channel(1);
        let idle = IdleConnections::new(tx, 4096).unwrap();
        assert_eq!(idle.shared.budget.available_permits(), 4096);
        let permit = idle.try_reserve().unwrap();
        assert_eq!(idle.shared.budget.available_permits(), 4095);
        drop(permit);
        assert_eq!(idle.shared.budget.available_permits(), 4096);
    }
}
