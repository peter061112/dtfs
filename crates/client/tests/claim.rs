//! Claim client contract against a real TCP boundary (A8 / T8 client side).
//!
//! The server side is implemented separately; these tests freeze the client
//! half: `claim` / `claim_release` wire shape, EBUSY mount failure, renewal
//! epoch fencing and clean-unmount release.
use dtfs_client::{ClaimGuard, ClaimLease, Client, Config};
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
    time::{Duration, Instant},
};

struct Fixture {
    endpoint: String,
    worker: thread::JoinHandle<Vec<Value>>,
}

impl Fixture {
    /// Reply to `answers.len()` sequential requests; each answer is
    /// (status line, JSON body).
    fn new(answers: Vec<(&'static str, String)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let expected = answers.len();
        let worker = thread::spawn(move || {
            let mut requests = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(5);
            for (status, body) in answers {
                loop {
                    assert!(Instant::now() < deadline, "claim fixture timed out");
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            stream
                                .set_read_timeout(Some(Duration::from_secs(2)))
                                .unwrap();
                            requests.push(read_request(&mut stream));
                            write!(
                                stream,
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .unwrap();
                            break;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1))
                        }
                        Err(error) => panic!("accept: {error}"),
                    }
                }
            }
            assert_eq!(requests.len(), expected);
            requests
        });
        Self { endpoint, worker }
    }

    fn client(&self) -> Client {
        Client::new(Config {
            endpoints: vec![self.endpoint.clone()],
            timeout: Duration::from_secs(2),
            ..Config::default()
        })
        .unwrap()
    }
}

fn read_request(stream: &mut std::net::TcpStream) -> Value {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
        assert!(head.len() <= 16 * 1024);
    }
    let head = String::from_utf8(head).unwrap();
    let length: usize = head
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .and_then(|value| value.trim().parse().ok())
        })
        .unwrap_or(0);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    serde_json::from_slice(&body).unwrap()
}

const MOUNT: u64 = 0x1234_5678_9ABC_DEF0;

fn grant(epoch: u64, lease_seconds: u32) -> String {
    // Frozen reply shape: granted_flags bit 0 is the exclusive grant.
    json!({"ok":true,"result":{"epoch":epoch,"lease_seconds":lease_seconds,"granted_flags":1}})
        .to_string()
}

#[test]
fn exclusive_claim_and_renewal_use_the_frozen_wire_shape() {
    let fixture = Fixture::new(vec![("200 OK", grant(3, 120)), ("200 OK", grant(3, 120))]);
    let client = fixture.client();
    let mut lease = ClaimLease::acquire(&client, 7, true, MOUNT).unwrap();
    assert_eq!(lease.epoch(), 3);
    assert_eq!(lease.lease(), Duration::from_secs(120));
    assert_eq!(lease.metadata_ttl(), Duration::from_secs(30));
    // An idempotent repeat claim keeps the epoch (design §2.2).
    lease.renew().unwrap();
    let requests = fixture.worker.join().unwrap();
    assert_eq!(
        requests[0],
        json!({"op":"claim","args":{"ino":7,"exclusive":true,"mount":MOUNT}})
    );
    assert_eq!(
        requests[1],
        json!({"op":"claim","args":{"ino":7,"exclusive":true,"mount":MOUNT}})
    );
}

#[test]
fn claim_release_is_sent_on_clean_unmount() {
    let fixture = Fixture::new(vec![
        ("200 OK", grant(1, 120)),
        ("200 OK", r#"{"ok":true,"result":null}"#.into()),
    ]);
    let client = fixture.client();
    let lease = ClaimLease::acquire(&client, 9, true, MOUNT).unwrap();
    // The renewal interval is lease/4 (>=1 s), so finish() releases before
    // any heartbeat fires.
    let guard = ClaimGuard::start(lease).unwrap();
    guard.finish().unwrap();
    let requests = fixture.worker.join().unwrap();
    assert_eq!(
        requests[1],
        json!({"op":"claim_release","args":{"ino":9,"mount":MOUNT}})
    );
}

#[test]
fn a_second_client_on_the_same_root_gets_ebusy() {
    for body in [
        json!({"ok":true,"result":{"epoch":0,"lease_seconds":0,"granted_flags":0}}).to_string(),
        json!({"ok":false,"error":{"code":16,"message":"intersecting claim"}}).to_string(),
        // A bodyless 503 from a proxy is still capacity pressure (C11).
        String::new(),
    ] {
        let status = if body.is_empty() {
            "503 Service Unavailable"
        } else {
            "200 OK"
        };
        let fixture = Fixture::new(vec![(status, body.clone())]);
        let client = fixture.client();
        let error = ClaimLease::acquire(&client, 7, true, MOUNT).unwrap_err();
        assert_eq!(error.code, libc::EBUSY, "body: {body}");
        fixture.worker.join().unwrap();
    }
}

#[test]
fn renewal_epoch_advance_self_heals_and_regression_fences_the_mount() {
    // Clean server restart grants a strictly newer epoch to this mount -> self-heals.
    let fixture = Fixture::new(vec![
        ("200 OK", grant(1, 4)),
        ("200 OK", grant(5, 8)),
        ("200 OK", grant(3, 8)),
    ]);
    let client = fixture.client();
    let mut lease = ClaimLease::acquire(&client, 7, true, MOUNT).unwrap();
    assert_eq!(lease.epoch(), 1);
    lease
        .renew()
        .expect("strictly newer epoch on clean re-claim must self-heal");
    assert_eq!(lease.epoch(), 5);
    assert_eq!(lease.lease(), Duration::from_secs(8));

    // Regressed epoch (< current) must still fence fail-closed with ESTALE.
    let error = lease.renew().unwrap_err();
    assert_eq!(error.code, libc::ESTALE);
    assert_eq!(lease.epoch(), 5);
    fixture.worker.join().unwrap();
}

#[test]
fn regressed_epoch_degrades_the_guard_while_server_restart_advances_epoch() {
    // 1. Clean server restart returning a strictly higher epoch keeps the guard healthy
    //    and advances ClaimState::epoch().
    let restart_fixture = Fixture::new(vec![("200 OK", grant(1, 4)), ("200 OK", grant(9, 4))]);
    let client = restart_fixture.client();
    let lease = ClaimLease::acquire(&client, 7, true, MOUNT).unwrap();
    let guard = ClaimGuard::start(lease).unwrap();
    let state = guard.state();
    let deadline = Instant::now() + Duration::from_secs(3);
    while state.epoch() != 9 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        state.epoch(),
        9,
        "guard must advance epoch on clean server-restart re-grant"
    );
    assert!(
        !state.degraded(),
        "guard must remain healthy on clean server-restart epoch advance"
    );
    drop(guard);
    restart_fixture.worker.join().unwrap();

    // 2. Regressed epoch (< current) fences and degrades the guard immediately.
    let regress_fixture = Fixture::new(vec![("200 OK", grant(5, 4)), ("200 OK", grant(2, 4))]);
    let client = regress_fixture.client();
    let lease = ClaimLease::acquire(&client, 7, true, MOUNT).unwrap();
    let guard = ClaimGuard::start(lease).unwrap();
    let state = guard.state();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !state.degraded() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        state.degraded(),
        "guard did not degrade after a regressed-epoch renewal"
    );
    assert_eq!(guard.state().epoch(), 5);
    regress_fixture.worker.join().unwrap();
}

#[test]
fn denied_claim_does_not_replay_or_fall_back() {
    let fixture = Fixture::new(vec![(
        "200 OK",
        json!({"ok":true,"result":{"epoch":0,"lease_seconds":0,"granted_flags":0}}).to_string(),
    )]);
    let client = fixture.client();
    let error = Client::claim(&client, 7, true, MOUNT).unwrap_err();
    assert_eq!(error.code, libc::EBUSY);
    assert_eq!(
        error.message,
        "claim denied: an intersecting root is already claimed"
    );
    let requests = fixture.worker.join().unwrap();
    assert_eq!(requests.len(), 1);
}

#[test]
fn denied_renewal_ebusy_degrades_the_guard_at_once() {
    // A3-15: the authority denies the renewal with EBUSY — a deterministic
    // claim conflict, never a retryable state. The guard must mark the mount
    // degraded at that first denial instead of retrying for the rest of its
    // 4 s lease (renewal interval = lease/4, min 1 s).
    let fixture = Fixture::new(vec![
        ("200 OK", grant(1, 4)),
        (
            "200 OK",
            json!({"ok":false,"error":{"code":16,"message":"intersecting claim"}}).to_string(),
        ),
    ]);
    let client = fixture.client();
    let lease = ClaimLease::acquire(&client, 7, true, MOUNT).unwrap();
    let started = Instant::now();
    let guard = ClaimGuard::start(lease).unwrap();
    let state = guard.state();
    let deadline = started + Duration::from_millis(2800);
    while !state.degraded() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        state.degraded(),
        "a denied renewal must degrade the guard, not retry until lease expiry"
    );
    assert!(
        started.elapsed() < Duration::from_millis(2800),
        "guard degraded only near lease expiry: {:?}",
        started.elapsed()
    );
    fixture.worker.join().unwrap();
    drop(guard);
}

#[test]
fn release_is_idempotent_and_carries_the_mount_identity() {
    let fixture = Fixture::new(vec![
        ("200 OK", grant(5, 120)),
        ("200 OK", r#"{"ok":true,"result":null}"#.into()),
        ("200 OK", r#"{"ok":true,"result":null}"#.into()),
    ]);
    let client = fixture.client();
    let lease = ClaimLease::acquire(&client, 11, true, MOUNT).unwrap();
    assert_eq!(lease.mount_id(), MOUNT);
    // A clean unmount may race the expiry reaper; a repeated release with the
    // same identity must stay successful.
    lease.release().unwrap();
    lease.release().unwrap();
    let requests = fixture.worker.join().unwrap();
    assert_eq!(
        requests[1],
        json!({"op":"claim_release","args":{"ino":11,"mount":MOUNT}})
    );
    assert_eq!(
        requests[2],
        json!({"op":"claim_release","args":{"ino":11,"mount":MOUNT}})
    );
}
