//! Metadata and data use independent inflight gates (T7/C11): a saturated
//! data stream must not block stat/lookup, and vice versa.
use dtfs_client::{Client, Config};
use serde_json::json;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};

const STAT: &str = r#"{"ino":7,"kind":"file","size":4096,"mode":420,"uid":0,"gid":0,"nlink":1,"atime_ns":0,"mtime_ns":0,"ctime_ns":0}"#;

struct Request {
    path: String,
    body: Vec<u8>,
}

fn read_request(stream: &mut std::net::TcpStream) -> Request {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
        assert!(head.len() <= 16 * 1024);
    }
    let head = String::from_utf8(head).unwrap();
    let path = head
        .lines()
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .to_owned();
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
    Request { path, body }
}

fn reply(stream: &mut std::net::TcpStream, status: &str, mime: &str, body: &[u8]) {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    stream.write_all(body).unwrap();
}

#[test]
fn saturated_data_does_not_block_metadata() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = stop.clone();
    let (data_seen_tx, data_seen_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !server_stop.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "gate fixture timed out");
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if server_stop.load(Ordering::Acquire) {
                        break;
                    }
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let request = read_request(&mut stream);
                    let data_seen = data_seen_tx.clone();
                    let release_rx = release_rx.clone();
                    thread::spawn(move || {
                        if request.path == "/api/v1/data" {
                            data_seen.send(()).unwrap();
                            let guard = release_rx.lock().unwrap();
                            let _ = guard.recv_timeout(Duration::from_secs(5));
                            let count = (request.body.len() as u64).to_le_bytes();
                            reply(&mut stream, "200 OK", "application/octet-stream", &count);
                        } else {
                            let body = format!(r#"{{"ok":true,"result":{STAT}}}"#);
                            reply(&mut stream, "200 OK", "application/json", body.as_bytes());
                        }
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(error) => panic!("accept: {error}"),
            }
        }
    });

    let client = Client::new(Config {
        endpoints: vec![endpoint.clone()],
        max_inflight: 1,
        raw_http_io: true,
        timeout: Duration::from_secs(3),
        ..Config::default()
    })
    .unwrap();
    let writer = client.clone();
    let write = thread::spawn(move || writer.write_at_owned(7, 1, 0, 0, vec![0xAB; 8192]));
    // The data request holds the only data-gate permit while the server
    // withholds the reply.
    data_seen_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let started = Instant::now();
    let stat = client.stat_ino(7).expect("metadata must not wait for data");
    assert_eq!(stat.ino, 7);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "metadata waited behind saturated data: {:?}",
        started.elapsed()
    );
    release_tx.send(()).unwrap();
    assert_eq!(write.join().unwrap().unwrap(), 8192);
    stop.store(true, Ordering::Release);
    // Wake the nonblocking accept loop with one connection it will drop.
    let _ = std::net::TcpStream::connect(&endpoint[7..]);
    server.join().unwrap();
}

#[test]
fn data_gate_is_independent_but_bounded() {
    // Serialize two data operations behind a max_inflight of one and check the
    // second waits for the first (the gate still bounds data concurrency).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = stop.clone();
    let (first_tx, first_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut requests = 0;
        while !server_stop.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "gate fixture timed out");
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if server_stop.load(Ordering::Acquire) {
                        break;
                    }
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let request = read_request(&mut stream);
                    requests += 1;
                    let first = requests == 1;
                    let first_tx = first_tx.clone();
                    let release_rx = release_rx.clone();
                    thread::spawn(move || {
                        let count = (request.body.len() as u64).to_le_bytes();
                        if first {
                            first_tx.send(()).unwrap();
                            let guard = release_rx.lock().unwrap();
                            let _ = guard.recv_timeout(Duration::from_secs(5));
                        }
                        reply(&mut stream, "200 OK", "application/octet-stream", &count);
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(error) => panic!("accept: {error}"),
            }
        }
    });
    let client = Client::new(Config {
        endpoints: vec![endpoint.clone()],
        max_inflight: 1,
        raw_http_io: true,
        timeout: Duration::from_secs(3),
        ..Config::default()
    })
    .unwrap();
    let first = client.clone();
    let first_write = thread::spawn(move || first.write_at_owned(7, 1, 0, 0, vec![1; 4096]));
    first_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let second = client.clone();
    let second_write = thread::spawn(move || second.write_at_owned(7, 1, 4096, 0, vec![2; 4096]));
    thread::sleep(Duration::from_millis(100));
    assert!(
        !second_write.is_finished(),
        "data gate did not bound concurrent data requests"
    );
    release_tx.send(()).unwrap();
    first_write.join().unwrap().unwrap();
    second_write.join().unwrap().unwrap();
    stop.store(true, Ordering::Release);
    let _ = std::net::TcpStream::connect(&endpoint[7..]);
    server.join().unwrap();
}

#[test]
fn bodyless_capacity_statuses_are_retryable() {
    for (status, expected) in [
        ("503 Service Unavailable", libc::EBUSY),
        ("429 Too Many Requests", libc::EBUSY),
        ("502 Bad Gateway", libc::EHOSTUNREACH),
        ("504 Gateway Timeout", libc::EHOSTUNREACH),
        ("408 Request Timeout", libc::ETIMEDOUT),
        ("500 Internal Server Error", libc::EIO),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_request(&mut stream);
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
        });
        let client = Client::new(Config {
            endpoints: vec![endpoint],
            timeout: Duration::from_secs(2),
            ..Config::default()
        })
        .unwrap();
        let error = client.rpc("stat", json!({"ino":7})).unwrap_err();
        assert_eq!(error.code, expected, "{status}");
        worker.join().unwrap();
    }
}

#[test]
fn error_envelope_errno_wins_over_status() {
    // The authority's uniform EBUSY/EAGAIN transport keeps its errno even when
    // the envelope arrives with 503.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let worker = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = read_request(&mut stream);
        let body = br#"{"ok":false,"error":{"code":11,"message":"dirty age"}}"#;
        reply(
            &mut stream,
            "503 Service Unavailable",
            "application/json",
            body,
        );
    });
    let client = Client::new(Config {
        endpoints: vec![endpoint],
        timeout: Duration::from_secs(2),
        ..Config::default()
    })
    .unwrap();
    let error = client.rpc("write", json!({"ino":7})).unwrap_err();
    assert_eq!(error.code, libc::EAGAIN);
    worker.join().unwrap();
}
