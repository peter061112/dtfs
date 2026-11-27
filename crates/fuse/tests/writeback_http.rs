//! End-to-end fault injection through the real transport (T7 acceptance).
//!
//! The fake authority answers 503/EBUSY to the first write attempts. The queue
//! must keep the bytes, retry with backoff, and complete without ever reporting
//! EIO; ENOSPC remains an explicit failure.
use dtfs_client::{Client, Config, Result};
use dtfs_fuse::{WritebackConfig, WritebackQueue, WritebackSink};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone)]
struct DataRequest {
    body: Vec<u8>,
}

fn read_data_request(stream: &mut TcpStream) -> DataRequest {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
        assert!(head.len() <= 16 * 1024);
    }
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("POST /api/v1/data "), "{head}");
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
    DataRequest { body }
}

fn reply_json(stream: &mut TcpStream, status: &str, errno: i32, message: &str) {
    let body = format!(r#"{{"ok":false,"error":{{"code":{errno},"message":"{message}"}}}}"#);
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
}

fn reply_written(stream: &mut TcpStream, count: usize) {
    let body = (count as u64).to_le_bytes();
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    stream.write_all(&body).unwrap();
}

struct Fixture {
    endpoint: String,
    stop: Arc<AtomicBool>,
    server: thread::JoinHandle<Vec<DataRequest>>,
}

impl Fixture {
    fn new(errors: Vec<(String, i32)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = stop.clone();
        let server = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut errors = std::collections::VecDeque::from(errors);
            let mut requests = Vec::new();
            while !server_stop.load(Ordering::Acquire) {
                assert!(Instant::now() < deadline, "writeback fixture timed out");
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if server_stop.load(Ordering::Acquire) {
                            break;
                        }
                        stream
                            .set_read_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        let request = read_data_request(&mut stream);
                        requests.push(request.clone());
                        match errors.pop_front() {
                            Some((status, errno)) => {
                                reply_json(&mut stream, &status, errno, "busy")
                            }
                            None => reply_written(&mut stream, request.body.len()),
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1))
                    }
                    Err(error) => panic!("accept: {error}"),
                }
            }
            requests
        });
        Self {
            endpoint,
            stop,
            server,
        }
    }

    fn client(&self) -> Client {
        Client::new(Config {
            endpoints: vec![self.endpoint.clone()],
            raw_http_io: true,
            timeout: Duration::from_secs(3),
            ..Config::default()
        })
        .unwrap()
    }

    fn finish(self) -> Vec<DataRequest> {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(&self.endpoint[7..]);
        self.server.join().unwrap()
    }
}

/// Test sink: file data uses the real raw HTTP transport; the handle close is
/// recorded locally (production close goes through the protobuf transport).
struct RawSink {
    client: Client,
    closes: Arc<std::sync::Mutex<Vec<u64>>>,
}

impl WritebackSink for RawSink {
    fn write(&self, ino: u64, fh: u64, offset: u64, flags: i32, data: &[u8]) -> Result<usize> {
        self.client.write_at(ino, fh, offset, flags, data)
    }

    fn close(&self, fh: u64) -> Result<()> {
        self.closes.lock().unwrap().push(fh);
        Ok(())
    }
}

fn queue_for(
    client: Client,
    config: WritebackConfig,
) -> (WritebackQueue, Arc<std::sync::Mutex<Vec<u64>>>) {
    let closes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let queue = WritebackQueue::new(
        Box::new(RawSink {
            client,
            closes: closes.clone(),
        }),
        config,
    )
    .unwrap();
    (queue, closes)
}

fn config() -> WritebackConfig {
    WritebackConfig {
        budget_bytes: 4 * 1024 * 1024,
        flush_window: Duration::from_millis(10),
        batch_bytes: 1024 * 1024,
        retry_base: Duration::from_millis(5),
        retry_max: Duration::from_millis(20),
        ..WritebackConfig::default()
    }
}

#[test]
fn server_503_and_eagain_retry_without_eio() {
    let fixture = Fixture::new(vec![
        ("503 Service Unavailable".into(), 16),
        ("503 Service Unavailable".into(), 11),
        ("503 Service Unavailable".into(), 16),
    ]);
    let (queue, _closes) = queue_for(fixture.client(), config());
    queue.enqueue(5, 1, 0, 0, &[0xC3; 4096]).unwrap();
    queue
        .drain_inode(5, Some(Instant::now() + Duration::from_secs(5)))
        .unwrap();
    let stats = queue.stats();
    assert!(stats.retries >= 3, "{stats:?}");
    assert_eq!(stats.fatal_errno, 0);
    assert!(queue.fatal().is_none());
    let requests = fixture.finish();
    assert_eq!(requests.len(), 4);
    for request in &requests {
        assert_eq!(
            request.body, [0xC3; 4096],
            "retries must carry the same bytes"
        );
    }
}

#[test]
fn server_enospc_is_an_explicit_failure() {
    let fixture = Fixture::new(vec![("503 Service Unavailable".into(), libc::ENOSPC)]);
    let (queue, _closes) = queue_for(fixture.client(), config());
    queue.enqueue(5, 1, 0, 0, &[1u8; 4096]).unwrap();
    let error = queue
        .drain_inode(5, Some(Instant::now() + Duration::from_secs(3)))
        .unwrap_err();
    assert_eq!(error.code, libc::ENOSPC);
    let stats = queue.stats();
    assert_eq!(stats.failed_inodes, 1, "only the failing inode quarantines");
    assert_eq!(stats.fatal_errno, 0, "no mount-wide poisoning");
    assert_eq!(queue.inode_error(5).unwrap().code, libc::ENOSPC);
    assert!(
        stats.queued_bytes >= 4096,
        "acknowledged bytes are retained"
    );
    assert_eq!(fixture.finish().len(), 1);
}

#[test]
fn a_short_write_is_reissued_at_the_remaining_offset() {
    // A server that acknowledges only half a request must see the remainder
    // re-sent at the advanced offset, still without an application error.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = stop.clone();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut seen = 0;
        let mut requests = Vec::new();
        while !server_stop.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "short-write fixture timed out");
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if server_stop.load(Ordering::Acquire) {
                        break;
                    }
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let request = read_data_request(&mut stream);
                    seen += 1;
                    requests.push((seen, request.body.len()));
                    if seen == 1 {
                        reply_written(&mut stream, request.body.len() / 2);
                    } else {
                        reply_written(&mut stream, request.body.len());
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(error) => panic!("accept: {error}"),
            }
        }
        requests
    });
    let client = Client::new(Config {
        endpoints: vec![endpoint.clone()],
        raw_http_io: true,
        timeout: Duration::from_secs(3),
        ..Config::default()
    })
    .unwrap();
    let (queue, _closes) = queue_for(client, config());
    queue.enqueue(5, 1, 0, 0, &[0x77; 4096]).unwrap();
    queue
        .drain_inode(5, Some(Instant::now() + Duration::from_secs(3)))
        .unwrap();
    let stats = queue.stats();
    assert_eq!(stats.frames, 2);
    assert_eq!(stats.bytes, 4096);
    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(&endpoint[7..]);
    let requests = server.join().unwrap();
    assert_eq!(requests, vec![(1, 4096), (2, 2048)]);
}

#[test]
fn a_released_handle_is_closed_only_after_its_data_is_delivered() {
    let fixture = Fixture::new(Vec::new());
    let (queue, closes) = queue_for(fixture.client(), config());
    queue.enqueue(5, 1, 0, 0, &[0xAA; 4096]).unwrap();
    queue.close_after_drain(5, 1);
    // The strict "close only after the queue drains" ordering (with a blocked
    // sender) is covered in writeback_queue.rs; here the real transport runs
    // and the close must happen exactly once after the bytes are delivered.
    queue
        .drain_inode(5, Some(Instant::now() + Duration::from_secs(3)))
        .unwrap();
    let limit = Instant::now() + Duration::from_secs(2);
    while closes.lock().unwrap().is_empty() && Instant::now() < limit {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*closes.lock().unwrap(), vec![1]);
    let requests = fixture.finish();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].body, [0xAA; 4096]);
    assert_eq!(queue.stats().queued_bytes, 0);
    assert_eq!(queue.stats().pending_closes, 0);
}
