//! Real loopback contract: a stalled peer must leave an authority-read budget.
use dtfs_client::{Client, Config};
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};
fn request(stream: &mut TcpStream) -> (String, Value) {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        stream.read_exact(&mut b).unwrap();
        header.push(b[0]);
        assert!(header.len() < 8192);
    }
    let header = String::from_utf8(header).unwrap();
    let n = header
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .and_then(|s| s.parse::<usize>().ok())
        })
        .unwrap_or(0);
    assert!(n < 4096);
    let mut body = vec![0; n];
    stream.read_exact(&mut body).unwrap();
    let body = if n == 0 {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    (header, body)
}
fn response(s: &mut TcpStream, mime: &str, body: &[u8]) {
    write!(s,"HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
    s.write_all(body).unwrap();
}
#[test]
fn stalled_peer_falls_back_once_and_cooldown_does_not_repeat_peer_request() {
    let authority = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = format!("http://{}", authority.local_addr().unwrap());
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let p = format!("http://{}", peer.local_addr().unwrap());
    let authority_worker = thread::spawn(move || {
        for index in 0..4 {
            let (mut s, _) = authority.accept().unwrap();
            let (h, b) = request(&mut s);
            if index % 2 == 0 {
                assert!(h.starts_with("POST /api/v1/rpc "));
                assert_eq!(b["op"], "read_plan");
                response(&mut s,"application/json",json!({"ok":true,"result":{"size":1,"extents":[{"offset":0,"size":1,"extent_size":1,"base":"a".repeat(64),"overlay":null}]}}).to_string().as_bytes());
            } else {
                assert!(h.starts_with("POST /api/v1/data "));
                response(&mut s, "application/octet-stream", b"x");
            }
        }
    });
    let peer_worker = thread::spawn(move || {
        let (mut s, _) = peer.accept().unwrap();
        let (h, b) = request(&mut s);
        assert!(h.starts_with("POST /api/v1/peer-read "));
        assert_eq!(b["size"], 1);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1\r\n\r\n").unwrap();
        thread::sleep(Duration::from_millis(1200));
        peer.set_nonblocking(true).unwrap();
        assert!(matches!(peer.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    });
    let client = Client::new(Config {
        endpoints: vec![a, p],
        raw_http_io: true,
        peer_reads: true,
        max_inflight: 1,
        token: "local-test".into(),
        timeout: Duration::from_secs(3),
        ..Config::default()
    })
    .unwrap();
    let start = Instant::now();
    assert_eq!(
        client
            .read(json!({"ino":1,"offset":0,"size":1}), 1)
            .unwrap(),
        b"x"
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    let start = Instant::now();
    assert_eq!(
        client
            .read(json!({"ino":1,"offset":0,"size":1}), 1)
            .unwrap(),
        b"x"
    );
    assert!(start.elapsed() < Duration::from_millis(500));
    authority_worker.join().unwrap();
    peer_worker.join().unwrap();
}

// ---- UC-033 A8: the client-local disk tier on the peer read path ----------
//
// These tests keep the same loopback contract as the test above: two HTTP
// listeners (authority endpoint 0, peer endpoint 1) serve `read_plan`,
// `peer-read` and the authority `data` fallback. The peer side answers with a
// fixed immutable chunk, so the client can key it by content digest.

use dtfs_client::{LocalDiskCacheConfig, PeerReadCacheStat};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

static CACHE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct Counters {
    plans: AtomicU64,
    peer_requests: AtomicU64,
    peer_bytes: AtomicU64,
    data_requests: AtomicU64,
}

struct CacheFixture {
    root: std::path::PathBuf,
    client: Client,
    counters: Arc<Counters>,
    chunk: Vec<u8>,
    digest: String,
}

impl CacheFixture {
    fn entry_path(&self) -> std::path::PathBuf {
        self.root.join("cache").join("entries").join(&self.digest)
    }

    fn stat(&self) -> PeerReadCacheStat {
        self.client
            .peer_read_cache_stat()
            .expect("disk cache configured")
    }

    /// Wait for the asynchronous spill worker to admit the whole chunk.
    fn wait_for_entry(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let stat = self.client.disk_cache_stat().expect("disk cache");
            if stat.entries == 1 {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "spill worker did not admit the chunk"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for CacheFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn spawn_cache_fixture(verify_reads: bool) -> CacheFixture {
    // A deterministic 4 KiB chunk; its digest is the cache key.
    let chunk: Vec<u8> = (0..4096usize).map(|i| (i * 7 + 3) as u8).collect();
    let digest = format!("{:x}", Sha256::digest(&chunk));
    let counters = Arc::new(Counters::default());
    let authority = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = format!("http://{}", authority.local_addr().unwrap());
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let p = format!("http://{}", peer.local_addr().unwrap());
    for listener in [authority, peer] {
        let counters = counters.clone();
        let chunk = chunk.clone();
        let digest = digest.clone();
        thread::spawn(move || serve_peer_fixture(listener, counters, chunk, digest));
    }
    let root = std::env::temp_dir().join(format!(
        "dtfs-peer-cache-{}-{}",
        std::process::id(),
        CACHE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&root);
    let client = Client::new(Config {
        endpoints: vec![a, p],
        raw_http_io: true,
        peer_reads: true,
        max_inflight: 4,
        token: "local-test".into(),
        timeout: Duration::from_secs(5),
        local_disk_cache: Some(LocalDiskCacheConfig {
            path: root.join("cache"),
            capacity_bytes: 1 << 20,
            max_percent: 90,
            min_free_bytes: 0,
            block_bytes: 4096,
            verify_reads,
            dirty_bytes: 0,
            meta_bytes: 0,
        }),
        ..Config::default()
    })
    .unwrap();
    CacheFixture {
        root,
        client,
        counters,
        chunk,
        digest,
    }
}

fn serve_peer_fixture(
    listener: TcpListener,
    counters: Arc<Counters>,
    chunk: Vec<u8>,
    digest: String,
) {
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let (h, b) = request(&mut s);
        if h.starts_with("POST /api/v1/rpc ") {
            assert_eq!(b["op"], "read_plan");
            counters.plans.fetch_add(1, Ordering::Relaxed);
            let size = b["args"]["size"].as_u64().unwrap() as usize;
            let plan = json!({"ok":true,"result":{
                "size":size,
                "extents":[{"offset":0,"size":size,"extent_size":chunk.len(),"base":digest,"overlay":null}],
            }});
            response(&mut s, "application/json", plan.to_string().as_bytes());
        } else if h.starts_with("POST /api/v1/peer-read ") {
            counters.peer_requests.fetch_add(1, Ordering::Relaxed);
            let offset = b["offset"].as_u64().unwrap() as usize;
            let size = b["size"].as_u64().unwrap() as usize;
            counters
                .peer_bytes
                .fetch_add(size as u64, Ordering::Relaxed);
            response(
                &mut s,
                "application/octet-stream",
                &chunk[offset..offset + size],
            );
        } else if h.starts_with("POST /api/v1/data ") {
            // Authority fallback: the bytes still come from one whole read.
            counters.data_requests.fetch_add(1, Ordering::Relaxed);
            let offset = b["offset"].as_u64().unwrap() as usize;
            let size = b["size"].as_u64().unwrap() as usize;
            response(
                &mut s,
                "application/octet-stream",
                &chunk[offset..offset + size],
            );
        } else {
            write!(
                s,
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
        }
    }
}

#[test]
fn peer_extent_hit_skips_the_peer_and_keeps_the_plan_rpc() {
    let f = spawn_cache_fixture(true);
    let cold = f.client.read_at(1, None, 0, 4096).unwrap();
    assert_eq!(cold, f.chunk);
    assert_eq!(f.counters.peer_requests.load(Ordering::Relaxed), 1);
    assert_eq!(f.counters.peer_bytes.load(Ordering::Relaxed), 4096);
    f.wait_for_entry();

    let hot = f.client.read_at(1, None, 0, 4096).unwrap();
    assert_eq!(hot, f.chunk);
    // The data request is gone; the authority read_plan RPC is not: it is
    // where the content digest comes from, so it still runs once per read.
    assert_eq!(f.counters.peer_requests.load(Ordering::Relaxed), 1);
    assert_eq!(f.counters.plans.load(Ordering::Relaxed), 2);
    let peer = f.stat();
    assert_eq!(peer.hits, 1);
    assert_eq!(peer.bytes_saved, 4096);
    let disk = f.client.disk_cache_stat().unwrap();
    assert!(disk.hits >= 1);
    assert_eq!(disk.corrupt, 0);
}

#[test]
fn partial_extent_reads_hit_a_cached_whole_chunk() {
    let f = spawn_cache_fixture(true);
    assert_eq!(f.client.read_at(1, None, 0, 4096).unwrap(), f.chunk);
    f.wait_for_entry();

    // A 1 KiB read plans a partial extent of the same chunk: sliced from the
    // verified cached entry, still without touching the peer.
    let part = f.client.read_at(1, None, 0, 1024).unwrap();
    assert_eq!(part, f.chunk[..1024]);
    assert_eq!(f.counters.peer_requests.load(Ordering::Relaxed), 1);
    let peer = f.stat();
    assert_eq!(peer.hits, 1);
    assert_eq!(peer.bytes_saved, 1024);
}

#[test]
fn corrupt_entry_is_detected_even_with_verify_reads_disabled() {
    let f = spawn_cache_fixture(false);
    assert_eq!(f.client.read_at(1, None, 0, 4096).unwrap(), f.chunk);
    f.wait_for_entry();

    // Same length, wrong bytes: the hook must re-verify the entry against the
    // digest regardless of the profile flag, drop it, and re-read the peer.
    std::fs::write(f.entry_path(), vec![0u8; 4096]).unwrap();
    let hot = f.client.read_at(1, None, 0, 4096).unwrap();
    assert_eq!(hot, f.chunk, "corruption must never surface as data");
    assert_eq!(f.counters.peer_requests.load(Ordering::Relaxed), 2);
    assert!(f.client.disk_cache_stat().unwrap().corrupt >= 1);
    assert_eq!(f.stat().hits, 0);
}

#[test]
fn direct_reads_bypass_the_disk_tier_entirely() {
    let f = spawn_cache_fixture(true);
    assert_eq!(f.client.read_at(1, None, 0, 4096).unwrap(), f.chunk);
    f.wait_for_entry();
    let hits_before = f.stat().hits;

    // O_DIRECT-class reads neither serve from nor fill the tier: two direct
    // reads are two peer requests even though the chunk is cached.
    assert_eq!(f.client.read_at_direct(1, None, 0, 4096).unwrap(), f.chunk);
    assert_eq!(f.client.read_at_direct(1, None, 0, 4096).unwrap(), f.chunk);
    assert_eq!(f.counters.peer_requests.load(Ordering::Relaxed), 3);
    assert_eq!(f.stat().hits, hits_before);
    assert_eq!(
        f.client.disk_cache_stat().unwrap().entries,
        1,
        "direct reads must not spill"
    );
}

#[test]
fn cold_vs_hot_read_microbenchmark() {
    let f = spawn_cache_fixture(true);
    let cold_started = Instant::now();
    assert_eq!(f.client.read_at(1, None, 0, 4096).unwrap(), f.chunk);
    let cold = cold_started.elapsed();
    let cold_peer_bytes = f.counters.peer_bytes.load(Ordering::Relaxed);
    f.wait_for_entry();

    const ROUNDS: u64 = 64;
    let hot_started = Instant::now();
    for _ in 0..ROUNDS {
        assert_eq!(f.client.read_at(1, None, 0, 4096).unwrap(), f.chunk);
    }
    let hot = hot_started.elapsed();
    let hot_peer_bytes = f
        .counters
        .peer_bytes
        .load(Ordering::Relaxed)
        .saturating_sub(cold_peer_bytes);
    let peer = f.stat();
    assert_eq!(peer.hits, ROUNDS);
    assert_eq!(peer.bytes_saved, ROUNDS * 4096);
    println!(
        "peer-disk-cache microbench: cold_us={} hot_avg_us={} peer_bytes_cold={} peer_bytes_hot={} hits={} bytes_saved={}",
        cold.as_micros(),
        hot.as_micros() / u128::from(ROUNDS),
        cold_peer_bytes,
        hot_peer_bytes,
        peer.hits,
        peer.bytes_saved,
    );
}
