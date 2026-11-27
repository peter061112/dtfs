//! Real TCP staging/commit contracts; no mounted filesystem or external service.
use dtfs_client::{Client, Config};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const CHUNK: usize = 1 << 20;
const OFFSET: u64 = CHUNK as u64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Committed,
    StageRejected,
    CommitDisconnected,
}

enum EntryPoint {
    TypedOwned,
    JsonOwned,
    Borrowed,
}

fn bind() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
fn accept(l: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match l.accept() {
            Ok((s, _)) => {
                s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                return s;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("{e}"),
        }
    }
}
fn request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut h = Vec::new();
    while !h.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        s.read_exact(&mut b).unwrap();
        h.push(b[0]);
        assert!(h.len() < 8192);
    }
    let h = String::from_utf8(h).unwrap();
    let n = h
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .and_then(|v| v.parse::<usize>().ok())
        })
        .unwrap();
    assert!(n <= CHUNK);
    let mut data = vec![0; n];
    s.read_exact(&mut data).unwrap();
    (h, data)
}
fn respond(s: &mut TcpStream, status: &str, mime: &str, body: &[u8]) {
    write!(s,"HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
    s.write_all(body).unwrap();
}
fn case(outcome: Outcome, entry: EntryPoint) {
    let (authority, a) = bind();
    let (peer, p) = bind();
    let payload: Vec<u8> = (0..CHUNK).map(|index| (index % 251) as u8).collect();
    let hash = format!("{:x}", Sha256::digest(&payload));
    let expiry = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 60_000;
    let receipt = json!({"hash":hash,"peer":p,"expires_ms":expiry,"mac":"b".repeat(64)});
    let peer_receipt = receipt.clone();
    let expected = payload.clone();
    let stage = thread::spawn(move || {
        let mut s = accept(&peer);
        let (h, b) = request(&mut s);
        assert!(h.starts_with("POST /api/v1/peer-stage "));
        assert!(b == expected, "staged body changed");
        let hash_header = format!("x-dtfs-hash: {hash}");
        assert!(h.lines().any(|line| line == hash_header));
        if outcome == Outcome::StageRejected {
            respond(
                &mut s,
                "503 Unavailable",
                "application/json",
                br#"{"ok":false,"error":{"code":11,"message":"busy"}}"#,
            );
        } else {
            let body = json!({"ok":true,"result":peer_receipt}).to_string();
            respond(&mut s, "200 OK", "application/json", body.as_bytes());
        }
        peer
    });
    let authority_payload = payload.clone();
    let commit = thread::spawn(move || {
        let mut s = accept(&authority);
        let (h, b) = request(&mut s);
        if outcome == Outcome::StageRejected {
            assert!(h.starts_with("POST /api/v1/data "));
            let headers: Vec<_> = h.lines().collect();
            assert!(headers.contains(&"x-dtfs-io: write"));
            assert!(headers.contains(&"x-dtfs-inode: 7"));
            assert!(headers.contains(&"x-dtfs-handle: 4"));
            assert!(headers.contains(&format!("x-dtfs-offset: {OFFSET}").as_str()));
            assert!(headers.contains(&format!("x-dtfs-size: {CHUNK}").as_str()));
            assert!(b == authority_payload, "fallback body changed");
            respond(
                &mut s,
                "200 OK",
                "application/octet-stream",
                &(CHUNK as u64).to_le_bytes(),
            );
        } else {
            assert!(h.starts_with("POST /api/v1/rpc "));
            let v: Value = serde_json::from_slice(&b).unwrap();
            assert_eq!(v["op"], "write_commit");
            assert_eq!(
                v["args"],
                json!({"ino":7,"fh":4,"offset":OFFSET,"receipt":receipt})
            );
            if outcome == Outcome::Committed {
                respond(
                    &mut s,
                    "200 OK",
                    "application/json",
                    br#"{"ok":true,"result":{"written":1048576}}"#,
                );
            }
        }
        authority
    });
    let client = Client::new(Config {
        endpoints: vec![a, p],
        raw_http_io: true,
        raw_write_batch: true,
        peer_reads: true,
        peer_writes: true,
        max_inflight: 1,
        timeout: Duration::from_secs(2),
        ..Config::default()
    })
    .unwrap();
    let result = match entry {
        EntryPoint::TypedOwned => client.write_at_owned(7, 4, OFFSET, 0, payload),
        EntryPoint::JsonOwned => {
            client.write_owned(json!({"ino":7,"fh":4,"offset":OFFSET,"flags":0}), payload)
        }
        EntryPoint::Borrowed => {
            client.write(json!({"ino":7,"fh":4,"offset":OFFSET,"flags":0}), &payload)
        }
    };
    // Keep both listeners open until the operation returns to detect any extra request.
    let peer = stage.join().unwrap();
    let authority = commit.join().unwrap();
    assert!(
        matches!(peer.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "write must not stage a second time"
    );
    assert!(
        matches!(authority.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "write must not issue another authority request"
    );
    if outcome == Outcome::CommitDisconnected {
        assert_eq!(result.unwrap_err().code, libc::EHOSTUNREACH);
    } else {
        assert_eq!(result.unwrap(), CHUNK);
    }
}
#[test]
fn full_aligned_stage_then_exact_commit() {
    case(Outcome::Committed, EntryPoint::TypedOwned);
}
#[test]
fn failed_stage_falls_back_with_original_body_once() {
    case(Outcome::StageRejected, EntryPoint::TypedOwned);
    case(Outcome::StageRejected, EntryPoint::JsonOwned);
    case(Outcome::StageRejected, EntryPoint::Borrowed);
}
#[test]
fn ambiguous_commit_never_replays_or_falls_back() {
    case(Outcome::CommitDisconnected, EntryPoint::TypedOwned);
    case(Outcome::CommitDisconnected, EntryPoint::JsonOwned);
    case(Outcome::CommitDisconnected, EntryPoint::Borrowed);
}
