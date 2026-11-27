//! HTTP contract tests use a real TCP boundary, not a mocked Client.
use dtfs_client::{Client, Config};
use serde_json::json;
use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
    time::Duration,
};
fn server(body: &str, status: &str) -> (String, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = body.to_owned();
    let status = status.to_owned();
    let task = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut received = Vec::new();
        let mut byte = [0u8; 1];
        while !received.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            received.push(byte[0]);
            assert!(received.len() < 8192);
        }
        let headers = String::from_utf8(received).unwrap();
        let len = headers
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length: ")
                    .and_then(|s| s.parse::<usize>().ok())
            })
            .unwrap_or(0);
        let mut request = vec![0; len];
        stream.read_exact(&mut request).unwrap();
        write!(stream,"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
        String::from_utf8(request).unwrap()
    });
    (format!("http://{addr}"), task)
}
#[test]
fn wire_schema_and_server_error_survive() {
    let (endpoint, worker) = server(
        r#"{"ok":false,"error":{"code":116,"message":"generation conflict"}}"#,
        "409 Conflict",
    );
    let client = Client::new(Config {
        endpoints: vec![endpoint],
        ..Config::default()
    })
    .unwrap();
    let err = client
        .rpc("rename", json!({"source":"/a","target":"/b"}))
        .unwrap_err();
    assert_eq!(err.code, libc::ESTALE);
    let body: serde_json::Value = serde_json::from_str(&worker.join().unwrap()).unwrap();
    assert_eq!(body["op"], "rename");
    assert_eq!(body["args"]["target"], "/b");
}
#[test]
fn oversized_read_does_not_become_success() {
    let (endpoint, worker) = server(r#"{"ok":true,"result":{"data":"YWJjZA=="}}"#, "200 OK");
    let client = Client::new(Config {
        endpoints: vec![endpoint],
        ..Config::default()
    })
    .unwrap();
    let err = client
        .read(json!({"path":"/a","offset":0,"size":2}), 2)
        .unwrap_err();
    assert_eq!(err.code, libc::EPROTO);
    worker.join().unwrap();
}

#[test]
fn typed_read_preserves_legacy_inode_arguments_and_optional_handle() {
    let (endpoint, worker) = server(r#"{"ok":true,"result":{"data":"AAE="}}"#, "200 OK");
    let client = Client::new(Config {
        endpoints: vec![endpoint],
        ..Config::default()
    })
    .unwrap();
    assert_eq!(client.read_at(42, None, 4096, 2).unwrap(), [0, 1]);
    let body: serde_json::Value = serde_json::from_str(&worker.join().unwrap()).unwrap();
    assert_eq!(body["op"], "read");
    assert_eq!(body["args"], json!({"ino":42,"offset":4096,"size":2}));
}
#[test]
fn write_count_is_checked() {
    let (endpoint, worker) = server(r#"{"ok":true,"result":{"written":100}}"#, "200 OK");
    let client = Client::new(Config {
        endpoints: vec![endpoint],
        ..Config::default()
    })
    .unwrap();
    assert_eq!(
        client
            .write(json!({"path":"/a","offset":0}), b"x")
            .unwrap_err()
            .code,
        libc::EPROTO
    );
    worker.join().unwrap();
}
#[test]
fn success_preserves_binary_bytes() {
    let (endpoint, worker) = server(r#"{"ok":true,"result":{"data":"AP9h"}}"#, "200 OK");
    let client = Client::new(Config {
        endpoints: vec![endpoint],
        ..Config::default()
    })
    .unwrap();
    assert_eq!(
        client
            .read(json!({"path":"/a","offset":0,"size":3}), 3)
            .unwrap(),
        vec![0, 255, 97]
    );
    worker.join().unwrap();
}

mod raw_http {
    use super::*;
    use dtfs_client::MAX_IO;
    use std::{
        collections::BTreeMap,
        io,
        net::TcpStream,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        time::Instant,
    };

    #[derive(Debug)]
    struct Observed {
        request_line: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    struct Fixture {
        endpoint: String,
        finished: Arc<AtomicBool>,
        worker: thread::JoinHandle<Vec<Observed>>,
    }
    impl Fixture {
        fn new(response: Option<Vec<u8>>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let finished = Arc::new(AtomicBool::new(false));
            let stop = finished.clone();
            let worker = thread::spawn(move || {
                let mut observed = Vec::new();
                let deadline = Instant::now() + Duration::from_secs(3);
                while !stop.load(Ordering::Acquire) || observed.is_empty() {
                    assert!(Instant::now() < deadline, "wire fixture did not finish");
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            stream
                                .set_read_timeout(Some(Duration::from_secs(2)))
                                .unwrap();
                            stream
                                .set_write_timeout(Some(Duration::from_secs(2)))
                                .unwrap();
                            observed.push(read_request(&mut stream));
                            if observed.len() == 1 {
                                if let Some(ref response) = response {
                                    let _ = stream.write_all(response);
                                }
                            } else {
                                // An unintended retry/fallback gets an answer,
                                // so the synchronous client finishes and the
                                // test can assert the duplicate request count.
                                let _ = stream.write_all(&reply("500 Error", "application/json",
                                    br#"{"ok":false,"error":{"code":5,"message":"unexpected replay"}}"#, b"", true));
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1))
                        }
                        Err(error) => panic!("accept: {error}"),
                    }
                }
                observed
            });
            Self {
                endpoint,
                finished,
                worker,
            }
        }
        fn client(&self) -> Client {
            Client::new(Config {
                endpoints: vec![self.endpoint.clone()],
                token: "wire-test-token".into(),
                raw_http_io: true,
                timeout: Duration::from_secs(2),
                ..Config::default()
            })
            .unwrap()
        }
        fn finish(self) -> Vec<Observed> {
            self.finished.store(true, Ordering::Release);
            self.worker.join().unwrap()
        }
    }

    fn read_request(stream: &mut TcpStream) -> Observed {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
            assert!(head.len() <= 16 * 1024);
        }
        let head = String::from_utf8(head).unwrap();
        let mut lines = head.lines();
        let request_line = lines.next().unwrap().to_owned();
        let headers: BTreeMap<String, String> = lines
            .filter(|line| !line.is_empty())
            .map(|line| {
                let (key, value) = line.split_once(':').unwrap();
                (key.to_ascii_lowercase(), value.trim().to_owned())
            })
            .collect();
        let length: usize = headers["content-length"].parse().unwrap();
        assert!(length <= 2 * MAX_IO);
        let mut body = vec![0; length];
        stream.read_exact(&mut body).unwrap();
        Observed {
            request_line,
            headers,
            body,
        }
    }

    fn reply(status: &str, mime: &str, body: &[u8], extra: &[u8], length_header: bool) -> Vec<u8> {
        let mut wire =
            format!("HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nConnection: close\r\n")
                .into_bytes();
        if length_header {
            wire.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        wire.extend_from_slice(extra);
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(body);
        wire
    }

    const STAT: &str = r#"{"ino":42,"kind":"file","size":4096,"mode":420,"uid":1,"gid":2,"nlink":3,"atime_ns":4,"mtime_ns":5,"ctime_ns":6}"#;

    fn assert_stat_request(fixture: Fixture, args: serde_json::Value) {
        let requests = fixture.finish();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.request_line, "POST /api/v1/rpc HTTP/1.1");
        assert_eq!(request.headers["authorization"], "Bearer wire-test-token");
        let request_body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(request_body, json!({"op":"stat","args":args}));
    }

    #[test]
    fn typed_stat_accepts_reordered_envelope_and_legacy_optional_fields() {
        let body = format!(" \n{{\"result\":{STAT},\"ok\":true}}\n");
        let fixture = Fixture::new(Some(reply(
            "200 OK",
            "application/json",
            body.as_bytes(),
            b"",
            true,
        )));
        let stat = fixture.client().stat("/work").unwrap();
        let mut expected: serde_json::Value = serde_json::from_str(STAT).unwrap();
        expected["blocks"] = serde_json::Value::Null;
        expected["rdev"] = json!(0);
        assert_eq!(serde_json::to_value(stat).unwrap(), expected);
        assert_stat_request(fixture, json!({"path":"/work"}));
    }

    #[test]
    fn typed_stat_uses_legacy_fallback_on_extensions_and_duplicate_fields() {
        let fields = STAT.strip_prefix('{').unwrap().strip_suffix('}').unwrap();
        let body = format!(
            r#"{{"ok":false,"ok":true,"result":{{"ino":17,{fields},"blocks":8,"rdev":16,"future":true}},"version":2}}"#
        );
        let fixture = Fixture::new(Some(reply(
            "200 OK",
            "application/json",
            body.as_bytes(),
            b"",
            true,
        )));
        let stat = fixture.client().stat_ino(42).unwrap();
        assert_eq!((stat.ino, stat.blocks, stat.rdev), (42, Some(8), 16));
        assert_stat_request(fixture, json!({"ino":42}));
    }

    #[test]
    fn typed_stat_preserves_response_error_precedence_and_budget() {
        let fields = STAT.strip_prefix('{').unwrap().strip_suffix('}').unwrap();
        for (status, body, code, message) in [
            (
                "409 Conflict",
                format!(r#"{{"ok":true,"result":{STAT}}}"#),
                libc::ESTALE,
                "DTFS HTTP 409",
            ),
            (
                "503 Service Unavailable",
                r#"{"ok":false,"error":{"code":30,"message":"read-only fixture"}}"#.into(),
                libc::EROFS,
                "read-only fixture",
            ),
            (
                "200 OK",
                r#"{"ok":false,"error":{"code":5000,"message":"invalid errno"}}"#.into(),
                libc::EPROTO,
                "invalid server errno",
            ),
            (
                "200 OK",
                r#"{"ok":true}"#.into(),
                libc::EPROTO,
                "invalid result schema",
            ),
            (
                "200 OK",
                format!(r#"[true,{STAT}]"#),
                libc::EIO,
                "DTFS HTTP 200",
            ),
            (
                "200 OK",
                format!(r#"{{"ok":true,"result":{{{fields},"future":1e999}}}}"#),
                libc::EPROTO,
                "invalid JSON response",
            ),
        ] {
            let fixture = Fixture::new(Some(reply(
                status,
                "application/json",
                body.as_bytes(),
                b"",
                true,
            )));
            let error = fixture.client().stat_ino(42).unwrap_err();
            assert_eq!(
                (error.code, error.message.as_str()),
                (code, message),
                "{status}: {body}"
            );
            assert_stat_request(fixture, json!({"ino":42}));
        }
        let fixture = Fixture::new(Some(reply(
            "200 OK",
            "application/json",
            b"",
            b"Content-Length: 16777217\r\n",
            false,
        )));
        assert_eq!(
            fixture.client().stat_ino(42).unwrap_err().code,
            libc::EOVERFLOW
        );
        assert_stat_request(fixture, json!({"ino":42}));
    }

    #[test]
    fn raw_read_uses_decimal_headers_empty_body_and_preserves_binary() {
        let body = b"\0\xff\r\nraw bytes";
        let fixture = Fixture::new(Some(reply(
            "200 OK",
            "application/octet-stream",
            body,
            b"",
            true,
        )));
        let data = fixture
            .client()
            .read(
                json!({"ino":17,"fh":0,"offset":4097,"size":body.len()}),
                body.len(),
            )
            .unwrap();
        assert_eq!(data, body);
        let requests = fixture.finish();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.request_line, "POST /api/v1/data HTTP/1.1");
        assert_eq!(request.headers["authorization"], "Bearer wire-test-token");
        assert_eq!(request.headers["content-type"], "application/octet-stream");
        assert_eq!(request.headers["content-length"], "0");
        assert_eq!(request.headers["x-dtfs-io"], "read");
        assert_eq!(request.headers["x-dtfs-inode"], "17");
        assert_eq!(request.headers["x-dtfs-offset"], "4097");
        assert_eq!(request.headers["x-dtfs-size"], body.len().to_string());
        assert!(!request.headers.contains_key("x-dtfs-handle"));
        assert!(request.body.is_empty());
    }

    #[test]
    fn raw_write_sends_exact_bytes_and_decodes_little_endian_count() {
        let body = b"\xff\0\r\n\r\n{not JSON}";
        let fixture = Fixture::new(Some(reply(
            "200 OK",
            "application/octet-stream",
            &(body.len() as u64).to_le_bytes(),
            b"",
            true,
        )));
        let written = fixture
            .client()
            .write_owned(json!({"ino":27,"fh":42,"offset":9}), body.to_vec())
            .unwrap();
        assert_eq!(written, body.len());
        let requests = fixture.finish();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.request_line, "POST /api/v1/data HTTP/1.1");
        assert_eq!(request.headers["x-dtfs-io"], "write");
        assert_eq!(request.headers["x-dtfs-handle"], "42");
        assert_eq!(request.headers["x-dtfs-size"], body.len().to_string());
        assert_eq!(request.headers["content-length"], body.len().to_string());
        assert_eq!(request.body, body);
    }

    #[test]
    fn a_json_file_is_data_when_response_type_is_octet_stream() {
        let body = br#"{"ok":false,"error":{"code":5,"message":"ordinary file content"}}"#;
        let fixture = Fixture::new(Some(reply(
            "200 OK",
            "application/octet-stream",
            body,
            b"",
            true,
        )));
        assert_eq!(
            fixture
                .client()
                .read(json!({"ino":3,"offset":0}), body.len())
                .unwrap(),
            body
        );
        assert_eq!(fixture.finish().len(), 1);
    }

    #[test]
    fn errors_keep_linux_errno_and_do_not_fall_back_after_raw_write() {
        for status in ["404 Not Found", "503 Service Unavailable"] {
            let fixture = Fixture::new(Some(reply(
                status,
                "application/json",
                br#"{"ok":false,"error":{"code":11,"message":"bounded backpressure"}}"#,
                b"",
                true,
            )));
            let error = fixture
                .client()
                .write(json!({"ino":5,"offset":0}), b"new data")
                .unwrap_err();
            assert_eq!(error.code, libc::EAGAIN);
            assert_eq!(fixture.finish().len(), 1);
        }
    }

    // A3-13: a proxy/LB answer without the JSON error envelope must map by
    // HTTP status exactly like the JSON path's bodyless-5xx rule (C11),
    // instead of becoming a terminal EPROTO on the raw data plane.
    #[test]
    fn bodyless_proxy_errors_on_the_raw_plane_map_by_status() {
        for (status, mime, body, code) in [
            (
                "503 Service Unavailable",
                "text/html",
                b"".as_slice(),
                libc::EBUSY,
            ),
            (
                "429 Too Many Requests",
                "text/html",
                b"<html>slow down</html>".as_slice(),
                libc::EBUSY,
            ),
            (
                "504 Gateway Timeout",
                "text/html",
                b"".as_slice(),
                libc::EHOSTUNREACH,
            ),
            (
                "502 Bad Gateway",
                "text/plain",
                b"upstream reset".as_slice(),
                libc::EHOSTUNREACH,
            ),
        ] {
            let fixture = Fixture::new(Some(reply(status, mime, body, b"", true)));
            let error = fixture
                .client()
                .read(json!({"ino":5,"offset":0,"size":1}), 1)
                .unwrap_err();
            assert_eq!(error.code, code, "{status}");
            fixture.finish();
        }
        // A parseable envelope keeps its embedded errno regardless of status.
        let fixture = Fixture::new(Some(reply(
            "503 Service Unavailable",
            "application/json",
            br#"{"ok":false,"error":{"code":30,"message":"read-only"}}"#,
            b"",
            true,
        )));
        let error = fixture
            .client()
            .read(json!({"ino":5,"offset":0,"size":1}), 1)
            .unwrap_err();
        assert_eq!(
            (error.code, error.message.as_str()),
            (libc::EROFS, "read-only")
        );
        fixture.finish();
        // Valid JSON that is not the frozen error envelope is the same proxy
        // case and maps by status too.
        let fixture = Fixture::new(Some(reply(
            "503 Service Unavailable",
            "application/json",
            br#"{"error":"upstream unavailable"}"#,
            b"",
            true,
        )));
        assert_eq!(
            fixture
                .client()
                .read(json!({"ino":5,"offset":0,"size":1}), 1)
                .unwrap_err()
                .code,
            libc::EBUSY
        );
        fixture.finish();
    }

    #[test]
    fn a_lost_write_response_does_not_replay_the_mutation() {
        let fixture = Fixture::new(None);
        assert!(fixture
            .client()
            .write(json!({"ino":5,"offset":0}), b"applied once")
            .is_err());
        let requests = fixture.finish();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].body, b"applied once");
    }

    #[test]
    fn malformed_counts_and_oversized_reads_are_not_successes() {
        for count in [vec![0; 7], vec![0; 9], 99u64.to_le_bytes().to_vec()] {
            let fixture = Fixture::new(Some(reply(
                "200 OK",
                "application/octet-stream",
                &count,
                b"",
                true,
            )));
            assert_eq!(
                fixture
                    .client()
                    .write(json!({"ino":5,"offset":0}), b"abc")
                    .unwrap_err()
                    .code,
                libc::EPROTO
            );
            assert_eq!(fixture.finish().len(), 1);
        }
        let fixture = Fixture::new(Some(reply(
            "200 OK",
            "application/octet-stream",
            b"abc",
            b"",
            false,
        )));
        assert_eq!(
            fixture
                .client()
                .read(json!({"ino":5,"offset":0}), 2)
                .unwrap_err()
                .code,
            libc::EPROTO
        );
        assert_eq!(fixture.finish().len(), 1);
    }

    #[test]
    fn malformed_errno_or_success_schema_is_rejected() {
        for code in [0, -1, 4096] {
            let body =
                serde_json::to_vec(&json!({"ok":false,"error":{"code":code,"message":"invalid"}}))
                    .unwrap();
            let fixture = Fixture::new(Some(reply(
                "503 Error",
                "application/json",
                &body,
                b"",
                true,
            )));
            assert_eq!(
                fixture
                    .client()
                    .read(json!({"ino":5,"offset":0}), 1)
                    .unwrap_err()
                    .code,
                libc::EPROTO
            );
            fixture.finish();
        }
        let fixture = Fixture::new(Some(reply(
            "200 OK",
            "application/json",
            br#"{"ok":true,"result":{"data":"YQ=="}}"#,
            b"",
            true,
        )));
        assert_eq!(
            fixture
                .client()
                .read(json!({"ino":5,"offset":0}), 1)
                .unwrap_err()
                .code,
            libc::EPROTO
        );
        fixture.finish();
    }

    #[test]
    fn encoding_and_headerless_error_size_are_bounded() {
        for encoding in [
            b"Content-Encoding: gzip\r\n".as_slice(),
            b"Content-Encoding: \xff\r\n".as_slice(),
            b"Content-Encoding: identity\r\nContent-Encoding: gzip\r\n".as_slice(),
        ] {
            let fixture = Fixture::new(Some(reply(
                "200 OK",
                "application/octet-stream",
                b"a",
                encoding,
                true,
            )));
            assert_eq!(
                fixture
                    .client()
                    .read(json!({"ino":5,"offset":0}), 1)
                    .unwrap_err()
                    .code,
                libc::EPROTO
            );
            fixture.finish();
        }
        let fixture = Fixture::new(Some(reply(
            "503 Error",
            "application/json",
            &vec![b'x'; 64 * 1024 + 1],
            b"",
            false,
        )));
        assert_eq!(
            fixture
                .client()
                .read(json!({"ino":5,"offset":0}), 1)
                .unwrap_err()
                .code,
            libc::EOVERFLOW
        );
        fixture.finish();
    }

    #[test]
    fn invalid_input_or_paused_rate_does_not_send_a_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let client = Client::new(Config {
            endpoints: vec![endpoint.clone()],
            raw_http_io: true,
            ..Config::default()
        })
        .unwrap();
        for args in [
            json!({"path":"/file","offset":0}),
            json!({"ino":0,"offset":0}),
            json!({"ino":1,"offset":-1}),
            json!({"ino":1,"offset":0,"fh":"1"}),
            json!({"ino":1,"offset":0,"size":2}),
        ] {
            assert_eq!(client.read(args, 1).unwrap_err().code, libc::EINVAL);
        }
        assert_eq!(
            client
                .write(json!({"ino":1,"offset":u64::MAX}), b"x")
                .unwrap_err()
                .code,
            libc::EFBIG
        );
        assert_eq!(
            client.read_at(0, None, 0, 1).unwrap_err().code,
            libc::EINVAL
        );
        assert_eq!(
            client
                .write_at_owned(1, 0, u64::MAX, 0, vec![1])
                .unwrap_err()
                .code,
            libc::EFBIG
        );
        let paused = Client::new(Config {
            endpoints: vec![endpoint],
            raw_http_io: true,
            write_bits_per_second: Some(0),
            ..Config::default()
        })
        .unwrap();
        assert_eq!(
            paused
                .write(json!({"ino":1,"offset":0}), b"x")
                .unwrap_err()
                .code,
            libc::EAGAIN
        );
        assert!(
            matches!(listener.accept(),Err(ref error) if error.kind()==io::ErrorKind::WouldBlock)
        );
    }

    #[test]
    fn metadata_stays_json_and_default_file_transport_stays_json() {
        let fixture = Fixture::new(Some(reply(
            "200 OK",
            "application/json",
            br#"{"ok":true,"result":{"ino":3}}"#,
            b"",
            true,
        )));
        assert_eq!(
            fixture.client().rpc("stat", json!({"ino":3})).unwrap()["ino"],
            3
        );
        let observed = fixture.finish();
        assert_eq!(observed[0].request_line, "POST /api/v1/rpc HTTP/1.1");
        assert_eq!(observed[0].headers["content-type"], "application/json");
        let fixture = Fixture::new(Some(reply(
            "200 OK",
            "application/json",
            br#"{"ok":true,"result":{"data":"YQ=="}}"#,
            b"",
            true,
        )));
        let client = Client::new(Config {
            endpoints: vec![fixture.endpoint.clone()],
            ..Config::default()
        })
        .unwrap();
        assert_eq!(
            client
                .read(json!({"path":"/file","offset":0,"size":1}), 1)
                .unwrap(),
            b"a"
        );
        let observed = fixture.finish();
        assert_eq!(observed[0].request_line, "POST /api/v1/rpc HTTP/1.1");
    }
}
