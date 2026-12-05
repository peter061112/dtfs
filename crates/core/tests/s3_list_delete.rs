//! S3 ListObjectsV2 / DeleteObjects integration tests against a local mock
//! HTTP server (no real BOS dependency). The mock accepts any Authorization
//! but records method/path/query/body so the client flow and XML shapes are
//! asserted; signature correctness is exercised against the real gateway in
//! the P4 integration run.

use dtfs_core::storage::{Backend, S3Backend, S3Config};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;

struct MockResponse {
    status: &'static str,
    body: String,
}

fn mock_server(responses: Vec<MockResponse>) -> (String, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let rx = serve(listener, responses);
    (format!("http://{addr}"), rx)
}

fn serve(listener: TcpListener, responses: Vec<MockResponse>) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for response in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 65536];
            let mut request = Vec::new();
            loop {
                let n = stream.read(&mut buffer).unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..n]);
                let text = String::from_utf8_lossy(&request);
                if let Some(headers_end) = text.find("\r\n\r\n") {
                    let length = text[..headers_end]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if request.len() >= headers_end + 4 + length {
                        break;
                    }
                }
            }
            tx.send(String::from_utf8_lossy(&request).into_owned())
                .unwrap();
            let reply = format!(
                "HTTP/1.1 {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                response.status,
                response.body.len(),
                response.body
            );
            stream.write_all(reply.as_bytes()).unwrap();
        }
    });
    rx
}

fn backend(endpoint: &str, prefix: &str, env_suffix: &str) -> S3Backend {
    std::env::set_var(format!("DTFS_TEST_AK_{env_suffix}"), "ak");
    std::env::set_var(format!("DTFS_TEST_SK_{env_suffix}"), "sk");
    S3Backend::new(S3Config {
        endpoint: endpoint.to_string(),
        bucket: "dtfs-bucket".into(),
        prefix: prefix.into(),
        region: "us-east-1".into(),
        access_key_env: format!("DTFS_TEST_AK_{env_suffix}"),
        secret_key_env: format!("DTFS_TEST_SK_{env_suffix}"),
    })
    .unwrap()
}

#[test]
fn list_prefix_pages_and_strips_base_prefix() {
    let page1 = "<ListBucketResult><IsTruncated>true</IsTruncated>\
<Contents><Key>dtfs/base/chunks/aa</Key></Contents>\
<Contents><Key>dtfs/base/chunks/bb</Key></Contents>\
<NextContinuationToken>tok-2</NextContinuationToken></ListBucketResult>";
    let page2 = "<ListBucketResult><IsTruncated>false</IsTruncated>\
<Contents><Key>dtfs/base/chunks/cc</Key></Contents></ListBucketResult>";
    let (endpoint, requests) = mock_server(vec![
        MockResponse {
            status: "200 OK",
            body: page1.into(),
        },
        MockResponse {
            status: "200 OK",
            body: page2.into(),
        },
    ]);
    let s3 = backend(&endpoint, "dtfs/base", "LIST");
    let keys = s3.list_prefix("chunks/").unwrap();
    assert_eq!(keys, vec!["chunks/aa", "chunks/bb", "chunks/cc"]);
    let first = requests.recv().unwrap();
    assert!(first.starts_with("GET /dtfs-bucket?"), "{first}");
    assert!(first.contains("list-type=2"), "{first}");
    assert!(first.contains("prefix=dtfs%2Fbase%2Fchunks%2F"), "{first}");
    let second = requests.recv().unwrap();
    assert!(second.contains("continuation-token=tok-2"), "{second}");
}

#[test]
fn delete_batch_posts_quiet_xml_with_escaped_full_keys() {
    let (endpoint, requests) = mock_server(vec![MockResponse {
        status: "200 OK",
        body: "<DeleteResult></DeleteResult>".into(),
    }]);
    let s3 = backend(&endpoint, "dtfs/base", "DEL");
    s3.delete_batch(&["chunks/aa".to_string(), "group-packs/b&b".to_string()])
        .unwrap();
    let request = requests.recv().unwrap();
    assert!(
        request.starts_with("POST /dtfs-bucket?delete="),
        "{request}"
    );
    assert!(
        request.to_ascii_lowercase().contains("content-md5:"),
        "{request}"
    );
    assert!(request.contains("<Quiet>true</Quiet>"), "{request}");
    assert!(
        request.contains("<Key>dtfs/base/chunks/aa</Key>"),
        "{request}"
    );
    assert!(
        request.contains("<Key>dtfs/base/group-packs/b&amp;b</Key>"),
        "{request}"
    );
}

#[test]
fn list_prefix_rejects_traversal_and_delete_rejects_bad_keys() {
    let (endpoint, _requests) = mock_server(vec![]);
    let s3 = backend(&endpoint, "dtfs/base", "BAD");
    for bad in ["", "/abs", "../x"] {
        assert!(s3.list_prefix(bad).is_err(), "{bad}");
    }
    assert!(s3.delete_batch(&["../escape".to_string()]).is_err());
}

#[test]
fn server_errors_map_to_eio() {
    // S3Backend performs up to 3 bounded retries (4 attempts) on transient 5xx.
    let (endpoint, _requests) = mock_server(
        (0..4)
            .map(|_| MockResponse {
                status: "500 Internal Server Error",
                body: "<Error></Error>".into(),
            })
            .collect(),
    );
    let s3 = backend(&endpoint, "dtfs/base", "ERR");
    let error = s3.list_prefix("chunks/").unwrap_err();
    assert_eq!(error.code, libc::EIO);
}

#[test]
fn head_and_delete_surface_backend_failures() {
    let mut responses: Vec<MockResponse> = (0..4)
        .map(|_| MockResponse {
            status: "503 Service Unavailable",
            body: String::new(),
        })
        .collect();
    responses.push(MockResponse {
        status: "404 Not Found",
        body: String::new(),
    });
    responses.push(MockResponse {
        status: "200 OK",
        body: "<DeleteResult><Error><Code>AccessDenied</Code></Error></DeleteResult>".into(),
    });
    let (endpoint, requests) = mock_server(responses);
    let s3 = backend(&endpoint, "dtfs/base", "PARTIAL_DEL");
    assert!(s3.exists("chunks/aa").is_err());
    assert!(!s3.exists("chunks/aa").unwrap());
    for _ in 0..4 {
        assert!(requests.recv().unwrap().starts_with("HEAD "));
    }
    assert!(requests.recv().unwrap().starts_with("HEAD "));
    assert!(s3.delete_batch(&["chunks/aa".into()]).is_err());
}

#[test]
fn prefix_scoped_bos_delete_falls_back_only_to_exact_owned_keys() {
    use dtfs_core::bos::layout::LayoutConfig;
    use serde_json::json;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let prefix = "dtfs-ci-prod/acceptance/gc";
    let roles = [("metadata-data", "bucket-0"), ("data", "bucket-1")];
    let manifest: Vec<_> = roles
        .iter()
        .map(|(role, bucket)| json!([role, bucket, "bj", endpoint]))
        .collect();
    let identity = json!(["dtfs-bos-layout/fnv1a32-v1", 1, prefix, manifest]).to_string();
    let responses = vec![
        MockResponse {
            status: "200 OK",
            body: identity.clone(),
        },
        MockResponse {
            status: "200 OK",
            body: identity,
        },
        MockResponse {
            status: "403 Forbidden",
            body: String::new(),
        },
        MockResponse {
            status: "204 No Content",
            body: String::new(),
        },
        MockResponse {
            status: "404 Not Found",
            body: String::new(),
        },
        MockResponse {
            status: "503 Service Unavailable",
            body: String::new(),
        },
    ];
    let requests = serve(listener, responses);
    std::env::set_var("DTFS_TEST_AK_SCOPE", "ak");
    std::env::set_var("DTFS_TEST_SK_SCOPE", "sk");
    let targets: Vec<_> = roles.iter().map(|(role, bucket)| json!({
        "role":role, "bucket":bucket, "prefix":prefix,"endpoint":endpoint,
        "region":"bj","access_key_env":"DTFS_TEST_AK_SCOPE","secret_key_env":"DTFS_TEST_SK_SCOPE"
    })).collect();
    let layout: LayoutConfig =
        serde_json::from_value(json!({"layout_epoch":1,"targets":targets})).unwrap();
    let backend = layout.open(false).unwrap();
    let keys = ["metadata/stale".into(), "tree/stale".into()];
    backend.delete_batch(&keys).unwrap();
    assert!(backend.delete_batch(&keys).is_err());
    let requests: Vec<_> = requests
        .iter()
        .map(|req| req.lines().next().unwrap().to_owned())
        .collect();
    assert_eq!(requests[2], "POST /bucket-0?delete= HTTP/1.1");
    assert_eq!(
        requests[3],
        format!("DELETE /bucket-0/{prefix}/metadata/stale HTTP/1.1")
    );
    assert_eq!(
        requests[4],
        format!("DELETE /bucket-0/{prefix}/tree/stale HTTP/1.1")
    );
    assert_eq!(requests[5], requests[3]);
}
