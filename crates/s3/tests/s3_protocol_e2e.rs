//! End-to-end S3 protocol integration tests against real `dtfs-server`
//! (`metadata_only = true`, `direct_bos = true`, `coherence_listen` active)
//! and real `dtfs_s3::S3Gateway` over HTTP/1.1 + AWS SigV4.

use base64::{engine::general_purpose::STANDARD, Engine};
use dtfs_core::bos::route::route_key;
use dtfs_s3::{
    auth::{encode_aws_chunked, presign_url, sign_sigv4_headers},
    checksum::ChecksumAlgorithm,
    config::{AnonymousRule, S3CredentialConfig, S3GatewayConfig},
    S3Gateway,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use hyper::{
    body::HttpBody as _,
    server::conn::Http as ServerHttp,
    service::service_fn,
    Body,
};
use md5::Md5;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    convert::Infallible,
    net::SocketAddr,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};

const MIB: usize = 1024 * 1024;
const TEST_REGION: &str = "us-east-1";

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Test Harness: TempDir, RAII dtfs-server Guard, Raw HTTP/1.1 + SigV4 Client
// ============================================================================

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "dtfs-s3-e2e-{tag}-{}-{id}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct ServerGuard {
    child: Child,
    stderr_path: PathBuf,
}

impl ServerGuard {
    fn read_stderr(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct GatewayHandle {
    addr: SocketAddr,
    gateway: Arc<S3Gateway>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for GatewayHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

fn dtfs_server_bin() -> PathBuf {
    let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/dtfs-server");
    assert!(
        bin.is_file(),
        "expected prebuilt dtfs-server binary at {}",
        bin.display()
    );
    bin
}

fn alloc_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("ephemeral local addr").port()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn deterministic_bytes(seed: u8, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ ((seed as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    let mut i = 0usize;
    while i < len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let bytes = state.to_le_bytes();
        let take = (len - i).min(8);
        out[i..i + take].copy_from_slice(&bytes[..take]);
        i += take;
    }
    out
}

fn parse_metric_u64(metrics_text: &str, name: &str) -> Option<u64> {
    for line in metrics_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix(name) {
            if let Some(val_str) = rest.strip_prefix(' ') {
                if let Ok(v) = val_str.trim().parse::<u64>() {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Raw HTTP/1.1 response returned by our test client.
#[derive(Debug)]
struct HttpResp {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Sends a raw HTTP/1.1 request to `addr` preserving exact `raw_uri` and `Host`
/// header (including Virtual-Host-Style domains and unnormalized `..` paths).
async fn send_raw_http(
    addr: SocketAddr,
    method: Method,
    raw_uri: &str,
    headers: HeaderMap,
    body: Vec<u8>,
) -> HttpResp {
    let stream = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("TCP connect to {addr} failed: {e}"));
    let _ = stream.set_nodelay(true);
    let (mut sender, conn) = hyper::client::conn::handshake(stream)
        .await
        .expect("hyper HTTP/1.1 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let uri: http::Uri = raw_uri
        .parse()
        .unwrap_or_else(|e| panic!("invalid URI '{raw_uri}': {e}"));
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::from(body))
        .expect("build hyper request");
    *req.headers_mut() = headers;

    let resp = sender
        .send_request(req)
        .await
        .unwrap_or_else(|e| panic!("HTTP request {raw_uri} failed: {e}"));
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let mut resp_body = Vec::new();
    let mut body_stream = resp.into_body();
    while let Some(chunk) = body_stream.data().await {
        let bytes = chunk.expect("read response body chunk");
        resp_body.extend_from_slice(&bytes);
    }
    conn_task.abort();
    HttpResp {
        status,
        headers: resp_headers,
        body: resp_body,
    }
}

#[derive(Clone)]
struct S3Client {
    addr: SocketAddr,
    host: String,
    access_key: String,
    secret_key: String,
    region: String,
}

impl S3Client {
    fn new(addr: SocketAddr, ak: &str, sk: &str) -> Self {
        Self {
            addr,
            host: format!("127.0.0.1:{}", addr.port()),
            access_key: ak.to_owned(),
            secret_key: sk.to_owned(),
            region: TEST_REGION.to_owned(),
        }
    }

    fn with_host(&self, host: &str) -> Self {
        let mut c = self.clone();
        c.host = host.to_owned();
        c
    }

    fn with_creds(&self, ak: &str, sk: &str) -> Self {
        let mut c = self.clone();
        c.access_key = ak.to_owned();
        c.secret_key = sk.to_owned();
        c
    }

    async fn signed_req(
        &self,
        method: Method,
        raw_uri: &str,
        extra_headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> HttpResp {
        let payload_hash = sha256_hex(&body);
        self.signed_req_with_payload_hash(method, raw_uri, extra_headers, body, &payload_hash)
            .await
    }

    async fn signed_req_with_payload_hash(
        &self,
        method: Method,
        raw_uri: &str,
        extra_headers: &[(&str, &str)],
        body: Vec<u8>,
        payload_hash: &str,
    ) -> HttpResp {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::HOST,
            HeaderValue::from_str(&self.host).expect("host header"),
        );
        if !body.is_empty() || method == Method::PUT || method == Method::POST {
            headers.insert(
                http::header::CONTENT_LENGTH,
                HeaderValue::from_str(&body.len().to_string()).expect("content-length"),
            );
        }
        for (k, v) in extra_headers {
            headers.insert(
                HeaderName::from_bytes(k.as_bytes()).expect("header name"),
                HeaderValue::from_str(v).expect("header value"),
            );
        }
        sign_sigv4_headers(
            method.as_str(),
            raw_uri,
            &mut headers,
            payload_hash,
            &self.access_key,
            &self.secret_key,
            &self.region,
            OffsetDateTime::now_utc(),
        )
        .expect("sign sigv4 headers");

        send_raw_http(self.addr, method, raw_uri, headers, body).await
    }

    async fn anonymous_req(
        &self,
        method: Method,
        raw_uri: &str,
        extra_headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> HttpResp {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::HOST,
            HeaderValue::from_str(&self.host).expect("host header"),
        );
        if !body.is_empty() || method == Method::PUT || method == Method::POST {
            headers.insert(
                http::header::CONTENT_LENGTH,
                HeaderValue::from_str(&body.len().to_string()).expect("content-length"),
            );
        }
        for (k, v) in extra_headers {
            headers.insert(
                HeaderName::from_bytes(k.as_bytes()).expect("header name"),
                HeaderValue::from_str(v).expect("header value"),
            );
        }
        send_raw_http(self.addr, method, raw_uri, headers, body).await
    }

    async fn streaming_put(
        &self,
        raw_uri: &str,
        chunks: &[&[u8]],
        signed_chunks: bool,
        trailers: &BTreeMap<String, String>,
        extra_headers: &[(&str, &str)],
    ) -> HttpResp {
        let total_decoded: usize = chunks.iter().map(|c| c.len()).sum();
        let has_trailers = !trailers.is_empty();
        let mode_str = match (signed_chunks, has_trailers) {
            (true, false) => "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
            (false, true) => "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
            (true, true) => "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
            (false, false) => "UNSIGNED-PAYLOAD",
        };
        let now = OffsetDateTime::now_utc();
        let amz_date = format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            now.year(),
            u8::from(now.month()),
            now.day(),
            now.hour(),
            now.minute(),
            now.second()
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::HOST,
            HeaderValue::from_str(&self.host).expect("host"),
        );
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("aws-chunked"),
        );
        headers.insert(
            HeaderName::from_static("x-amz-decoded-content-length"),
            HeaderValue::from_str(&total_decoded.to_string()).expect("decoded len"),
        );
        if has_trailers {
            let names: Vec<String> = trailers.keys().cloned().collect();
            headers.insert(
                HeaderName::from_static("x-amz-trailer"),
                HeaderValue::from_str(&names.join(",")).expect("x-amz-trailer"),
            );
        }
        for (k, v) in extra_headers {
            headers.insert(
                HeaderName::from_bytes(k.as_bytes()).expect("hdr name"),
                HeaderValue::from_str(v).expect("hdr val"),
            );
        }

        let seed_sig = sign_sigv4_headers(
            "PUT",
            raw_uri,
            &mut headers,
            mode_str,
            &self.access_key,
            &self.secret_key,
            &self.region,
            now,
        )
        .expect("sign streaming headers");

        let encoded_body = encode_aws_chunked(
            chunks,
            signed_chunks,
            trailers,
            &seed_sig,
            &self.secret_key,
            &amz_date,
            &self.region,
        );
        headers.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&encoded_body.len().to_string()).expect("cl"),
        );
        send_raw_http(self.addr, Method::PUT, raw_uri, headers, encoded_body).await
    }
}

/// Simple XML tag text extractor for test assertions.
fn xml_tag_values(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(s) = rest.find(&open) {
        let after_open = &rest[s + open.len()..];
        let Some(e) = after_open.find(&close) else {
            break;
        };
        out.push(after_open[..e].to_owned());
        rest = &after_open[e + close.len()..];
    }
    out
}

fn xml_first_tag(xml: &str, tag: &str) -> Option<String> {
    xml_tag_values(xml, tag).into_iter().next()
}

fn xml_unescape_basic(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&apos;", "'")
}

/// Extract ordered list entries (`Key` from `<Contents>` and `Prefix` from `<CommonPrefixes>`)
/// in the exact order they appear in the XML document (ignoring top-level `<Prefix>`).
fn extract_list_entries(xml: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut contents = Vec::new();
    let mut common_prefixes = Vec::new();
    let mut merged_in_order = Vec::new();

    // Parse <Contents>...</Contents> and <CommonPrefixes>...</CommonPrefixes>
    let mut idx = 0usize;
    while idx < xml.len() {
        let next_c = xml[idx..].find("<Contents>").map(|o| idx + o);
        let next_p = xml[idx..].find("<CommonPrefixes>").map(|o| idx + o);
        match (next_c, next_p) {
            (Some(c), Some(p)) if c < p => {
                let end = xml[c..].find("</Contents>").map(|o| c + o).unwrap();
                let slice = &xml[c..end];
                if let Some(k) = xml_first_tag(slice, "Key") {
                    contents.push(k.clone());
                    merged_in_order.push(k);
                }
                idx = end + "</Contents>".len();
            }
            (_, Some(p)) => {
                let end = xml[p..].find("</CommonPrefixes>").map(|o| p + o).unwrap();
                let slice = &xml[p..end];
                if let Some(pref) = xml_first_tag(slice, "Prefix") {
                    common_prefixes.push(pref.clone());
                    merged_in_order.push(pref);
                }
                idx = end + "</CommonPrefixes>".len();
            }
            (Some(c), None) => {
                let end = xml[c..].find("</Contents>").map(|o| c + o).unwrap();
                let slice = &xml[c..end];
                if let Some(k) = xml_first_tag(slice, "Key") {
                    contents.push(k.clone());
                    merged_in_order.push(k);
                }
                idx = end + "</Contents>".len();
            }
            (None, None) => break,
        }
    }
    (contents, common_prefixes, merged_in_order)
}

async fn wait_for_healthz(addr: SocketAddr, server: &ServerGuard) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(stream) = TcpStream::connect(addr).await {
            drop(stream);
            let mut hdrs = HeaderMap::new();
            hdrs.insert(
                http::header::HOST,
                HeaderValue::from_str(&addr.to_string()).unwrap(),
            );
            let resp = send_raw_http(addr, Method::GET, "/healthz", hdrs, Vec::new()).await;
            if resp.status == StatusCode::OK {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "dtfs-server did not become healthy on {addr} in time; stderr:\n{}",
            server.read_stderr()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn server_rpc(
    listen_addr: SocketAddr,
    bearer_token: &str,
    op: &str,
    args: serde_json::Value,
) -> serde_json::Value {
    let body = serde_json::to_vec(&serde_json::json!({ "op": op, "args": args })).unwrap();
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        http::header::HOST,
        HeaderValue::from_str(&listen_addr.to_string()).unwrap(),
    );
    hdrs.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {bearer_token}")).unwrap(),
    );
    hdrs.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    hdrs.insert(
        http::header::CONTENT_LENGTH,
        HeaderValue::from_str(&body.len().to_string()).unwrap(),
    );
    let resp = send_raw_http(listen_addr, Method::POST, "/api/v1/rpc", hdrs, body).await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "server rpc {op} failed: {}",
        resp.text()
    );
    serde_json::from_slice(&resp.body).expect("parse rpc json")
}

async fn scrape_server_metrics(listen_addr: SocketAddr) -> String {
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        http::header::HOST,
        HeaderValue::from_str(&listen_addr.to_string()).unwrap(),
    );
    let resp = send_raw_http(listen_addr, Method::GET, "/metrics", hdrs, Vec::new()).await;
    assert_eq!(resp.status, StatusCode::OK, "scrape server /metrics");
    resp.text()
}

struct LocalTestCluster {
    _dir: TempDir,
    _server: ServerGuard,
    server_listen: SocketAddr,
    _coherence_listen: SocketAddr,
    gateway_handle: GatewayHandle,
}

impl LocalTestCluster {
    async fn start(
        tag: &str,
        configure_gw: impl FnOnce(&mut S3GatewayConfig),
    ) -> Self {
        let dir = TempDir::new(tag);
        let listen_port = alloc_port();
        let coh_port = alloc_port();
        let server_listen: SocketAddr = format!("127.0.0.1:{listen_port}").parse().unwrap();
        let coherence_listen: SocketAddr = format!("127.0.0.1:{coh_port}").parse().unwrap();

        let cache_dir = dir.path.join("server-cache");
        let local_backend = dir.path.join("local-backend");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&local_backend).unwrap();

        let server_cfg = serde_json::json!({
            "listen": server_listen.to_string(),
            "coherence_listen": coherence_listen.to_string(),
            "cache_dir": cache_dir,
            "local_backend": local_backend,
            "direct_bos": true,
            "metadata_only": true,
            "checkpoint_disabled": true,
            "workers": 8,
            "users": [
                {
                    "username": "admin",
                    "password_env": "DTFS_ADMIN_PW",
                    "token_env": "DTFS_ADMIN_TOK",
                    "s3_secret_env": "DTFS_ADMIN_S3_SK",
                    "uid": 0,
                    "gid": 0
                },
                {
                    "username": "usera",
                    "password_env": "DTFS_USERA_PW",
                    "token_env": "DTFS_USERA_TOK",
                    "uid": 1001,
                    "gid": 1001
                },
                {
                    "username": "userb",
                    "password_env": "DTFS_USERB_PW",
                    "token_env": "DTFS_USERB_TOK",
                    "uid": 1002,
                    "gid": 1002
                }
            ]
        });
        let cfg_path = dir.path.join("dtfs-server.json");
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&server_cfg).unwrap()).unwrap();

        let stderr_path = dir.path.join("dtfs-server.stderr");
        let stderr_file = std::fs::File::create(&stderr_path).unwrap();
        let child = Command::new(dtfs_server_bin())
            .arg(&cfg_path)
            .env("DTFS_ADMIN_PW", "admin-pw")
            .env("DTFS_ADMIN_TOK", "admin-bearer-tok")
            .env("DTFS_ADMIN_S3_SK", "legacy-admin-s3-sk")
            .env("DTFS_USERA_PW", "usera-pw")
            .env("DTFS_USERA_TOK", "usera-bearer-tok")
            .env("DTFS_USERB_PW", "userb-pw")
            .env("DTFS_USERB_TOK", "userb-bearer-tok")
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .expect("spawn dtfs-server");
        let server = ServerGuard { child, stderr_path };

        wait_for_healthz(server_listen, &server).await;
        wait_for_healthz(coherence_listen, &server).await;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = listener.local_addr().unwrap();

        let mut gw_cfg = S3GatewayConfig::default();
        gw_cfg.listen = gw_addr.to_string();
        gw_cfg.meta_endpoint = format!("http://{coherence_listen}");
        gw_cfg.coherence_stream_endpoint = Some(format!("http://{coherence_listen}"));
        gw_cfg.region = TEST_REGION.into();
        gw_cfg.admin_bearer_token = Some("admin-bearer-tok".into());
        gw_cfg.credentials = vec![
            S3CredentialConfig {
                access_key: "AKADMIN".into(),
                secret_key_env: None,
                secret_key: Some("SKADMIN".into()),
                uid: 0,
                gid: 0,
                groups: vec![],
                dtfs_bearer_token_env: None,
                dtfs_bearer_token: Some("admin-bearer-tok".into()),
                is_admin: true,
            },
            S3CredentialConfig {
                access_key: "AKUSERA".into(),
                secret_key_env: None,
                secret_key: Some("SKUSERA".into()),
                uid: 1001,
                gid: 1001,
                groups: vec![1001],
                dtfs_bearer_token_env: None,
                dtfs_bearer_token: Some("usera-bearer-tok".into()),
                is_admin: false,
            },
            S3CredentialConfig {
                access_key: "AKUSERB".into(),
                secret_key_env: None,
                secret_key: Some("SKUSERB".into()),
                uid: 1002,
                gid: 1002,
                groups: vec![1002],
                dtfs_bearer_token_env: None,
                dtfs_bearer_token: None, // exercises act_as delegation via admin_bearer_token
                is_admin: false,
            },
        ];
        configure_gw(&mut gw_cfg);

        let resolved = gw_cfg.resolve_credentials().expect("resolve gateway config");
        let gateway = S3Gateway::new(resolved).expect("create S3Gateway");
        gateway.init_layout().await.expect("init gateway layout");

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let gw_serve = Arc::clone(&gateway);
        let task = tokio::spawn(async move {
            let _ = gw_serve.serve(listener, shutdown_rx).await;
        });

        Self {
            _dir: dir,
            _server: server,
            server_listen,
            _coherence_listen: coherence_listen,
            gateway_handle: GatewayHandle {
                addr: gw_addr,
                gateway,
                shutdown_tx,
                task: Some(task),
            },
        }
    }

    fn admin_client(&self) -> S3Client {
        S3Client::new(self.gateway_handle.addr, "AKADMIN", "SKADMIN")
    }

    fn usera_client(&self) -> S3Client {
        S3Client::new(self.gateway_handle.addr, "AKUSERA", "SKUSERA")
    }

    fn userb_client(&self) -> S3Client {
        S3Client::new(self.gateway_handle.addr, "AKUSERB", "SKUSERB")
    }

    fn gateway(&self) -> &Arc<S3Gateway> {
        &self.gateway_handle.gateway
    }
}

// ============================================================================
// In-Process 5-Shard Mock BOS S3 HTTP Server
// ============================================================================

struct MockBosServer {
    addr: SocketAddr,
    objects: Arc<Mutex<HashMap<(String, String), Vec<u8>>>>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for MockBosServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

fn parse_mock_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode_simple(k), percent_decode_simple(v));
    }
    map
}

fn percent_decode_simple(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex_str, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn mock_etag(data: &[u8]) -> String {
    format!("\"{}\"", hex::encode(Md5::digest(data)))
}

async fn handle_mock_bos_req(
    store: Arc<Mutex<HashMap<(String, String), Vec<u8>>>>,
    req: Request<Body>,
) -> Response<Body> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query_str = req.uri().query().unwrap_or("").to_owned();
    let query = parse_mock_query(&query_str);
    let headers = req.headers().clone();

    let mut body = Vec::new();
    let mut stream = req.into_body();
    while let Some(chunk) = stream.data().await {
        if let Ok(b) = chunk {
            body.extend_from_slice(&b);
        }
    }

    let trimmed = path.trim_start_matches('/');
    let (bucket, key_opt) = match trimmed.split_once('/') {
        Some((b, k)) if !k.is_empty() => (b.to_owned(), Some(percent_decode_simple(k))),
        Some((b, _)) => (b.to_owned(), None),
        None => (trimmed.to_owned(), None),
    };

    // Bucket-level ListObjectsV2 or DeleteObjects
    if key_opt.is_none() {
        if method == Method::GET && query.get("list-type").map(String::as_str) == Some("2") {
            let prefix = query.get("prefix").cloned().unwrap_or_default();
            let max_keys: usize = query
                .get("max-keys")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1000);
            let cont = query.get("continuation-token").cloned();

            let mut matching: Vec<(String, usize)> = {
                let guard = store.lock().unwrap();
                guard
                    .iter()
                    .filter(|((b, k), _)| {
                        *b == bucket
                            && k.starts_with(&prefix)
                            && cont.as_ref().is_none_or(|c| k.as_str() > c.as_str())
                    })
                    .map(|((_, k), v)| (k.clone(), v.len()))
                    .collect()
            };
            matching.sort_by(|a, b| a.0.cmp(&b.0));
            let truncated = matching.len() > max_keys;
            let page: Vec<(String, usize)> = matching.into_iter().take(max_keys).collect();
            let next_tok = if truncated {
                page.last().map(|(k, _)| k.clone())
            } else {
                None
            };

            let mut xml = String::from(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
            );
            xml.push_str(&format!("<Name>{bucket}</Name>"));
            xml.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
            if let Some(tok) = next_tok {
                xml.push_str(&format!("<NextContinuationToken>{tok}</NextContinuationToken>"));
            }
            for (k, sz) in page {
                xml.push_str(&format!(
                    "<Contents><Key>{k}</Key><Size>{sz}</Size><LastModified>2026-01-01T00:00:00.000Z</LastModified></Contents>"
                ));
            }
            xml.push_str("</ListBucketResult>");
            return Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/xml")
                .body(Body::from(xml))
                .unwrap();
        }
        if method == Method::POST && query.contains_key("delete") {
            let text = String::from_utf8_lossy(&body);
            let keys = xml_tag_values(&text, "Key");
            let mut guard = store.lock().unwrap();
            for k in keys {
                guard.remove(&(bucket.clone(), xml_unescape_basic(&k)));
            }
            return Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/xml")
                .body(Body::from(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"/>",
                ))
                .unwrap();
        }
        return Response::builder()
            .status(StatusCode::OK)
            .body(Body::empty())
            .unwrap();
    }

    let key = key_opt.unwrap();
    match method {
        Method::PUT => {
            let mut guard = store.lock().unwrap();
            let existing = guard.get(&(bucket.clone(), key.clone()));
            if let Some(inm) = headers.get("if-none-match").and_then(|v| v.to_str().ok()) {
                if inm.trim() == "*" && existing.is_some() {
                    return Response::builder()
                        .status(StatusCode::PRECONDITION_FAILED)
                        .body(Body::from("<Error><Code>PreconditionFailed</Code></Error>"))
                        .unwrap();
                }
            }
            if let Some(im) = headers.get("if-match").and_then(|v| v.to_str().ok()) {
                let matches = existing
                    .map(|cur| mock_etag(cur).trim_matches('"') == im.trim().trim_matches('"'))
                    .unwrap_or(false);
                if !matches {
                    return Response::builder()
                        .status(StatusCode::PRECONDITION_FAILED)
                        .body(Body::from("<Error><Code>PreconditionFailed</Code></Error>"))
                        .unwrap();
                }
            }
            let etag = mock_etag(&body);
            guard.insert((bucket, key), body);
            Response::builder()
                .status(StatusCode::OK)
                .header(http::header::ETAG, etag)
                .body(Body::empty())
                .unwrap()
        }
        Method::GET => {
            let data = {
                let guard = store.lock().unwrap();
                guard.get(&(bucket, key)).cloned()
            };
            let Some(bytes) = data else {
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Body::from("<Error><Code>NoSuchKey</Code></Error>"))
                    .unwrap();
            };
            let etag = mock_etag(&bytes);
            if let Some(range_hdr) = headers.get(http::header::RANGE).and_then(|v| v.to_str().ok())
            {
                if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                    if let Some((s, e)) = spec.split_once('-') {
                        let start: usize = s.parse().unwrap_or(0);
                        let end_incl: usize = e
                            .parse::<usize>()
                            .unwrap_or_else(|_| bytes.len().saturating_sub(1))
                            .min(bytes.len().saturating_sub(1));
                        if start < bytes.len() && start <= end_incl {
                            let slice = bytes[start..=end_incl].to_vec();
                            return Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(http::header::ETAG, etag)
                                .header(
                                    http::header::CONTENT_RANGE,
                                    format!("bytes {start}-{end_incl}/{}", bytes.len()),
                                )
                                .header(http::header::CONTENT_LENGTH, slice.len().to_string())
                                .body(Body::from(slice))
                                .unwrap();
                        }
                    }
                }
                return Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .body(Body::empty())
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(http::header::ETAG, etag)
                .header(http::header::CONTENT_LENGTH, bytes.len().to_string())
                .body(Body::from(bytes))
                .unwrap()
        }
        Method::HEAD => {
            let guard = store.lock().unwrap();
            let Some(bytes) = guard.get(&(bucket, key)) else {
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Body::empty())
                    .unwrap();
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(http::header::ETAG, mock_etag(bytes))
                .header(http::header::CONTENT_LENGTH, bytes.len().to_string())
                .body(Body::empty())
                .unwrap()
        }
        Method::DELETE => {
            let mut guard = store.lock().unwrap();
            guard.remove(&(bucket, key));
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Body::empty())
                .unwrap()
        }
        _ => Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Body::empty())
            .unwrap(),
    }
}

impl MockBosServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let objects = Arc::new(Mutex::new(HashMap::new()));
        let store_loop = Arc::clone(&objects);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let st = Arc::clone(&store_loop);
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Body>| {
                                let st = Arc::clone(&st);
                                async move { Ok::<_, Infallible>(handle_mock_bos_req(st, req).await) }
                            });
                            let _ = ServerHttp::new().serve_connection(stream, svc).await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            objects,
            shutdown_tx,
            task: Some(task),
        }
    }
}

// ============================================================================
// Test 1: Bucket + Object CRUD + Zero-Server-Data + Legacy 501 (`UC-021 A1`)
// ============================================================================

#[tokio::test]
async fn s3_e2e_bucket_and_object_crud_zero_server_data() {
    let cluster = LocalTestCluster::start("crud-zero-data", |cfg| {
        cfg.bucket_aliases
            .insert("alias-bkt".into(), "/alias-target".into());
    })
    .await;

    // Pre-create the DTFS directory behind bucket alias `alias-bkt`.
    let _ = server_rpc(
        cluster.server_listen,
        "admin-bearer-tok",
        "mkdir",
        serde_json::json!({ "path": "/alias-target", "mode": 0o755 }),
    )
    .await;

    let s3 = cluster.admin_client();

    // Reserved bucket `.csidata` MUST be rejected.
    let res = s3.signed_req(Method::PUT, "/.csidata", &[], Vec::new()).await;
    assert!(
        res.status == StatusCode::BAD_REQUEST || res.status == StatusCode::FORBIDDEN,
        "expected 400/403 for reserved .csidata bucket, got {} {}",
        res.status,
        res.text()
    );

    // CreateBucket, duplicate CreateBucket, HeadBucket, GetBucketLocation, ListBuckets.
    let res = s3.signed_req(Method::PUT, "/crud-bkt", &[], Vec::new()).await;
    assert_eq!(res.status, StatusCode::OK, "CreateBucket failed: {}", res.text());
    assert_eq!(res.header("location"), Some("/crud-bkt"));

    let dup = s3.signed_req(Method::PUT, "/crud-bkt", &[], Vec::new()).await;
    assert_eq!(dup.status, StatusCode::CONFLICT);
    assert!(dup.text().contains("BucketAlreadyOwnedByYou"));

    let head = s3.signed_req(Method::HEAD, "/crud-bkt", &[], Vec::new()).await;
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(head.header("x-amz-bucket-region"), Some(TEST_REGION));

    let missing_head = s3
        .signed_req(Method::HEAD, "/no-such-bkt", &[], Vec::new())
        .await;
    assert_eq!(missing_head.status, StatusCode::NOT_FOUND);

    let loc = s3
        .signed_req(Method::GET, "/crud-bkt?location", &[], Vec::new())
        .await;
    assert_eq!(loc.status, StatusCode::OK);
    assert!(loc.text().contains("LocationConstraint"));

    let list_bkts = s3.signed_req(Method::GET, "/", &[], Vec::new()).await;
    assert_eq!(list_bkts.status, StatusCode::OK);
    let bkt_names = xml_tag_values(&list_bkts.text(), "Name");
    assert!(
        bkt_names.contains(&"crud-bkt".to_owned()),
        "ListBuckets missing crud-bkt: {bkt_names:?}"
    );
    assert!(
        bkt_names.contains(&"alias-bkt".to_owned()),
        "ListBuckets missing configured bucket alias alias-bkt: {bkt_names:?}"
    );

    // Put + Get through configured bucket alias `alias-bkt`.
    let alias_data = b"hello via bucket alias".to_vec();
    let put_alias = s3
        .signed_req(Method::PUT, "/alias-bkt/hello.txt", &[], alias_data.clone())
        .await;
    assert_eq!(put_alias.status, StatusCode::OK);
    let get_alias = s3
        .signed_req(Method::GET, "/alias-bkt/hello.txt", &[], Vec::new())
        .await;
    assert_eq!(get_alias.status, StatusCode::OK);
    assert_eq!(get_alias.body, alias_data);

    // PutObject + HeadObject + GetObject across 0B, 1B, 64KiB, 1MiB, 1MiB+1B, 5MiB, 18MiB.
    let sizes: &[(&str, usize, u8)] = &[
        ("sz-0b.bin", 0, 1),
        ("sz-1b.bin", 1, 2),
        ("sz-64k.bin", 64 * 1024, 3),
        ("sz-1m.bin", MIB, 4),
        ("sz-1m1b.bin", MIB + 1, 5),
        ("sz-5m.bin", 5 * MIB, 6),
        ("sz-18m.bin", 18 * MIB, 7),
    ];

    let mut expected_etags: BTreeMap<String, String> = BTreeMap::new();
    for &(key, sz, seed) in sizes {
        let payload = deterministic_bytes(seed, sz);
        let expected_sha = sha256_hex(&payload);
        let uri = format!("/crud-bkt/{key}");
        let put = s3
            .signed_req(
                Method::PUT,
                &uri,
                &[
                    ("content-type", "application/x-dtfs-test"),
                    ("content-disposition", "attachment; filename=\"payload.bin\""),
                    ("content-encoding", "identity"),
                    ("cache-control", "public, max-age=3600"),
                    ("x-amz-meta-owner", "lane5a"),
                    ("x-amz-meta-seed", &seed.to_string()),
                ],
                payload.clone(),
            )
            .await;
        assert_eq!(put.status, StatusCode::OK, "PUT {key} ({sz}B) failed: {}", put.text());
        let put_etag = put.header("etag").expect("PUT ETag header").to_owned();
        assert!(
            put_etag.contains('-'),
            "ETag for {key} must contain '-' and never pretend to be raw MD5, got {put_etag}"
        );
        expected_etags.insert(key.to_owned(), put_etag.clone());

        // HEAD verification
        let head = s3.signed_req(Method::HEAD, &uri, &[], Vec::new()).await;
        assert_eq!(head.status, StatusCode::OK, "HEAD {key} failed");
        assert_eq!(head.header("etag"), Some(put_etag.as_str()));
        assert_eq!(head.header("content-length"), Some(sz.to_string().as_str()));
        assert_eq!(head.header("content-type"), Some("application/x-dtfs-test"));
        assert_eq!(
            head.header("content-disposition"),
            Some("attachment; filename=\"payload.bin\"")
        );
        assert_eq!(head.header("content-encoding"), Some("identity"));
        assert_eq!(head.header("cache-control"), Some("public, max-age=3600"));
        assert_eq!(head.header("x-amz-meta-owner"), Some("lane5a"));
        assert_eq!(head.header("x-amz-meta-seed"), Some(seed.to_string().as_str()));
        assert!(head.body.is_empty());

        // GET verification
        let get = s3.signed_req(Method::GET, &uri, &[], Vec::new()).await;
        assert_eq!(get.status, StatusCode::OK, "GET {key} failed");
        assert_eq!(get.header("etag"), Some(put_etag.as_str()));
        assert_eq!(get.header("content-type"), Some("application/x-dtfs-test"));
        assert_eq!(
            get.header("content-disposition"),
            Some("attachment; filename=\"payload.bin\"")
        );
        assert_eq!(get.header("content-encoding"), Some("identity"));
        assert_eq!(get.header("cache-control"), Some("public, max-age=3600"));
        assert_eq!(get.header("x-amz-meta-owner"), Some("lane5a"));
        assert_eq!(get.header("x-amz-meta-seed"), Some(seed.to_string().as_str()));
        assert_eq!(get.body.len(), sz, "GET {key} byte length mismatch");
        assert_eq!(sha256_hex(&get.body), expected_sha, "GET {key} SHA-256 mismatch");
    }

    // Verify ListObjectsV2 returns exact same ETags as PUT/HEAD/GET.
    let list_resp = s3
        .signed_req(Method::GET, "/crud-bkt?list-type=2", &[], Vec::new())
        .await;
    assert_eq!(list_resp.status, StatusCode::OK);
    let list_xml = list_resp.text();
    let keys_listed = xml_tag_values(&list_xml, "Key");
    let etags_listed: Vec<String> = xml_tag_values(&list_xml, "ETag")
        .into_iter()
        .map(|s| xml_unescape_basic(&s))
        .collect();
    assert_eq!(keys_listed.len(), sizes.len());
    assert_eq!(etags_listed.len(), sizes.len());
    for (k, et) in keys_listed.iter().zip(etags_listed.iter()) {
        assert_eq!(
            expected_etags.get(k),
            Some(et),
            "LIST ETag mismatch for {k}"
        );
    }

    // DeleteBucket while non-empty MUST fail with 409 BucketNotEmpty.
    let del_nonempty = s3
        .signed_req(Method::DELETE, "/crud-bkt", &[], Vec::new())
        .await;
    assert_eq!(del_nonempty.status, StatusCode::CONFLICT);
    assert!(del_nonempty.text().contains("BucketNotEmpty"));

    // Delete all objects + idempotent delete on missing key.
    for &(key, _, _) in sizes {
        let del = s3
            .signed_req(Method::DELETE, &format!("/crud-bkt/{key}"), &[], Vec::new())
            .await;
        assert_eq!(del.status, StatusCode::NO_CONTENT);
    }
    let del_missing = s3
        .signed_req(Method::DELETE, "/crud-bkt/does-not-exist.bin", &[], Vec::new())
        .await;
    assert_eq!(del_missing.status, StatusCode::NO_CONTENT);

    // DeleteBucket now empty -> 204 No Content.
    let del_bkt = s3
        .signed_req(Method::DELETE, "/crud-bkt", &[], Vec::new())
        .await;
    assert_eq!(del_bkt.status, StatusCode::NO_CONTENT);

    // HARD ZERO-SERVER-DATA ASSERTION on dtfs-server `/metrics`!
    let metrics = scrape_server_metrics(cluster.server_listen).await;
    assert_eq!(
        parse_metric_u64(&metrics, "dtfs_metadata_only"),
        Some(1),
        "dtfs_metadata_only must be 1"
    );
    assert_eq!(
        parse_metric_u64(&metrics, "dtfs_chunk_backend_put_bytes_total"),
        Some(0),
        "dtfs-server MUST upload 0 chunk bytes in metadata_only mode"
    );
    assert_eq!(
        parse_metric_u64(&metrics, "dtfs_chunk_reads_total"),
        Some(0),
        "dtfs-server MUST read 0 chunk bytes in metadata_only mode"
    );
    // Confirm gateway itself actually wrote > 24 MiB directly to backend!
    assert!(
        cluster.gateway().metrics().bos_put_bytes.load(Ordering::Relaxed) >= 24 * MIB as u64,
        "dtfs-s3 gateway should have uploaded object bytes directly to backend"
    );

    // Legacy dtfs-server HTTP port with SigV4 PUT/GET on object MUST return 501 NotImplemented!
    let legacy_s3 = S3Client::new(cluster.server_listen, "admin", "legacy-admin-s3-sk");
    let legacy_put = legacy_s3
        .signed_req(
            Method::PUT,
            "/alias-target/legacy.bin",
            &[],
            b"blocked".to_vec(),
        )
        .await;
    assert_eq!(
        legacy_put.status,
        StatusCode::NOT_IMPLEMENTED,
        "legacy dtfs-server S3 PUT must return 501 under metadata_only, got {} {}",
        legacy_put.status,
        legacy_put.text()
    );
    assert!(legacy_put.text().contains("NotImplemented"));

    let legacy_get = legacy_s3
        .signed_req(Method::GET, "/alias-target/hello.txt", &[], Vec::new())
        .await;
    assert_eq!(
        legacy_get.status,
        StatusCode::NOT_IMPLEMENTED,
        "legacy dtfs-server S3 GET must return 501 under metadata_only, got {} {}",
        legacy_get.status,
        legacy_get.text()
    );
    assert!(legacy_get.text().contains("NotImplemented"));
}

// ============================================================================
// Test 2: SigV4 Streaming, Trailers, Presigned, Virtual-Host, and Multi-User ACL
// ============================================================================

#[tokio::test]
async fn s3_e2e_sigv4_streaming_trailers_presigned_vhost_and_acl() {
    let cluster = LocalTestCluster::start("sigv4-vhost-acl", |cfg| {
        cfg.virtual_host_domains = vec!["s3.dtfs.local".into()];
        cfg.anonymous_rules = vec![AnonymousRule {
            bucket: "public-bucket".into(),
            prefix: "pub/".into(),
            uid: 65534,
            gid: 65534,
            groups: vec![],
            dtfs_bearer_token_env: None,
            dtfs_bearer_token: None, // delegated via admin_bearer_token as non-root uid=65534
        }];
    })
    .await;

    let admin = cluster.admin_client();
    let usera = cluster.usera_client();
    let userb = cluster.userb_client();

    assert_eq!(
        admin
            .signed_req(Method::PUT, "/sig-bkt", &[], Vec::new())
            .await
            .status,
        StatusCode::OK
    );

    // 1. Standard signed payload
    let d1 = deterministic_bytes(11, 4096);
    let r1 = admin
        .signed_req(Method::PUT, "/sig-bkt/signed.bin", &[], d1.clone())
        .await;
    assert_eq!(r1.status, StatusCode::OK);
    assert_eq!(
        admin
            .signed_req(Method::GET, "/sig-bkt/signed.bin", &[], Vec::new())
            .await
            .body,
        d1
    );

    // 2. UNSIGNED-PAYLOAD
    let d2 = deterministic_bytes(12, 8192);
    let r2 = admin
        .signed_req_with_payload_hash(
            Method::PUT,
            "/sig-bkt/unsigned.bin",
            &[],
            d2.clone(),
            "UNSIGNED-PAYLOAD",
        )
        .await;
    assert_eq!(r2.status, StatusCode::OK);
    assert_eq!(
        admin
            .signed_req(Method::GET, "/sig-bkt/unsigned.bin", &[], Vec::new())
            .await
            .body,
        d2
    );

    // 3. STREAMING-AWS4-HMAC-SHA256-PAYLOAD (no trailers)
    let d3 = deterministic_bytes(13, 100_000);
    let r3 = admin
        .streaming_put(
            "/sig-bkt/stream-signed.bin",
            &[&d3[..30_000], &d3[30_000..75_000], &d3[75_000..]],
            true,
            &BTreeMap::new(),
            &[],
        )
        .await;
    assert_eq!(r3.status, StatusCode::OK, "streaming signed failed: {}", r3.text());
    assert_eq!(
        admin
            .signed_req(Method::GET, "/sig-bkt/stream-signed.bin", &[], Vec::new())
            .await
            .body,
        d3
    );

    // 4a. STREAMING-UNSIGNED-PAYLOAD-TRAILER with CRC64NVME
    let d4a = deterministic_bytes(14, 70_000);
    let crc64_b64 = ChecksumAlgorithm::Crc64Nvme.hash_base64(&d4a);
    let mut trailers_crc64 = BTreeMap::new();
    trailers_crc64.insert("x-amz-checksum-crc64nvme".into(), crc64_b64.clone());
    let r4a = admin
        .streaming_put(
            "/sig-bkt/stream-unsigned-crc64.bin",
            &[&d4a[..40_000], &d4a[40_000..]],
            false,
            &trailers_crc64,
            &[("x-amz-sdk-checksum-algorithm", "CRC64NVME")],
        )
        .await;
    assert_eq!(
        r4a.status,
        StatusCode::OK,
        "streaming unsigned CRC64NVME failed: {}",
        r4a.text()
    );
    assert_eq!(r4a.header("x-amz-checksum-crc64nvme"), Some(crc64_b64.as_str()));
    assert_eq!(
        admin
            .signed_req(
                Method::GET,
                "/sig-bkt/stream-unsigned-crc64.bin",
                &[],
                Vec::new()
            )
            .await
            .body,
        d4a
    );

    // 4b. STREAMING-UNSIGNED-PAYLOAD-TRAILER with CRC32
    let d4b = deterministic_bytes(15, 50_000);
    let crc32_b64 = ChecksumAlgorithm::Crc32.hash_base64(&d4b);
    let mut trailers_crc32 = BTreeMap::new();
    trailers_crc32.insert("x-amz-checksum-crc32".into(), crc32_b64.clone());
    let r4b = admin
        .streaming_put(
            "/sig-bkt/stream-unsigned-crc32.bin",
            &[&d4b[..16_384], &d4b[16_384..]],
            false,
            &trailers_crc32,
            &[("x-amz-sdk-checksum-algorithm", "CRC32")],
        )
        .await;
    assert_eq!(r4b.status, StatusCode::OK, "streaming unsigned CRC32 failed: {}", r4b.text());
    assert_eq!(r4b.header("x-amz-checksum-crc32"), Some(crc32_b64.as_str()));

    // 5a. STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER with CRC32C
    let d5a = deterministic_bytes(16, 90_000);
    let crc32c_b64 = ChecksumAlgorithm::Crc32c.hash_base64(&d5a);
    let mut trailers_crc32c = BTreeMap::new();
    trailers_crc32c.insert("x-amz-checksum-crc32c".into(), crc32c_b64.clone());
    let r5a = admin
        .streaming_put(
            "/sig-bkt/stream-signed-crc32c.bin",
            &[&d5a[..32_768], &d5a[32_768..]],
            true,
            &trailers_crc32c,
            &[("x-amz-sdk-checksum-algorithm", "CRC32C")],
        )
        .await;
    assert_eq!(r5a.status, StatusCode::OK, "streaming signed CRC32C failed: {}", r5a.text());
    assert_eq!(r5a.header("x-amz-checksum-crc32c"), Some(crc32c_b64.as_str()));

    // 5b. STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER with SHA256
    let d5b = deterministic_bytes(17, 65_537);
    let sha256_b64 = ChecksumAlgorithm::Sha256.hash_base64(&d5b);
    let mut trailers_sha256 = BTreeMap::new();
    trailers_sha256.insert("x-amz-checksum-sha256".into(), sha256_b64.clone());
    let r5b = admin
        .streaming_put(
            "/sig-bkt/stream-signed-sha256.bin",
            &[&d5b[..10_000], &d5b[10_000..]],
            true,
            &trailers_sha256,
            &[("x-amz-sdk-checksum-algorithm", "SHA256")],
        )
        .await;
    assert_eq!(r5b.status, StatusCode::OK, "streaming signed SHA256 failed: {}", r5b.text());
    assert_eq!(r5b.header("x-amz-checksum-sha256"), Some(sha256_b64.as_str()));

    // Negative: corrupted trailer checksum MUST return 400 BadDigest!
    let mut bad_trailers = BTreeMap::new();
    bad_trailers.insert(
        "x-amz-checksum-crc64nvme".into(),
        ChecksumAlgorithm::Crc64Nvme.hash_base64(b"wrong-payload"),
    );
    let r_bad_trailer = admin
        .streaming_put(
            "/sig-bkt/bad-trailer.bin",
            &[&d4a[..]],
            false,
            &bad_trailers,
            &[("x-amz-sdk-checksum-algorithm", "CRC64NVME")],
        )
        .await;
    assert_eq!(
        r_bad_trailer.status,
        StatusCode::BAD_REQUEST,
        "corrupted trailer must return 400, got {} {}",
        r_bad_trailer.status,
        r_bad_trailer.text()
    );
    assert!(
        r_bad_trailer.text().contains("BadDigest"),
        "expected BadDigest XML, got {}",
        r_bad_trailer.text()
    );

    // Negative: wrong secret -> 403 SignatureDoesNotMatch; unknown AK -> 403 InvalidAccessKeyId.
    let bad_secret = admin.with_creds("AKADMIN", "WRONG-SECRET");
    let r_bad_sig = bad_secret
        .signed_req(Method::GET, "/sig-bkt/signed.bin", &[], Vec::new())
        .await;
    assert_eq!(r_bad_sig.status, StatusCode::FORBIDDEN);
    assert!(r_bad_sig.text().contains("SignatureDoesNotMatch"));

    let unknown_ak = admin.with_creds("AKUNKNOWN", "SKUNKNOWN");
    let r_bad_ak = unknown_ak
        .signed_req(Method::GET, "/sig-bkt/signed.bin", &[], Vec::new())
        .await;
    assert_eq!(r_bad_ak.status, StatusCode::FORBIDDEN);
    assert!(r_bad_ak.text().contains("InvalidAccessKeyId"));

    // Presigned PUT + Presigned GET + Expired Presigned URL.
    let now = OffsetDateTime::now_utc();
    let presign_put_uri = presign_url(
        "PUT",
        &admin.host,
        "/sig-bkt/presigned.txt",
        &[],
        "AKADMIN",
        "SKADMIN",
        TEST_REGION,
        now,
        300,
    )
    .expect("presign PUT");
    let presign_data = b"uploaded via presigned PUT URL".to_vec();
    let r_pput = admin
        .anonymous_req(Method::PUT, &presign_put_uri, &[], presign_data.clone())
        .await;
    assert_eq!(r_pput.status, StatusCode::OK, "presigned PUT failed: {}", r_pput.text());

    let presign_get_uri = presign_url(
        "GET",
        &admin.host,
        "/sig-bkt/presigned.txt",
        &[],
        "AKADMIN",
        "SKADMIN",
        TEST_REGION,
        now,
        300,
    )
    .expect("presign GET");
    let r_pget = admin
        .anonymous_req(Method::GET, &presign_get_uri, &[], Vec::new())
        .await;
    assert_eq!(r_pget.status, StatusCode::OK);
    assert_eq!(r_pget.body, presign_data);

    let expired_uri = presign_url(
        "GET",
        &admin.host,
        "/sig-bkt/presigned.txt",
        &[],
        "AKADMIN",
        "SKADMIN",
        TEST_REGION,
        now - time::Duration::seconds(600),
        60,
    )
    .expect("expired presign GET");
    let r_exp = admin
        .anonymous_req(Method::GET, &expired_uri, &[], Vec::new())
        .await;
    assert_eq!(r_exp.status, StatusCode::FORBIDDEN);
    assert!(r_exp.text().contains("AccessDenied"));

    // Virtual-Host-Style (`Host: mybucket.s3.dtfs.local:<port>`) PUT/GET/HEAD/LIST/DELETE!
    let vhost_host = format!("mybucket.s3.dtfs.local:{}", cluster.gateway_handle.addr.port());
    let vhost = admin.with_host(&vhost_host);
    assert_eq!(
        vhost.signed_req(Method::PUT, "/", &[], Vec::new()).await.status,
        StatusCode::OK
    );
    let v_body = b"virtual-host-style payload".to_vec();
    assert_eq!(
        vhost
            .signed_req(Method::PUT, "/sub/vh.txt", &[], v_body.clone())
            .await
            .status,
        StatusCode::OK
    );
    let v_head = vhost
        .signed_req(Method::HEAD, "/sub/vh.txt", &[], Vec::new())
        .await;
    assert_eq!(v_head.status, StatusCode::OK);
    assert_eq!(v_head.header("content-length"), Some("26"));
    let v_get = vhost
        .signed_req(Method::GET, "/sub/vh.txt", &[], Vec::new())
        .await;
    assert_eq!(v_get.status, StatusCode::OK);
    assert_eq!(v_get.body, v_body);
    let v_list = vhost
        .signed_req(Method::GET, "/?list-type=2", &[], Vec::new())
        .await;
    assert_eq!(v_list.status, StatusCode::OK);
    assert!(v_list.text().contains("<Key>sub/vh.txt</Key>"));
    assert_eq!(
        vhost
            .signed_req(Method::DELETE, "/sub/vh.txt", &[], Vec::new())
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        vhost
            .signed_req(Method::DELETE, "/", &[], Vec::new())
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    // Multi-user ACL isolation (User A uid=1001 vs User B uid=1002).
    // Admin creates `/acl-priv` (0700 owned by 1001:1001) and `/acl-shared` (0755 owned by 1001:1001).
    let priv_dir = server_rpc(
        cluster.server_listen,
        "admin-bearer-tok",
        "mkdir",
        serde_json::json!({ "path": "/acl-priv", "mode": 0o700, "uid": 1001, "gid": 1001 }),
    )
    .await;
    let priv_ino = priv_dir["result"]["ino"].as_u64().unwrap();
    let _ = server_rpc(
        cluster.server_listen,
        "admin-bearer-tok",
        "setattr",
        serde_json::json!({ "ino": priv_ino, "uid": 1001, "gid": 1001, "mode": 0o700 }),
    )
    .await;

    let shared_dir = server_rpc(
        cluster.server_listen,
        "admin-bearer-tok",
        "mkdir",
        serde_json::json!({ "path": "/acl-shared", "mode": 0o755, "uid": 1001, "gid": 1001 }),
    )
    .await;
    let shared_ino = shared_dir["result"]["ino"].as_u64().unwrap();
    let _ = server_rpc(
        cluster.server_listen,
        "admin-bearer-tok",
        "setattr",
        serde_json::json!({ "ino": shared_ino, "uid": 1001, "gid": 1001, "mode": 0o755 }),
    )
    .await;

    // User A creates files in both buckets.
    assert_eq!(
        usera
            .signed_req(Method::PUT, "/acl-priv/secret.txt", &[], b"top-secret".to_vec())
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        usera
            .signed_req(Method::PUT, "/acl-shared/owned.txt", &[], b"usera-owned".to_vec())
            .await
            .status,
        StatusCode::OK
    );

    // User B is blocked from User A's private bucket completely (`403`).
    assert_eq!(
        userb
            .signed_req(Method::GET, "/acl-priv/secret.txt", &[], Vec::new())
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        userb
            .signed_req(Method::PUT, "/acl-priv/intrude.txt", &[], b"nope".to_vec())
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    // In User A's 0755 dir, User B can read User A's 0644 file, but CANNOT overwrite or delete it!
    let b_read = userb
        .signed_req(Method::GET, "/acl-shared/owned.txt", &[], Vec::new())
        .await;
    assert_eq!(b_read.status, StatusCode::OK);
    assert_eq!(b_read.body, b"usera-owned");

    assert_eq!(
        userb
            .signed_req(Method::PUT, "/acl-shared/owned.txt", &[], b"tamper".to_vec())
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        userb
            .signed_req(Method::DELETE, "/acl-shared/owned.txt", &[], Vec::new())
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    // Anonymous prefix rule on `/public-bucket/pub/`.
    assert_eq!(
        admin
            .signed_req(Method::PUT, "/public-bucket", &[], Vec::new())
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        admin
            .signed_req(
                Method::PUT,
                "/public-bucket/pub/hello.txt",
                &[],
                b"public-ok".to_vec()
            )
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        admin
            .signed_req(
                Method::PUT,
                "/public-bucket/secret/x",
                &[],
                b"private-secret".to_vec()
            )
            .await
            .status,
        StatusCode::OK
    );

    // Anonymous GET + HEAD under `/public-bucket/pub/` succeed.
    let anon_get = admin
        .anonymous_req(Method::GET, "/public-bucket/pub/hello.txt", &[], Vec::new())
        .await;
    assert_eq!(anon_get.status, StatusCode::OK);
    assert_eq!(anon_get.body, b"public-ok");

    let anon_head = admin
        .anonymous_req(Method::HEAD, "/public-bucket/pub/hello.txt", &[], Vec::new())
        .await;
    assert_eq!(anon_head.status, StatusCode::OK);

    // Anonymous write under `/public-bucket/pub/` -> 403.
    let anon_put = admin
        .anonymous_req(
            Method::PUT,
            "/public-bucket/pub/evil.txt",
            &[],
            b"evil".to_vec(),
        )
        .await;
    assert_eq!(anon_put.status, StatusCode::FORBIDDEN);

    // Anonymous sibling prefix `/public-bucket/secret/x` -> 403.
    let anon_sib = admin
        .anonymous_req(Method::GET, "/public-bucket/secret/x", &[], Vec::new())
        .await;
    assert_eq!(anon_sib.status, StatusCode::FORBIDDEN);

    // Anonymous path traversal `/public-bucket/pub/../secret/x` -> 400 or 403!
    let anon_trav = admin
        .anonymous_req(
            Method::GET,
            "/public-bucket/pub/../secret/x",
            &[],
            Vec::new(),
        )
        .await;
    assert!(
        anon_trav.status == StatusCode::BAD_REQUEST || anon_trav.status == StatusCode::FORBIDDEN,
        "path traversal must return 400 or 403, got {} {}",
        anon_trav.status,
        anon_trav.text()
    );
}

// ============================================================================
// Test 3: ListObjectsV1 & V2 UTF-8 Order, Pagination, Concurrent Insert, Dir Markers (`P0-5`)
// ============================================================================

#[tokio::test]
async fn s3_e2e_list_v1_v2_utf8_order_pagination_and_dir_markers() {
    let cluster = LocalTestCluster::start("list-order-markers", |_| {}).await;
    let s3 = cluster.admin_client();

    assert_eq!(
        s3.signed_req(Method::PUT, "/list-bkt", &[], Vec::new())
            .await
            .status,
        StatusCode::OK
    );

    // Populate keys that trigger the classic S3 ASCII/UTF-8 byte-order trap:
    // '-' (0x2D) < '.' (0x2E) < '/' (0x2F) < '0' (0x30)
    for (uri, payload) in [
        ("/list-bkt/foo-1", b"1".as_slice()),
        ("/list-bkt/foo.txt", b"2".as_slice()),
        ("/list-bkt/foo/a", b"3".as_slice()),
        ("/list-bkt/foo/b", b"4".as_slice()),
        ("/list-bkt/foo0", b"5".as_slice()),
        ("/list-bkt/a%20b/hello%20%E4%B8%96%E7%95%8C.txt", b"utf8".as_slice()),
    ] {
        let r = s3.signed_req(Method::PUT, uri, &[], payload.to_vec()).await;
        assert_eq!(r.status, StatusCode::OK, "PUT {uri} failed: {}", r.text());
    }

    // 0-byte directory marker `PUT /list-bkt/empty-dir/` -> 200; HEAD/GET -> 200, Content-Length: 0.
    let dm_put = s3
        .signed_req(Method::PUT, "/list-bkt/empty-dir/", &[], Vec::new())
        .await;
    assert_eq!(dm_put.status, StatusCode::OK, "dir marker PUT failed: {}", dm_put.text());

    let dm_head = s3
        .signed_req(Method::HEAD, "/list-bkt/empty-dir/", &[], Vec::new())
        .await;
    assert_eq!(dm_head.status, StatusCode::OK);
    assert_eq!(dm_head.header("content-length"), Some("0"));

    let dm_get = s3
        .signed_req(Method::GET, "/list-bkt/empty-dir/", &[], Vec::new())
        .await;
    assert_eq!(dm_get.status, StatusCode::OK);
    assert_eq!(dm_get.header("content-length"), Some("0"));
    assert!(dm_get.body.is_empty());

    // Non-zero directory marker MUST be rejected with 400!
    let bad_dm = s3
        .signed_req(Method::PUT, "/list-bkt/bad-dir/", &[], b"not-empty".to_vec())
        .await;
    assert_eq!(
        bad_dm.status,
        StatusCode::BAD_REQUEST,
        "non-zero dir marker must return 400, got {} {}",
        bad_dm.status,
        bad_dm.text()
    );

    // Helper: paginate ListObjectsV2 with delimiter="/" and given max-keys.
    async fn paginate_v2(
        s3: &S3Client,
        max_keys: usize,
        inject_concurrent_after_page1: bool,
    ) -> Vec<String> {
        let mut all = Vec::new();
        let mut token: Option<String> = None;
        let mut pages = 0usize;
        loop {
            pages += 1;
            let mut uri = format!("/list-bkt?list-type=2&delimiter=%2F&max-keys={max_keys}");
            if let Some(ref t) = token {
                let encoded = dtfs_s3::addressing::uri_encode(t);
                uri.push_str(&format!("&continuation-token={encoded}"));
            }
            let resp = s3.signed_req(Method::GET, &uri, &[], Vec::new()).await;
            assert_eq!(resp.status, StatusCode::OK, "ListV2 failed: {}", resp.text());
            let xml = resp.text();
            let (_, _, mut merged) = extract_list_entries(&xml);
            assert!(
                merged.len() <= max_keys,
                "page exceeded max-keys={max_keys}: {merged:?}"
            );
            // Within a single S3 XML page, `<Contents>` precedes `<CommonPrefixes>` per AWS S3 XML schema;
            // sorting within the page preserves exact cross-page monotonicity check (and is a no-op for max-keys=1).
            merged.sort();
            all.extend(merged);

            if inject_concurrent_after_page1 && pages == 1 {
                let ins = s3
                    .signed_req(
                        Method::PUT,
                        "/list-bkt/zzz-concurrent/inserted.txt",
                        &[],
                        b"concurrent".to_vec(),
                    )
                    .await;
                assert_eq!(ins.status, StatusCode::OK);
            }

            let truncated = xml_first_tag(&xml, "IsTruncated").as_deref() == Some("true");
            if !truncated {
                break;
            }
            token = xml_first_tag(&xml, "NextContinuationToken");
            assert!(token.is_some(), "truncated V2 page missing NextContinuationToken");
            assert!(pages < 50, "ListV2 pagination loop did not terminate");
        }
        all
    }

    // Helper: paginate ListObjectsV1 with delimiter="/" and given max-keys.
    async fn paginate_v1(s3: &S3Client, max_keys: usize) -> Vec<String> {
        let mut all = Vec::new();
        let mut marker: Option<String> = None;
        let mut pages = 0usize;
        loop {
            pages += 1;
            let mut uri = format!("/list-bkt?delimiter=%2F&max-keys={max_keys}");
            if let Some(ref m) = marker {
                let encoded = dtfs_s3::addressing::uri_encode(m);
                uri.push_str(&format!("&marker={encoded}"));
            }
            let resp = s3.signed_req(Method::GET, &uri, &[], Vec::new()).await;
            assert_eq!(resp.status, StatusCode::OK, "ListV1 failed: {}", resp.text());
            let xml = resp.text();
            let (_, _, mut merged) = extract_list_entries(&xml);
            assert!(
                merged.len() <= max_keys,
                "V1 page exceeded max-keys={max_keys}: {merged:?}"
            );
            merged.sort();
            all.extend(merged);

            let truncated = xml_first_tag(&xml, "IsTruncated").as_deref() == Some("true");
            if !truncated {
                break;
            }
            marker = xml_first_tag(&xml, "NextMarker");
            assert!(marker.is_some(), "truncated V1 page missing NextMarker");
            assert!(pages < 50, "ListV1 pagination loop did not terminate");
        }
        all
    }

    let expected_top = vec![
        "a b/".to_owned(),
        "empty-dir/".to_owned(),
        "foo-1".to_owned(),
        "foo.txt".to_owned(),
        "foo/".to_owned(),
        "foo0".to_owned(),
    ];

    // Verify exact AWS S3 UTF-8 order on ListV2 max-keys=1 & max-keys=2 AND ListV1 max-keys=1 & max-keys=2.
    assert_eq!(paginate_v2(&s3, 1, false).await, expected_top);
    assert_eq!(paginate_v2(&s3, 2, false).await, expected_top);
    assert_eq!(paginate_v1(&s3, 1).await, expected_top);
    assert_eq!(paginate_v1(&s3, 2).await, expected_top);

    // Concurrent insert between pages while paginating max-keys=1: zero skipped, zero duplicated!
    let mut expected_with_concurrent = expected_top.clone();
    expected_with_concurrent.push("zzz-concurrent/".to_owned());
    let concurrent_res = paginate_v2(&s3, 1, true).await;
    assert_eq!(concurrent_res, expected_with_concurrent);
    let uniq: HashSet<&String> = concurrent_res.iter().collect();
    assert_eq!(uniq.len(), concurrent_res.len(), "no duplicate keys allowed");

    // `prefix="foo"` with `delimiter="/"` -> exact order `"foo-1" < "foo.txt" < "foo/" < "foo0"`.
    // Verify with max-keys=1 so every single entry's server-side UTF-8 order is asserted directly without sorting.
    let mut foo_order = Vec::new();
    let mut foo_tok: Option<String> = None;
    loop {
        let mut uri = "/list-bkt?list-type=2&prefix=foo&delimiter=%2F&max-keys=1".to_owned();
        if let Some(ref t) = foo_tok {
            uri.push_str(&format!(
                "&continuation-token={}",
                dtfs_s3::addressing::uri_encode(t)
            ));
        }
        let pref_foo = s3.signed_req(Method::GET, &uri, &[], Vec::new()).await;
        assert_eq!(pref_foo.status, StatusCode::OK);
        let xml = pref_foo.text();
        let (_, _, page) = extract_list_entries(&xml);
        foo_order.extend(page);
        if xml_first_tag(&xml, "IsTruncated").as_deref() != Some("true") {
            break;
        }
        foo_tok = xml_first_tag(&xml, "NextContinuationToken");
    }
    assert_eq!(
        foo_order,
        vec!["foo-1", "foo.txt", "foo/", "foo0"],
        "strict AWS S3 UTF-8 order violated"
    );

    // `prefix="foo/"` with `delimiter="/"` -> `["foo/a", "foo/b"]`.
    let pref_foo_slash = s3
        .signed_req(
            Method::GET,
            "/list-bkt?list-type=2&prefix=foo%2F&delimiter=%2F",
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(pref_foo_slash.status, StatusCode::OK);
    let (foo_children, _, _) = extract_list_entries(&pref_foo_slash.text());
    assert_eq!(foo_children, vec!["foo/a", "foo/b"]);

    // `start-after=foo.txt` with `delimiter="/"` -> excludes `foo-1` & `foo.txt`.
    let start_after = s3
        .signed_req(
            Method::GET,
            "/list-bkt?list-type=2&delimiter=%2F&start-after=foo.txt",
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(start_after.status, StatusCode::OK);
    let (_, _, mut after_entries) = extract_list_entries(&start_after.text());
    after_entries.sort();
    assert_eq!(after_entries, vec!["foo/", "foo0", "zzz-concurrent/"]);

    // `encoding-type=url` on non-ASCII + space key!
    let enc_url = s3
        .signed_req(
            Method::GET,
            "/list-bkt?list-type=2&prefix=a%20b%2F&encoding-type=url",
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(enc_url.status, StatusCode::OK);
    let enc_xml = enc_url.text();
    assert!(enc_xml.contains("<EncodingType>url</EncodingType>"));
    let enc_keys = xml_tag_values(&enc_xml, "Key");
    assert_eq!(enc_keys.len(), 1);
    let decoded_key = percent_decode_simple(&enc_keys[0].replace('+', "%20"));
    assert_eq!(decoded_key, "a b/hello 世界.txt");
    assert!(
        enc_keys[0].contains("%E4%B8%96%E7%95%8C"),
        "UTF-8 bytes must be percent-encoded under encoding-type=url, got {}",
        enc_keys[0]
    );

    // `fetch-owner=true` on ListObjectsV2.
    let with_owner = s3
        .signed_req(
            Method::GET,
            "/list-bkt?list-type=2&prefix=foo/&fetch-owner=true",
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(with_owner.status, StatusCode::OK);
    assert!(with_owner.text().contains("<Owner><ID>0</ID>"));
}

// ============================================================================
// Test 4: Range, Conditionals, 16-Way CAS Race, O(1) COW CopyObject, DeleteObjects
// ============================================================================

#[tokio::test]
async fn s3_e2e_range_conditionals_copy_cow_and_batch_delete() {
    let cluster = LocalTestCluster::start("range-cas-copy-del", |_| {}).await;
    let s3 = cluster.admin_client();

    assert_eq!(
        s3.signed_req(Method::PUT, "/src-bkt", &[], Vec::new()).await.status,
        StatusCode::OK
    );
    assert_eq!(
        s3.signed_req(Method::PUT, "/dst-bkt", &[], Vec::new()).await.status,
        StatusCode::OK
    );

    let data = deterministic_bytes(41, 1024);
    let put_r = s3
        .signed_req(Method::PUT, "/src-bkt/range.bin", &[], data.clone())
        .await;
    assert_eq!(put_r.status, StatusCode::OK);
    let etag = put_r.header("etag").unwrap().to_owned();

    // 0-byte object for 0-byte Range test.
    assert_eq!(
        s3.signed_req(Method::PUT, "/src-bkt/zero.bin", &[], Vec::new())
            .await
            .status,
        StatusCode::OK
    );

    // Byte Range tests:
    let r0 = s3
        .signed_req(Method::GET, "/src-bkt/range.bin", &[("range", "bytes=0-0")], Vec::new())
        .await;
    assert_eq!(r0.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(r0.header("content-range"), Some("bytes 0-0/1024"));
    assert_eq!(r0.body, &data[0..=0]);

    let r1 = s3
        .signed_req(Method::GET, "/src-bkt/range.bin", &[("range", "bytes=10-99")], Vec::new())
        .await;
    assert_eq!(r1.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(r1.header("content-range"), Some("bytes 10-99/1024"));
    assert_eq!(r1.body, &data[10..=99]);

    let r2 = s3
        .signed_req(Method::GET, "/src-bkt/range.bin", &[("range", "bytes=100-")], Vec::new())
        .await;
    assert_eq!(r2.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(r2.header("content-range"), Some("bytes 100-1023/1024"));
    assert_eq!(r2.body, &data[100..]);

    let r3 = s3
        .signed_req(Method::GET, "/src-bkt/range.bin", &[("range", "bytes=-50")], Vec::new())
        .await;
    assert_eq!(r3.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(r3.header("content-range"), Some("bytes 974-1023/1024"));
    assert_eq!(r3.body, &data[1024 - 50..]);

    let r_oob = s3
        .signed_req(Method::GET, "/src-bkt/range.bin", &[("range", "bytes=999999-")], Vec::new())
        .await;
    assert_eq!(r_oob.status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(r_oob.header("content-range"), Some("bytes */1024"));
    assert!(r_oob.text().contains("InvalidRange"));

    let r_zero = s3
        .signed_req(Method::GET, "/src-bkt/zero.bin", &[("range", "bytes=0-0")], Vec::new())
        .await;
    assert_eq!(r_zero.status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(r_zero.header("content-range"), Some("bytes */0"));

    // response-content-type & response-content-disposition overrides.
    let ovr = s3
        .signed_req(
            Method::GET,
            "/src-bkt/range.bin?response-content-type=text%2Fcsv&response-content-disposition=attachment%3B%20filename%3D%22out.csv%22",
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(ovr.status, StatusCode::OK);
    assert_eq!(ovr.header("content-type"), Some("text/csv"));
    assert_eq!(
        ovr.header("content-disposition"),
        Some("attachment; filename=\"out.csv\"")
    );

    // Conditionals on GET / HEAD / PUT.
    let past_http_date = "Wed, 01 Jan 2020 00:00:00 GMT";
    let future_http_date = "Wed, 01 Jan 2035 00:00:00 GMT";

    assert_eq!(
        s3.signed_req(Method::GET, "/src-bkt/range.bin", &[("if-match", &etag)], Vec::new())
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        s3.signed_req(
            Method::GET,
            "/src-bkt/range.bin",
            &[("if-match", "\"wrong-etag\"")],
            Vec::new()
        )
        .await
        .status,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        s3.signed_req(
            Method::GET,
            "/src-bkt/range.bin",
            &[("if-none-match", &etag)],
            Vec::new()
        )
        .await
        .status,
        StatusCode::NOT_MODIFIED
    );
    assert_eq!(
        s3.signed_req(
            Method::HEAD,
            "/src-bkt/range.bin",
            &[("if-none-match", &etag)],
            Vec::new()
        )
        .await
        .status,
        StatusCode::NOT_MODIFIED
    );
    assert_eq!(
        s3.signed_req(
            Method::GET,
            "/src-bkt/range.bin",
            &[("if-modified-since", past_http_date)],
            Vec::new()
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        s3.signed_req(
            Method::GET,
            "/src-bkt/range.bin",
            &[("if-modified-since", future_http_date)],
            Vec::new()
        )
        .await
        .status,
        StatusCode::NOT_MODIFIED
    );
    assert_eq!(
        s3.signed_req(
            Method::GET,
            "/src-bkt/range.bin",
            &[("if-unmodified-since", future_http_date)],
            Vec::new()
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        s3.signed_req(
            Method::GET,
            "/src-bkt/range.bin",
            &[("if-unmodified-since", past_http_date)],
            Vec::new()
        )
        .await
        .status,
        StatusCode::PRECONDITION_FAILED
    );
    // Conditional PUT: If-Match mismatch -> 412; If-Match matching -> 200.
    assert_eq!(
        s3.signed_req(
            Method::PUT,
            "/src-bkt/range.bin",
            &[("if-match", "\"stale\"")],
            data.clone()
        )
        .await
        .status,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        s3.signed_req(
            Method::PUT,
            "/src-bkt/range.bin",
            &[("if-match", &etag)],
            data.clone()
        )
        .await
        .status,
        StatusCode::OK
    );

    // 16-way concurrent `If-None-Match: *` CAS race on the exact same new key!
    let mut tasks = Vec::new();
    for worker in 0..16u8 {
        let client = s3.clone();
        tasks.push(tokio::spawn(async move {
            let payload = deterministic_bytes(100 + worker, 4096);
            let resp = client
                .signed_req(
                    Method::PUT,
                    "/src-bkt/cas-race.bin",
                    &[("if-none-match", "*")],
                    payload.clone(),
                )
                .await;
            (worker, resp.status, payload)
        }));
    }
    let mut winners = Vec::new();
    let mut failed_412 = 0usize;
    for t in tasks {
        let (worker, status, payload) = t.await.unwrap();
        match status {
            StatusCode::OK => winners.push((worker, payload)),
            StatusCode::PRECONDITION_FAILED => failed_412 += 1,
            other => panic!("unexpected CAS race status for worker {worker}: {other}"),
        }
    }
    assert_eq!(winners.len(), 1, "EXACTLY 1 writer must win 16-way If-None-Match:* CAS");
    assert_eq!(failed_412, 15, "EXACTLY 15 writers must receive 412 PreconditionFailed");
    let persisted = s3
        .signed_req(Method::GET, "/src-bkt/cas-race.bin", &[], Vec::new())
        .await;
    assert_eq!(persisted.status, StatusCode::OK);
    assert_eq!(persisted.body, winners[0].1, "winner's exact bytes must be persisted");

    // O(1) COW CopyObject on a 12 MiB object across buckets!
    let big12m = deterministic_bytes(55, 12 * MIB);
    let big12m_sha = sha256_hex(&big12m);
    let put_big = s3
        .signed_req(
            Method::PUT,
            "/src-bkt/big12m.bin",
            &[
                ("content-type", "application/x-cow-orig"),
                ("x-amz-meta-tag", "orig-meta"),
            ],
            big12m,
        )
        .await;
    assert_eq!(put_big.status, StatusCode::OK);
    let src_etag = put_big.header("etag").unwrap().to_owned();

    let bos_put_before_copy = cluster
        .gateway()
        .metrics()
        .bos_put_bytes
        .load(Ordering::Relaxed);

    // Cross-bucket COPY directive (default): 0 BOS PUT bytes!
    let cp_copy = s3
        .signed_req(
            Method::PUT,
            "/dst-bkt/big12m-copy.bin",
            &[
                ("x-amz-copy-source", "/src-bkt/big12m.bin"),
                ("x-amz-metadata-directive", "COPY"),
            ],
            Vec::new(),
        )
        .await;
    assert_eq!(cp_copy.status, StatusCode::OK, "CopyObject COPY failed: {}", cp_copy.text());
    assert!(cp_copy.text().contains("<CopyObjectResult"));
    assert_eq!(
        cluster
            .gateway()
            .metrics()
            .bos_put_bytes
            .load(Ordering::Relaxed)
            - bos_put_before_copy,
        0,
        "O(1) COW CopyObject MUST write 0 bytes to BOS!"
    );
    let cp_get = s3
        .signed_req(Method::GET, "/dst-bkt/big12m-copy.bin", &[], Vec::new())
        .await;
    assert_eq!(cp_get.status, StatusCode::OK);
    assert_eq!(sha256_hex(&cp_get.body), big12m_sha);
    assert_eq!(cp_get.header("content-type"), Some("application/x-cow-orig"));
    assert_eq!(cp_get.header("x-amz-meta-tag"), Some("orig-meta"));

    // REPLACE metadata directive: 0 BOS PUT bytes, new metadata!
    let cp_replace = s3
        .signed_req(
            Method::PUT,
            "/dst-bkt/big12m-replace.bin",
            &[
                ("x-amz-copy-source", "/src-bkt/big12m.bin"),
                ("x-amz-metadata-directive", "REPLACE"),
                ("content-type", "text/plain"),
                ("x-amz-meta-tag", "replaced-meta"),
            ],
            Vec::new(),
        )
        .await;
    assert_eq!(cp_replace.status, StatusCode::OK);
    assert_eq!(
        cluster
            .gateway()
            .metrics()
            .bos_put_bytes
            .load(Ordering::Relaxed)
            - bos_put_before_copy,
        0
    );
    let rep_head = s3
        .signed_req(Method::HEAD, "/dst-bkt/big12m-replace.bin", &[], Vec::new())
        .await;
    assert_eq!(rep_head.header("content-type"), Some("text/plain"));
    assert_eq!(rep_head.header("x-amz-meta-tag"), Some("replaced-meta"));

    // Self-copy with COPY -> 400; self-copy with REPLACE -> 200 updating xattrs atomically!
    let self_copy = s3
        .signed_req(
            Method::PUT,
            "/src-bkt/big12m.bin",
            &[
                ("x-amz-copy-source", "/src-bkt/big12m.bin"),
                ("x-amz-metadata-directive", "COPY"),
            ],
            Vec::new(),
        )
        .await;
    assert_eq!(
        self_copy.status,
        StatusCode::BAD_REQUEST,
        "self-copy with COPY must fail with 400, got {} {}",
        self_copy.status,
        self_copy.text()
    );

    let self_rep = s3
        .signed_req(
            Method::PUT,
            "/src-bkt/big12m.bin",
            &[
                ("x-amz-copy-source", "/src-bkt/big12m.bin"),
                ("x-amz-metadata-directive", "REPLACE"),
                ("content-type", "application/x-self-updated"),
                ("x-amz-meta-self", "atomic-ok"),
            ],
            Vec::new(),
        )
        .await;
    assert_eq!(self_rep.status, StatusCode::OK, "self-copy REPLACE failed: {}", self_rep.text());
    let self_head = s3
        .signed_req(Method::HEAD, "/src-bkt/big12m.bin", &[], Vec::new())
        .await;
    assert_eq!(
        self_head.header("content-type"),
        Some("application/x-self-updated")
    );
    assert_eq!(self_head.header("x-amz-meta-self"), Some("atomic-ok"));
    let updated_src_etag = self_head.header("etag").unwrap().to_owned();

    // All 4 `x-amz-copy-source-if-*` headers!
    assert_eq!(
        s3.signed_req(
            Method::PUT,
            "/dst-bkt/cond-copy.bin",
            &[
                ("x-amz-copy-source", "/src-bkt/big12m.bin"),
                ("x-amz-copy-source-if-match", "\"wrong\""),
            ],
            Vec::new()
        )
        .await
        .status,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        s3.signed_req(
            Method::PUT,
            "/dst-bkt/cond-copy.bin",
            &[
                ("x-amz-copy-source", "/src-bkt/big12m.bin"),
                ("x-amz-copy-source-if-match", &updated_src_etag),
            ],
            Vec::new()
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        s3.signed_req(
            Method::PUT,
            "/dst-bkt/cond-copy.bin",
            &[
                ("x-amz-copy-source", "/src-bkt/big12m.bin"),
                ("x-amz-copy-source-if-none-match", &updated_src_etag),
            ],
            Vec::new()
        )
        .await
        .status,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        s3.signed_req(
            Method::PUT,
            "/dst-bkt/cond-copy.bin",
            &[
                ("x-amz-copy-source", "/src-bkt/big12m.bin"),
                ("x-amz-copy-source-if-none-match", &src_etag),
            ],
            Vec::new()
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        s3.signed_req(
            Method::PUT,
            "/dst-bkt/cond-copy.bin",
            &[
                ("x-amz-copy-source", "/src-bkt/big12m.bin"),
                ("x-amz-copy-source-if-modified-since", future_http_date),
            ],
            Vec::new()
        )
        .await
        .status,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        s3.signed_req(
            Method::PUT,
            "/dst-bkt/cond-copy.bin",
            &[
                ("x-amz-copy-source", "/src-bkt/big12m.bin"),
                ("x-amz-copy-source-if-modified-since", past_http_date),
            ],
            Vec::new()
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        s3.signed_req(
            Method::PUT,
            "/dst-bkt/cond-copy.bin",
            &[
                ("x-amz-copy-source", "/src-bkt/big12m.bin"),
                ("x-amz-copy-source-if-unmodified-since", past_http_date),
            ],
            Vec::new()
        )
        .await
        .status,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        s3.signed_req(
            Method::PUT,
            "/dst-bkt/cond-copy.bin",
            &[
                ("x-amz-copy-source", "/src-bkt/big12m.bin"),
                ("x-amz-copy-source-if-unmodified-since", future_http_date),
            ],
            Vec::new()
        )
        .await
        .status,
        StatusCode::OK
    );

    // `?versionId=` -> 501 NotImplemented (both in target URI and copy-source).
    assert_eq!(
        s3.signed_req(
            Method::GET,
            "/src-bkt/big12m.bin?versionId=v1",
            &[],
            Vec::new()
        )
        .await
        .status,
        StatusCode::NOT_IMPLEMENTED
    );
    assert_eq!(
        s3.signed_req(
            Method::PUT,
            "/dst-bkt/ver-copy.bin",
            &[("x-amz-copy-source", "/src-bkt/big12m.bin?versionId=v1")],
            Vec::new()
        )
        .await
        .status,
        StatusCode::NOT_IMPLEMENTED
    );

    // DeleteObjects batch delete (`POST /dst-bkt?delete`).
    let verbose_xml = b"<Delete><Object><Key>big12m-copy.bin</Key></Object><Object><Key>nonexistent-key.bin</Key></Object></Delete>".to_vec();
    let bad_md5 = STANDARD.encode([0u8; 16]);
    let bad_del = s3
        .signed_req(
            Method::POST,
            "/dst-bkt?delete",
            &[("content-md5", &bad_md5)],
            verbose_xml.clone(),
        )
        .await;
    assert_eq!(bad_del.status, StatusCode::BAD_REQUEST);
    assert!(bad_del.text().contains("BadDigest"));

    let good_md5 = STANDARD.encode(Md5::digest(&verbose_xml));
    let ok_del = s3
        .signed_req(
            Method::POST,
            "/dst-bkt?delete",
            &[("content-md5", &good_md5)],
            verbose_xml,
        )
        .await;
    assert_eq!(ok_del.status, StatusCode::OK, "DeleteObjects verbose failed: {}", ok_del.text());
    let del_keys = xml_tag_values(&ok_del.text(), "Key");
    assert!(del_keys.contains(&"big12m-copy.bin".to_owned()));
    assert!(del_keys.contains(&"nonexistent-key.bin".to_owned()));
    assert_eq!(
        s3.signed_req(Method::HEAD, "/dst-bkt/big12m-copy.bin", &[], Vec::new())
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    let quiet_xml = b"<Delete><Quiet>true</Quiet><Object><Key>big12m-replace.bin</Key></Object><Object><Key>cond-copy.bin</Key></Object></Delete>".to_vec();
    let quiet_md5 = STANDARD.encode(Md5::digest(&quiet_xml));
    let ok_quiet = s3
        .signed_req(
            Method::POST,
            "/dst-bkt?delete",
            &[("content-md5", &quiet_md5)],
            quiet_xml,
        )
        .await;
    assert_eq!(ok_quiet.status, StatusCode::OK);
    assert!(!ok_quiet.text().contains("<Deleted>"));
    assert!(!ok_quiet.text().contains("<Error>"));
    assert_eq!(
        s3.signed_req(Method::HEAD, "/dst-bkt/big12m-replace.bin", &[], Vec::new())
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

// ============================================================================
// Test 5: Multipart (Aligned O(1), Unaligned Re-Chunk, UploadPartCopy, Abort, Negatives)
// ============================================================================

#[tokio::test]
async fn s3_e2e_multipart_aligned_unaligned_copy_part_and_abort() {
    let cluster = LocalTestCluster::start("multipart-all", |_| {}).await;
    let admin = cluster.admin_client();
    let usera = cluster.usera_client();
    let userb = cluster.userb_client();

    // Create bucket owned by User A (mode 0755) so User A can create multipart uploads
    // and we can test User B cross-user rejection on User A's uploadId!
    let mp_dir = server_rpc(
        cluster.server_listen,
        "admin-bearer-tok",
        "mkdir",
        serde_json::json!({ "path": "/mp-bkt", "mode": 0o755, "uid": 1001, "gid": 1001 }),
    )
    .await;
    let mp_ino = mp_dir["result"]["ino"].as_u64().unwrap();
    let _ = server_rpc(
        cluster.server_listen,
        "admin-bearer-tok",
        "setattr",
        serde_json::json!({ "ino": mp_ino, "uid": 1001, "gid": 1001, "mode": 0o755 }),
    )
    .await;

    // 1. CreateMultipartUpload as User A.
    let init = usera
        .signed_req(
            Method::POST,
            "/mp-bkt/aligned.bin?uploads",
            &[
                ("content-type", "application/x-mp-test"),
                ("x-amz-meta-mp", "aligned-fast"),
            ],
            Vec::new(),
        )
        .await;
    assert_eq!(init.status, StatusCode::OK, "CreateMultipartUpload failed: {}", init.text());
    let upload_id = xml_first_tag(&init.text(), "UploadId").expect("UploadId in XML");

    // Invisibility before complete.
    assert_eq!(
        usera
            .signed_req(Method::GET, "/mp-bkt/aligned.bin", &[], Vec::new())
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // ListMultipartUploads lists active upload.
    let list_up = usera
        .signed_req(Method::GET, "/mp-bkt?uploads", &[], Vec::new())
        .await;
    assert_eq!(list_up.status, StatusCode::OK);
    assert!(list_up.text().contains(&upload_id));

    // Cross-user access by User B -> 403 AccessDenied!
    let b_list_parts = userb
        .signed_req(
            Method::GET,
            &format!("/mp-bkt/aligned.bin?uploadId={upload_id}"),
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(b_list_parts.status, StatusCode::FORBIDDEN);
    assert!(b_list_parts.text().contains("AccessDenied"));

    let b_abort = userb
        .signed_req(
            Method::DELETE,
            &format!("/mp-bkt/aligned.bin?uploadId={upload_id}"),
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(b_abort.status, StatusCode::FORBIDDEN);

    // Out-of-order concurrent parts: part 3 (1.5 MiB), part 1 (5 MiB), part 2 (5 MiB initial).
    let p1 = deterministic_bytes(61, 5 * MIB);
    let p2_old = deterministic_bytes(62, 5 * MIB);
    let p2_final = deterministic_bytes(63, 5 * MIB);
    let p3 = deterministic_bytes(64, MIB + MIB / 2);

    let uri_p3 = format!("/mp-bkt/aligned.bin?partNumber=3&uploadId={upload_id}");
    let uri_p1 = format!("/mp-bkt/aligned.bin?partNumber=1&uploadId={upload_id}");
    let uri_p2 = format!("/mp-bkt/aligned.bin?partNumber=2&uploadId={upload_id}");
    let (r3, r1, r2_old) = tokio::join!(
        usera.signed_req(Method::PUT, &uri_p3, &[], p3.clone()),
        usera.signed_req(Method::PUT, &uri_p1, &[], p1.clone()),
        usera.signed_req(Method::PUT, &uri_p2, &[], p2_old)
    );
    assert_eq!(r3.status, StatusCode::OK);
    assert_eq!(r1.status, StatusCode::OK);
    assert_eq!(r2_old.status, StatusCode::OK);
    let etag1 = r1.header("etag").unwrap().to_owned();
    let etag3 = r3.header("etag").unwrap().to_owned();

    // Retry-overwrite part 2!
    let r2 = usera
        .signed_req(
            Method::PUT,
            &format!("/mp-bkt/aligned.bin?partNumber=2&uploadId={upload_id}"),
            &[],
            p2_final.clone(),
        )
        .await;
    assert_eq!(r2.status, StatusCode::OK);
    let etag2 = r2.header("etag").unwrap().to_owned();
    assert_ne!(etag2, r2_old.header("etag").unwrap());

    // ListParts verifies parts [1, 2, 3] with updated part 2 ETag.
    let lp = usera
        .signed_req(
            Method::GET,
            &format!("/mp-bkt/aligned.bin?uploadId={upload_id}"),
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(lp.status, StatusCode::OK);
    assert_eq!(xml_tag_values(&lp.text(), "PartNumber"), vec!["1", "2", "3"]);

    // Negative Complete checks on active upload: InvalidPartOrder and InvalidPart.
    let bad_order_xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>2</PartNumber><ETag>{etag2}</ETag></Part><Part><PartNumber>1</PartNumber><ETag>{etag1}</ETag></Part></CompleteMultipartUpload>"
    );
    let r_bad_order = usera
        .signed_req(
            Method::POST,
            &format!("/mp-bkt/aligned.bin?uploadId={upload_id}"),
            &[],
            bad_order_xml.into_bytes(),
        )
        .await;
    assert_eq!(r_bad_order.status, StatusCode::BAD_REQUEST);
    assert!(r_bad_order.text().contains("InvalidPartOrder"));

    let bad_etag_xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"deadbeef\"</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{etag2}</ETag></Part><Part><PartNumber>3</PartNumber><ETag>{etag3}</ETag></Part></CompleteMultipartUpload>"
    );
    let r_bad_etag = usera
        .signed_req(
            Method::POST,
            &format!("/mp-bkt/aligned.bin?uploadId={upload_id}"),
            &[],
            bad_etag_xml.into_bytes(),
        )
        .await;
    assert_eq!(r_bad_etag.status, StatusCode::BAD_REQUEST);
    assert!(r_bad_etag.text().contains("InvalidPart"));

    // 1 MiB-aligned O(1) ZERO-COPY CompleteMultipartUpload!
    let bos_put_before_complete = cluster
        .gateway()
        .metrics()
        .bos_put_bytes
        .load(Ordering::Relaxed);
    let complete_xml = format!(
        "<CompleteMultipartUpload>\
         <Part><PartNumber>1</PartNumber><ETag>{etag1}</ETag></Part>\
         <Part><PartNumber>2</PartNumber><ETag>{etag2}</ETag></Part>\
         <Part><PartNumber>3</PartNumber><ETag>{etag3}</ETag></Part>\
         </CompleteMultipartUpload>"
    );
    let comp = usera
        .signed_req(
            Method::POST,
            &format!("/mp-bkt/aligned.bin?uploadId={upload_id}"),
            &[],
            complete_xml.into_bytes(),
        )
        .await;
    assert_eq!(comp.status, StatusCode::OK, "aligned Complete failed: {}", comp.text());
    assert_eq!(
        cluster
            .gateway()
            .metrics()
            .bos_put_bytes
            .load(Ordering::Relaxed)
            - bos_put_before_complete,
        0,
        "1 MiB-aligned CompleteMultipartUpload MUST write 0 BOS PUT bytes (O(1) fast path)!"
    );
    let final_etag = comp.header("etag").expect("complete ETag").to_owned();
    assert!(final_etag.contains('-'));

    // Verify full GET SHA-256 byte-for-byte.
    let mut expected_aligned = Vec::with_capacity(p1.len() + p2_final.len() + p3.len());
    expected_aligned.extend_from_slice(&p1);
    expected_aligned.extend_from_slice(&p2_final);
    expected_aligned.extend_from_slice(&p3);

    let full_get = usera
        .signed_req(Method::GET, "/mp-bkt/aligned.bin", &[], Vec::new())
        .await;
    assert_eq!(full_get.status, StatusCode::OK);
    assert_eq!(full_get.body.len(), expected_aligned.len());
    assert_eq!(sha256_hex(&full_get.body), sha256_hex(&expected_aligned));
    assert_eq!(full_get.header("x-amz-mp-parts-count"), Some("3"));

    // Verify `?partNumber=1`, `2`, `3` on GET and HEAD!
    for (pn, expected_part) in [(1, &p1), (2, &p2_final), (3, &p3)] {
        let g = usera
            .signed_req(
                Method::GET,
                &format!("/mp-bkt/aligned.bin?partNumber={pn}"),
                &[],
                Vec::new(),
            )
            .await;
        assert_eq!(g.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(g.header("x-amz-mp-parts-count"), Some("3"));
        assert_eq!(g.body.len(), expected_part.len());
        assert_eq!(sha256_hex(&g.body), sha256_hex(expected_part));

        let h = usera
            .signed_req(
                Method::HEAD,
                &format!("/mp-bkt/aligned.bin?partNumber={pn}"),
                &[],
                Vec::new(),
            )
            .await;
        assert_eq!(h.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(h.header("x-amz-mp-parts-count"), Some("3"));
        assert_eq!(
            h.header("content-length"),
            Some(expected_part.len().to_string().as_str())
        );
    }

    // Verify GetObjectAttributes returns ObjectSize, ETag, and ObjectParts!
    let attrs = usera
        .signed_req(
            Method::GET,
            "/mp-bkt/aligned.bin?attributes",
            &[(
                "x-amz-object-attributes",
                "ETag,ObjectSize,ObjectParts,StorageClass",
            )],
            Vec::new(),
        )
        .await;
    assert_eq!(attrs.status, StatusCode::OK, "GetObjectAttributes failed: {}", attrs.text());
    let attrs_xml = attrs.text();
    assert_eq!(
        xml_first_tag(&attrs_xml, "ObjectSize").as_deref(),
        Some(expected_aligned.len().to_string().as_str())
    );
    assert_eq!(xml_first_tag(&attrs_xml, "TotalPartsCount").as_deref(), Some("3"));
    assert_eq!(
        xml_tag_values(&attrs_xml, "Size"),
        vec![
            p1.len().to_string(),
            p2_final.len().to_string(),
            p3.len().to_string()
        ]
    );
    assert!(xml_first_tag(&attrs_xml, "ETag").is_some());

    // 2. Unaligned Complete: parts [5,000,000 B, 123,456 B] -> automatic boundary re-chunking!
    let init_u = admin
        .signed_req(Method::POST, "/mp-bkt/unaligned.bin?uploads", &[], Vec::new())
        .await;
    assert_eq!(init_u.status, StatusCode::OK);
    let uid_u = xml_first_tag(&init_u.text(), "UploadId").unwrap();
    // AWS S3 requires non-final parts >= 5 MiB (5,242,880 B); pick a valid
    // non-1MiB-aligned size above 5 MiB so boundary re-chunking is exercised.
    let up1 = deterministic_bytes(71, 5 * 1024 * 1024 + 123_456);
    let up2 = deterministic_bytes(72, 123_456);
    let ur1 = admin
        .signed_req(
            Method::PUT,
            &format!("/mp-bkt/unaligned.bin?partNumber=1&uploadId={uid_u}"),
            &[],
            up1.clone(),
        )
        .await;
    let ur2 = admin
        .signed_req(
            Method::PUT,
            &format!("/mp-bkt/unaligned.bin?partNumber=2&uploadId={uid_u}"),
            &[],
            up2.clone(),
        )
        .await;
    assert_eq!(ur1.status, StatusCode::OK);
    assert_eq!(ur2.status, StatusCode::OK);
    let comp_u_xml = format!(
        "<CompleteMultipartUpload>\
         <Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part>\
         <Part><PartNumber>2</PartNumber><ETag>{}</ETag></Part>\
         </CompleteMultipartUpload>",
        ur1.header("etag").unwrap(),
        ur2.header("etag").unwrap()
    );
    let comp_u = admin
        .signed_req(
            Method::POST,
            &format!("/mp-bkt/unaligned.bin?uploadId={uid_u}"),
            &[],
            comp_u_xml.into_bytes(),
        )
        .await;
    assert_eq!(comp_u.status, StatusCode::OK, "unaligned Complete failed: {}", comp_u.text());

    let mut expected_unaligned = Vec::with_capacity(up1.len() + up2.len());
    expected_unaligned.extend_from_slice(&up1);
    expected_unaligned.extend_from_slice(&up2);
    let got_u = admin
        .signed_req(Method::GET, "/mp-bkt/unaligned.bin", &[], Vec::new())
        .await;
    assert_eq!(got_u.status, StatusCode::OK);
    assert_eq!(got_u.body.len(), expected_unaligned.len());
    assert_eq!(sha256_hex(&got_u.body), sha256_hex(&expected_unaligned));

    // 3. UploadPartCopy: 1 MiB-aligned O(1) slice copy + unaligned byte-range copy!
    let init_c = admin
        .signed_req(Method::POST, "/mp-bkt/partcopy.bin?uploads", &[], Vec::new())
        .await;
    assert_eq!(init_c.status, StatusCode::OK);
    let uid_c = xml_first_tag(&init_c.text(), "UploadId").unwrap();

    let bos_before_aligned_copy = cluster
        .gateway()
        .metrics()
        .bos_put_bytes
        .load(Ordering::Relaxed);
    let cp_p1 = admin
        .signed_req(
            Method::PUT,
            &format!("/mp-bkt/partcopy.bin?partNumber=1&uploadId={uid_c}"),
            &[
                ("x-amz-copy-source", "/mp-bkt/aligned.bin"),
                ("x-amz-copy-source-range", "bytes=0-5242879"),
            ],
            Vec::new(),
        )
        .await;
    assert_eq!(cp_p1.status, StatusCode::OK, "aligned UploadPartCopy failed: {}", cp_p1.text());
    assert_eq!(
        cluster
            .gateway()
            .metrics()
            .bos_put_bytes
            .load(Ordering::Relaxed)
            - bos_before_aligned_copy,
        0,
        "1 MiB-aligned UploadPartCopy MUST write 0 bytes to BOS (O(1) slice copy)!"
    );
    let cp_e1 = xml_unescape_basic(&xml_first_tag(&cp_p1.text(), "ETag").unwrap());

    // Part 2: unaligned byte range `bytes=100-5242980`
    let cp_p2 = admin
        .signed_req(
            Method::PUT,
            &format!("/mp-bkt/partcopy.bin?partNumber=2&uploadId={uid_c}"),
            &[
                ("x-amz-copy-source", "/mp-bkt/aligned.bin"),
                ("x-amz-copy-source-range", "bytes=100-5242980"),
            ],
            Vec::new(),
        )
        .await;
    assert_eq!(cp_p2.status, StatusCode::OK, "unaligned UploadPartCopy failed: {}", cp_p2.text());
    let cp_e2 = xml_unescape_basic(&xml_first_tag(&cp_p2.text(), "ETag").unwrap());

    let comp_c_xml = format!(
        "<CompleteMultipartUpload>\
         <Part><PartNumber>1</PartNumber><ETag>{cp_e1}</ETag></Part>\
         <Part><PartNumber>2</PartNumber><ETag>{cp_e2}</ETag></Part>\
         </CompleteMultipartUpload>"
    );
    let comp_c = admin
        .signed_req(
            Method::POST,
            &format!("/mp-bkt/partcopy.bin?uploadId={uid_c}"),
            &[],
            comp_c_xml.into_bytes(),
        )
        .await;
    assert_eq!(comp_c.status, StatusCode::OK, "UploadPartCopy Complete failed: {}", comp_c.text());

    let mut expected_pc = Vec::new();
    expected_pc.extend_from_slice(&expected_aligned[0..=5_242_879]);
    expected_pc.extend_from_slice(&expected_aligned[100..=5_242_980]);
    let got_pc = admin
        .signed_req(Method::GET, "/mp-bkt/partcopy.bin", &[], Vec::new())
        .await;
    assert_eq!(got_pc.status, StatusCode::OK);
    assert_eq!(got_pc.body.len(), expected_pc.len());
    assert_eq!(sha256_hex(&got_pc.body), sha256_hex(&expected_pc));

    // 4. EntityTooSmall (< 5 MiB non-last part) -> 400 EntityTooSmall.
    let init_small = admin
        .signed_req(Method::POST, "/mp-bkt/small.bin?uploads", &[], Vec::new())
        .await;
    let uid_small = xml_first_tag(&init_small.text(), "UploadId").unwrap();
    let s1 = admin
        .signed_req(
            Method::PUT,
            &format!("/mp-bkt/small.bin?partNumber=1&uploadId={uid_small}"),
            &[],
            vec![0xAA; 1024],
        )
        .await;
    let s2 = admin
        .signed_req(
            Method::PUT,
            &format!("/mp-bkt/small.bin?partNumber=2&uploadId={uid_small}"),
            &[],
            vec![0xBB; 1024],
        )
        .await;
    let comp_small = admin
        .signed_req(
            Method::POST,
            &format!("/mp-bkt/small.bin?uploadId={uid_small}"),
            &[],
            format!(
                "<CompleteMultipartUpload>\
                 <Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part>\
                 <Part><PartNumber>2</PartNumber><ETag>{}</ETag></Part>\
                 </CompleteMultipartUpload>",
                s1.header("etag").unwrap(),
                s2.header("etag").unwrap()
            )
            .into_bytes(),
        )
        .await;
    assert_eq!(comp_small.status, StatusCode::BAD_REQUEST);
    assert!(comp_small.text().contains("EntityTooSmall"));

    // 5. AbortMultipartUpload -> 204, subsequent UploadPart -> 404 NoSuchUpload!
    let abort = admin
        .signed_req(
            Method::DELETE,
            &format!("/mp-bkt/small.bin?uploadId={uid_small}"),
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(abort.status, StatusCode::NO_CONTENT);

    let after_abort = admin
        .signed_req(
            Method::PUT,
            &format!("/mp-bkt/small.bin?partNumber=3&uploadId={uid_small}"),
            &[],
            vec![0xCC; 1024],
        )
        .await;
    assert_eq!(after_abort.status, StatusCode::NOT_FOUND);
    assert!(after_abort.text().contains("NoSuchUpload"));
}

// ============================================================================
// Test 6: 5-Shard Mock BOS S3 Backend + All Unsupported Subresources/Headers 501 (`UC-021 A5`)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_e2e_five_shard_mock_bos_and_unsupported_501() {
    let dir = TempDir::new("five-shard-bos");
    let mock_bos = MockBosServer::start().await;
    let bos_endpoint = format!("http://{}", mock_bos.addr);

    let listen_port = alloc_port();
    let coh_port = alloc_port();
    let server_listen: SocketAddr = format!("127.0.0.1:{listen_port}").parse().unwrap();
    let coherence_listen: SocketAddr = format!("127.0.0.1:{coh_port}").parse().unwrap();

    let cache_dir = dir.path.join("server-cache");
    std::fs::create_dir_all(&cache_dir).unwrap();

    let bos_prefix = "dtfs/s3-test-live";
    let targets: Vec<_> = (0..5)
        .map(|i| {
            serde_json::json!({
                "role": if i == 0 { "metadata-data" } else { "data" },
                "bucket": format!("dtfs-shard-{i}"),
                "prefix": bos_prefix,
                "endpoint": bos_endpoint,
                "region": "bj",
                "access_key_env": "MOCK_BOS_AK",
                "secret_key_env": "MOCK_BOS_SK"
            })
        })
        .collect();

    let server_cfg = serde_json::json!({
        "listen": server_listen.to_string(),
        "coherence_listen": coherence_listen.to_string(),
        "cache_dir": cache_dir,
        "s3": {
            "layout_epoch": 1,
            "targets": targets
        },
        "direct_bos": true,
        "metadata_only": true,
        "checkpoint_disabled": true,
        "workers": 8,
        "users": [
            {
                "username": "admin",
                "password_env": "DTFS_ADMIN_PW",
                "token_env": "DTFS_ADMIN_TOK",
                "uid": 0,
                "gid": 0
            }
        ]
    });
    let cfg_path = dir.path.join("server-bos.json");
    std::fs::write(&cfg_path, serde_json::to_vec_pretty(&server_cfg).unwrap()).unwrap();

    // Initialize the 5-shard BOS layout once via `dtfs-server --init-bos-layout`.
    let init_out = Command::new(dtfs_server_bin())
        .arg("--init-bos-layout")
        .arg(&cfg_path)
        .env("MOCK_BOS_AK", "mock-bos-ak")
        .env("MOCK_BOS_SK", "mock-bos-sk")
        .env("DTFS_ADMIN_PW", "admin-pw")
        .env("DTFS_ADMIN_TOK", "admin-tok")
        .output()
        .expect("run dtfs-server --init-bos-layout");
    assert!(
        init_out.status.success(),
        "dtfs-server --init-bos-layout failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&init_out.stdout),
        String::from_utf8_lossy(&init_out.stderr)
    );

    // Spawn real dtfs-server pointing at the 5-shard Mock BOS.
    let stderr_path = dir.path.join("server-bos.stderr");
    let stderr_file = std::fs::File::create(&stderr_path).unwrap();
    let child = Command::new(dtfs_server_bin())
        .arg(&cfg_path)
        .env("MOCK_BOS_AK", "mock-bos-ak")
        .env("MOCK_BOS_SK", "mock-bos-sk")
        .env("DTFS_ADMIN_PW", "admin-pw")
        .env("DTFS_ADMIN_TOK", "admin-tok")
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn dtfs-server with 5-shard mock BOS");
    let server = ServerGuard { child, stderr_path };
    wait_for_healthz(server_listen, &server).await;
    wait_for_healthz(coherence_listen, &server).await;

    // Spawn S3Gateway configured with BOS credentials.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let mut gw_cfg = S3GatewayConfig::default();
    gw_cfg.listen = gw_addr.to_string();
    gw_cfg.meta_endpoint = format!("http://{coherence_listen}");
    gw_cfg.coherence_stream_endpoint = Some(format!("http://{coherence_listen}"));
    gw_cfg.region = TEST_REGION.into();
    gw_cfg.admin_bearer_token = Some("admin-tok".into());
    gw_cfg.bos_access_key = Some("mock-bos-ak".into());
    gw_cfg.bos_secret_key = Some("mock-bos-sk".into());
    gw_cfg.credentials = vec![S3CredentialConfig {
        access_key: "AKADMIN".into(),
        secret_key_env: None,
        secret_key: Some("SKADMIN".into()),
        uid: 0,
        gid: 0,
        groups: vec![],
        dtfs_bearer_token_env: None,
        dtfs_bearer_token: Some("admin-tok".into()),
        is_admin: true,
    }];
    let resolved = gw_cfg.resolve_credentials().unwrap();
    let gateway = S3Gateway::new(resolved).unwrap();
    gateway.init_layout().await.unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let gw_serve = Arc::clone(&gateway);
    let gw_task = tokio::spawn(async move {
        let _ = gw_serve.serve(listener, shutdown_rx).await;
    });
    let _gw_guard = GatewayHandle {
        addr: gw_addr,
        gateway: Arc::clone(&gateway),
        shutdown_tx,
        task: Some(gw_task),
    };

    let s3 = S3Client::new(gw_addr, "AKADMIN", "SKADMIN");
    assert_eq!(
        s3.signed_req(Method::PUT, "/bos-bkt", &[], Vec::new()).await.status,
        StatusCode::OK
    );

    // Upload 20 distinct 1 MiB objects.
    let mut expected_shas: Vec<(String, String)> = Vec::new();
    for i in 0..20u8 {
        let key = format!("obj-{i:02}.bin");
        let payload = deterministic_bytes(200 + i, MIB);
        let sha = sha256_hex(&payload);
        let r = s3
            .signed_req(Method::PUT, &format!("/bos-bkt/{key}"), &[], payload)
            .await;
        assert_eq!(r.status, StatusCode::OK, "PUT {key} failed: {}", r.text());
        expected_shas.push((key, sha));
    }

    // Upload 10 MiB multipart object (2 x 5 MiB parts).
    let mp_init = s3
        .signed_req(Method::POST, "/bos-bkt/mp10m.bin?uploads", &[], Vec::new())
        .await;
    assert_eq!(mp_init.status, StatusCode::OK);
    let mp_uid = xml_first_tag(&mp_init.text(), "UploadId").unwrap();
    let mp_p1 = deterministic_bytes(230, 5 * MIB);
    let mp_p2 = deterministic_bytes(231, 5 * MIB);
    let r_p1 = s3
        .signed_req(
            Method::PUT,
            &format!("/bos-bkt/mp10m.bin?partNumber=1&uploadId={mp_uid}"),
            &[],
            mp_p1.clone(),
        )
        .await;
    let r_p2 = s3
        .signed_req(
            Method::PUT,
            &format!("/bos-bkt/mp10m.bin?partNumber=2&uploadId={mp_uid}"),
            &[],
            mp_p2.clone(),
        )
        .await;
    assert_eq!(r_p1.status, StatusCode::OK);
    assert_eq!(r_p2.status, StatusCode::OK);
    let r_comp = s3
        .signed_req(
            Method::POST,
            &format!("/bos-bkt/mp10m.bin?uploadId={mp_uid}"),
            &[],
            format!(
                "<CompleteMultipartUpload>\
                 <Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part>\
                 <Part><PartNumber>2</PartNumber><ETag>{}</ETag></Part>\
                 </CompleteMultipartUpload>",
                r_p1.header("etag").unwrap(),
                r_p2.header("etag").unwrap()
            )
            .into_bytes(),
        )
        .await;
    assert_eq!(r_comp.status, StatusCode::OK);
    let mut mp_all = Vec::with_capacity(10 * MIB);
    mp_all.extend_from_slice(&mp_p1);
    mp_all.extend_from_slice(&mp_p2);
    expected_shas.push(("mp10m.bin".to_owned(), sha256_hex(&mp_all)));

    // Verify packs in Mock 5-shard BOS are sharded across multiple buckets via fnv1a32 % 5!
    let mut pack_buckets: HashSet<String> = HashSet::new();
    let mut pack_count = 0usize;
    {
        let guard = mock_bos.objects.lock().unwrap();
        let pack_prefix = format!("{bos_prefix}/group-packs/");
        for (bucket, full_key) in guard.keys() {
            if let Some(rel) = full_key.strip_prefix(&format!("{bos_prefix}/")) {
                if full_key.starts_with(&pack_prefix) {
                    pack_count += 1;
                    pack_buckets.insert(bucket.clone());
                    let r = route_key(rel, 5).unwrap();
                    let expected_shard = if r == 0 {
                        "dtfs-shard-0".to_owned()
                    } else {
                        format!("dtfs-shard-{}", r - 1)
                    };
                    assert_eq!(
                        bucket, &expected_shard,
                        "pack {rel} landed in {bucket}, expected {expected_shard} (fnv1a32 % 5)"
                    );
                }
            }
        }
    }
    assert!(
        pack_count >= 20,
        "expected >= 20 group-pack blobs in Mock BOS, got {pack_count}"
    );
    assert!(
        pack_buckets.len() >= 3,
        "expected packs sharded across multiple BOS buckets (dtfs-shard-0..4), got {pack_buckets:?}"
    );

    // Clear gateway RAM read caches to force real Direct-BOS reads from the 5 shards!
    gateway.data_plane().clear_read_caches();
    for (key, expected_sha) in &expected_shas {
        let g = s3
            .signed_req(Method::GET, &format!("/bos-bkt/{key}"), &[], Vec::new())
            .await;
        assert_eq!(g.status, StatusCode::OK, "GET {key} failed");
        assert_eq!(
            &sha256_hex(&g.body),
            expected_sha,
            "byte-for-byte SHA-256 mismatch for {key}"
        );
    }

    // Verify dtfs-server uploaded 0 chunk bytes and performed 0 chunk reads!
    let metrics = scrape_server_metrics(server_listen).await;
    assert_eq!(parse_metric_u64(&metrics, "dtfs_metadata_only"), Some(1));
    assert_eq!(
        parse_metric_u64(&metrics, "dtfs_chunk_backend_put_bytes_total"),
        Some(0)
    );
    assert_eq!(parse_metric_u64(&metrics, "dtfs_chunk_reads_total"), Some(0));

    // Verify ALL unsupported subresources and headers return `501 NotImplemented` XML!
    let unsupported_queries = [
        "/bos-bkt?acl",
        "/bos-bkt?policy",
        "/bos-bkt?versioning",
        "/bos-bkt?versions",
        "/bos-bkt/obj-00.bin?versionId=1",
        "/bos-bkt?object-lock",
        "/bos-bkt/obj-00.bin?tagging",
        "/bos-bkt/obj-00.bin?torrent",
        "/bos-bkt/obj-00.bin?restore",
    ];
    for uri in unsupported_queries {
        let r = s3.signed_req(Method::GET, uri, &[], Vec::new()).await;
        assert_eq!(
            r.status,
            StatusCode::NOT_IMPLEMENTED,
            "expected 501 for {uri}, got {} {}",
            r.status,
            r.text()
        );
        assert!(
            r.text().contains("<Code>NotImplemented</Code>"),
            "expected NotImplemented XML for {uri}, got {}",
            r.text()
        );
    }

    let sse_resp = s3
        .signed_req(
            Method::PUT,
            "/bos-bkt/sse.bin",
            &[("x-amz-server-side-encryption", "AES256")],
            b"secret".to_vec(),
        )
        .await;
    assert_eq!(sse_resp.status, StatusCode::NOT_IMPLEMENTED);
    assert!(sse_resp.text().contains("<Code>NotImplemented</Code>"));

    let acl_hdr_resp = s3
        .signed_req(
            Method::PUT,
            "/bos-bkt/acl.bin",
            &[("x-amz-acl", "public-read")],
            b"pub".to_vec(),
        )
        .await;
    assert_eq!(acl_hdr_resp.status, StatusCode::NOT_IMPLEMENTED);
    assert!(acl_hdr_resp.text().contains("<Code>NotImplemented</Code>"));
}

// ============================================================================
// Test 7: GC-Safe 120s known_durable Dedup + evict_durable + ESTALE Recovery
// ============================================================================

#[tokio::test]
async fn s3_e2e_gc_safe_estale_recovery() {
    let cluster = LocalTestCluster::start("gc-estale-recovery", |_| {}).await;
    let s3 = cluster.admin_client();
    let dp = cluster.gateway().data_plane();
    let metrics = cluster.gateway().metrics();

    assert_eq!(
        s3.signed_req(Method::PUT, "/gc-bkt", &[], Vec::new()).await.status,
        StatusCode::OK
    );

    // 1. Put 2 MiB object -> warms known_durable cache.
    let payload = deterministic_bytes(81, 2 * MIB);
    let chunk0_digest = sha256_hex(&payload[..MIB]);
    let chunk1_digest = sha256_hex(&payload[MIB..]);

    let put1 = s3
        .signed_req(Method::PUT, "/gc-bkt/orig.bin", &[], payload.clone())
        .await;
    assert_eq!(put1.status, StatusCode::OK);
    assert!(dp.is_known_durable(&chunk0_digest));
    assert!(dp.is_known_durable(&chunk1_digest));

    // 2. Identical content upload -> dedup skips re-upload (`bos_put_bytes` delta == 0, `dedup_hits` += 2)!
    let bos_before_dedup = metrics.bos_put_bytes.load(Ordering::Relaxed);
    let dedup_before = metrics.dedup_hits.load(Ordering::Relaxed);
    let put2 = s3
        .signed_req(Method::PUT, "/gc-bkt/dedup.bin", &[], payload.clone())
        .await;
    assert_eq!(put2.status, StatusCode::OK);
    assert_eq!(
        metrics.bos_put_bytes.load(Ordering::Relaxed) - bos_before_dedup,
        0,
        "identical upload must skip BOS upload via known_durable dedup"
    );
    assert!(
        metrics.dedup_hits.load(Ordering::Relaxed) - dedup_before >= 2,
        "expected >= 2 dedup hits"
    );

    // 3. Explicit evict_durable removes digest from local known_durable cache.
    dp.evict_durable(&[chunk0_digest.clone()]);
    assert!(!dp.is_known_durable(&chunk0_digest));
    assert!(dp.is_known_durable(&chunk1_digest));

    // 4. Simulated ESTALE recovery end-to-end:
    // Poison `known_durable` with a fresh 1 MiB chunk digest that dtfs-server does NOT have in `durable_chunks`.
    // When S3 PUT runs, DirectStreamUploader initially skips uploading it -> dtfs-server returns ESTALE ->
    // `publish_with_estale_recovery` catches ESTALE, evicts durable cache, re-uploads from retained buffer,
    // retries publish -> 200 OK!
    let fresh_payload = deterministic_bytes(99, MIB);
    let fresh_digest = sha256_hex(&fresh_payload);
    assert!(!dp.is_known_durable(&fresh_digest));
    dp.mark_known_durable([fresh_digest.clone()]);
    assert!(dp.is_known_durable(&fresh_digest));

    let estale_before = metrics.estale_retries.load(Ordering::Relaxed);
    let put_estale = s3
        .signed_req(
            Method::PUT,
            "/gc-bkt/estale-recovered.bin",
            &[],
            fresh_payload.clone(),
        )
        .await;
    assert_eq!(
        put_estale.status,
        StatusCode::OK,
        "ESTALE recovery PUT must succeed transparently, got {} {}",
        put_estale.status,
        put_estale.text()
    );
    assert!(
        metrics.estale_retries.load(Ordering::Relaxed) > estale_before,
        "expected estale_retries counter to increment during ESTALE recovery"
    );

    // Verify recovered object reads back byte-for-byte intact!
    dp.clear_read_caches();
    let got_estale = s3
        .signed_req(Method::GET, "/gc-bkt/estale-recovered.bin", &[], Vec::new())
        .await;
    assert_eq!(got_estale.status, StatusCode::OK);
    assert_eq!(sha256_hex(&got_estale.body), fresh_digest);
}
