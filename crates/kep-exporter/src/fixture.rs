//! Local test fixtures for the exporter: an in-process S3 endpoint (signed
//! path-style requests are accepted as-is) and synthetic KEP v1 streams.
//!
//! Extracted from the unit tests so the `--self-test` consumer (and any
//! in-crate example) exercises exactly the same fixtures the tests use:
//! the five-bucket layout, the frozen object keys and the record stream.
use dtfs_core::bos::layout::LayoutConfig;
use dtfs_core::kep::publish::{
    ContentSource, ExportSource, KepPublisher, PublishConfig, StreamStep,
};
use dtfs_core::kep::record::*;
use dtfs_core::storage::Backend;
use dtfs_core::{Error, Result};
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

// ---- minimal in-process S3 (path-style, SigV4 headers accepted) ----

pub struct FakeS3 {
    addr: String,
    state: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    _thread: std::thread::JoinHandle<()>,
}

impl FakeS3 {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake S3");
        let addr = listener.local_addr().expect("fake S3 addr").to_string();
        let state = Arc::new(Mutex::new(BTreeMap::new()));
        let shared = state.clone();
        let thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let shared = shared.clone();
                std::thread::spawn(move || {
                    let _ = handle(stream, &shared);
                });
            }
        });
        Self {
            addr,
            state,
            _thread: thread,
        }
    }

    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// Raw object map; used by the in-crate unit tests.
    #[allow(dead_code)]
    pub fn state(&self) -> Arc<Mutex<BTreeMap<String, Vec<u8>>>> {
        self.state.clone()
    }

    /// Durable object bytes at `bucket/prefix/key`, if any.
    pub fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.state.lock().unwrap().get(key).cloned()
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(value) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz"), 16)
            {
                out.push(value);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn etag(bytes: &[u8]) -> String {
    format!("\"{}\"", hex::encode(sha256(bytes)))
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn respond(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut out = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n");
    out.push_str(&format!("content-length: {}\r\n", body.len()));
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn handle(
    stream: TcpStream,
    state: &Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
) -> std::io::Result<()> {
    let mut stream = stream;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(());
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let body_len: usize = headers
        .get("content-length")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; body_len];
    reader.read_exact(&mut body)?;

    let (raw_path, raw_query) = target.split_once('?').unwrap_or((target.as_str(), ""));
    let path = percent_decode(raw_path);
    let key = path.trim_start_matches('/').to_string();
    let query: BTreeMap<String, String> = raw_query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(name), percent_decode(value))
        })
        .collect();

    if method == "PUT" {
        let mut store = state.lock().unwrap();
        let current = store.get(&key);
        let conflict = match (headers.get("if-match"), headers.get("if-none-match")) {
            (Some(expected), _) => {
                current.map(|value| etag(value)).as_deref() != Some(expected.as_str())
            }
            (None, Some(value)) if value == "*" => current.is_some(),
            _ => false,
        };
        if conflict {
            return respond(&mut stream, 412, &[], b"");
        }
        let tag = etag(&body);
        store.insert(key, body);
        return respond(&mut stream, 200, &[("etag", tag)], b"");
    }
    if method == "GET" && query.contains_key("list-type") {
        let prefix = query.get("prefix").cloned().unwrap_or_default();
        let max: usize = query
            .get("max-keys")
            .and_then(|value| value.parse().ok())
            .unwrap_or(1000);
        let store = state.lock().unwrap();
        let mut xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
        );
        for key in store.keys().filter(|key| key.starts_with(&prefix)).take(max) {
            xml.push_str(&format!(
                "<Contents><Key>{}</Key></Contents>",
                xml_escape(key)
            ));
        }
        xml.push_str("</ListBucketResult>");
        return respond(
            &mut stream,
            200,
            &[("content-type", "application/xml".into())],
            xml.as_bytes(),
        );
    }
    if method == "GET" || method == "HEAD" {
        let store = state.lock().unwrap();
        let Some(value) = store.get(&key) else {
            return respond(&mut stream, 404, &[], b"");
        };
        let tag = etag(value);
        let body: &[u8] = if method == "GET" { value } else { b"" };
        return respond(&mut stream, 200, &[("etag", tag)], body);
    }
    if method == "DELETE" {
        state.lock().unwrap().remove(&key);
        return respond(&mut stream, 204, &[], b"");
    }
    respond(&mut stream, 405, &[], b"")
}

pub fn layout_json(addr: &str) -> serde_json::Value {
    let targets: Vec<_> = (0..5)
        .map(|index| {
            serde_json::json!({
                "role": if index == 0 { "metadata-data" } else { "data" },
                "prefix": "dtfs/test",
                "bucket": format!("b{index}"),
                "endpoint": format!("http://{addr}"),
                "region": "test",
                "access_key_env": "KEP_TEST_AK",
                "secret_key_env": "KEP_TEST_SK",
            })
        })
        .collect();
    serde_json::json!({"layout_epoch": 1, "targets": targets})
}

/// Parse the fixture layout and open it with the KEP dialect pinned to a
/// 1 MiB gran. Shared by the unit tests and the self-test consumer.
pub fn open_layout(
    addr: &str,
    init: bool,
) -> Result<(dtfs_core::bos::MultiBucketBackend, u32, u64)> {
    let layout: LayoutConfig = serde_json::from_value(layout_json(addr))?;
    let layout_epoch = layout.layout_epoch();
    let (backend, dialect, _) = layout.open_kep(init, Some(1 << 20))?;
    Ok((backend, dialect.tree_gran, layout_epoch))
}

pub fn set_credentials() {
    // Unique env names per test binary; set before any S3Backend::new.
    std::env::set_var("KEP_TEST_AK", "test-ak");
    std::env::set_var("KEP_TEST_SK", "test-sk");
}

// ---- synthetic KEP stream ----

#[derive(Default)]
pub struct FixtureContent {
    pub objects: BTreeMap<[u8; 32], Vec<u8>>,
}

impl FixtureContent {
    pub fn add(&mut self, bytes: &[u8]) -> [u8; 32] {
        let digest = sha256(bytes);
        self.objects.insert(digest, bytes.to_vec());
        digest
    }
}

impl ContentSource for FixtureContent {
    fn read_content(&mut self, _cid: u64, digest: &[u8; 32], _len: u64) -> Result<Vec<u8>> {
        self.objects
            .get(digest)
            .cloned()
            .ok_or_else(|| Error::new(libc::ENODATA, "chunk absent"))
    }
    fn acknowledge(&mut self, _digest: &[u8; 32], _status: i32) -> Result<()> {
        Ok(())
    }
}

/// Scripted export source over a [`FixtureContent`] content map. Error
/// injection (`fail_next`) feeds one errno through `next_step`; ack cursors
/// and baseline re-requests are recorded so tests can assert the loop's
/// retryable-vs-baseline handling.
pub struct Scripted {
    pub steps: VecDeque<StreamStep>,
    pub content: FixtureContent,
    pub fail_next: Option<Error>,
    pub acks: Vec<u64>,
    pub baseline_requests: u64,
}

impl Scripted {
    pub fn new(steps: VecDeque<StreamStep>, content: FixtureContent) -> Self {
        Self {
            steps,
            content,
            fail_next: None,
            acks: Vec::new(),
            baseline_requests: 0,
        }
    }
}

impl ContentSource for Scripted {
    fn read_content(&mut self, cid: u64, digest: &[u8; 32], len: u64) -> Result<Vec<u8>> {
        self.content.read_content(cid, digest, len)
    }
    fn acknowledge(&mut self, digest: &[u8; 32], status: i32) -> Result<()> {
        self.content.acknowledge(digest, status)
    }
}

impl ExportSource for Scripted {
    fn next_step(&mut self) -> Result<StreamStep> {
        if let Some(error) = self.fail_next.take() {
            return Err(error);
        }
        Ok(self.steps.pop_front().unwrap_or(StreamStep::End))
    }
    fn ack_cursor(&mut self, seq: u64) -> Result<()> {
        self.acks.push(seq);
        Ok(())
    }
    fn request_baseline(&mut self) -> Result<()> {
        self.baseline_requests += 1;
        Ok(())
    }
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&Sha256::digest(bytes));
    digest
}

/// EPOCH record with a caller-chosen kernel export epoch id (`aux`; the
/// A13 continuity lineage the frozen header carries).
pub fn epoch_record(seq: u64, generation: u64, aux: u64, next_ino: u64) -> Vec<u8> {
    encode_record(
        TYPE_EPOCH,
        FLAG_BASELINE_CONTEXT,
        seq,
        generation,
        0,
        aux,
        &EpochBody {
            basis: Basis::Fresh,
            tree_gran: 1 << 20,
            layout_epoch: 0,
            next_ino,
        }
        .encode(),
    )
}

/// One-file-set baseline: EPOCH (lineage 0) → root NODE → DIRENT_ADD per
/// file → file NODE + EXTENT → BASELINE_END → CUT{generation}. Returns the
/// steps, the content map and the next free record sequence number so a test
/// can append an incremental generation.
pub fn stream(
    files: &[(&str, &[u8])],
    generation: u64,
) -> (VecDeque<StreamStep>, FixtureContent, u64) {
    let mut content = FixtureContent::default();
    let mut records = Vec::new();
    let mut seq = 0u64;
    seq += 1;
    records.push(epoch_record(seq, generation, 0, files.len() as u64 + 2));
    seq += 1;
    records.push(encode_node(
        FLAG_BASELINE_CONTEXT,
        seq,
        generation,
        1,
        &NodeBody {
            kind: 2,
            mode: 0o755,
            nlink: 2,
            parent: 1,
            generation: 1,
            ..NodeBody::default()
        },
    ));
    for (index, (name, _)) in files.iter().enumerate() {
        seq += 1;
        records.push(encode_dirent_add(
            FLAG_BASELINE_CONTEXT,
            seq,
            generation,
            1,
            &DirentBody {
                child_ino: index as u64 + 2,
                cookie: 0,
                dir_generation: 1,
                name: name.as_bytes().to_vec(),
            },
        ));
    }
    for (index, (_, data)) in files.iter().enumerate() {
        seq += 1;
        records.push(encode_node(
            FLAG_BASELINE_CONTEXT,
            seq,
            generation,
            index as u64 + 2,
            &NodeBody {
                kind: 1,
                mode: 0o644,
                nlink: 1,
                parent: 1,
                size: data.len() as u64,
                generation: 1,
                ..NodeBody::default()
            },
        ));
        let digest = sha256(data);
        content.objects.insert(digest, data.to_vec());
        seq += 1;
        records.push(encode_extent(
            seq,
            generation,
            index as u64 + 2,
            0,
            &ExtentBody {
                cid: 10 + index as u64,
                len: data.len() as u64,
                digest,
                pending: true,
                last: true,
            },
        ));
    }
    seq += 1;
    records.push(encode_baseline_end(
        seq,
        generation,
        files.len() as u64 + 2,
        files.len() as u64 + 1,
    ));
    seq += 1;
    records.push(encode_cut(seq, generation, generation));
    let mut steps = records
        .into_iter()
        .map(StreamStep::Record)
        .collect::<VecDeque<_>>();
    steps.push_back(StreamStep::Idle);
    (steps, content, seq + 1)
}

/// Append one incremental generation for ino 2 (new size and content) and a
/// CUT at `generation`; returns the next free sequence number.
pub fn append_increment(
    steps: &mut VecDeque<StreamStep>,
    content: &mut FixtureContent,
    mut seq: u64,
    generation: u64,
    ino: u64,
    data: &[u8],
) -> u64 {
    // Drop the trailing Idle marker so the new records precede it.
    steps.retain(|step| !matches!(step, StreamStep::Idle));
    let digest = content.add(data);
    steps.push_back(StreamStep::Record(encode_node(
        0,
        seq,
        generation,
        ino,
        &NodeBody {
            kind: 1,
            mode: 0o644,
            nlink: 1,
            parent: 1,
            size: data.len() as u64,
            generation: generation.min(u32::MAX as u64),
            ..NodeBody::default()
        },
    )));
    seq += 1;
    steps.push_back(StreamStep::Record(encode_extent(
        seq,
        generation,
        ino,
        0,
        &ExtentBody {
            cid: 100 + ino,
            len: data.len() as u64,
            digest,
            pending: true,
            last: true,
        },
    )));
    seq += 1;
    steps.push_back(StreamStep::Record(encode_cut(seq, generation, generation)));
    seq += 1;
    steps.push_back(StreamStep::Idle);
    seq
}

/// Publisher wired to a fixture backend with zero retry backoff (defaults
/// otherwise), matching the unit tests.
pub fn publisher_for(backend: Arc<dyn Backend>, layout_epoch: u64) -> KepPublisher {
    KepPublisher::new(
        backend,
        dtfs_core::fencing::Config::default(),
        PublishConfig {
            tree_gran: 1 << 20,
            layout_epoch,
            retry_backoff: std::time::Duration::ZERO,
            fresh_init: true,
            ..PublishConfig::default()
        },
        0,
    )
    .expect("fixture publisher")
}
