//! Real loopback processes and real Client::read, not mocked HTTP bodies.
//! A private shared FileBackend models only immutable object visibility, not S3
//! or cross-node throughput. No mount, cloud, or retained-node operation occurs.
use dtfs_client::{Client, Config};
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::{fs::PermissionsExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// These tests spawn real server/client processes and bind loopback ports;
/// running them concurrently makes them contend for CPU and ports and produces
/// false failures (2/12 observed under load). Serialize inside this binary.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
const CHUNK: usize = 1 << 20;
const PEER_BYTES: &str = "dtfs_peer_read_bytes_total";
const READ_BYTES: &str = "dtfs_rpc_read_bytes_total";
const READ_BATCHES: &str = "dtfs_raw_read_batches_total";
const READ_BATCH_ITEMS: &str = "dtfs_raw_read_batch_items_total";
const RAW_REQUESTS: &str = "dtfs_raw_io_requests_total";
const PEER_REQUESTS: &str = "dtfs_peer_read_requests_total";
const PEER_BATCHES: &str = "dtfs_peer_read_batches_total";
const PEER_BATCH_ITEMS: &str = "dtfs_peer_read_batch_items_total";
const PLAN_REQUESTS: &str = "dtfs_peer_read_plan_requests_total";
const PLAN_BATCHES: &str = "dtfs_peer_read_plan_batches_total";
const PACK_RANGE_REQUESTS: &str = "dtfs_pack_range_requests_total";
const PACK_RANGE_BYTES: &str = "dtfs_pack_range_requested_bytes_total";
const WRITE_BATCHES: &str = "dtfs_raw_write_batches_total";
const WRITE_BATCH_ITEMS: &str = "dtfs_raw_write_batch_items_total";
const WRITE_SPILL_WINDOWS: &str = "dtfs_raw_batch_spill_windows_total";
const WRITE_SPILL_WINDOW_ITEMS: &str = "dtfs_raw_batch_spill_window_items_total";
const WRITE_BYTES: &str = "dtfs_rpc_write_bytes_total";
const WRITE_OPS: &str = "dtfs_rpc_writes_total";
const WRITE_BATCH_MAGIC: &[u8] = b"DTFWB001";

fn test_batch_spill_windows() -> bool {
    std::env::var("DTFS_RAW_BATCH_SPILL_WINDOW_TEST").as_deref() == Ok("1")
}

fn ensure(condition: bool, message: impl Into<String>) -> TestResult {
    if condition {
        Ok(())
    } else {
        Err(message.into().into())
    }
}
fn bytes_equal(actual: &[u8], expected: &[u8], label: &str) -> TestResult {
    ensure(
        actual == expected,
        format!(
            "{label}: actual length={}, expected length={}, first differing index={:?}",
            actual.len(),
            expected.len(),
            actual.iter().zip(expected).position(|(a, b)| a != b)
        ),
    )
}
fn generated_bytes(seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..CHUNK)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 11) as u8
        })
        .collect()
}
fn process_command(pid: u32, config: &Path) -> TestResult {
    let output = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .output()?;
    let command = String::from_utf8(output.stdout)?;
    ensure(
        output.status.success()
            && command.contains("dtfs-server")
            && command.contains(config.to_str().ok_or("config path is not UTF-8")?),
        "refusing signal: PID no longer has the exact private DTFS config path",
    )
}
fn signal_owned(pid: u32, config: &Path, signal: i32) -> TestResult {
    process_command(pid, config)?;
    // SAFETY: this is a retained Child PID and its private command path was checked.
    if unsafe { libc::kill(pid as i32, signal) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if signal == libc::SIGSTOP {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut stopped = true;
            for task in fs::read_dir(format!("/proc/{pid}/task"))? {
                let status = match fs::read_to_string(task?.path().join("status")) {
                    Ok(status) => status,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.into()),
                };
                stopped &= status
                    .lines()
                    .find(|line| line.starts_with("State:"))
                    .and_then(|line| line.split_whitespace().nth(1))
                    .is_some_and(|state| state == "T" || state == "t");
            }
            if stopped {
                break;
            }
            if Instant::now() >= deadline {
                signal_owned(pid, config, libc::SIGCONT)?;
                return Err(
                    "owned authority did not finish group-stop before fault injection".into(),
                );
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
    Ok(())
}

struct Server {
    child: Child,
    config: PathBuf,
    address: SocketAddr,
    signalled: bool,
}
impl Server {
    fn stop(&mut self) -> TestResult {
        if let Some(status) = self.child.try_wait()? {
            return ensure(
                self.signalled,
                format!("private server exited unexpectedly: {status}"),
            );
        }
        process_command(self.child.id(), &self.config)?;
        self.child.kill()?;
        let status = self.child.wait()?;
        ensure(
            status.signal() == Some(libc::SIGKILL),
            "owned child did not exit from the requested SIGKILL",
        )?;
        self.signalled = true;
        Ok(())
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            eprintln!("private server cleanup refused/failed: {error}");
        }
    }
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}
fn request(
    address: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &[u8],
) -> TestResult<HttpResponse> {
    request_typed(address, method, path, token, body, "application/json", &[])
}
fn request_typed(
    address: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &[u8],
    content_type: &str,
    extra: &[(&str, &str)],
) -> TestResult<HttpResponse> {
    let mut socket = TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut headers = format!("{method} {path} HTTP/1.1\r\nHost: {address}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
    if let Some(token) = token {
        headers.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    for (name, value) in extra {
        headers.push_str(&format!("{name}: {value}\r\n"));
    }
    headers.push_str("\r\n");
    socket.write_all(headers.as_bytes())?;
    socket.write_all(body)?;
    let mut reader = BufReader::new(socket);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let status = line
        .split_whitespace()
        .nth(1)
        .ok_or("missing HTTP status")?
        .parse::<u16>()?;
    let mut length = None;
    let mut total = line.len();
    loop {
        line.clear();
        ensure(reader.read_line(&mut line)? > 0, "truncated HTTP headers")?;
        total += line.len();
        ensure(total <= 16 * 1024, "oversized response headers")?;
        if line == "\r\n" {
            break;
        }
        let (key, value) = line
            .trim_end()
            .split_once(':')
            .ok_or("invalid HTTP header")?;
        if key.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse::<usize>()?);
        }
        ensure(
            !key.eq_ignore_ascii_case("transfer-encoding"),
            "test endpoint unexpectedly used transfer coding",
        )?;
    }
    let length = length.ok_or("Content-Length is required for integration evidence")?;
    ensure(length <= 8 * CHUNK, "response exceeds integration bound")?;
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    Ok(HttpResponse { status, body })
}
fn metrics(address: SocketAddr) -> TestResult<BTreeMap<String, u64>> {
    let response = request(address, "GET", "/metrics", None, &[])?;
    ensure(response.status == 200, "metrics HTTP failure")?;
    let mut values = BTreeMap::new();
    for line in std::str::from_utf8(&response.body)?
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let mut words = line.split_whitespace();
        if let (Some(name), Some(number)) = (words.next(), words.next()) {
            values.insert(name.to_owned(), number.parse()?);
        }
    }
    Ok(values)
}
fn metric(address: SocketAddr, name: &str) -> TestResult<u64> {
    metrics(address)?
        .get(name)
        .copied()
        .ok_or_else(|| format!("missing metric {name}").into())
}
/// A11-C3 `/stats` contract: proc-style `name value` lines (the shape
/// tests/performance/a11_meta.py parses for `--server-stats-cmd`).
fn stats(address: SocketAddr) -> TestResult<BTreeMap<String, u64>> {
    let response = request(address, "GET", "/stats", None, &[])?;
    ensure(response.status == 200, "stats HTTP failure")?;
    let mut values = BTreeMap::new();
    for line in std::str::from_utf8(&response.body)?.lines() {
        let mut words = line.split_whitespace();
        if let (Some(name), Some(number)) = (words.next(), words.next()) {
            values.insert(name.to_owned(), number.parse()?);
        }
    }
    Ok(values)
}

struct Fixture {
    root: PathBuf,
    backend: PathBuf,
    servers: Vec<Server>,
    root_token: String,
    user_token: String,
    client: Client,
    phase: String,
    completed: bool,
    peer_write_key: String,
    writes: bool,
    restart_count: u32,
}
#[derive(Clone, Copy)]
enum PrivateProfile {
    Standard,
    WriteBatches(u64),
    PeerPages,
    PeerPageWrites(u64),
}
impl Fixture {
    fn start() -> TestResult<Self> {
        Self::start_with_writes(false)
    }
    fn start_with_writes(writes: bool) -> TestResult<Self> {
        Self::start_with_layout(writes, false)
    }
    fn start_with_layout(writes: bool, grouped: bool) -> TestResult<Self> {
        Self::start_with_authority_workers(writes, grouped, 2)
    }
    fn start_with_authority_workers(
        writes: bool,
        grouped: bool,
        authority_workers: usize,
    ) -> TestResult<Self> {
        Self::start_with_workers(writes, grouped, authority_workers, 2)
    }
    fn start_with_workers(
        writes: bool,
        grouped: bool,
        authority_workers: usize,
        peer_workers: usize,
    ) -> TestResult<Self> {
        Self::start_private(
            writes,
            grouped,
            authority_workers,
            peer_workers,
            PrivateProfile::Standard,
        )
    }
    fn start_write_batches(raw_wait_ms: u64) -> TestResult<Self> {
        Self::start_private(
            false,
            true,
            24,
            2,
            PrivateProfile::WriteBatches(raw_wait_ms),
        )
    }
    fn start_peer_pages() -> TestResult<Self> {
        Self::start_private(false, true, 24, 16, PrivateProfile::PeerPages)
    }
    fn start_peer_page_writes(coalesce_us: u64) -> TestResult<Self> {
        Self::start_private(
            true,
            true,
            24,
            16,
            PrivateProfile::PeerPageWrites(coalesce_us),
        )
    }
    fn start_private(
        writes: bool,
        grouped: bool,
        authority_workers: usize,
        peer_workers: usize,
        profile: PrivateProfile,
    ) -> TestResult<Self> {
        let server_count = if matches!(profile, PrivateProfile::WriteBatches(_)) {
            1
        } else {
            4
        };
        let available = fs::read_to_string("/proc/meminfo")?
            .lines()
            .find_map(|line| {
                line.strip_prefix("MemAvailable:")
                    .and_then(|v| v.split_whitespace().next())
                    .and_then(|v| v.parse::<u64>().ok())
            })
            .ok_or("MemAvailable missing")?;
        ensure(
            available >= 2 * 1024 * 1024,
            "private integration requires 2GiB host headroom",
        )?;
        let parent = std::env::var_os("DTFS_FANOUT_EVIDENCE_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        fs::create_dir_all(&parent)?;
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = parent.join(format!("dtfs-fanout-{}-{nonce}", std::process::id()));
        fs::create_dir(&root)?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        eprintln!("private fanout integration evidence: {}", root.display());
        let backend = root.join("backend");
        fs::create_dir(&backend)?;
        let mut random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut random);
        let root_token = hex::encode(random);
        rand::thread_rng().fill_bytes(&mut random);
        let user_token = hex::encode(random);
        rand::thread_rng().fill_bytes(&mut random);
        let peer_write_key = hex::encode(random);
        let mut reservations = (0..server_count)
            .map(|_| TcpListener::bind("127.0.0.1:0").map(Some))
            .collect::<std::io::Result<Vec<_>>>()?;
        let addresses = reservations
            .iter()
            .map(|s| s.as_ref().unwrap().local_addr())
            .collect::<std::io::Result<Vec<_>>>()?;
        let endpoints = addresses
            .iter()
            .map(|a| format!("http://{a}"))
            .collect::<Vec<_>>();
        let page_writes = matches!(profile, PrivateProfile::PeerPageWrites(_));
        let page_coalescing = matches!(profile, PrivateProfile::PeerPageWrites(us) if us != 0);
        let client = Client::new(Config {
            endpoints: endpoints.clone(),
            token: root_token.clone(),
            timeout: Duration::from_secs(4),
            cache_bytes: 0,
            cache_entries: 0,
            max_inflight: 8,
            raw_http_io: true,
            peer_reads: server_count > 1,
            peer_writes: writes,
            raw_read_batch: page_writes,
            raw_write_batch: page_writes,
            peer_page_writes: page_writes,
            peer_page_pack_coalescing: page_coalescing,
            ..Config::default()
        })?;
        let mut fixture = Self {
            root,
            backend,
            servers: vec![],
            root_token,
            user_token,
            client,
            phase: "startup".into(),
            completed: false,
            peer_write_key,
            writes,
            restart_count: 0,
        };
        for index in 0..server_count {
            let config = fixture.root.join(format!("server-{index}.json"));
            let endpoint_env = page_writes && index == 1;
            let mut peer_write = if !writes {
                Value::Null
            } else if index == 0 {
                json!({"scope":"test-peer-v1","key_env":"DTFS_PEER_WRITE_KEY","token_env":"DTFS_FANOUT_ROOT_TOKEN","endpoints":&endpoints[1..]})
            } else if endpoint_env {
                json!({"scope":"test-peer-v1","key_env":"DTFS_PEER_WRITE_KEY","endpoint_env":"DTFS_FANOUT_PEER_ORIGIN"})
            } else {
                json!({"scope":"test-peer-v1","key_env":"DTFS_PEER_WRITE_KEY","endpoint":endpoints[index]})
            };
            if page_writes {
                peer_write["page_bundles"] = json!(true);
            }
            if let PrivateProfile::PeerPageWrites(us) = profile {
                if index != 0 && us != 0 {
                    peer_write["page_pack_coalesce_us"] = json!(us);
                }
            }
            let mut config_body = json!({
                "listen":addresses[index].to_string(),"health_listen":null,"native_listen":null,"web_dir":null,
                "cache_dir":fixture.root.join(format!("cache-{index}")),"local_backend":fixture.backend,"s3":null,
                "production":false,"workers":if index==0 {authority_workers} else {peer_workers},"raw_write_wait_ms":0,
                "peer_read_plans":index==0,"peer_data_only":index!=0,"peer_write":peer_write,
                "users":[
                    {"username":"fixture-root","password_env":"DTFS_FANOUT_PASSWORD","token_env":"DTFS_FANOUT_ROOT_TOKEN","uid":0,"gid":0,"test_only":true},
                    {"username":"fixture-user","password_env":"DTFS_FANOUT_PASSWORD","token_env":"DTFS_FANOUT_USER_TOKEN","uid":1001,"gid":1001,"test_only":true}
                ],
                "limits":{"memory_bytes":256u64<<20,"hot_bytes":if writes {16u64<<20} else {8u64<<20},"inflight_bytes":if index==0 && authority_workers>2 {128u64<<20} else if index!=0 && peer_workers>2 {160u64<<20} else {64u64<<20},"metadata_bytes":16u64<<20,
                    "disk_bytes":256u64<<20,"disk_physical_bytes":384u64<<20,"logical_bytes":256u64<<20,"max_inodes":4096,
                    "max_handles":512,"max_snapshots":16,"list_entries":1000,"max_request_bytes":if peer_workers>2 {CHUNK} else {8*CHUNK},
                    "packed_overwrites":true,"volatile_packed_writes":false,"grouped_overwrites":grouped}
            });
            if let PrivateProfile::WriteBatches(wait_ms) = profile {
                config_body["peer_read_plans"] = json!(false);
                config_body["raw_write_wait_ms"] = json!(wait_ms);
                config_body["checkpoint_interval_ms"] = json!(10_000);
                if test_batch_spill_windows() {
                    config_body["raw_batch_spill_window"] = json!(true);
                }
                let limits = &mut config_body["limits"];
                // Even the unbatched comparison can reserve ~4 MiB per queued write.
                limits["memory_bytes"] = json!(1024u64 << 20);
                limits["hot_bytes"] = json!(256u64 << 20);
                limits["inflight_bytes"] = json!(512u64 << 20);
                limits["metadata_bytes"] = json!(64u64 << 20);
                limits["disk_bytes"] = json!(512u64 << 20);
                limits["disk_physical_bytes"] = json!(768u64 << 20);
                limits["max_request_bytes"] = json!(CHUNK);
                limits["checkpoint_group_packs"] = json!(true);
                limits["page_overwrites"] = json!(true);
                limits["volatile_packed_writes"] = json!(true);
            }
            if matches!(
                profile,
                PrivateProfile::PeerPages | PrivateProfile::PeerPageWrites(_)
            ) && index == 0
            {
                config_body["checkpoint_interval_ms"] = json!(10_000);
                config_body["limits"]["checkpoint_group_packs"] = json!(true);
                config_body["limits"]["page_overwrites"] = json!(true);
            }
            fs::write(&config, serde_json::to_vec_pretty(&config_body)?)?;
            let log = File::create(fixture.root.join(format!("server-{index}.log")))?;
            drop(reservations[index].take());
            let mut command = Command::new(env!("CARGO_BIN_EXE_dtfs-server"));
            if endpoint_env {
                command.env("DTFS_FANOUT_PEER_ORIGIN", &endpoints[index]);
            }
            let child = command
                .arg(&config)
                .env("DTFS_FANOUT_PASSWORD", "fixture-only-not-a-real-account")
                .env("DTFS_FANOUT_ROOT_TOKEN", &fixture.root_token)
                .env("DTFS_FANOUT_USER_TOKEN", &fixture.user_token)
                .env("DTFS_PEER_WRITE_KEY", &fixture.peer_write_key)
                .stdin(Stdio::null())
                .stdout(Stdio::from(log.try_clone()?))
                .stderr(Stdio::from(log))
                .spawn()?;
            fixture.servers.push(Server {
                child,
                config,
                address: addresses[index],
                signalled: false,
            });
            let probe = fixture.direct(index, fixture.root_token.clone())?;
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                ensure(
                    fixture.servers[index].child.try_wait()?.is_none(),
                    format!("server {index} exited during startup; inspect private log"),
                )?;
                if let Ok(status) = probe.rpc("status", json!({})) {
                    ensure(
                        status["backend"] == "file",
                        "integration must use the private FileBackend",
                    )?;
                    if index != 0 {
                        ensure(status["peer_data_only"] == true, "peer-only flag missing")?;
                        if writes {
                            ensure(
                                status["peer_write_endpoint"] == endpoints[index],
                                "advertised peer-write endpoint differs from its exact origin",
                            )?;
                            fixture.note(
                                "peer-write-origin",
                                json!({"peer":index,"source":if endpoint_env {"env"} else {"literal"},"advertised":status["peer_write_endpoint"]}),
                            )?;
                        }
                    }
                    break;
                }
                ensure(
                    Instant::now() < deadline,
                    format!("server {index} readiness timed out"),
                )?;
                thread::sleep(Duration::from_millis(20));
            }
        }
        fixture.note("startup",json!({"endpoints":endpoints,"processes":server_count,"backend":"private shared file","mounts_touched":false}))?;
        Ok(fixture)
    }
    fn direct(&self, index: usize, token: String) -> TestResult<Client> {
        Ok(Client::new(Config {
            endpoints: vec![format!("http://{}", self.servers[index].address)],
            token,
            timeout: Duration::from_secs(2),
            raw_http_io: true,
            cache_bytes: 0,
            cache_entries: 0,
            ..Config::default()
        })?)
    }
    fn peer_totals(&self) -> TestResult<[u64; 3]> {
        Ok([
            metric(self.servers[1].address, PEER_BYTES)?,
            metric(self.servers[2].address, PEER_BYTES)?,
            metric(self.servers[3].address, PEER_BYTES)?,
        ])
    }
    fn await_peer_bytes(&self, before: [u64; 3], bytes: u64) -> TestResult<[u64; 3]> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let now = self.peer_totals()?;
            let delta = now
                .iter()
                .zip(before)
                .map(|(a, b)| a.saturating_sub(b))
                .sum::<u64>();
            ensure(
                delta <= bytes,
                "peer payload accounting exceeded the actual response bytes",
            )?;
            if delta == bytes {
                return Ok(now);
            }
            ensure(
                Instant::now() < deadline,
                "peer response metric publication did not match actual Client::read",
            )?;
            thread::sleep(Duration::from_millis(5));
        }
    }
    fn note(&mut self, phase: &str, details: Value) -> TestResult {
        self.phase = phase.into();
        let mut journal = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.join("journal.jsonl"))?;
        writeln!(journal, "{}", json!({"phase":phase,"details":details}))?;
        Ok(())
    }
    fn create(&self, path: &str) -> TestResult<u64> {
        self.client
            .rpc("create", json!({"path":path,"mode":0o600,"uid":0,"gid":0}))?["ino"]
            .as_u64()
            .ok_or_else(|| "missing inode".into())
    }
    fn sync(&self, ino: u64) -> TestResult {
        self.client.rpc("fsync", json!({"ino":ino}))?;
        Ok(())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        for process in &mut self.servers {
            if let Err(error) = process.stop() {
                eprintln!("private fixture teardown: {error}");
            }
        }
        let outcome = json!({"complete":self.completed,"last_phase":self.phase,"backend":"file","physical_network_validation":false,"retained_mounts_touched":false});
        let _ = fs::write(
            self.root.join("outcome.json"),
            serde_json::to_vec_pretty(&outcome).unwrap_or_default(),
        );
    }
}

#[test]
fn stat_rpc_preserves_path_inode_and_handle_results() -> TestResult {
    let _serial = serial();
    let mut fixture = Fixture::start()?;
    let root = &fixture.client;
    root.rpc("mkdir", json!({"path":"/private","mode":0o700}))?;
    let path = "/private/artifact.rmeta";
    let ino = fixture.create(path)?;
    let read = root.rpc("open", json!({"ino":ino,"flags":libc::O_RDONLY}))?["fh"]
        .as_u64()
        .ok_or("open omitted the read handle")?;
    let write = root.rpc("open", json!({"ino":ino,"flags":libc::O_WRONLY}))?["fh"]
        .as_u64()
        .ok_or("open omitted the write handle")?;
    let by_path = root.rpc("stat", json!({"path":path}))?;
    assert_eq!(by_path["ino"], ino);
    assert_eq!(by_path["kind"], "file");
    assert_eq!(by_path["mode"], 0o600);
    assert_eq!(by_path["size"], 0);
    assert_eq!(by_path["nlink"], 1);
    assert_eq!(root.rpc("stat", json!({"ino":ino}))?, by_path);
    assert_eq!(root.rpc("stat", json!({"ino":ino,"fh":read}))?, by_path);
    for (args, code) in [
        (json!({"path":"/missing"}), libc::ENOENT),
        (json!({"ino":u64::MAX}), libc::ENOENT),
        (json!({"ino":1,"fh":read}), libc::EBADF),
        (json!({"ino":ino,"fh":write}), libc::EBADF),
        (json!({}), libc::EINVAL),
    ] {
        assert_eq!(root.rpc("stat", args).unwrap_err().code, code);
    }
    let user = fixture.direct(0, fixture.user_token.clone())?;
    assert_eq!(user.stat(path).unwrap_err().code, libc::EACCES);
    assert_eq!(root.stat(path)?.ino, ino);
    assert_eq!(root.stat_ino(ino)?.ino, ino);
    root.rpc("close", json!({"fh":read}))?;
    root.rpc("close", json!({"fh":write}))?;
    fixture.finish()
}

/// Keep checkpoint publication deterministically failing without a flush-timer race.
/// Only our own authority is briefly stopped while its private backend pointer is
/// exchanged for an empty directory; data blobs and other services are untouched.
struct BlockCheckpoint {
    pid: u32,
    config: PathBuf,
    current: PathBuf,
    backup: PathBuf,
    restored: bool,
}
impl BlockCheckpoint {
    fn new(server: &Server, backend: &Path) -> TestResult<Self> {
        let mut block = Self {
            pid: server.child.id(),
            config: server.config.clone(),
            current: backend.join("metadata/current"),
            backup: backend.join("metadata/current.saved-by-fixture"),
            restored: false,
        };
        signal_owned(block.pid, &block.config, libc::SIGSTOP)?;
        let operation = (|| -> TestResult {
            fs::rename(&block.current, &block.backup)?;
            fs::create_dir(&block.current)?;
            Ok(())
        })();
        signal_owned(block.pid, &block.config, libc::SIGCONT)?;
        if let Err(error) = operation {
            let _ = block.restore();
            return Err(error);
        }
        Ok(block)
    }
    fn restore(&mut self) -> TestResult {
        if self.restored {
            return Ok(());
        }
        signal_owned(self.pid, &self.config, libc::SIGSTOP)?;
        let result = (|| -> TestResult {
            if self.current.is_dir() {
                fs::remove_dir(&self.current)?;
            }
            if self.backup.exists() {
                fs::rename(&self.backup, &self.current)?;
            }
            Ok(())
        })();
        let resume = signal_owned(self.pid, &self.config, libc::SIGCONT);
        result?;
        resume?;
        self.restored = true;
        Ok(())
    }
}
impl Drop for BlockCheckpoint {
    fn drop(&mut self) {
        if let Err(error) = self.restore() {
            eprintln!("private checkpoint fault cleanup: {error}");
        }
    }
}

#[test]
fn durable_read_fanout_real_processes() -> TestResult {
    let _serial = serial();
    let mut f = Fixture::start()?;
    let ino = f.create("/fanout")?;
    let authority_before = metric(f.servers[0].address, READ_BYTES)?;
    let mut observed = [false; 3];
    let mut examples: [Option<(u64, Vec<u8>)>; 3] = [None, None, None];
    // A bounded diverse-content workload, not retries of a failing test. The
    // assertion requires every real peer to serve payload, never just sockets.
    for index in 0..96u64 {
        let data = generated_bytes(0xa5a5_1234_0000_0001u64.wrapping_add(index * 2));
        let offset = index * CHUNK as u64;
        ensure(
            f.client.write(json!({"ino":ino,"offset":offset}), &data)? == CHUNK,
            "full seed write was short",
        )?;
        f.sync(ino)?;
        let plan = f
            .client
            .rpc("read_plan", json!({"ino":ino,"offset":offset,"size":CHUNK}))?;
        ensure(
            !plan.is_null(),
            "synchronized seed unexpectedly lacks a durable plan",
        )?;
        let before = f.peer_totals()?;
        bytes_equal(
            &f.client
                .read(json!({"ino":ino,"offset":offset,"size":CHUNK}), CHUNK)?,
            &data,
            "durable fanout bytes",
        )?;
        let after = f.await_peer_bytes(before, CHUNK as u64)?;
        let owners = (0..3)
            .filter(|p| after[*p] > before[*p])
            .collect::<Vec<_>>();
        ensure(
            owners.len() == 1,
            "one immutable extent must be served by exactly one peer",
        )?;
        let owner = owners[0];
        observed[owner] = true;
        if examples[owner].is_none() {
            examples[owner] = Some((offset, data));
        }
        if observed.iter().all(|v| *v) {
            break;
        }
    }
    ensure(
        observed.iter().all(|v| *v),
        "diverse immutable reads did not reach all three real peer processes",
    )?;
    ensure(
        metric(f.servers[0].address, READ_BYTES)? == authority_before,
        "durable fanout silently fell back to the authority",
    )?;
    f.note(
        "all-three-peers-served",
        json!({"peer_payload_bytes":f.peer_totals()?,"authority_payload_bytes":authority_before}),
    )?;

    // Repeated immutable content sticks to its previously observed server.
    let (offset, expected) = examples[0].as_ref().unwrap();
    let before = f.peer_totals()?;
    bytes_equal(
        &f.client
            .read(json!({"ino":ino,"offset":offset,"size":CHUNK}), CHUNK)?,
        expected,
        "chunk affinity repeat",
    )?;
    let after = f.await_peer_bytes(before, CHUNK as u64)?;
    ensure(
        after[0] - before[0] == CHUNK as u64 && after[1] == before[1] && after[2] == before[2],
        "chunk affinity moved without a failure",
    )?;

    f.phase = "sparse-and-packed".into();
    let sparse = f.create("/sparse")?;
    let marker = vec![0x6d; 1000];
    f.client
        .write(json!({"ino":sparse,"offset":2*CHUNK+17}), &marker)?;
    f.sync(sparse)?;
    let before = f.peer_totals()?;
    bytes_equal(
        &f.client
            .read(json!({"ino":sparse,"offset":0,"size":4096}), 4096)?,
        &vec![0; 4096],
        "sparse hole",
    )?;
    ensure(
        f.peer_totals()? == before,
        "pure sparse hole fetched peer payload",
    )?;
    let mut expected_sparse = vec![0; 4096 + 17 + marker.len()];
    expected_sparse[4096 + 17..].copy_from_slice(&marker);
    bytes_equal(
        &f.client.read(
            json!({"ino":sparse,"offset":2*CHUNK-4096,"size":16384}),
            16384,
        )?,
        &expected_sparse,
        "sparse boundary and EOF",
    )?;

    let packed = f.create("/packed")?;
    let mut expected_packed = generated_bytes(0x1357_2469);
    f.client
        .write(json!({"ino":packed,"offset":0}), &expected_packed)?;
    f.sync(packed)?;
    for (page, byte) in [(3usize, 0xe1), (21usize, 0xb4)] {
        let update = vec![byte; 4096];
        f.client
            .write(json!({"ino":packed,"offset":page*4096}), &update)?;
        expected_packed[page * 4096..(page + 1) * 4096].copy_from_slice(&update);
    }
    f.sync(packed)?;
    let plan = f
        .client
        .rpc("read_plan", json!({"ino":packed,"offset":0,"size":CHUNK}))?;
    ensure(
        plan["extents"][0]["overlay"].is_string(),
        "packed overwrite fixture did not produce an overlay",
    )?;
    bytes_equal(
        &f.client
            .read(json!({"ino":packed,"offset":0,"size":CHUNK}), CHUNK)?,
        &expected_packed,
        "base plus packed overlay",
    )?;
    bytes_equal(
        &f.client
            .read(json!({"ino":packed,"offset":3*4096+13,"size":1000}), 1000)?,
        &expected_packed[3 * 4096 + 13..3 * 4096 + 1013],
        "overlay-only subrange",
    )?;
    f.note(
        "sparse-and-packed",
        json!({"overlay_present":true,"hole_and_eof_verified":true}),
    )?;

    f.phase = "dirty-fallback".into();
    let mut blocked = BlockCheckpoint::new(&f.servers[0], &f.backend)?;
    let fresh = vec![0x5c; 4096];
    f.client.write(json!({"ino":packed,"offset":0}), &fresh)?;
    expected_packed[..4096].copy_from_slice(&fresh);
    ensure(
        f.client
            .rpc("read_plan", json!({"ino":packed,"offset":0,"size":CHUNK}))?
            .is_null(),
        "dirty range was advertised as durable",
    )?;
    let peers_before = f.peer_totals()?;
    let direct_before = metric(f.servers[0].address, READ_BYTES)?;
    bytes_equal(
        &f.client
            .read(json!({"ino":packed,"offset":0,"size":CHUNK}), CHUNK)?,
        &expected_packed,
        "dirty authority fallback",
    )?;
    ensure(
        f.peer_totals()? == peers_before,
        "dirty read leaked to immutable peers",
    )?;
    ensure(
        metric(f.servers[0].address, READ_BYTES)? == direct_before + CHUNK as u64,
        "dirty read did not use authority raw IO",
    )?;
    blocked.restore()?;
    drop(blocked);
    f.sync(packed)?;
    f.note("dirty-fallback",json!({"new_bytes_visible":true,"checkpoint_fault":"private pointer directory","peer_bytes_unchanged":true}))?;

    f.phase = "read-only-and-authorization".into();
    let pointer = fs::read(f.backend.join("metadata/current"))?;
    let peer = f.direct(1, f.root_token.clone())?;
    ensure(
        peer.rpc("create", json!({"path":"/must-not-exist","mode":0o600}))
            .unwrap_err()
            .code
            == libc::EROFS,
        "peer accepted namespace mutation",
    )?;
    ensure(
        peer.write(json!({"ino":ino,"offset":0}), b"bad")
            .unwrap_err()
            .code
            == libc::EROFS,
        "peer accepted raw mutation",
    )?;
    let put = request(
        f.servers[1].address,
        "PUT",
        "/bucket/must-not-exist",
        Some(&f.root_token),
        b"bad",
    )?;
    ensure(
        put.status == 403
            && serde_json::from_slice::<Value>(&put.body)?["error"]["code"] == libc::EROFS,
        "peer S3 route did not enforce read-only boundary",
    )?;
    bytes_equal(
        &fs::read(f.backend.join("metadata/current"))?,
        &pointer,
        "peer cannot publish checkpoint",
    )?;
    let extent = f
        .client
        .rpc("read_plan", json!({"ino":packed,"offset":0,"size":4096}))?["extents"][0]
        .clone();
    let denied = request(
        f.servers[1].address,
        "POST",
        "/api/v1/peer-read",
        Some(&f.user_token),
        &serde_json::to_vec(&extent)?,
    )?;
    ensure(
        denied.status == 401
            && serde_json::from_slice::<Value>(&denied.body)?["error"]["code"] == libc::EACCES,
        "non-root peer access bypassed root trust boundary",
    )?;
    let restricted = Client::new(Config {
        endpoints: f.client_endpoints(),
        token: f.user_token.clone(),
        timeout: Duration::from_secs(2),
        raw_http_io: true,
        peer_reads: true,
        ..Config::default()
    })?;
    let before = f.peer_totals()?;
    ensure(
        restricted
            .read(json!({"ino":ino,"offset":0,"size":64}), 64)
            .unwrap_err()
            .code
            == libc::EACCES,
        "authority permission error was bypassed",
    )?;
    let fh = f
        .client
        .rpc("open", json!({"ino":ino,"flags":libc::O_RDONLY}))?["fh"]
        .as_u64()
        .ok_or("missing handle")?;
    f.client.rpc("close", json!({"fh":fh}))?;
    ensure(
        f.client
            .read(json!({"ino":ino,"fh":fh,"offset":0,"size":64}), 64)
            .unwrap_err()
            .code
            == libc::EBADF,
        "stale handle was bypassed by a read plan",
    )?;
    ensure(
        f.peer_totals()? == before,
        "authorization/handle failure contacted peers",
    )?;
    f.note(
        "read-only-and-authorization",
        json!({"mutation_routes_rejected":3,"nonroot_rejected":true,"stale_handle_rejected":true}),
    )?;

    f.phase = "peer-outage".into();
    let (offset, expected) = examples[0].as_ref().unwrap();
    f.servers[1].stop()?;
    let authority_before = metric(f.servers[0].address, READ_BYTES)?;
    let surviving_before = [
        metric(f.servers[2].address, PEER_BYTES)?,
        metric(f.servers[3].address, PEER_BYTES)?,
    ];
    let start = Instant::now();
    bytes_equal(
        &f.client
            .read(json!({"ino":ino,"offset":offset,"size":CHUNK}), CHUNK)?,
        expected,
        "dead owner whole-authority fallback",
    )?;
    ensure(
        metric(f.servers[0].address, READ_BYTES)? == authority_before + CHUNK as u64,
        "peer outage did not fall back to authority",
    )?;
    ensure(
        [
            metric(f.servers[2].address, PEER_BYTES)?,
            metric(f.servers[3].address, PEER_BYTES)?,
        ] == surviving_before,
        "peer outage broadcast to unrelated peers",
    )?;
    f.note("peer-outage",json!({"owner_process_stopped":true,"correct_bytes":true,"elapsed_ms":start.elapsed().as_millis(),"fallback":"whole authority raw read"}))?;
    f.finish()?;
    Ok(())
}
impl Fixture {
    fn peer_stage_totals(&self) -> TestResult<[u64; 3]> {
        Ok([
            metric(
                self.servers[1].address,
                "dtfs_peer_write_staged_bytes_total",
            )?,
            metric(
                self.servers[2].address,
                "dtfs_peer_write_staged_bytes_total",
            )?,
            metric(
                self.servers[3].address,
                "dtfs_peer_write_staged_bytes_total",
            )?,
        ])
    }
    fn staged_owner(&self, before: [u64; 3]) -> TestResult<usize> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let after = self.peer_stage_totals()?;
            let owners = (0..3)
                .filter(|p| after[*p] > before[*p])
                .collect::<Vec<_>>();
            let delta = after
                .iter()
                .zip(before)
                .map(|(a, b)| a.saturating_sub(b))
                .sum::<u64>();
            ensure(
                delta <= CHUNK as u64,
                "staged byte counters exceeded one body",
            )?;
            if delta == CHUNK as u64 {
                ensure(owners.len() == 1, "one extent staged on more than one peer")?;
                return Ok(owners[0]);
            }
            ensure(
                Instant::now() < deadline,
                "successful aligned write did not stage on a real peer",
            )?;
            thread::sleep(Duration::from_millis(5));
        }
    }
    fn restart_authority(&mut self) -> TestResult {
        self.servers[0].stop()?;
        self.restart_count += 1;
        fs::rename(
            self.root.join("cache-0"),
            self.root
                .join(format!("old-authority-cache-{}", self.restart_count)),
        )?;
        let config = self.servers[0].config.clone();
        let address = self.servers[0].address;
        let log = File::create(
            self.root
                .join(format!("authority-restart-{}.log", self.restart_count)),
        )?;
        let child = Command::new(env!("CARGO_BIN_EXE_dtfs-server"))
            .arg(&config)
            .env("DTFS_FANOUT_PASSWORD", "fixture-only-not-a-real-account")
            .env("DTFS_FANOUT_ROOT_TOKEN", &self.root_token)
            .env("DTFS_FANOUT_USER_TOKEN", &self.user_token)
            .env("DTFS_PEER_WRITE_KEY", &self.peer_write_key)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log))
            .spawn()?;
        self.servers[0] = Server {
            child,
            config,
            address,
            signalled: false,
        };
        self.client = Client::new(Config {
            endpoints: self.client_endpoints(),
            token: self.root_token.clone(),
            timeout: Duration::from_secs(4),
            cache_bytes: 0,
            cache_entries: 0,
            max_inflight: 8,
            raw_http_io: true,
            peer_reads: self.servers.len() > 1,
            peer_writes: self.writes,
            ..Config::default()
        })?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            ensure(
                self.servers[0].child.try_wait()?.is_none(),
                "restarted authority exited",
            )?;
            if let Ok(status) = self.client.rpc("status", json!({})) {
                ensure(status["backend"] == "file", "restarted backend differs")?;
                break;
            }
            ensure(
                Instant::now() < deadline,
                "authority restart readiness timeout",
            )?;
            thread::sleep(Duration::from_millis(20));
        }
        self.note("authority-restarted",json!({"count":self.restart_count,"cache_empty_at_start":true,"backend":"private shared file"}))?;
        Ok(())
    }
    fn finish(&mut self) -> TestResult {
        let mut receipt = Vec::new();
        for server in &mut self.servers {
            let pid = server.child.id();
            server.stop()?;
            ensure(
                server.child.try_wait()?.is_some(),
                "private child remains running",
            )?;
            receipt.push(json!({"pid":pid,"private_config":server.config,"ps_provenance_checked_before_signal":server.signalled,"exited":true}));
        }
        self.note(
            "teardown",
            json!({"owned_processes":receipt,"all_exited":true}),
        )?;
        self.completed = true;
        Ok(())
    }
    fn client_endpoints(&self) -> Vec<String> {
        self.servers
            .iter()
            .map(|s| format!("http://{}", s.address))
            .collect()
    }
}

/// A directory at the immutable object key makes the private backend PUT fail
/// for every UID, without chmod tricks or modifying a live backend/namespace.
struct BlockObject {
    path: PathBuf,
}
impl BlockObject {
    fn new(backend: &Path, hash: &str) -> TestResult<Self> {
        let parent = backend.join("chunks");
        fs::create_dir_all(&parent)?;
        let path = parent.join(hash);
        ensure(!path.exists(), "fault fixture hash was already present")?;
        fs::create_dir(&path)?;
        Ok(Self { path })
    }
    fn restore(&self) -> TestResult {
        if self.path.is_dir() {
            fs::remove_dir(&self.path)?;
        }
        Ok(())
    }
}
impl Drop for BlockObject {
    fn drop(&mut self) {
        if let Err(error) = self.restore() {
            eprintln!("private object fault cleanup: {error}");
        }
    }
}

#[test]
fn peer_staged_writes_real_processes() -> TestResult {
    let _serial = serial();
    const STAGED: &str = "dtfs_peer_write_staged_bytes_total";
    const COMMITS: &str = "dtfs_peer_write_commit_total";
    const COMMITTED_BYTES: &str = "dtfs_peer_write_commit_bytes_total";
    const AUTHORITY_DATA: &str = "dtfs_rpc_write_bytes_total";
    let mut f = Fixture::start_with_writes(true)?;
    let ino = f.create("/peer-writes")?;
    f.sync(ino)?;
    let mut pointer_block = BlockCheckpoint::new(&f.servers[0], &f.backend)?;
    let authority_data_before = metric(f.servers[0].address, AUTHORITY_DATA)?;
    let commits_before = metric(f.servers[0].address, COMMITS)?;
    let staged_before = f.peer_stage_totals()?;
    let mut seen = [false; 3];
    let mut examples: [Option<(u64, Vec<u8>)>; 3] = [None, None, None];
    let mut written = 0u64;
    f.phase = "staged-write-distribution".into();
    for index in 0..96u64 {
        let data = generated_bytes(0xb7b7_2468_0000_0001u64.wrapping_add(index * 2));
        let offset = index * CHUNK as u64;
        let before = f.peer_stage_totals()?;
        ensure(
            f.client.write(json!({"ino":ino,"offset":offset}), &data)? == CHUNK,
            "staged write was short",
        )?;
        let owner = f.staged_owner(before)?;
        seen[owner] = true;
        written += 1;
        if examples[owner].is_none() {
            examples[owner] = Some((offset, data));
        }
        if seen.iter().all(|s| *s) {
            break;
        }
    }
    ensure(
        seen.iter().all(|v| *v),
        "aligned writes did not stage data at every real peer",
    )?;
    let staged_after = f.peer_stage_totals()?;
    ensure(
        staged_after
            .iter()
            .zip(staged_before)
            .map(|(a, b)| a - b)
            .sum::<u64>()
            == written * CHUNK as u64,
        "peer stage bytes disagree with actual write bodies",
    )?;
    ensure(
        metric(f.servers[0].address, AUTHORITY_DATA)? == authority_data_before,
        "aligned writes silently carried data through authority",
    )?;
    ensure(
        metric(f.servers[0].address, COMMITS)? == commits_before + written,
        "authority did not commit each receipt once",
    )?;
    ensure(
        metric(f.servers[0].address, COMMITTED_BYTES)? == written * CHUNK as u64,
        "logical receipt commit accounting differs",
    )?;
    let (sample_offset, sample) = examples[0].as_ref().unwrap();
    ensure(
        f.client
            .rpc(
                "read_plan",
                json!({"ino":ino,"offset":sample_offset,"size":CHUNK}),
            )?
            .is_null(),
        "unpublished peer extent was advertised durable",
    )?;
    bytes_equal(
        &f.client.read(
            json!({"ino":ino,"offset":sample_offset,"size":CHUNK}),
            CHUNK,
        )?,
        sample,
        "dirty peer-backed read",
    )?;
    f.note("staged-write-distribution",json!({"aligned_chunks":written,"peer_stage_bytes":staged_after,"authority_payload_bytes":authority_data_before,"dirty_read_correct":true}))?;
    pointer_block.restore()?;
    drop(pointer_block);
    f.sync(ino)?;
    for index in 0..written {
        let data = generated_bytes(0xb7b7_2468_0000_0001u64.wrapping_add(index * 2));
        let hash = format!("{:x}", Sha256::digest(&data));
        bytes_equal(
            &fs::read(f.backend.join("chunks").join(hash))?,
            &data,
            "fsync must materialize peer data in backend",
        )?;
    }
    f.restart_authority()?;
    ensure(
        f.client.stat_ino(ino)?.size == written * CHUNK as u64,
        "recovered file size mismatch",
    )?;
    for index in 0..written {
        let expected = generated_bytes(0xb7b7_2468_0000_0001u64.wrapping_add(index * 2));
        bytes_equal(
            &f.client.read(
                json!({"ino":ino,"offset":index*CHUNK as u64,"size":CHUNK}),
                CHUNK,
            )?,
            &expected,
            "cold authority recovery from shared backend",
        )?;
    }
    f.note("peer-write-durable-recovery",json!({"chunks":written,"authority_cache_replaced":true,"all_backend_objects_verified":true}))?;

    f.phase = "receipt-forgery".into();
    let (_, receipt_data) = examples[0].as_ref().unwrap();
    let hash = format!("{:x}", Sha256::digest(receipt_data));
    let stage = request_typed(
        f.servers[1].address,
        "POST",
        "/api/v1/peer-stage",
        Some(&f.root_token),
        receipt_data,
        "application/octet-stream",
        &[("x-dtfs-hash", &hash)],
    )?;
    ensure(stage.status == 200, "explicit peer stage rejected")?;
    let envelope: Value = serde_json::from_slice(&stage.body)?;
    ensure(
        envelope["ok"] == true,
        "stage envelope did not confirm acceptance",
    )?;
    let valid_receipt = envelope["result"].clone();
    let valid_file = f.create("/valid-receipt")?;
    ensure(
        f.client.rpc(
            "write_commit",
            json!({"ino":valid_file,"offset":0,"receipt":valid_receipt}),
        )?["written"]
            == CHUNK,
        "known-valid receipt was not accepted",
    )?;
    f.sync(valid_file)?;
    let forged_file = f.create("/forged-receipt")?;
    f.sync(forged_file)?;
    let pointer_before = fs::read(f.backend.join("metadata/current"))?;
    let committed_before = metric(f.servers[0].address, COMMITS)?;
    let mut forged = valid_receipt;
    forged["mac"] = json!("0".repeat(64));
    let error = f
        .client
        .rpc(
            "write_commit",
            json!({"ino":forged_file,"offset":0,"receipt":forged}),
        )
        .unwrap_err();
    ensure(
        error.code == libc::EACCES,
        "forged receipt was not rejected as an authorization failure",
    )?;
    ensure(
        f.client.stat_ino(forged_file)?.size == 0,
        "forged receipt changed namespace data",
    )?;
    ensure(
        metric(f.servers[0].address, COMMITS)? == committed_before,
        "forged receipt advanced commit counter",
    )?;
    bytes_equal(
        &fs::read(f.backend.join("metadata/current"))?,
        &pointer_before,
        "forged receipt must not publish a root",
    )?;
    f.note("receipt-forgery",json!({"valid_receipt_control_accepted":true,"forged_mac_rejected":true,"root_unchanged":true}))?;

    f.phase = "backend-failure-and-volatile-peer-loss".into();
    let lost = f.create("/volatile-lost")?;
    f.sync(lost)?;
    let lost_data = generated_bytes(0xcafe_f00d_1234_5679);
    let lost_hash = format!("{:x}", Sha256::digest(&lost_data));
    let object_block = BlockObject::new(&f.backend, &lost_hash)?;
    let root_before_loss = fs::read(f.backend.join("metadata/current"))?;
    let staged_before = f.peer_stage_totals()?;
    let authority_before = metric(f.servers[0].address, AUTHORITY_DATA)?;
    ensure(
        f.client.write(json!({"ino":lost,"offset":0}), &lost_data)? == CHUNK,
        "volatile staging was not acknowledged",
    )?;
    let victim = f.staged_owner(staged_before)?;
    ensure(
        metric(f.servers[0].address, AUTHORITY_DATA)? == authority_before,
        "backend failure unexpectedly forced authority payload before commit",
    )?;
    ensure(
        f.sync(lost).is_err(),
        "backend failure produced a false successful fsync",
    )?;
    bytes_equal(
        &fs::read(f.backend.join("metadata/current"))?,
        &root_before_loss,
        "failed backend upload published a root",
    )?;
    f.servers[victim + 1].stop()?;
    ensure(
        f.sync(lost).is_err(),
        "lost volatile peer produced a false durable acknowledgement",
    )?;
    ensure(
        f.client
            .read(json!({"ino":lost,"offset":0,"size":CHUNK}), CHUNK)
            .is_err(),
        "missing staged data was reported as successful bytes",
    )?;
    bytes_equal(
        &fs::read(f.backend.join("metadata/current"))?,
        &root_before_loss,
        "lost volatile bytes advanced durable root",
    )?;
    f.restart_authority()?;
    ensure(
        f.client.stat_ino(lost)?.size == 0,
        "recovery resurrected the unconfirmed volatile write",
    )?;
    let (healthy_offset, healthy) = examples[(victim + 1) % 3].as_ref().unwrap();
    bytes_equal(
        &f.client.read(
            json!({"ino":ino,"offset":healthy_offset,"size":CHUNK}),
            CHUNK,
        )?,
        healthy,
        "healthy durable files survive unrelated staged loss",
    )?;
    object_block.restore()?;
    drop(object_block);
    f.note("backend-failure-and-volatile-peer-loss",json!({"lost_peer":victim+1,"fsync_failed":true,"durable_root_unchanged":true,"recovered_previous_size":0,"healthy_durable_data_correct":true}))?;

    // The original owner is still down: stage failure before commit must send
    // exactly one legacy body to the authority, with no receipt commit/replay.
    f.phase = "precommit-stage-unavailable-fallback".into();
    let before = metric(f.servers[0].address, AUTHORITY_DATA)?;
    let commits = metric(f.servers[0].address, COMMITS)?;
    let remaining = (0..3)
        .filter(|p| *p != victim)
        .map(|p| Ok((p, metric(f.servers[p + 1].address, STAGED)?)))
        .collect::<TestResult<Vec<_>>>()?;
    ensure(
        f.client.write(json!({"ino":lost,"offset":0}), &lost_data)? == CHUNK,
        "unavailable stage did not recover by allowed precommit fallback",
    )?;
    ensure(
        metric(f.servers[0].address, AUTHORITY_DATA)? == before + CHUNK as u64,
        "precommit fallback did not carry exactly one authority body",
    )?;
    ensure(
        metric(f.servers[0].address, COMMITS)? == commits,
        "stage failure replayed a receipt commit",
    )?;
    for (peer, bytes) in remaining {
        ensure(
            metric(f.servers[peer + 1].address, STAGED)? == bytes,
            "stage failure broadcast data to unrelated peers",
        )?;
    }
    f.sync(lost)?;
    bytes_equal(
        &f.client
            .read(json!({"ino":lost,"offset":0,"size":CHUNK}), CHUNK)?,
        &lost_data,
        "full retry repairs previously lost volatile file",
    )?;
    f.note(
        "precommit-stage-unavailable-fallback",
        json!({"authority_payload_bytes":CHUNK,"receipt_commits":0,"repaired_bytes_correct":true}),
    )?;
    f.finish()?;
    Ok(())
}

#[test]
fn peer_page_packs_use_real_client_and_preserve_order_and_cold_recovery() -> TestResult {
    let _serial = serial();
    const PAGE: usize = 4096;
    const PACK_PUTS: &str = "dtfs_peer_page_pack_puts_total";
    const PACK_BYTES: &str = "dtfs_peer_page_pack_durable_bytes_total";
    const COMMIT_BATCHES: &str = "dtfs_peer_page_pack_commit_batches_total";
    const COMMIT_ITEMS: &str = "dtfs_peer_page_pack_commit_items_total";
    const COMMIT_BYTES: &str = "dtfs_peer_page_pack_commit_bytes_total";
    const STAGE: &str = "/api/v1/peer-page-pack";
    const COMMIT: &str = "/api/v1/write-page-pack-batch";
    let mut f = Fixture::start_peer_page_writes(0)?;
    let address = f.servers[0].address;
    let authority = f.direct(0, f.root_token.clone())?;
    ensure(
        authority.rpc("status", json!({}))?["peer_page_pack_commit"] == true,
        "authority page pack capability missing",
    )?;
    let ino = f.create("/peer-page-writes")?;
    let mut expected = generated_bytes(0x7e17_a0b1);
    ensure(
        authority.write_at_owned(ino, 0, 0, 0, expected.clone())? == CHUNK,
        "page pack fixture base write was short",
    )?;
    f.sync(ino)?;
    let handle = authority.rpc("open", json!({"ino":ino,"flags":libc::O_RDWR}))?["fh"]
        .as_u64()
        .ok_or("missing write handle")?;
    let peer_totals = |fixture: &Fixture| -> TestResult<(u64, u64)> {
        let mut puts = 0;
        let mut bytes = 0;
        for server in &fixture.servers[1..] {
            let counters = metrics(server.address)?;
            puts += counters[PACK_PUTS];
            bytes += counters[PACK_BYTES];
        }
        Ok((puts, bytes))
    };
    let before = metrics(address)?;
    let (puts_before, bytes_before) = peer_totals(&f)?;
    let first = vec![11; PAGE];
    let first_hash = hex::encode(Sha256::digest(&first));
    ensure(
        f.client
            .write_at_owned(ino, handle, PAGE as u64, 0, first.clone())?
            == PAGE,
        "negotiated Client page write was short",
    )?;
    ensure(
        peer_totals(&f)? == (puts_before + 1, bytes_before + PAGE as u64),
        "one depth-one Client cohort did not produce one durable pack",
    )?;
    ensure(
        metric(address, COMMIT_ITEMS)? == before[COMMIT_ITEMS] + 1
            && metric(address, WRITE_BYTES)? == before[WRITE_BYTES],
        "Client page did not commit without authority payload",
    )?;
    bytes_equal(
        &fs::read(f.backend.join("group-packs").join(&first_hash))?,
        &first,
        "one exact peer pack for the Client page",
    )?;
    expected[PAGE..2 * PAGE].copy_from_slice(&first);

    // The explicit two-item wire cohort makes repeated-offset ordering
    // deterministic without relying on the Client collection window.
    let pages = [vec![22; PAGE], vec![33; PAGE]];
    let hashes = pages
        .each_ref()
        .map(|page| hex::encode(Sha256::digest(page)));
    let packed = pages.concat();
    let pack = hex::encode(Sha256::digest(&packed));
    let endpoints = f.client_endpoints();
    let owner = (1..endpoints.len())
        .max_by_key(|&peer| {
            let mut digest = Sha256::new();
            digest.update(pack.as_bytes());
            digest.update([0]);
            digest.update(endpoints[peer].as_bytes());
            u64::from_be_bytes(digest.finalize()[..8].try_into().unwrap())
        })
        .ok_or("page pack peer missing")?;
    let staged = request_typed(
        f.servers[owner].address,
        "POST",
        STAGE,
        Some(&f.root_token),
        &packed,
        "application/octet-stream",
        &[("X-DTFS-Hash", &pack)],
    )?;
    let envelope: Value = serde_json::from_slice(&staged.body)?;
    let receipt = &envelope["result"];
    ensure(
        staged.status == 200
            && envelope["ok"] == true
            && receipt["pack"] == pack
            && receipt["peer"] == endpoints[owner]
            && receipt["pages"] == json!(hashes),
        "durable page pack stage receipt differs",
    )?;
    bytes_equal(
        &fs::read(f.backend.join("group-packs").join(&pack))?,
        &packed,
        "shared pack exists before authority publication",
    )?;
    let commit = json!({"receipt":receipt,"writes":[
        {"ino":ino,"fh":handle,"offset":PAGE,"page_index":0},
        {"ino":ino,"fh":handle,"offset":PAGE,"page_index":1}
    ]});
    let mut forged = commit.clone();
    forged["receipt"]["mac"] = json!("0".repeat(64));
    ensure(
        request(
            address,
            "POST",
            COMMIT,
            Some(&f.root_token),
            &serde_json::to_vec(&forged)?,
        )?
        .status
            == 401,
        "authority accepted a forged page pack receipt",
    )?;
    ensure(
        metric(address, COMMIT_ITEMS)? == before[COMMIT_ITEMS] + 1,
        "forged page pack changed commit accounting",
    )?;
    bytes_equal(
        &authority.read(json!({"ino":ino,"offset":PAGE,"size":PAGE}), PAGE)?,
        &first,
        "forged receipt did not change namespace data",
    )?;
    let reply = request(
        address,
        "POST",
        COMMIT,
        Some(&f.root_token),
        &serde_json::to_vec(&commit)?,
    )?;
    let mut expected_reply = WRITE_BATCH_MAGIC.to_vec();
    for _ in 0..2 {
        expected_reply.extend_from_slice(&0u32.to_le_bytes());
        expected_reply.extend_from_slice(&(PAGE as u32).to_le_bytes());
    }
    ensure(reply.status == 200, "ordered pack commit failed")?;
    bytes_equal(&reply.body, &expected_reply, "ordered pack item results")?;
    expected[PAGE..2 * PAGE].copy_from_slice(&pages[1]);
    bytes_equal(
        &authority.read(json!({"ino":ino,"offset":0,"size":CHUNK}), CHUNK)?,
        &expected,
        "repeated-offset pack preserves order before fsync",
    )?;
    let after = metrics(address)?;
    ensure(
        after[COMMIT_ITEMS] == before[COMMIT_ITEMS] + 3
            && after[COMMIT_BYTES] == before[COMMIT_BYTES] + (3 * PAGE) as u64
            && after[COMMIT_BATCHES] == before[COMMIT_BATCHES] + 2
            && after[WRITE_BYTES] == before[WRITE_BYTES]
            && peer_totals(&f)? == (puts_before + 2, bytes_before + (3 * PAGE) as u64),
        "pack PUT or authority payload accounting differs",
    )?;

    let suffix = json!({"receipt":receipt,"writes":[
        {"ino":ino,"fh":handle,"offset":2 * PAGE,"page_index":0},
        {"ino":ino,"fh":handle,"offset":CHUNK,"page_index":1},
        {"ino":ino,"fh":handle,"offset":3 * PAGE,"page_index":1}
    ]});
    let suffix_reply = request(
        address,
        "POST",
        COMMIT,
        Some(&f.root_token),
        &serde_json::to_vec(&suffix)?,
    )?;
    let mut expected_suffix = WRITE_BATCH_MAGIC.to_vec();
    for (errno, written) in [
        (0, PAGE as u32),
        (libc::EOPNOTSUPP as u32, 0),
        (libc::EOPNOTSUPP as u32, 0),
    ] {
        expected_suffix.extend_from_slice(&errno.to_le_bytes());
        expected_suffix.extend_from_slice(&written.to_le_bytes());
    }
    ensure(
        suffix_reply.status == 200,
        "prefix and suffix commit failed",
    )?;
    bytes_equal(
        &suffix_reply.body,
        &expected_suffix,
        "exact untouched suffix response",
    )?;
    expected[2 * PAGE..3 * PAGE].copy_from_slice(&pages[0]);
    ensure(
        authority.stat_ino(ino)?.size == CHUNK as u64
            && metric(address, COMMIT_ITEMS)? == after[COMMIT_ITEMS] + 1
            && metric(address, WRITE_BYTES)? == after[WRITE_BYTES],
        "authority committed more than the eligible prefix",
    )?;
    bytes_equal(
        &authority.read(json!({"ino":ino,"offset":0,"size":CHUNK}), CHUNK)?,
        &expected,
        "EOF and subsequent eligible page remain untouched in the suffix",
    )?;
    f.sync(ino)?;
    let pointer = fs::read_to_string(f.backend.join("metadata/current"))?;
    let checkpoint: Value =
        serde_json::from_slice(&fs::read(f.backend.join("metadata").join(pointer))?)?;
    let location = &checkpoint["pack_locations"][&hashes[1]];
    ensure(
        checkpoint["schema"] == 5
            && location["pack"] == pack
            && location["offset"] == PAGE
            && location["len"] == PAGE,
        "durable root did not retain the last ordered page location",
    )?;
    for hash in [&first_hash, &hashes[0], &hashes[1]] {
        ensure(
            !f.backend.join("chunks").join(hash).exists(),
            "page became a standalone PUT",
        )?;
    }
    f.note("page-pack-ordered-durability", json!({"items":4,"durable_packs":2,"authority_payload_bytes":0,"forged_receipt_rejected":true,"untouched_suffix_items":2}))?;
    for offset in [CHUNK, 3 * PAGE] {
        ensure(
            authority.write_at_owned(ino, handle, offset as u64, 0, pages[1].clone())? == PAGE,
            "ordinary suffix retry was short",
        )?;
    }
    expected[3 * PAGE..4 * PAGE].copy_from_slice(&pages[1]);
    ensure(
        metric(address, WRITE_BYTES)? == after[WRITE_BYTES] + (2 * PAGE) as u64
            && metric(address, COMMIT_ITEMS)? == after[COMMIT_ITEMS] + 1
            && peer_totals(&f)? == (puts_before + 2, bytes_before + (3 * PAGE) as u64),
        "ordinary retry did not send just the two uncommitted items",
    )?;
    f.sync(ino)?;
    for peer in &mut f.servers[1..] {
        peer.stop()?;
    }
    f.restart_authority()?;
    let cold = f.direct(0, f.root_token.clone())?;
    bytes_equal(
        &cold.read(json!({"ino":ino,"offset":0,"size":CHUNK}), CHUNK)?,
        &expected,
        "cold authority recovers the shared pack without data peers",
    )?;
    ensure(
        cold.stat_ino(ino)?.size == (CHUNK + PAGE) as u64,
        "cold suffix size differs",
    )?;
    bytes_equal(
        &cold.read(json!({"ino":ino,"offset":CHUNK,"size":PAGE}), PAGE)?,
        &pages[1],
        "cold authority recovers the EOF extension from ordinary fallback",
    )?;
    f.finish()?;
    Ok(())
}

#[test]
fn shared_peer_page_pack_location_survives_real_commit_and_cold_recovery() -> TestResult {
    let _serial = serial();
    const PAGE: usize = 4096;
    const COHORT_PAGES: usize = 32;
    const COHORT_BYTES: usize = COHORT_PAGES * PAGE;
    const BURST: usize = 9;
    const PEER: usize = 1;
    const STAGE: &str = "/api/v1/peer-page-pack";
    const COMMIT: &str = "/api/v1/write-page-pack-batch";
    const PUTS: &str = "dtfs_peer_page_pack_puts_total";
    const COHORTS: &str = "dtfs_peer_page_pack_durable_cohorts_total";
    let mut f = Fixture::start_peer_page_writes(5000)?;
    let endpoint = f.servers[PEER].address;
    let endpoints = f.client_endpoints();
    ensure(
        f.direct(PEER, f.root_token.clone())?
            .rpc("status", json!({}))?["peer_page_pack_shared_stage"]
            == true,
        "data peer did not advertise shared page pack staging",
    )?;
    let mut selected = None;
    // Real scheduling need not overlap every request. Each bounded fixture
    // burst uses new hashes and records the actual pack/cohort counts.
    for attempt in 0..4 {
        let cohorts: Vec<_> = (0..512)
            .filter_map(|seed| {
                let mut data = generated_bytes(0x4c00_1201 + (attempt * 512 + seed) * 2);
                data.truncate(COHORT_BYTES);
                let hash = hex::encode(Sha256::digest(&data));
                let owner = (1..endpoints.len()).max_by_key(|&index| {
                    let mut sha = Sha256::new();
                    sha.update(hash.as_bytes());
                    sha.update([0]);
                    sha.update(endpoints[index].as_bytes());
                    u64::from_be_bytes(sha.finalize()[..8].try_into().unwrap())
                });
                (owner == Some(PEER)).then_some((hash, data))
            })
            .take(BURST)
            .collect();
        ensure(
            cohorts.len() == BURST,
            "fixture could not choose distinct cohorts for one peer",
        )?;
        let before = metrics(endpoint)?;
        let barrier = std::sync::Barrier::new(BURST + 1);
        let token = &f.root_token;
        let responses = thread::scope(|scope| -> TestResult<Vec<HttpResponse>> {
            let workers: Vec<_> = cohorts
                .iter()
                .map(|(hash, data)| {
                    let start = &barrier;
                    scope.spawn(move || {
                        start.wait();
                        request_typed(
                            endpoint,
                            "POST",
                            STAGE,
                            Some(token),
                            data,
                            "application/octet-stream",
                            &[("X-DTFS-Hash", hash), ("X-DTFS-Page-Pack-Layout", "2")],
                        )
                        .map_err(|error| error.to_string())
                    })
                })
                .collect();
            barrier.wait();
            workers
                .into_iter()
                .map(|worker| Ok(worker.join().map_err(|_| "stage worker panicked")??))
                .collect()
        })?;
        let mut packs = BTreeSet::new();
        let mut shared_offsets: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (response, (hash, data)) in responses.into_iter().zip(cohorts) {
            let envelope: Value = serde_json::from_slice(&response.body)?;
            let receipt = envelope["result"].clone();
            let hashes: Vec<_> = data
                .chunks_exact(PAGE)
                .map(|page| hex::encode(Sha256::digest(page)))
                .collect();
            ensure(
                response.status == 200
                    && envelope["ok"] == true
                    && receipt["pack"] == hash
                    && receipt["peer"] == endpoints[PEER]
                    && receipt["pages"] == json!(hashes),
                "coalesced stage receipt differs",
            )?;
            let (stored, offset) = if let Some(location) = receipt.get("location") {
                let stored = location["pack"]
                    .as_str()
                    .ok_or("missing shared pack hash")?;
                let offset =
                    usize::try_from(location["offset"].as_u64().ok_or("missing shared offset")?)?;
                shared_offsets
                    .entry(stored.to_owned())
                    .or_default()
                    .push(offset);
                (stored, offset)
            } else {
                (hash.as_str(), 0)
            };
            ensure(
                stored.len() == 64 && stored.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "invalid physical pack key",
            )?;
            let body = fs::read(f.backend.join("group-packs").join(stored))?;
            ensure(
                body.len() <= CHUNK
                    && offset % PAGE == 0
                    && hex::encode(Sha256::digest(&body)) == stored,
                "shared pack bounds or digest differs",
            )?;
            let end = offset
                .checked_add(COHORT_BYTES)
                .filter(|end| *end <= body.len())
                .ok_or("shared cohort outside pack")?;
            bytes_equal(&body[offset..end], &data, "durable shared cohort slice")?;
            packs.insert(stored.to_owned());
            if offset != 0 && selected.is_none() {
                let physical_pack = stored.to_owned();
                selected = Some((receipt, data, physical_pack, offset));
            }
        }
        let after = metrics(endpoint)?;
        ensure(
            after[PUTS] - before[PUTS] == packs.len() as u64
                && after[COHORTS] - before[COHORTS] == BURST as u64,
            "physical pack PUTs do not match the staged cohort receipts",
        )?;
        for (pack, offsets) in &mut shared_offsets {
            offsets.sort_unstable();
            let length = fs::metadata(f.backend.join("group-packs").join(pack))?.len() as usize;
            ensure(
                offsets.len() >= 2
                    && length == offsets.len() * COHORT_BYTES
                    && offsets
                        .iter()
                        .copied()
                        .eq((0..length).step_by(COHORT_BYTES)),
                "one shared object must cover exactly the member cohorts in order",
            )?;
        }
        f.note("coalesced-stage-burst", json!({"attempt":attempt+1,"cohorts":BURST,"physical_puts":packs.len(),"shared_packs":shared_offsets.len(),"deterministic_hold":false}))?;
        if selected.is_some() {
            break;
        }
    }
    let (receipt, data, pack, offset) =
        selected.ok_or("four bounded TCP bursts produced no shared pack offset")?;
    let ino = f.create("/peer-shared-pages")?;
    let authority = f.direct(0, f.root_token.clone())?;
    let mut expected = generated_bytes(0x71ed_b007);
    ensure(
        authority.write_at_owned(ino, 0, 0, 0, expected.clone())? == CHUNK,
        "shared page fixture base write was short",
    )?;
    f.sync(ino)?;
    let handle = authority.rpc("open", json!({"ino":ino,"flags":libc::O_RDWR}))?["fh"]
        .as_u64()
        .ok_or("missing handle")?;
    let writes: Vec<_> = (0..COHORT_PAGES)
        .map(|index| json!({"ino":ino,"fh":handle,"offset":index * PAGE,"page_index":index}))
        .collect();
    let response = request(
        f.servers[0].address,
        "POST",
        COMMIT,
        Some(&f.root_token),
        &serde_json::to_vec(&json!({"receipt":receipt,"writes":writes}))?,
    )?;
    let mut expected_reply = WRITE_BATCH_MAGIC.to_vec();
    for _ in 0..COHORT_PAGES {
        expected_reply.extend_from_slice(&0u32.to_le_bytes());
        expected_reply.extend_from_slice(&(PAGE as u32).to_le_bytes());
    }
    ensure(
        response.status == 200,
        "authority rejected signed shared pack offset",
    )?;
    bytes_equal(
        &response.body,
        &expected_reply,
        "every shared-offset page committed",
    )?;
    expected[..COHORT_BYTES].copy_from_slice(&data);
    f.sync(ino)?;
    let pointer = fs::read_to_string(f.backend.join("metadata/current"))?;
    let checkpoint: Value =
        serde_json::from_slice(&fs::read(f.backend.join("metadata").join(pointer))?)?;
    let first_hash = &receipt["pages"][0];
    let location =
        &checkpoint["pack_locations"][first_hash.as_str().ok_or("missing receipt page")?];
    ensure(
        checkpoint["schema"] == 5
            && location["pack"] == pack
            && location["offset"] == offset
            && location["len"] == PAGE,
        "v5 checkpoint did not preserve the nonzero shared pack location",
    )?;
    f.note(
        "shared-pack-published",
        json!({"physical_pack":pack,"first_page_offset":offset,"committed_pages":COHORT_PAGES}),
    )?;
    for peer in &mut f.servers[1..] {
        peer.stop()?;
    }
    f.restart_authority()?;
    let cold = f.direct(0, f.root_token.clone())?;
    bytes_equal(
        &cold.read(json!({"ino":ino,"offset":0,"size":CHUNK}), CHUNK)?,
        &expected,
        "cold authority reads every shared-offset page without data peers",
    )?;
    f.finish()?;
    Ok(())
}

/// Real HTTP clients and four private processes: the unchanged v1 peer wire
/// must never interpret grouped pages as a legacy overlay or silently omit them.
#[test]
fn grouped_overwrites_use_complete_authority_fallback() -> TestResult {
    let _serial = serial();
    let mut f = Fixture::start_with_layout(false, true)?;
    let ino = f.create("/grouped-and-legacy")?;
    let before = metrics(f.servers[0].address)?;
    for name in ["security.capability", "user.absent"] {
        ensure(
            f.client
                .rpc("xattr_get", json!({"ino":ino,"name":name}))
                .is_err_and(|e| e.code == libc::ENODATA),
            "missing xattr must retain ENODATA",
        )?;
    }
    let after = metrics(f.servers[0].address)?;
    for key in [
        "dtfs_rpc_capability_gets_total",
        "dtfs_rpc_capability_absent_total",
    ] {
        ensure(
            after[key] - before[key] == 1,
            "capability counter must exclude other xattrs",
        )?;
    }
    let mut expected = generated_bytes(0x8123);
    expected.extend_from_slice(&generated_bytes(0x9345));
    for index in 0..2 {
        ensure(
            f.client.write(
                json!({"ino":ino,"offset":index*CHUNK}),
                &expected[index * CHUNK..(index + 1) * CHUNK],
            )? == CHUNK,
            "seed write short",
        )?;
    }
    f.sync(ino)?;
    // An unmodified extent remains eligible for the existing peer protocol.
    let before = f.peer_totals()?;
    let plan = f
        .client
        .rpc("read_plan", json!({"ino":ino,"offset":CHUNK,"size":CHUNK}))?;
    ensure(!plan.is_null(), "legacy extent lost its durable plan")?;
    bytes_equal(
        &f.client
            .read(json!({"ino":ino,"offset":CHUNK,"size":CHUNK}), CHUNK)?,
        &expected[CHUNK..],
        "legacy peer bytes",
    )?;
    f.await_peer_bytes(before, CHUNK as u64)?;
    let mut blocked = BlockCheckpoint::new(&f.servers[0], &f.backend)?;
    let patch = vec![0xd7; 8192];
    ensure(
        f.client
            .write_at_owned(ino, 0, (CHUNK - patch.len()) as u64, 0, patch.clone())?
            == patch.len(),
        "grouped overwrite short",
    )?;
    expected[CHUNK - patch.len()..CHUNK].copy_from_slice(&patch);
    for phase in ["dirty", "durable", "cold-recovered"] {
        if phase == "durable" {
            blocked.restore()?;
            f.sync(ino)?;
        }
        if phase == "cold-recovered" {
            f.restart_authority()?;
        }
        // Maximum-sized allowed read crosses grouped and unmodified extents.
        for (offset, size) in [(0, CHUNK), (CHUNK - 4096, 8192), (CHUNK / 2, CHUNK)] {
            let plan = f
                .client
                .rpc("read_plan", json!({"ino":ino,"offset":offset,"size":size}))?;
            ensure(
                plan.is_null(),
                format!("{phase}: grouped plan must request authority fallback"),
            )?;
            let peers = f.peer_totals()?;
            let authority = metric(f.servers[0].address, READ_BYTES)?;
            bytes_equal(
                &f.client.read_at(ino, None, offset as u64, size)?,
                &expected[offset..offset + size],
                phase,
            )?;
            ensure(
                f.peer_totals()? == peers,
                format!("{phase}: grouped fallback leaked to peers"),
            )?;
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let after = metric(f.servers[0].address, READ_BYTES)?;
                if after == authority + size as u64 {
                    break;
                }
                ensure(
                    after < authority + size as u64 && Instant::now() < deadline,
                    format!("{phase}: complete authority read byte accounting differs"),
                )?;
                thread::sleep(Duration::from_millis(5));
            }
        }
        f.note(
            phase,
            json!({"grouped_fallback":true,"cross_extent_checked":true,"content_verified":true}),
        )?;
    }
    f.finish()
}

#[test]
fn raw_batches_keep_item_permissions_and_amortize_concurrent_reads() -> TestResult {
    let _serial = serial();
    const AUTHORITY_WORKERS: usize = 24;
    // Fit all tested client depths in a common bounded admission envelope.
    let mut f = Fixture::start_with_authority_workers(false, false, AUTHORITY_WORKERS)?;
    let address = f.servers[0].address;
    let status = f.client.rpc("status", json!({}))?;
    ensure(
        status["raw_read_batch"] == true,
        "authority lacks batch capability",
    )?;
    let ino = f
        .client
        .rpc("create", json!({"path":"/batch-public","mode":0o644}))?["ino"]
        .as_u64()
        .ok_or("missing public inode")?;
    let private = f
        .client
        .rpc("create", json!({"path":"/batch-private","mode":384}))?["ino"]
        .as_u64()
        .ok_or("missing private inode")?;
    let expected = generated_bytes(0xf84fa31);
    ensure(
        f.client.write_at_owned(ino, 0, 0, 0, expected.clone())? == CHUNK,
        "seed short",
    )?;
    f.sync(ino)?;

    let mut body = b"DTFRB001".to_vec();
    for (file, fh, offset) in [
        (ino, 0u64, 4096u64),
        (private, 0, 0),
        (ino, 9999, 0),
        (ino, 0, CHUNK as u64),
    ] {
        body.extend_from_slice(&file.to_le_bytes());
        body.extend_from_slice(&fh.to_le_bytes());
        body.extend_from_slice(&offset.to_le_bytes());
        body.extend_from_slice(&4096u32.to_le_bytes());
    }
    let before = metrics(address)?;
    let response = request_typed(
        address,
        "POST",
        "/api/v1/read-batch",
        Some(&f.user_token),
        &body,
        "application/octet-stream",
        &[],
    )?;
    ensure(
        response.status == 200,
        "batch of independent reads must have a reply frame",
    )?;
    let mut wire = b"DTFRB001".to_vec();
    wire.extend_from_slice(&0u32.to_le_bytes());
    wire.extend_from_slice(&4096u32.to_le_bytes());
    wire.extend_from_slice(&expected[4096..8192]);
    for code in [libc::EACCES, libc::EBADF, 0] {
        wire.extend_from_slice(&(code as u32).to_le_bytes());
        wire.extend_from_slice(&0u32.to_le_bytes());
    }
    bytes_equal(&response.body, &wire, "batch read authorization and EOF")?;
    let after = metrics(address)?;
    ensure(
        after[READ_BATCHES] - before[READ_BATCHES] == 1
            && after[READ_BATCH_ITEMS] - before[READ_BATCH_ITEMS] == 4
            && after[READ_BYTES] - before[READ_BYTES] == 4096,
        "partial batch accounting differs",
    )?;

    // Run both modes with the same bounded concurrency and deterministic hot data.
    let concurrency = std::env::var("DTFS_BATCH_TEST_WORKERS")
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(16);
    ensure(
        (1..=64).contains(&concurrency),
        "DTFS_BATCH_TEST_WORKERS outside test bounds",
    )?;
    let operations = std::env::var("DTFS_BATCH_TEST_OPS")
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(64);
    ensure(
        (1..=4096).contains(&operations),
        "DTFS_BATCH_TEST_OPS outside test bounds",
    )?;
    let mut evidence = Vec::new();
    for batch in [false, true] {
        let client = Client::new(Config {
            endpoints: vec![format!("http://{address}")],
            token: f.root_token.clone(),
            raw_http_io: true,
            raw_read_batch: batch,
            max_inflight: concurrency,
            ..Config::default()
        })?;
        let before = metrics(address)?;
        let start = std::sync::Barrier::new(concurrency + 1);
        let elapsed = thread::scope(|scope| {
            let workers: Vec<_> = (0..concurrency)
                .map(|index| {
                    let client = client.clone();
                    let start = &start;
                    let expected = &expected;
                    scope.spawn(move || {
                        start.wait();
                        for iteration in 0..operations {
                            let offset = ((index + iteration * 17) % (CHUNK / 4096)) * 4096;
                            let data = client
                                .read_at(ino, None, offset as u64, 4096)
                                .expect("typed read failed");
                            assert_eq!(data, expected[offset..offset + 4096]);
                        }
                    })
                })
                .collect();
            let started = Instant::now();
            start.wait();
            for worker in workers {
                worker.join().expect("typed read worker failed");
            }
            started.elapsed()
        });
        let after = metrics(address)?;
        let items = (concurrency * operations) as u64;
        let batches = after[READ_BATCHES] - before[READ_BATCHES];
        let batch_items = after[READ_BATCH_ITEMS] - before[READ_BATCH_ITEMS];
        let singles = after[RAW_REQUESTS] - before[RAW_REQUESTS];
        ensure(
            singles + batch_items == items
                && after[READ_BYTES] - before[READ_BYTES] == items * 4096,
            "hot read item or byte accounting differs",
        )?;
        ensure(
            batch || batches == 0,
            "ordinary raw client unexpectedly used batches",
        )?;
        if batch && concurrency > 1 {
            ensure(
                batches > 0,
                "typed batch client did not use the batch endpoint",
            )?;
        }
        if concurrency == 1 {
            ensure(
                batches == 0 && singles == items,
                "solo reads must use the immediate raw endpoint",
            )?;
        }
        evidence.push(
            json!({"batched":batch,"workers":concurrency,"authority_workers":AUTHORITY_WORKERS,"operations":items,
            "seconds":elapsed.as_secs_f64(),"iops":items as f64 / elapsed.as_secs_f64(),
            "http_reads":singles+batches,"batches":batches,"batch_items":batch_items}),
        );
    }
    eprintln!("loopback hot read comparison: {}", json!(evidence));
    f.note("raw-batch-hot-read", json!(evidence))?;
    f.finish()?;
    Ok(())
}

#[test]
fn peer_batches_amortize_short_reads_and_isolate_failed_owners() -> TestResult {
    let _serial = serial();
    const PAGE: usize = 4096;
    let mut f = Fixture::start_with_workers(false, false, 24, 16)?;
    let endpoints = f.client_endpoints();
    let authority = f.servers[0].address;
    for index in 0..4 {
        let status = f
            .direct(index, f.root_token.clone())?
            .rpc("status", json!({}))?;
        ensure(
            status["peer_read_batch"] == true,
            "batch capability missing",
        )?;
    }

    // Construct one immutable chunk per owner with the real rendezvous inputs.
    let mut chunks: [Option<Vec<u8>>; 3] = Default::default();
    for seed in 0..96 {
        let bytes = generated_bytes(0x1aba0e + seed * 2);
        let hash = hex::encode(Sha256::digest(&bytes));
        let owner = (1..4)
            .max_by_key(|&index| {
                let mut digest = Sha256::new();
                digest.update(hash.as_bytes());
                digest.update([0]);
                digest.update(endpoints[index].as_bytes());
                <[u8; 32]>::from(digest.finalize())
            })
            .unwrap();
        chunks[owner - 1] = Some(bytes);
        if chunks.iter().all(Option::is_some) {
            break;
        }
    }
    let mut expected = Vec::new();
    let ino = f.create("/peer-batch")?;
    for chunk in chunks {
        let chunk = chunk.ok_or("missing fixture chunk for peer")?;
        ensure(
            f.client
                .write_at_owned(ino, 0, expected.len() as u64, 0, chunk.clone())?
                == CHUNK,
            "fixture seed short",
        )?;
        expected.extend_from_slice(&chunk);
    }
    f.sync(ino)?;

    let args = json!({"reads":[
        {"ino":ino,"offset":0,"size":PAGE},
        {"ino":ino,"fh":9999,"offset":0,"size":PAGE},
        {"ino":ino,"offset":expected.len(),"size":PAGE}
    ]});
    let plan = f.client.rpc("read_plan_batch", args.clone())?;
    ensure(
        plan[0]["errno"] == 0
            && plan[0]["plan"]["size"] == PAGE
            && plan[1] == json!({"errno":libc::EBADF,"plan":null})
            && plan[2] == json!({"errno":0,"plan":{"size":0,"extents":[]}}),
        "plan batch did not preserve handle or EOF results",
    )?;
    let unprivileged = f.direct(0, f.user_token.clone())?;
    ensure(
        unprivileged.rpc("read_plan_batch", args).is_err(),
        "ordinary user accessed private immutable layout",
    )?;

    // Warm each selected cache before timing either profile.
    let before = f.peer_totals()?;
    for offset in [0, CHUNK, 2 * CHUNK] {
        bytes_equal(
            &f.client.read_at(ino, None, offset as u64, PAGE)?,
            &expected[offset..offset + PAGE],
            "warm selected peer",
        )?;
    }
    f.await_peer_bytes(before, (3 * PAGE) as u64)?;
    let concurrency = std::env::var("DTFS_PEER_BATCH_TEST_WORKERS")
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(16);
    let operations = std::env::var("DTFS_PEER_BATCH_TEST_OPS")
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(64);
    ensure(
        (1..=64).contains(&concurrency) && (3..=4096).contains(&operations),
        "peer batch workload outside test bounds",
    )?;
    let endpoints_metrics = |fixture: &Fixture| -> TestResult<Vec<BTreeMap<String, u64>>> {
        fixture
            .servers
            .iter()
            .map(|server| metrics(server.address))
            .collect()
    };
    let mut evidence = Vec::new();
    for batch in [false, true] {
        let client = Client::new(Config {
            endpoints: endpoints.clone(),
            token: f.root_token.clone(),
            timeout: Duration::from_secs(8),
            raw_http_io: true,
            peer_reads: true,
            raw_read_batch: batch,
            max_inflight: concurrency,
            ..Config::default()
        })?;
        let before = endpoints_metrics(&f)?;
        let before_bytes = [
            before[1][PEER_BYTES],
            before[2][PEER_BYTES],
            before[3][PEER_BYTES],
        ];
        let barrier = std::sync::Barrier::new(concurrency + 1);
        let elapsed = thread::scope(|scope| {
            let workers: Vec<_> = (0..concurrency)
                .map(|worker| {
                    let client = &client;
                    let expected = &expected;
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        for iteration in 0..operations {
                            let owner = (worker + iteration) % 3;
                            let offset =
                                owner * CHUNK + ((worker + iteration * 17) % (CHUNK / PAGE)) * PAGE;
                            let data = client
                                .read_at(ino, None, offset as u64, PAGE)
                                .expect("peer read");
                            assert_eq!(data, expected[offset..offset + PAGE]);
                        }
                    })
                })
                .collect();
            let start = Instant::now();
            barrier.wait();
            for worker in workers {
                worker.join().expect("peer read worker");
            }
            start.elapsed()
        });
        let items = (concurrency * operations) as u64;
        f.await_peer_bytes(before_bytes, items * PAGE as u64)?;
        let after = endpoints_metrics(&f)?;
        let delta = |index: usize, name: &str| after[index][name] - before[index][name];
        let by_peer = [1, 2, 3].map(|i| delta(i, PEER_BYTES));
        let peer_singles = (1..4).map(|i| delta(i, PEER_REQUESTS)).sum::<u64>();
        let peer_batches = (1..4).map(|i| delta(i, PEER_BATCHES)).sum::<u64>();
        let peer_batch_items = (1..4).map(|i| delta(i, PEER_BATCH_ITEMS)).sum::<u64>();
        let plan_batches = delta(0, PLAN_BATCHES);
        let plan_singles = delta(0, PLAN_REQUESTS);
        ensure(
            by_peer.iter().all(|&bytes| bytes > 0)
                && delta(0, READ_BYTES) == 0
                && peer_singles + peer_batch_items == items,
            "healthy peer path did not distribute all bytes without fallback",
        )?;
        if batch && concurrency > 1 {
            ensure(
                plan_batches > 0 && peer_batches > 0,
                "concurrent client did not send both batch types",
            )?;
        } else {
            ensure(
                plan_batches == 0 && peer_batches == 0 && plan_singles == items,
                "single requests must preserve the existing peer transport",
            )?;
        }
        evidence.push(json!({"batched":batch,"workers":concurrency,"operations":items,
            "seconds":elapsed.as_secs_f64(),"iops":items as f64/elapsed.as_secs_f64(),
            "peer_bytes":by_peer,"plan_singles":plan_singles,"plan_batches":plan_batches,
            "peer_singles":peer_singles,"peer_batches":peer_batches,"peer_batch_items":peer_batch_items}));
    }
    eprintln!("loopback peer hot read comparison: {}", json!(evidence));
    f.note("peer-batch-hot-read", json!(evidence))?;

    // An overlapping wave mixes healthy reads with reads crossing the failed
    // owner boundary. Each crossing read must be recovered as one authority read.
    f.servers[1].stop()?;
    let client = Client::new(Config {
        endpoints,
        token: f.root_token.clone(),
        raw_http_io: true,
        raw_read_batch: true,
        peer_reads: true,
        max_inflight: 16,
        ..Config::default()
    })?;
    let before = metrics(authority)?;
    let barrier = std::sync::Barrier::new(16);
    thread::scope(|scope| {
        for worker in 0..16 {
            let client = &client;
            let barrier = &barrier;
            let expected = &expected;
            scope.spawn(move || {
                barrier.wait();
                let offset = if worker % 2 == 0 {
                    CHUNK - PAGE
                } else {
                    2 * CHUNK
                };
                for _ in 0..8 {
                    let data = client
                        .read_at(ino, None, offset as u64, PAGE * 2)
                        .expect("peer failure recovery");
                    assert_eq!(data, expected[offset..offset + PAGE * 2]);
                }
            });
        }
    });
    let after = metrics(authority)?;
    let fallback_bytes = after[READ_BYTES] - before[READ_BYTES];
    ensure(
        after[PLAN_BATCHES] > before[PLAN_BATCHES] && fallback_bytes == (8 * 8 * PAGE * 2) as u64,
        format!("authority bytes differ from complete failed ranges: {fallback_bytes}"),
    )?;
    f.note(
        "peer-batch-failed-owner",
        json!({"owner":1,"fallback_bytes":fallback_bytes,
        "complete_failed_ranges":64,"unaffected_ranges":64}),
    )?;
    f.finish()
}

fn push_batch_write(wire: &mut Vec<u8>, ino: u64, handle: u64, offset: u64, data: &[u8]) {
    wire.extend_from_slice(&ino.to_le_bytes());
    wire.extend_from_slice(&handle.to_le_bytes());
    wire.extend_from_slice(&offset.to_le_bytes());
    wire.extend_from_slice(&(data.len() as u32).to_le_bytes());
    wire.extend_from_slice(data);
}

#[test]
fn write_batch_validates_the_whole_frame_and_preserves_wait_lane_item_order() -> TestResult {
    let _serial = serial();
    const PAGE: usize = 4096;
    let mut f = Fixture::start_write_batches(2_000)?;
    let address = f.servers[0].address;
    let before_queue = metric(address, "dtfs_raw_queue_count_total")?;
    let mut anonymous = TcpStream::connect_timeout(&address, Duration::from_secs(1))?;
    anonymous.set_read_timeout(Some(Duration::from_secs(1)))?;
    write!(anonymous,
        "POST /api/v1/write-batch HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/octet-stream\r\nContent-Length: {PAGE}\r\nConnection: close\r\n\r\n")?;
    let mut status = String::new();
    BufReader::new(anonymous).read_line(&mut status)?;
    ensure(
        status.starts_with("HTTP/1.1 401 ")
            && metric(address, "dtfs_raw_queue_count_total")? == before_queue,
        "anonymous headers consumed the body wait or a write-lane slot",
    )?;
    let public = f
        .client
        .rpc("create", json!({"path":"/wire-public","mode":0o666}))?["ino"]
        .as_u64()
        .ok_or("missing writable inode")?;
    let private = f.create("/wire-private")?;
    let seeded = generated_bytes(0x1f98_54f8);
    for ino in [public, private] {
        ensure(
            f.client.write_at_owned(ino, 0, 0, 0, seeded.clone())? == CHUNK,
            "wire test seed was short",
        )?;
    }
    f.sync(public)?;
    let send = |wire: &[u8]| {
        request_typed(
            address,
            "POST",
            "/api/v1/write-batch",
            Some(&f.user_token),
            wire,
            "application/octet-stream",
            &[],
        )
    };

    let first = [0x52; PAGE];
    let last = [0xf3; PAGE];
    let mut malformed = WRITE_BATCH_MAGIC.to_vec();
    push_batch_write(&mut malformed, public, 0, 0, &first);
    push_batch_write(&mut malformed, public, 0, PAGE as u64, &last);
    malformed.pop();
    let before = metrics(address)?;
    let response = send(&malformed)?;
    ensure(response.status == 400, "truncated batch tail was accepted")?;
    let after = metrics(address)?;
    for counter in [
        "dtfs_metadata_generation",
        WRITE_BYTES,
        WRITE_OPS,
        WRITE_BATCHES,
        WRITE_BATCH_ITEMS,
    ] {
        ensure(
            after[counter] == before[counter],
            format!("malformed frame changed {counter}"),
        )?;
    }
    bytes_equal(
        &f.client.read_at(public, None, 0, PAGE * 2)?,
        &seeded[..PAGE * 2],
        "valid prefix of malformed batch mutated data",
    )?;

    let mut wire = WRITE_BATCH_MAGIC.to_vec();
    push_batch_write(&mut wire, public, 0, 0, &first);
    push_batch_write(&mut wire, public, u64::MAX, PAGE as u64, &first);
    push_batch_write(&mut wire, private, 0, 0, &first);
    push_batch_write(&mut wire, public, 0, 0, &last);
    let before = metrics(address)?;
    let response = send(&wire)?;
    ensure(response.status == 200, "write batch lost per-item results")?;
    let mut wanted = WRITE_BATCH_MAGIC.to_vec();
    for (error, count) in [(0, PAGE), (libc::EBADF, 0), (libc::EACCES, 0), (0, PAGE)] {
        wanted.extend_from_slice(&(error as u32).to_le_bytes());
        wanted.extend_from_slice(&(count as u32).to_le_bytes());
    }
    bytes_equal(&response.body, &wanted, "write batch per-item reply")?;
    let after = metrics(address)?;
    let delta = |name| after[name] - before[name];
    ensure(
        delta(WRITE_BATCHES) == 1
            && delta(WRITE_BATCH_ITEMS) == 4
            && delta(WRITE_OPS) == 2
            && delta(WRITE_BYTES) == (PAGE * 2) as u64
            && delta("dtfs_raw_queue_count_total") == 1,
        "wait lane batch counters do not match the wire outcomes",
    )?;
    let mut expected = seeded.clone();
    expected[..PAGE].copy_from_slice(&last);
    bytes_equal(
        &f.client.read_at(public, None, 0, CHUNK)?,
        &expected,
        "ordered same-offset batch writes or bad handle",
    )?;
    bytes_equal(
        &f.client.read_at(private, None, 0, CHUNK)?,
        &seeded,
        "permission-denied item mutated private data",
    )?;
    f.note(
        "write-batch-wire",
        json!({"anonymous_headers_http_status":401,"malformed_http_status":400,"valid_prefix_wrote_bytes":0,"wait_lane_jobs":1,
               "items":4,"accepted_items":2,"accepted_bytes":PAGE*2,"errors":[libc::EBADF,libc::EACCES]}),
    )?;
    f.finish()
}

#[test]
fn raw_write_batches_amortize_concurrent_pages_and_cold_recover() -> TestResult {
    let _serial = serial();
    const PAGE: usize = 4096;
    const WORKING_PAGES: usize = 32;
    let concurrency = std::env::var("DTFS_WRITE_BATCH_TEST_WORKERS")
        .ok()
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(16);
    let operations = std::env::var("DTFS_WRITE_BATCH_TEST_OPS")
        .ok()
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(64);
    ensure(
        (1..=64).contains(&concurrency) && (4..=1024).contains(&operations),
        "write batch workload outside test bounds",
    )?;

    let spill_windows_enabled = test_batch_spill_windows();
    let mut evidence = Vec::new();
    for batch in [false, true] {
        let mut f = Fixture::start_write_batches(0)?;
        let address = f.servers[0].address;
        ensure(
            f.client.rpc("status", json!({}))?["raw_write_batch"] == true,
            "authority lacks write batch capability",
        )?;
        let mut workloads = Vec::new();
        for worker in 0..concurrency {
            let ino = f.create(&format!("/write-batch-{worker}"))?;
            let mut expected = generated_bytes(0xe02d_4a73 + (worker as u64) * 2);
            ensure(
                f.client.write_at_owned(ino, 0, 0, 0, expected.clone())? == CHUNK,
                "write batch benchmark seed was short",
            )?;
            let mut writes = Vec::new();
            for iteration in 0..operations {
                let offset = ((worker + iteration * 17) % WORKING_PAGES) * PAGE;
                let mut state = ((worker as u64 + 1) << 32) | (iteration as u64 * 2 + 1);
                let mut data = vec![0; PAGE];
                for word in data.chunks_exact_mut(8) {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    word.copy_from_slice(&state.to_le_bytes());
                }
                expected[offset..offset + PAGE].copy_from_slice(&data);
                writes.push((offset as u64, data));
            }
            workloads.push((ino, expected, writes));
        }
        f.sync(workloads[0].0)?;
        let client = Client::new(Config {
            endpoints: vec![format!("http://{address}")],
            token: f.root_token.clone(),
            timeout: Duration::from_secs(8),
            raw_http_io: true,
            raw_write_batch: batch,
            max_inflight: concurrency,
            ..Config::default()
        })?;
        let before = metrics(address)?;
        let barrier = std::sync::Barrier::new(concurrency + 1);
        let (elapsed, expected) = thread::scope(|scope| {
            let workers: Vec<_> = workloads
                .into_iter()
                .map(|(ino, expected, writes)| {
                    let client = &client;
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        for (offset, data) in writes {
                            let written = client
                                .write_at_owned(ino, 0, offset, 0, data)
                                .expect("typed write failed");
                            assert_eq!(written, PAGE);
                        }
                        (ino, expected)
                    })
                })
                .collect();
            let started = Instant::now();
            barrier.wait();
            let expected: Vec<_> = workers
                .into_iter()
                .map(|worker| worker.join().expect("typed write worker failed"))
                .collect();
            (started.elapsed(), expected)
        });
        let items = (concurrency * operations) as u64;
        // Response counters may be published just after the final body reached the client.
        let deadline = Instant::now() + Duration::from_secs(2);
        let after = loop {
            let after = metrics(address)?;
            let delta = |name| after[name] - before[name];
            let requests = delta(RAW_REQUESTS);
            let batches = delta(WRITE_BATCHES);
            let batched_items = delta(WRITE_BATCH_ITEMS);
            let bytes = delta(WRITE_BYTES);
            if requests
                .checked_sub(batches)
                .is_some_and(|singles| singles + batched_items == items)
                && delta(WRITE_OPS) == items
                && bytes == items * PAGE as u64
            {
                break after;
            }
            ensure(
                Instant::now() < deadline,
                format!("write metrics did not reconcile {requests} requests, {batches} batches, {batched_items} batched items, {bytes} bytes for {items} items"),
            )?;
            thread::sleep(Duration::from_millis(5));
        };
        let delta = |name| after[name] - before[name];
        let requests = delta(RAW_REQUESTS);
        let batches = delta(WRITE_BATCHES);
        let batched_items = delta(WRITE_BATCH_ITEMS);
        let bytes = delta(WRITE_BYTES);
        let cache_write_bytes = delta("dtfs_chunk_cache_written_bytes_total");
        let spill_windows = delta(WRITE_SPILL_WINDOWS);
        let spill_window_items = delta(WRITE_SPILL_WINDOW_ITEMS);
        ensure(
            spill_windows <= spill_window_items
                && spill_window_items <= spill_windows * 8
                && spill_window_items <= batched_items,
            "spill window counters exceed the actual bounded batch items",
        )?;
        if !spill_windows_enabled || !batch {
            ensure(
                spill_windows == 0 && spill_window_items == 0,
                "disabled spill windows or ordinary writes used the batch spill path",
            )?;
        }
        if batch && concurrency > 1 {
            ensure(
                batches > 0 && requests < items,
                "concurrent writes did not amortize requests",
            )?;
        } else {
            ensure(
                batches == 0 && requests == items,
                "unbatched or solo write used the batch endpoint",
            )?;
        }

        let drain = Instant::now();
        f.sync(expected[0].0)?;
        let fsync_seconds = drain.elapsed().as_secs_f64();
        drop(client);
        f.restart_authority()?;
        let status = f.client.rpc("status", json!({}))?;
        ensure(
            status["hot_bytes"] == 0 && status["disk_bytes"] == 0,
            "restarted authority did not begin with a cold cache",
        )?;
        for (ino, oracle) in expected {
            bytes_equal(
                &f.client.read_at(ino, None, 0, CHUNK)?,
                &oracle,
                "recovered concurrent writes and untouched bytes",
            )?;
        }
        let sample = json!({"batched":batch,"workers":concurrency,"operations":items,
            "seconds":elapsed.as_secs_f64(),"iops":items as f64 / elapsed.as_secs_f64(),
            "http_writes":requests,"batches":batches,"batch_items":batched_items,"accepted_bytes":bytes,
            "fsync_seconds":fsync_seconds,"cold_verified_bytes":concurrency*CHUNK,"cache_write_bytes":cache_write_bytes,
            "spill_windows_enabled":spill_windows_enabled,"spill_windows":spill_windows,"spill_window_items":spill_window_items});
        f.note("raw-batch-write", sample.clone())?;
        evidence.push(sample);
        f.finish()?;
    }
    eprintln!("loopback hot write comparison: {}", json!(evidence));
    Ok(())
}

const PEER_PAGE_BYTES: usize = 4096;
const PEER_PAGES_PER_PACK: usize = 32;

fn seed_peer_page_packs(f: &Fixture) -> TestResult<(u64, Vec<u8>, Vec<String>)> {
    const PAGE: usize = PEER_PAGE_BYTES;
    const PACK_BYTES: usize = PAGE * PEER_PAGES_PER_PACK;
    let endpoints = f.client_endpoints();
    let ino = f.create("/durable-peer-pages")?;
    let mut expected = Vec::new();
    for index in 0..3 {
        let base = generated_bytes(0x9036_6cb1 + index as u64 * 2);
        ensure(
            f.client
                .write_at_owned(ino, 0, (index * CHUNK) as u64, 0, base.clone())?
                == CHUNK,
            "page fixture base write was short",
        )?;
        expected.extend(base);
    }
    f.sync(ino)?;
    let mut packs = Vec::new();
    for index in 0..3 {
        // A separately synced run of ordered raw pages is one physical pack.
        // Choose its content by the actual endpoint rendezvous key, not by any
        // individual page hash, so one pack belongs entirely to one peer.
        let (pack, data) = (0..96)
            .find_map(|seed| {
                let mut data = generated_bytes(0xbd0f_5341 + (index * 96 + seed) as u64 * 2);
                data.truncate(PACK_BYTES);
                let pack = hex::encode(Sha256::digest(&data));
                let owner = (1..4).max_by_key(|&peer| {
                    let mut digest = Sha256::new();
                    digest.update(pack.as_bytes());
                    digest.update([0]);
                    digest.update(endpoints[peer].as_bytes());
                    <[u8; 32]>::from(digest.finalize())
                })?;
                (owner == index + 1).then_some((pack, data))
            })
            .ok_or("no fixture pack for selected owner")?;
        for (page, payload) in data.chunks_exact(PAGE).enumerate() {
            let offset = index * CHUNK + page * PAGE;
            ensure(
                f.client
                    .write_at_owned(ino, 0, offset as u64, 0, payload.to_vec())?
                    == PAGE,
                "fixture page write was short",
            )?;
            expected[offset..offset + PAGE].copy_from_slice(payload);
        }
        f.sync(ino)?;
        ensure(
            fs::metadata(f.backend.join("group-packs").join(&pack))?.len() == PACK_BYTES as u64,
            "expected physical page pack was not published",
        )?;
        packs.push(pack);
    }
    let pointer = fs::read_to_string(f.backend.join("metadata/current"))?;
    let root: Value = serde_json::from_slice(&fs::read(f.backend.join("metadata").join(pointer))?)?;
    ensure(
        root["schema"] == 5,
        "fixture did not publish a v5 checkpoint",
    )?;

    Ok((ino, expected, packs))
}

#[test]
fn durable_tagged_pages_offload_to_three_peers_and_keep_authority_fallback() -> TestResult {
    let _serial = serial();
    const PAGE: usize = PEER_PAGE_BYTES;
    const PAGES_PER_OWNER: usize = PEER_PAGES_PER_PACK;
    let concurrency = std::env::var("DTFS_PEER_PAGE_TEST_WORKERS")
        .ok()
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(16);
    let operations = std::env::var("DTFS_PEER_PAGE_TEST_OPS")
        .ok()
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(64);
    ensure(
        (1..=64).contains(&concurrency) && (3..=4096).contains(&operations),
        "durable peer page workload outside test bounds",
    )?;
    let mut f = Fixture::start_peer_pages()?;
    let endpoints = f.client_endpoints();
    let token = f.root_token.clone();
    let client = |pages, batch, workers| {
        Client::new(Config {
            endpoints: endpoints.clone(),
            token: token.clone(),
            timeout: Duration::from_secs(8),
            raw_http_io: true,
            peer_reads: true,
            peer_page_reads: pages,
            raw_read_batch: batch,
            max_inflight: workers,
            ..Config::default()
        })
    };
    for index in 0..4 {
        let status = f.direct(index, token.clone())?.rpc("status", json!({}))?;
        ensure(status["peer_page_reads"] == true, "page capability missing")?;
    }
    let (ino, expected, packs) = seed_peer_page_packs(&f)?;

    let snapshot = |f: &Fixture| -> TestResult<Vec<BTreeMap<String, u64>>> {
        f.servers
            .iter()
            .map(|server| metrics(server.address))
            .collect()
    };
    let wait_bytes =
        |f: &Fixture, before: &[BTreeMap<String, u64>], want: [u64; 4]| -> TestResult<_> {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let after = snapshot(f)?;
                let seen = [0, 1, 2, 3].map(|i| {
                    let metric = if i == 0 { READ_BYTES } else { PEER_BYTES };
                    after[i][metric] - before[i][metric]
                });
                if seen == want {
                    return Ok(after);
                }
                ensure(
                    seen.iter().zip(want).all(|(&a, b)| a <= b) && Instant::now() < deadline,
                    format!("peer page bytes {seen:?} did not match expected {want:?}"),
                )?;
                thread::sleep(Duration::from_millis(5));
            }
        };
    let mut evidence = Vec::new();
    for enabled in [false, true] {
        // Both modes start with an empty authority cache. The disabled round
        // leaves all data peers cold for the enabled round on the same ports.
        f.restart_authority()?;
        for index in 0..4 {
            let status = f.direct(index, token.clone())?.rpc("status", json!({}))?;
            ensure(
                status["hot_bytes"] == 0 && status["disk_bytes"] == 0,
                "cold page comparison started with a populated DTFS cache",
            )?;
        }
        let single = client(enabled, false, 8)?;
        let read_args = json!({"ino":ino,"offset":PAGE + 137,"size":1739,"pages":enabled});
        let single_plan = single.rpc("read_plan", read_args.clone())?;
        let batch_plan = single.rpc("read_plan_batch", json!({"reads":[read_args]}))?;
        ensure(
            batch_plan[0]["errno"] == 0 && batch_plan[0]["plan"] == single_plan,
            "single and batch page plans disagree",
        )?;
        if enabled {
            let extent = &single_plan["extents"][0];
            let hash = hex::encode(Sha256::digest(&expected[PAGE..2 * PAGE]));
            ensure(
                extent["base"] == hash
                    && extent["overlay"].is_null()
                    && extent["page"] == json!({"pack":packs[0],"offset":PAGE}),
                "plan did not identify the checked raw page and exact pack offset",
            )?;
            let straddling = single.rpc(
                "read_plan",
                json!({"ino":ino,"offset":PAGE - 1,"size":2,"pages":true}),
            )?;
            ensure(straddling.is_null(), "straddling read was offloaded")?;
        } else {
            ensure(single_plan.is_null(), "page plan was sent without opt-in")?;
        }
        let cold_before = snapshot(&f)?;
        const PARTIAL: usize = 1739;
        for index in 0..3 {
            let offset = index * CHUNK;
            for (start, size) in [(offset, PAGE), (offset + 137, PARTIAL)] {
                bytes_equal(
                    &single.read_at(ino, None, start as u64, size)?,
                    &expected[start..start + size],
                    "cold full and cached partial tagged-page read",
                )?;
            }
        }
        let size = (PAGE + PARTIAL) as u64;
        let cold_want = if enabled {
            [0, size, size, size]
        } else {
            [3 * size, 0, 0, 0]
        };
        let cold_after = wait_bytes(&f, &cold_before, cold_want)?;
        let cold_gets = [0, 1, 2, 3]
            .map(|i| cold_after[i][PACK_RANGE_REQUESTS] - cold_before[i][PACK_RANGE_REQUESTS]);
        let cold_range_bytes = [0, 1, 2, 3]
            .map(|i| cold_after[i][PACK_RANGE_BYTES] - cold_before[i][PACK_RANGE_BYTES]);
        ensure(
            cold_gets == if enabled { [0, 1, 1, 1] } else { [3, 0, 0, 0] }
                && cold_range_bytes == cold_gets.map(|gets| gets * PAGE as u64),
            format!("cold page GETs/bytes differ: {cold_gets:?}/{cold_range_bytes:?}"),
        )?;
        for index in 0..3 {
            for page in 0..PAGES_PER_OWNER {
                let offset = index * CHUNK + page * PAGE;
                bytes_equal(
                    &single.read_at(ino, None, offset as u64, PAGE)?,
                    &expected[offset..offset + PAGE],
                    "warm immutable page for both comparison modes",
                )?;
            }
        }

        let client = client(enabled, true, concurrency)?;
        let before = snapshot(&f)?;
        let barrier = std::sync::Barrier::new(concurrency + 1);
        let elapsed = thread::scope(|scope| {
            let workers: Vec<_> = (0..concurrency)
                .map(|worker| {
                    let client = &client;
                    let expected = &expected;
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        for iteration in 0..operations {
                            let owner = (worker + iteration) % 3;
                            let offset = owner * CHUNK
                                + ((worker + iteration * 17) % PAGES_PER_OWNER) * PAGE;
                            let bytes = client
                                .read_at(ino, None, offset as u64, PAGE)
                                .expect("tagged page read");
                            assert_eq!(bytes, expected[offset..offset + PAGE]);
                        }
                    })
                })
                .collect();
            let start = Instant::now();
            barrier.wait();
            for worker in workers {
                worker.join().expect("tagged page worker");
            }
            start.elapsed()
        });
        let items = (concurrency * operations) as u64;
        let mut want = [0; 4];
        if enabled {
            for worker in 0..concurrency {
                for iteration in 0..operations {
                    want[1 + (worker + iteration) % 3] += PAGE as u64;
                }
            }
        } else {
            want[0] = items * PAGE as u64;
        }
        let after = wait_bytes(&f, &before, want)?;
        let delta = |i: usize, key: &str| after[i][key] - before[i][key];
        let plan_batches = delta(0, PLAN_BATCHES);
        let plan_singles = delta(0, PLAN_REQUESTS);
        let peer_batches = (1..4).map(|i| delta(i, PEER_BATCHES)).sum::<u64>();
        let peer_singles = (1..4).map(|i| delta(i, PEER_REQUESTS)).sum::<u64>();
        let authority_requests = delta(0, RAW_REQUESTS);
        ensure(
            (0..4).all(|i| delta(i, PACK_RANGE_REQUESTS) == 0),
            "warm page round fetched a pack again",
        )?;
        if concurrency > 1 {
            ensure(
                plan_batches > 0 && (!enabled || peer_batches > 0),
                "overlapping page reads did not use the selected batch path",
            )?;
        }
        evidence.push(json!({"peer_pages":enabled,"workers":concurrency,"operations":items,
            "seconds":elapsed.as_secs_f64(),"iops":items as f64/elapsed.as_secs_f64(),
            "hot_authority_and_peer_bytes":want,"cold_authority_and_peer_bytes":cold_want,
            "cold_range_gets":cold_gets,"cold_range_bytes":cold_range_bytes,
            "plan_batches":plan_batches,"plan_singles":plan_singles,"peer_batches":peer_batches,
            "peer_singles":peer_singles,"authority_requests":authority_requests,
            "http_requests":plan_batches+plan_singles+peer_batches+peer_singles+authority_requests}));
    }
    eprintln!("loopback durable page comparison: {}", json!(evidence));
    f.note("durable-page-offload", json!(evidence))?;

    let mut blocked = BlockCheckpoint::new(&f.servers[0], &f.backend)?;
    let dirty_offset = 2 * CHUNK + PAGE;
    let dirty = vec![0x97; PAGE];
    ensure(
        f.client
            .write_at_owned(ino, 0, dirty_offset as u64, 0, dirty.clone())?
            == PAGE,
        "dirty page write was short",
    )?;
    let single = client(true, false, 8)?;
    let dirty_args = json!({"ino":ino,"offset":dirty_offset,"size":PAGE,"pages":true});
    ensure(
        single.rpc("read_plan", dirty_args.clone())?.is_null(),
        "dirty page got a peer plan",
    )?;
    let plan = single.rpc(
        "read_plan_batch",
        json!({"reads":[dirty_args,{"ino":ino,"offset":CHUNK,"size":PAGE,"pages":true}]}),
    )?;
    ensure(
        plan[0] == json!({"errno":0,"plan":null})
            && plan[1]["plan"]["extents"][0]["page"]["pack"] == packs[1],
        "dirty item interfered with a durable batched item",
    )?;
    let before = snapshot(&f)?;
    bytes_equal(
        &single.read_at(ino, None, dirty_offset as u64, PAGE)?,
        &dirty,
        "dirty page stays on authority",
    )?;
    wait_bytes(&f, &before, [PAGE as u64, 0, 0, 0])?;
    blocked.restore()?;
    f.sync(ino)?;

    // A failed owner must only send its affected range back to the authority.
    // Other files in the overlapping client wave still use their healthy peers.
    f.servers[1].stop()?;
    let batch = client(true, true, 16)?;
    let authority = f.servers[0].address;
    let before = metrics(authority)?;
    let healthy = metric(f.servers[2].address, PEER_BYTES)?;
    let other = metric(f.servers[3].address, PEER_BYTES)?;
    let barrier = std::sync::Barrier::new(16);
    const FALLBACK_BYTES: usize = 2911;
    thread::scope(|scope| {
        for worker in 0..16 {
            let client = &batch;
            let barrier = &barrier;
            let expected = &expected;
            scope.spawn(move || {
                barrier.wait();
                let offset = if worker % 2 == 0 { 571 } else { CHUNK + 571 };
                for _ in 0..4 {
                    let bytes = client
                        .read_at(ino, None, offset as u64, FALLBACK_BYTES)
                        .expect("tagged page peer failure fallback");
                    assert_eq!(bytes, expected[offset..offset + FALLBACK_BYTES]);
                }
            });
        }
    });
    let size = 32 * FALLBACK_BYTES as u64;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let after = metrics(authority)?;
        let served = after[READ_BYTES] - before[READ_BYTES];
        let peer = metric(f.servers[2].address, PEER_BYTES)? - healthy;
        if served == size && peer == size {
            ensure(
                after[PLAN_BATCHES] > before[PLAN_BATCHES]
                    && metric(f.servers[3].address, PEER_BYTES)? == other,
                "failed owner wave did not preserve independent healthy batch traffic",
            )?;
            break;
        }
        ensure(
            served <= size && peer <= size && Instant::now() < deadline,
            format!("failed page owner readback byte accounting differs: {served}/{peer}"),
        )?;
        thread::sleep(Duration::from_millis(5));
    }
    f.note("durable-page-fallback", json!({"dirty_authority_bytes":PAGE,
        "failed_owner_authority_bytes":size,"unaffected_peer_bytes":size,"whole_original_range_bytes":FALLBACK_BYTES}))?;
    f.finish()
}

#[test]
fn cold_peer_page_batches_merge_exact_spans_and_verify_each_item() -> TestResult {
    let _serial = serial();
    const PAGE: usize = PEER_PAGE_BYTES;
    // Run the same fixture against the pre-merge executable for comparison.
    let baseline = std::env::var("DTFS_PEER_COLD_TEST_BASELINE").as_deref() == Ok("1");
    let mut f = Fixture::start_peer_pages()?;
    let (ino, oracle, packs) = seed_peer_page_packs(&f)?;
    let authority = f.servers[0].address;
    let authority_bytes = metric(authority, READ_BYTES)?;
    for index in 1..4 {
        let status = f
            .direct(index, f.root_token.clone())?
            .rpc("status", json!({}))?;
        ensure(
            status["hot_bytes"] == 0 && status["disk_bytes"] == 0,
            "data peer did not begin with an empty cache",
        )?;
    }
    let read = |f: &Fixture,
                label: &str,
                pack_index: usize,
                pages: &[usize],
                corrupt: Option<usize>,
                expected_gets: u64|
     -> TestResult<Value> {
        let requests: Vec<_> = pages.iter().map(|&page| {
            json!({"ino":ino,"offset":pack_index * CHUNK + page * PAGE,"size":PAGE,"pages":true})
        }).collect();
        let plans = f.client.rpc("read_plan_batch", json!({"reads":requests}))?;
        let plans = plans.as_array().ok_or("missing page plans")?;
        ensure(plans.len() == pages.len(), "wrong number of page plans")?;
        let mut extents = Vec::new();
        let mut wanted = b"DTFRB001".to_vec();
        for (&page, result) in pages.iter().zip(plans) {
            let extent = &result["plan"]["extents"][0];
            let offset = pack_index * CHUNK + page * PAGE;
            let data = &oracle[offset..offset + PAGE];
            ensure(
                result["errno"] == 0
                    && extent["base"] == hex::encode(Sha256::digest(data))
                    && extent["page"] == json!({"pack":packs[pack_index],"offset":page * PAGE}),
                "authority did not authorize the selected physical page",
            )?;
            extents.push(extent);
            if corrupt == Some(page) {
                wanted.extend_from_slice(&(libc::EIO as u32).to_le_bytes());
                wanted.extend_from_slice(&0u32.to_le_bytes());
            } else {
                wanted.extend_from_slice(&0u32.to_le_bytes());
                wanted.extend_from_slice(&(PAGE as u32).to_le_bytes());
                wanted.extend_from_slice(data);
            }
        }
        let address = f.servers[pack_index + 1].address;
        let body = serde_json::to_vec(&extents)?;
        let before = metrics(address)?;
        let started = Instant::now();
        let response = request(
            address,
            "POST",
            "/api/v1/peer-read-batch",
            Some(&f.root_token),
            &body,
        )?;
        let elapsed = started.elapsed().as_secs_f64();
        ensure(
            response.status == 200,
            "peer did not return a per-item reply",
        )?;
        bytes_equal(&response.body, &wanted, label)?;
        let wanted_bytes = (wanted.len() - 8 - 8 * pages.len()) as u64;
        let deadline = Instant::now() + Duration::from_secs(2);
        let after = loop {
            let after = metrics(address)?;
            let served = after[PEER_BYTES] - before[PEER_BYTES];
            if served == wanted_bytes {
                break after;
            }
            ensure(
                served < wanted_bytes && Instant::now() < deadline,
                "peer bytes differed from ordered reply",
            )?;
            thread::sleep(Duration::from_millis(5));
        };
        let gets = after[PACK_RANGE_REQUESTS] - before[PACK_RANGE_REQUESTS];
        let range_bytes = after[PACK_RANGE_BYTES] - before[PACK_RANGE_BYTES];
        let unique_pages = pages
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let expected_bytes = if expected_gets == 0 {
            0
        } else {
            (unique_pages * PAGE) as u64
        };
        ensure(
            gets == expected_gets && range_bytes == expected_bytes,
            format!("{label}: got {gets} requests/{range_bytes} bytes, expected {expected_gets}/{expected_bytes}"),
        )?;
        ensure(
            after[PEER_BATCHES] - before[PEER_BATCHES] == 1
                && after[PEER_BATCH_ITEMS] - before[PEER_BATCH_ITEMS] == pages.len() as u64,
            "cold peer batch accounting did not retain independent items",
        )?;
        Ok(
            json!({"case":label,"peer":pack_index + 1,"items":pages.len(),"range_gets":gets,
            "range_bytes":range_bytes,"served_bytes":wanted_bytes,"seconds":elapsed}),
        )
    };

    let shuffled: Vec<_> = (0..PEER_PAGES_PER_PACK)
        .map(|index| (index * 13 + 7) % PEER_PAGES_PER_PACK)
        .collect();
    let gaps = [4, 0, 4, 1, 0, 5, 8];
    let mut evidence = vec![
        read(
            &f,
            "cold shuffled contiguous",
            0,
            &shuffled,
            None,
            if baseline { 32 } else { 1 },
        )?,
        read(&f, "hot shuffled contiguous", 0, &shuffled, None, 0)?,
        read(
            &f,
            "cold duplicates and gaps",
            1,
            &gaps,
            None,
            if baseline { 5 } else { 3 },
        )?,
        read(&f, "hot duplicates and gaps", 1, &gaps, None, 0)?,
    ];
    let path = f.backend.join("group-packs").join(&packs[2]);
    let original = fs::read(&path)?;
    let mut damaged = original.clone();
    damaged[7 * PAGE + 193] ^= 0x80;
    fs::write(&path, &damaged)?;
    let result = read(
        &f,
        "cold corrupt page with valid siblings",
        2,
        &[8, 7, 6],
        Some(7),
        if baseline { 3 } else { 1 },
    );
    fs::write(&path, original)?;
    evidence.push(result?);
    evidence.push(read(&f, "hot valid siblings", 2, &[8, 6], None, 0)?);
    evidence.push(read(&f, "repaired page retry", 2, &[7], None, 1)?);
    ensure(
        metric(authority, READ_BYTES)? == authority_bytes,
        "peer byte test reached the authority data path",
    )?;
    let result = json!({"baseline":baseline,"cases":evidence});
    eprintln!("cold peer page batch comparison: {result}");
    f.note("peer-cold-range-merge", result)?;
    f.finish()
}

/// A11-C3 Rust-venue server counters: `/stats` exposes the wire family in
/// proc-style text (the `DTFS_A11_SERVER_STATS_CMD` contract) and the
/// payload/memcopy aliases stay consistent. HTTP JSON RPC is control-plane,
/// not the DTF1 wire plane the kernel client uses, so wire_* stays 0 here.
#[test]
fn a11c3_stats_surface_reports_wire_payload_and_memcopy_families() -> TestResult {
    let _serial = serial();
    let mut f = Fixture::start()?;
    let address = f.servers[0].address;
    let before = stats(address)?;
    for name in [
        "wire_rx_bytes",
        "wire_tx_bytes",
        "rpc_rx_payload",
        "rpc_tx_payload",
        "memcopy_bytes_recv",
        "memcopy_bytes_reply",
    ] {
        ensure(
            before.contains_key(name),
            format!("stats block misses {name}"),
        )?;
    }
    ensure(
        before["wire_rx_bytes"] == 0 && before["wire_tx_bytes"] == 0,
        "fresh server wire family is not zero",
    )?;
    let ino = f.create("/a11c3")?;
    let payload = generated_bytes(0x11c3_5a17);
    ensure(
        f.client.write(json!({"ino":ino,"offset":0}), &payload)? == CHUNK,
        "payload write was short",
    )?;
    let after = stats(address)?;
    ensure(
        after["rpc_rx_payload"] - before["rpc_rx_payload"] == CHUNK as u64,
        "client write payload is missing from rpc_rx_payload",
    )?;
    ensure(
        after["memcopy_bytes_recv"] == after["rpc_rx_payload"],
        "recv memory-copy component must alias the received payload family",
    )?;
    ensure(
        after["memcopy_bytes_reply"] == after["rpc_tx_payload"],
        "reply memory-copy component must alias the served payload family",
    )?;
    ensure(
        after["wire_rx_bytes"] == 0 && after["wire_tx_bytes"] == 0,
        "HTTP JSON RPC must not enter the DTF1 wire family",
    )?;
    f.finish()
}
