//! Standalone Linux buffered IO verifier/benchmark. Build with rustc --edition=2021.
//! No direct IO, mmap, cache eviction, mounts, or implicit cleanup. Each worker owns
//! one file and issues synchronous positional IO. Latencies include data generation
//! or validation and syscall time; logarithmic percentile values are upper bounds.
//! seed --directory DIR --oracle NEW --size-bytes N --workers N --seed N
//! run --directory DIR --oracle INPUT --output-oracle NEW --mode MODE --seconds N
//!     [--sequential-block-bytes 1048576|4194304]
//! verify --directory DIR --oracle INPUT
//! Optional --oracle-max-bytes N (default 256MiB). Oracle artifacts must be on ext4.
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const BLOCK: usize = 4096;
const SEQ: usize = 1024 * 1024;
const SEQ_LARGE: usize = 4 * SEQ;
const MAGIC: &[u8; 8] = b"DTFSBIO1";
type Result<T> = std::result::Result<T, String>;
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn require(ok: bool, message: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(message.into())
    }
}
fn mix(mut n: u64) -> u64 {
    n = n.wrapping_add(0x9e3779b97f4a7c15);
    n = (n ^ (n >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    n = (n ^ (n >> 27)).wrapping_mul(0x94d049bb133111eb);
    n ^ (n >> 31)
}
fn payload(out: &mut [u8], seed: u64, worker: usize, block: u64, version: u32) {
    let mut state = mix(seed)
        ^ mix(worker as u64)
        ^ mix(block.wrapping_add(0x12345678))
        ^ mix((version as u64) << 32);
    for word in out.chunks_exact_mut(8) {
        state = mix(state);
        word.copy_from_slice(&state.to_le_bytes());
    }
}
struct Oracle {
    seed: u64,
    size: u64,
    versions: Vec<Vec<u32>>,
}
impl Oracle {
    fn save(&self, path: &Path) -> Result<()> {
        ext4_parent(path)?;
        require(!path.exists(), "output oracle already exists")?;
        let temp = path.with_extension(format!("partial-{}", std::process::id()));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(err)?;
        f.write_all(MAGIC).map_err(err)?;
        for n in [self.seed, self.size, self.versions.len() as u64] {
            f.write_all(&n.to_le_bytes()).map_err(err)?;
        }
        let mut buffer = Vec::with_capacity(65536);
        for versions in &self.versions {
            for version in versions {
                buffer.extend_from_slice(&version.to_le_bytes());
                if buffer.len() == 65536 {
                    f.write_all(&buffer).map_err(err)?;
                    buffer.clear();
                }
            }
        }
        f.write_all(&buffer).map_err(err)?;
        f.sync_all().map_err(err)?;
        // hard_link is an atomic no-clobber publication on the same ext4 filesystem.
        fs::hard_link(&temp, path).map_err(err)?;
        fs::remove_file(&temp).map_err(err)?;
        File::open(path.parent().unwrap())
            .map_err(err)?
            .sync_all()
            .map_err(err)
    }
    fn load(path: &Path, max: u64) -> Result<Self> {
        ext4_parent(path)?;
        let mut f = io::BufReader::with_capacity(65536, File::open(path).map_err(err)?);
        let mut header = [0u8; 32];
        f.read_exact(&mut header).map_err(err)?;
        require(&header[..8] == MAGIC, "bad oracle magic")?;
        let u = |n| u64::from_le_bytes(header[n..n + 8].try_into().unwrap());
        let (seed, size, workers) = (u(8), u(16), u(24));
        geometry(size, workers, max)?;
        require(
            f.get_ref().metadata().map_err(err)?.len() == 32 + size / 1024,
            "oracle length mismatch",
        )?;
        let count = size / 4096 / workers;
        let mut versions = Vec::new();
        for _ in 0..workers {
            let mut row = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let mut b = [0u8; 4];
                f.read_exact(&mut b).map_err(err)?;
                row.push(u32::from_le_bytes(b));
            }
            versions.push(row);
        }
        Ok(Self {
            seed,
            size,
            versions,
        })
    }
}
fn geometry(size: u64, workers: u64, max: u64) -> Result<()> {
    require(
        (1..=256).contains(&workers) && size > 0 && size % (workers * SEQ as u64) == 0,
        "size must align to per-worker MiB; workers 1..256",
    )?;
    require(
        size / 1024 <= max && max <= 1024 * 1024 * 1024,
        "oracle exceeds explicit memory bound",
    )
}
fn unescape(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}
fn ext4_parent(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .ok_or("oracle needs parent")?
        .canonicalize()
        .map_err(err)?;
    let mounts = fs::read_to_string("/proc/self/mountinfo").map_err(err)?;
    let mut best = (0, String::new());
    for line in mounts.lines() {
        if let Some((a, b)) = line.split_once(" - ") {
            let fields: Vec<_> = a.split_whitespace().collect();
            if fields.len() > 4 {
                let mount = PathBuf::from(unescape(fields[4]));
                if parent.starts_with(&mount) && mount.as_os_str().len() > best.0 {
                    best = (
                        mount.as_os_str().len(),
                        b.split_whitespace().next().unwrap_or("").into(),
                    );
                }
            }
        }
    }
    require(best.1 == "ext4", "oracle artifact must be on private ext4")
}
fn buffered(file: &File) -> Result<()> {
    use std::os::fd::AsRawFd;
    let info =
        fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd())).map_err(err)?;
    let flags = info
        .lines()
        .find_map(|l| l.strip_prefix("flags:\t"))
        .ok_or("missing FD flags")?;
    let n = u64::from_str_radix(flags, 8).map_err(err)?;
    require(n & 0o40000 == 0, "O_DIRECT detected")
}
fn transfer(file: &File, data: &mut [u8], offset: u64, write: bool) -> Result<()> {
    let mut done = 0;
    while done < data.len() {
        let n = if write {
            file.write_at(&data[done..], offset + done as u64)
        } else {
            file.read_at(&mut data[done..], offset + done as u64)
        }
        .map_err(err)?;
        require(n > 0, "short IO or unexpected EOF")?;
        done += n;
    }
    Ok(())
}
#[derive(Clone)]
struct Stats {
    bytes: [u64; 2],
    ops: [u64; 2],
    hist: [[u64; 64]; 2],
}
impl Default for Stats {
    fn default() -> Self {
        Self {
            bytes: [0; 2],
            ops: [0; 2],
            hist: [[0; 64]; 2],
        }
    }
}
fn percentile(hist: &[u64; 64], p: u64) -> u64 {
    let count: u64 = hist.iter().sum();
    if count == 0 {
        return 0;
    }
    let target = (count * p).div_ceil(100);
    let mut sum = 0;
    for (i, n) in hist.iter().enumerate() {
        sum += n;
        if sum >= target {
            return if i == 63 { u64::MAX } else { 1u64 << i };
        }
    }
    0
}
fn latency(s: &Stats, d: usize) -> String {
    if s.ops[d] == 0 {
        "{}".into()
    } else {
        format!(
            "{{\"p50\":{},\"p95\":{},\"p99\":{}}}",
            percentile(&s.hist[d], 50),
            percentile(&s.hist[d], 95),
            percentile(&s.hist[d], 99)
        )
    }
}
fn snapshot(
    stats: &[Arc<Mutex<Stats>>],
    active: &AtomicU64,
    maximum: &AtomicU64,
    phase: &str,
    io_block_bytes: usize,
) -> Result<()> {
    let mut total = Stats::default();
    for stat in stats {
        let s = stat.lock().map_err(err)?;
        for d in 0..2 {
            total.bytes[d] += s.bytes[d];
            total.ops[d] += s.ops[d];
            for i in 0..64 {
                total.hist[d][i] += s.hist[d][i];
            }
        }
    }
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(err)?
        .as_millis();
    println!("{{\"schema\":1,\"phase\":\"{}\",\"timestamp_ms\":{},\"read_bytes\":{},\"write_bytes\":{},\"read_ops\":{},\"write_ops\":{},\"read_latency_ns\":{},\"write_latency_ns\":{},\"inflight\":{},\"max_inflight\":{},\"workers\":{},\"io_block_bytes\":{},\"direct\":false,\"latency_kind\":\"log2_upper_bound_including_payload_cpu\"}}",phase,timestamp,total.bytes[0],total.bytes[1],total.ops[0],total.ops[1],latency(&total,0),latency(&total,1),active.load(Ordering::Relaxed),maximum.load(Ordering::Relaxed),stats.len(),io_block_bytes);
    io::stdout().flush().map_err(err)
}
struct Active<'a>(&'a AtomicU64);
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
fn worker(
    file: File,
    mut versions: Vec<u32>,
    seed: u64,
    index: usize,
    phase: &str,
    mode: &str,
    io_block_bytes: usize,
    deadline: Instant,
    stats: Arc<Mutex<Stats>>,
    active: Arc<AtomicU64>,
    maximum: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
) -> Result<Vec<u32>> {
    buffered(&file)?;
    let sequential = phase != "run" || mode.starts_with("seq-");
    let width = io_block_bytes / BLOCK;
    let mut data = Vec::new();
    data.try_reserve_exact(io_block_bytes).map_err(err)?;
    data.resize(io_block_bytes, 0);
    let mut expected = vec![0u8; BLOCK];
    let mut position = 0;
    let mut random = mix(seed ^ index as u64);
    let mut completed = 0;
    while !stop.load(Ordering::Relaxed)
        && (if phase == "run" {
            Instant::now() < deadline
        } else {
            completed < versions.len()
        })
    {
        if !sequential {
            random = mix(random);
            position = (random % (versions.len() as u64)) as usize;
        }
        let write = phase == "seed"
            || (phase == "run"
                && (mode.ends_with("write")
                    || (mode == "randrw" && mix(random ^ 0xabcdef) & 1 == 0)));
        let started = Instant::now();
        if write {
            for n in 0..width {
                let v = if phase == "seed" {
                    0
                } else {
                    versions[position + n]
                        .checked_add(1)
                        .ok_or("block version exhausted")?
                };
                payload(
                    &mut data[n * BLOCK..(n + 1) * BLOCK],
                    seed,
                    index,
                    (position + n) as u64,
                    v,
                );
            }
        }
        let current = active.fetch_add(1, Ordering::Relaxed) + 1;
        maximum.fetch_max(current, Ordering::Relaxed);
        {
            let _guard = Active(&active);
            transfer(&file, &mut data, (position * BLOCK) as u64, write)?;
        }
        if write {
            if phase == "run" {
                for v in &mut versions[position..position + width] {
                    *v += 1;
                }
            }
        } else {
            for n in 0..width {
                payload(
                    &mut expected,
                    seed,
                    index,
                    (position + n) as u64,
                    versions[position + n],
                );
                if data[n * BLOCK..(n + 1) * BLOCK] != expected {
                    return Err(format!(
                        "payload mismatch worker={index} block={}",
                        position + n
                    ));
                }
            }
        }
        let elapsed = started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let bucket = if elapsed <= 1 {
            0
        } else {
            (64 - (elapsed - 1).leading_zeros()) as usize
        }
        .min(63);
        {
            let mut s = stats.lock().map_err(err)?;
            let d = usize::from(write);
            s.bytes[d] += data.len() as u64;
            s.ops[d] += 1;
            s.hist[d][bucket] += 1;
        }
        completed += width;
        if sequential {
            position = (position + width) % versions.len();
        }
    }
    Ok(versions)
}
fn main_inner() -> Result<()> {
    let mut args = env::args().skip(1);
    let phase = args.next().ok_or("expected seed|run|verify")?;
    require(
        ["seed", "run", "verify"].contains(&phase.as_str()),
        "unknown phase",
    )?;
    let mut options = std::collections::BTreeMap::new();
    while let Some(k) = args.next() {
        require(k.starts_with("--"), "expected --key value")?;
        let v = args.next().ok_or("missing option value")?;
        require(options.insert(k, v).is_none(), "duplicate option")?;
    }
    let get = |key: &str| {
        options
            .get(key)
            .cloned()
            .ok_or_else(|| format!("missing {key}"))
    };
    let number = |key: &str, default: u64| -> Result<u64> {
        options
            .get(key)
            .map_or(Ok(default), |s| s.parse().map_err(err))
    };
    for key in options.keys() {
        require(
            [
                "--directory",
                "--oracle",
                "--output-oracle",
                "--size-bytes",
                "--workers",
                "--seed",
                "--mode",
                "--seconds",
                "--sequential-block-bytes",
                "--oracle-max-bytes",
            ]
            .contains(&key.as_str()),
            "unknown option",
        )?;
    }
    let directory = PathBuf::from(get("--directory")?)
        .canonicalize()
        .map_err(err)?;
    let oracle_path = PathBuf::from(get("--oracle")?);
    let cap = number("--oracle-max-bytes", 256 << 20)?;
    let output = if phase == "run" {
        Some(PathBuf::from(get("--output-oracle")?))
    } else if phase == "seed" {
        Some(oracle_path.clone())
    } else {
        None
    };
    if let Some(path) = &output {
        ext4_parent(path)?;
        require(!path.exists(), "output oracle must not exist")?;
    }
    let oracle = if phase == "seed" {
        let size = number("--size-bytes", 0)?;
        let workers = number("--workers", 1)?;
        geometry(size, workers, cap)?;
        Oracle {
            seed: number("--seed", 1)?,
            size,
            versions: vec![vec![0; (size / 4096 / workers) as usize]; workers as usize],
        }
    } else {
        Oracle::load(&oracle_path, cap)?
    };
    let seconds = number("--seconds", 0)?;
    require(
        if phase == "run" {
            (1..=3600).contains(&seconds)
        } else {
            seconds == 0
        },
        "seconds required only for timed run (1..3600)",
    )?;
    let mode = options
        .get("--mode")
        .map_or("seq-read", String::as_str)
        .to_owned();
    require(
        ["seq-read", "seq-write", "randread", "randwrite", "randrw"].contains(&mode.as_str()),
        "unknown mode",
    )?;
    let io_block_bytes = if options.contains_key("--sequential-block-bytes") {
        require(
            phase == "run" && mode.starts_with("seq-"),
            "sequential-block-bytes is only for timed sequential runs",
        )?;
        let width = number("--sequential-block-bytes", SEQ as u64)?;
        require(
            width == SEQ as u64 || width == SEQ_LARGE as u64,
            "sequential-block-bytes must be 1MiB or 4MiB",
        )?;
        width as usize
    } else if phase != "run" || mode.starts_with("seq-") {
        SEQ
    } else {
        BLOCK
    };
    require(
        oracle.size / oracle.versions.len() as u64 % io_block_bytes as u64 == 0,
        "each worker file must align to the selected block size",
    )?;
    let mut files = Vec::new();
    for i in 0..oracle.versions.len() {
        let path = directory.join(format!("payload.{i}"));
        let mut opts = OpenOptions::new();
        opts.read(true).custom_flags(0x20000);
        if phase == "seed" {
            opts.write(true).create_new(true);
        } else if phase == "run" {
            opts.write(true);
        }
        let file = opts.open(path).map_err(err)?;
        buffered(&file)?;
        if phase != "seed" {
            require(
                file.metadata().map_err(err)?.len() == oracle.size / oracle.versions.len() as u64,
                "data file size mismatch",
            )?;
        }
        files.push(file);
    }
    let stats: Vec<_> = (0..files.len())
        .map(|_| Arc::new(Mutex::new(Stats::default())))
        .collect();
    let active = Arc::new(AtomicU64::new(0));
    let maximum = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    snapshot(&stats, &active, &maximum, "initial", io_block_bytes)?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut workers = Vec::new();
    for (i, (file, versions)) in files.into_iter().zip(oracle.versions).enumerate() {
        let (s, a, m, c) = (
            stats[i].clone(),
            active.clone(),
            maximum.clone(),
            stop.clone(),
        );
        let (p, mode) = (phase.clone(), mode.clone());
        let seed = oracle.seed;
        workers.push(thread::spawn(move || {
            let result = worker(
                file,
                versions,
                seed,
                i,
                &p,
                &mode,
                io_block_bytes,
                deadline,
                s,
                a,
                m,
                c.clone(),
            );
            if result.is_err() {
                c.store(true, Ordering::Relaxed);
            }
            result
        }));
    }
    let mut next = Instant::now() + Duration::from_secs(5);
    while workers.iter().any(|w| !w.is_finished()) {
        thread::sleep(Duration::from_millis(20));
        if Instant::now() >= next {
            snapshot(&stats, &active, &maximum, "sample", io_block_bytes)?;
            next += Duration::from_secs(5);
        }
    }
    let mut rows = Vec::new();
    let mut failure = None;
    for w in workers {
        match w.join() {
            Ok(Ok(row)) => rows.push(row),
            Ok(Err(e)) => {
                if failure.is_none() {
                    failure = Some(e);
                }
            }
            Err(_) => failure = Some("worker panicked".into()),
        }
    }
    snapshot(&stats, &active, &maximum, "data_end", io_block_bytes)?;
    if let Some(error) = failure {
        return Err(error);
    }
    require(
        !stop.load(Ordering::Relaxed),
        "worker stopped before completion",
    )?;
    if phase != "verify" {
        let begin = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(err)?
            .as_millis();
        for i in 0..rows.len() {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(0x20000)
                .open(directory.join(format!("payload.{i}")))
                .map_err(err)?;
            buffered(&file)?;
            file.sync_all().map_err(err)?;
        }
        File::open(&directory)
            .map_err(err)?
            .sync_all()
            .map_err(err)?;
        let end = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(err)?
            .as_millis();
        println!("{{\"phase\":\"drain\",\"started_ms\":{begin},\"finished_ms\":{end}}}");
    }
    snapshot(&stats, &active, &maximum, "final", io_block_bytes)?;
    if let Some(path) = output {
        Oracle {
            seed: oracle.seed,
            size: oracle.size,
            versions: rows,
        }
        .save(&path)?;
    }
    println!("{{\"status\":\"passed\",\"phase\":\"{}\",\"oracle_published\":{},\"data_preserved\":true}}",phase,phase!="verify");
    Ok(())
}
fn main() {
    if let Err(error) = main_inner() {
        eprintln!("buffered_io failed: {error}");
        std::process::exit(1);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn payload_rejects_stale_and_wrong_address() {
        let mut a = [0; BLOCK];
        let mut b = [0; BLOCK];
        payload(&mut a, 7, 0, 10, 0);
        payload(&mut b, 7, 0, 10, 1);
        assert_ne!(a, b);
        payload(&mut b, 7, 1, 10, 0);
        assert_ne!(a, b);
        payload(&mut b, 7, 0, 11, 0);
        assert_ne!(a, b);
        payload(&mut b, 7, 0, 10, 0);
        assert_eq!(a, b);
    }
    #[test]
    fn histogram_ceil_and_empty() {
        let mut h = [0; 64];
        assert_eq!(percentile(&h, 99), 0);
        h[3] = 95;
        h[5] = 5;
        assert_eq!(percentile(&h, 50), 8);
        assert_eq!(percentile(&h, 95), 8);
        assert_eq!(percentile(&h, 99), 32);
    }
    #[test]
    fn bounds() {
        assert!(geometry(SEQ as u64, 1, 1024).is_ok());
        assert!(geometry(SEQ as u64, 2, 1024).is_err());
        assert!(geometry(SEQ as u64, 1, 1023).is_err());
        assert!(geometry(SEQ as u64, 0, 1024).is_err());
    }
}
