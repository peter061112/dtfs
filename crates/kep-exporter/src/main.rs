//! `dtfs-kep-exporter` — kernel-server BOS export publisher (M5 K2/K3 client).
//!
//! Reads the KEP v1 export stream from `/dev/dtfs_srv` (design
//! `doc/design/srv-kernel-bos-export.md`), applies it to the absolute-state
//! mirror and publishes each formed cut to the five-bucket BOS layout in the
//! frozen order: content → segments → manifest → fenced `metadata/current`.
//!
//! Credentials come from the environment variables named by the layout JSON
//! (`access_key_env` / `secret_key_env`), exactly like `dtfs-server`; they are
//! never logged. The exporter is fail-closed: a native-dialect prefix, an
//! epoch/gran/layout mismatch, an unrestored basis or a missing `--init` stops
//! publication instead of guessing.
//!
//! `--status-file` / `--metrics-file` write observable watermarks (the
//! design's appendix-B subset: export cursor, kernel generation, content
//! pending, publish generation/epoch/manifest, conflicts, fenced, cut drops,
//! per-kind object/byte counters) as atomic JSON / Prometheus text files.
//! The `stream` section adds the consumer-side stream audit
//! (`stream_audit`): 64-bit ino/generation watermarks, per-type record
//! counters, the kernel export epoch lineage (`EPOCH.aux`, A13 continuity)
//! and cut/baseline generation hooks; `device` adds idle/backpressure/EOF and
//! content-read accounting. On termination the status carries `ok:false` and
//! `last_error{class,exit_code,message}` and the process exits with a code a
//! consumer can act on (75 retryable, 65 terminal, 1 other).
//!
//! `--self-test` runs a machine-readable end-to-end consumer check against
//! the in-crate fixtures (in-process S3 + synthetic KEP streams, no device)
//! and prints one JSON document on stdout.
//!
//! `--state-dir` persists the durable generation identity across restarts;
//! the authoritative restart floor is still the `metadata/current` pointer
//! plus the write-ahead `publish/epoch-v1` record.
mod device;
mod fixture;
mod selftest;
mod stream_audit;

use dtfs_core::bos::layout::StorageConfig;
use dtfs_core::fencing;
use dtfs_core::kep::publish::{
    read_epoch_floor, run_export_loop_with, write_epoch_floor, Barrier, BarrierMode, KepPublisher,
    LoopOptions, LoopReport, PublishConfig,
};
use dtfs_core::storage::Backend;
use dtfs_core::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use stream_audit::{AuditedSource, StreamAudit};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExporterConfig {
    s3: StorageConfig,
    #[serde(default)]
    fencing: fencing::Config,
    #[serde(default = "default_device")]
    device: String,
    #[serde(default)]
    state_dir: Option<PathBuf>,
    #[serde(default)]
    status_file: Option<PathBuf>,
    #[serde(default)]
    metrics_file: Option<PathBuf>,
    /// Pinned extent-run granularity; required to initialize, adopted from
    /// the stored layout identity otherwise, enforced to match when given.
    #[serde(default)]
    tree_gran: Option<u32>,
    #[serde(default = "default_segment_inodes")]
    segment_inodes: u64,
    #[serde(default = "default_metadata_limit")]
    metadata_limit: u64,
    #[serde(default = "default_content_max")]
    content_max_bytes: u64,
    #[serde(default = "default_retry_attempts")]
    retry_attempts: u32,
    #[serde(default = "default_retry_backoff_ms")]
    retry_backoff_ms: u64,
    #[serde(default = "default_idle_ms")]
    idle_ms: u64,
    #[serde(default)]
    deep_verify: bool,
}

fn default_device() -> String {
    "/dev/dtfs_srv".to_string()
}
fn default_segment_inodes() -> u64 {
    dtfs_core::kep::manifest::DEFAULT_SEGMENT_INODES
}
fn default_metadata_limit() -> u64 {
    512 << 20
}
fn default_content_max() -> u64 {
    4 << 20
}
fn default_retry_attempts() -> u32 {
    3
}
fn default_retry_backoff_ms() -> u64 {
    200
}
fn default_idle_ms() -> u64 {
    200
}

#[derive(Default)]
struct Args {
    config: Option<PathBuf>,
    device: Option<String>,
    state_dir: Option<PathBuf>,
    status_file: Option<PathBuf>,
    metrics_file: Option<PathBuf>,
    publish_count: u64,
    once: bool,
    init: bool,
    self_test: bool,
    barrier: Option<BarrierMode>,
    barrier_generation: u64,
    barrier_timeout_ms: u64,
    help: bool,
}

fn usage() -> &'static str {
    "usage: dtfs-kep-exporter --config <exporter.json> [--init] [--once | --publish-count N]\n\
     \x20       [--device /dev/dtfs_srv] [--state-dir DIR] [--status-file FILE] [--metrics-file FILE]\n\
     \x20       [--barrier exported|published --barrier-generation N [--barrier-timeout-ms M]]\n\
     \x20       [--self-test]\n\
     \n\
     The config is a five-bucket layout (`s3` like config/server.bos.example.json)\n\
     plus optional exporter/fencing sections. Credentials come from the layout's\n\
     access_key_env / secret_key_env environment variables.\n\
     --init is required for the first publication on a prefix and for any\n\
     publication of a fresh (non-restored) kernel namespace over an existing\n\
     durable root; it also bumps the durable export epoch.\n\
     --self-test runs the in-crate export-ops consumer against the local\n\
     fixtures (in-process S3, synthetic KEP v1 streams; no device needed) and\n\
     prints one machine-readable JSON report on stdout.\n\
     exit codes: 0 ok, 75 retryable (EAGAIN/EBUSY), 65 terminal stream/protocol\n\
     error, 1 other."
}

fn parse_args() -> Result<Args> {
    let mut args = Args::default();
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = || {
            it.next()
                .ok_or_else(|| Error::new(libc::EINVAL, format!("{arg} needs a value")))
        };
        match arg.as_str() {
            "--config" => args.config = Some(PathBuf::from(value()?)),
            "--device" => args.device = Some(value()?),
            "--state-dir" => args.state_dir = Some(PathBuf::from(value()?)),
            "--status-file" => args.status_file = Some(PathBuf::from(value()?)),
            "--metrics-file" => args.metrics_file = Some(PathBuf::from(value()?)),
            "--publish-count" => {
                let raw = value()?;
                args.publish_count = raw
                    .parse()
                    .map_err(|_| Error::new(libc::EINVAL, "invalid --publish-count"))?;
            }
            "--once" => args.once = true,
            "--self-test" => args.self_test = true,
            "--barrier" => {
                args.barrier = Some(match value()?.as_str() {
                    "exported" => BarrierMode::Exported,
                    "published" => BarrierMode::Published,
                    other => {
                        return Err(Error::new(
                            libc::EINVAL,
                            format!("--barrier must be exported|published, not {other}"),
                        ))
                    }
                });
            }
            "--barrier-generation" => {
                let raw = value()?;
                args.barrier_generation = raw
                    .parse()
                    .map_err(|_| Error::new(libc::EINVAL, "invalid --barrier-generation"))?;
            }
            "--barrier-timeout-ms" => {
                let raw = value()?;
                args.barrier_timeout_ms = raw
                    .parse()
                    .map_err(|_| Error::new(libc::EINVAL, "invalid --barrier-timeout-ms"))?;
            }
            "--init" => args.init = true,
            "-h" | "--help" => args.help = true,
            other => {
                return Err(Error::new(
                    libc::EINVAL,
                    format!("unknown argument {other}"),
                ))
            }
        }
    }
    Ok(args)
}

#[derive(Default, Serialize, Deserialize)]
struct StateFile {
    v: u32,
    epoch: u64,
    published_generation: u64,
    published_manifest: String,
    published_ns: u64,
}

fn state_path(dir: &Path) -> PathBuf {
    dir.join("state.json")
}

fn read_state(dir: Option<&Path>) -> Result<StateFile> {
    let Some(dir) = dir else {
        return Ok(StateFile::default());
    };
    match std::fs::read(state_path(dir)) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(StateFile::default()),
        Err(error) => Err(error.into()),
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    if let Some(dir) = dir {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

// ---- error taxonomy shared with consumers ----

/// How a consumer should treat a terminal exporter error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ErrorClass {
    /// Transient condition: the stream/claim/S3 path may recover; retry the
    /// process (exit 75, EX_TEMPFAIL).
    Retryable,
    /// Protocol/stream integrity: KEP version/type/framing, sequence loss,
    /// read-back mismatch. Retrying the same input is pointless (exit 65,
    /// EX_DATAERR).
    Terminal,
    /// Anything unclassified (exit 1).
    Failed,
}

impl ErrorClass {
    pub(crate) fn name(self) -> &'static str {
        match self {
            ErrorClass::Retryable => "retryable",
            ErrorClass::Terminal => "terminal",
            ErrorClass::Failed => "failed",
        }
    }

    pub(crate) fn exit_code(self) -> i32 {
        match self {
            ErrorClass::Retryable => 75,
            ErrorClass::Terminal => 65,
            ErrorClass::Failed => 1,
        }
    }
}

pub(crate) fn classify_error(error: &Error) -> ErrorClass {
    match error.code {
        libc::EAGAIN
        | libc::EBUSY
        | libc::EINTR
        | libc::ETIMEDOUT
        | libc::ECONNRESET
        | libc::ECONNREFUSED
        | libc::ENETUNREACH
        | libc::EHOSTUNREACH
        | libc::EPIPE => ErrorClass::Retryable,
        libc::EOPNOTSUPP
        | libc::EMSGSIZE
        | libc::EPROTO
        | libc::EIO
        | libc::E2BIG
        | libc::EFBIG
        | libc::ENODATA
        | libc::EINVAL => ErrorClass::Terminal,
        _ => ErrorClass::Failed,
    }
}

fn error_json(error: &Error) -> serde_json::Value {
    let class = classify_error(error);
    serde_json::json!({
        "code": error.code,
        "class": class.name(),
        "exit_code": class.exit_code(),
        "message": error.message,
    })
}

/// Compose the machine-readable status document. Shared with the self-test
/// consumer so the schema stays exercised by the crate's own tests.
pub(crate) fn compose_status(
    publisher: &KepPublisher,
    report: &LoopReport,
    audit: &StreamAudit,
    device_stats: &device::DeviceStatsSnapshot,
    init: bool,
    content_max_bytes: u64,
    last_error: Option<&Error>,
) -> serde_json::Value {
    let mut value = publisher.status_json();
    value["v"] = serde_json::json!(1);
    value["role"] = serde_json::json!("dtfs-kep-exporter");
    value["updated_ns"] = serde_json::json!(dtfs_core::now_ns());
    value["ok"] = serde_json::json!(last_error.is_none());
    value["loop"] = serde_json::json!({
        "records": report.records,
        "published": report.published,
        "cut_drops": report.cut_drops,
        "baseline_required": report.baseline_required,
        "init": init,
    });
    value["limits"] = serde_json::json!({
        "content_max_bytes": content_max_bytes,
        "kernel_content_max": device::KERNEL_CONTENT_MAX,
    });
    value["stream"] = audit.status_json();
    value["device"] = device_stats.status_json();
    if let Some(error) = last_error {
        value["last_error"] = error_json(error);
    }
    value
}

pub(crate) fn compose_metrics(
    publisher: &KepPublisher,
    audit: &StreamAudit,
    device_stats: &device::DeviceStatsSnapshot,
) -> String {
    let mut text = publisher.metrics_text();
    audit.metrics_text(&mut text);
    device_stats.metrics_text(&mut text);
    text
}

fn write_status(path: &Path, value: &serde_json::Value) -> Result<()> {
    atomic_write(path, &serde_json::to_vec_pretty(value)?)
}

/// Best-effort failure status for errors raised before the publisher exists.
fn write_failure_status(path: Option<&Path>, error: &Error) {
    let Some(path) = path else { return };
    let value = serde_json::json!({
        "v": 1,
        "role": "dtfs-kep-exporter",
        "updated_ns": dtfs_core::now_ns(),
        "ok": false,
        "last_error": error_json(error),
    });
    if let Ok(bytes) = serde_json::to_vec_pretty(&value) {
        let _ = atomic_write(path, &bytes);
    }
}

fn main() {
    match run() {
        Ok(()) => {}
        Err(error) => {
            let class = classify_error(&error);
            eprintln!(
                "dtfs-kep-exporter: {error} [class={} exit={}]",
                class.name(),
                class.exit_code()
            );
            std::process::exit(class.exit_code());
        }
    }
}

fn run() -> Result<()> {
    let args = parse_args()?;
    if args.help {
        println!("{}", usage());
        return Ok(());
    }
    if args.self_test {
        return selftest::run();
    }
    let config_path = args.config.as_ref().ok_or_else(|| {
        Error::new(libc::EINVAL, "--config is required (see --help)")
    })?;
    let config: ExporterConfig = serde_json::from_slice(&std::fs::read(config_path)?)?;
    let status_path = args.status_file.clone().or(config.status_file.clone());
    let metrics_path = args.metrics_file.clone().or(config.metrics_file.clone());
    run_stream(&args, config, status_path, metrics_path)
}

struct Prepared {
    backend: Arc<dyn Backend>,
    publisher: KepPublisher,
    device: device::Device,
    state_dir: Option<PathBuf>,
    epoch_floor: u64,
    content_max: u64,
    options: LoopOptions,
}

fn prepare(args: &Args, config: ExporterConfig) -> Result<Prepared> {
    let (backend, tree_gran, layout_epoch): (Arc<dyn Backend>, u32, u64) = match config.s3 {
        StorageConfig::Sharded(layout) => {
            let layout_epoch = layout.layout_epoch();
            let (multi, dialect, _) = layout.open_kep(args.init, config.tree_gran)?;
            (Arc::new(multi), dialect.tree_gran, layout_epoch)
        }
        StorageConfig::Single(_) => {
            return Err(Error::new(
                libc::EINVAL,
                "the kernel KEP exporter requires a sharded layout (a metadata authority plus data buckets; the production layout is the five Juice buckets)",
            ))
        }
    };

    let state_dir = args.state_dir.clone().or(config.state_dir.clone());
    let state = read_state(state_dir.as_deref())?;
    let epoch_floor = read_epoch_floor(backend.as_ref())?.max(state.epoch);
    let content_max = config.content_max_bytes.min(device::KERNEL_CONTENT_MAX);
    if config.content_max_bytes > device::KERNEL_CONTENT_MAX {
        eprintln!(
            "dtfs-kep-exporter: content_max_bytes {} clamped to the kernel export payload cap {}",
            config.content_max_bytes,
            device::KERNEL_CONTENT_MAX
        );
    }
    let publish_config = PublishConfig {
        tree_gran,
        layout_epoch,
        segment_inodes: config.segment_inodes,
        metadata_limit: config.metadata_limit as usize,
        max_content_bytes: config.content_max_bytes,
        retry_attempts: config.retry_attempts,
        retry_backoff: Duration::from_millis(config.retry_backoff_ms),
        fresh_init: args.init,
        deep_verify: config.deep_verify,
        ..PublishConfig::default()
    };
    let publisher = KepPublisher::new(backend.clone(), config.fencing, publish_config, epoch_floor)?;
    let mut device = device::Device::open_with(
        args.device.as_deref().unwrap_or(&config.device),
        content_max,
    )?;
    device.checkpoint_baseline()?;

    let barrier = match args.barrier {
        Some(mode) => {
            if args.barrier_generation == 0 {
                return Err(Error::new(
                    libc::EINVAL,
                    "--barrier requires a nonzero --barrier-generation",
                ));
            }
            Some(Barrier {
                mode,
                generation: args.barrier_generation,
                timeout: Duration::from_millis(args.barrier_timeout_ms),
            })
        }
        None => None,
    };
    let options = LoopOptions {
        publish_limit: if args.once { 1 } else { args.publish_count },
        idle_sleep: Duration::from_millis(config.idle_ms),
        barrier,
        ..LoopOptions::default()
    };
    Ok(Prepared {
        backend,
        publisher,
        device,
        state_dir,
        epoch_floor,
        content_max,
        options,
    })
}

fn run_stream(
    args: &Args,
    config: ExporterConfig,
    status_path: Option<PathBuf>,
    metrics_path: Option<PathBuf>,
) -> Result<()> {
    let prepared = match prepare(args, config) {
        Ok(prepared) => prepared,
        Err(error) => {
            write_failure_status(status_path.as_deref(), &error);
            return Err(error);
        }
    };
    let content_max = prepared.content_max;
    let epoch_floor = prepared.epoch_floor;
    let state_dir = prepared.state_dir.clone();
    let backend = prepared.backend.clone();
    let mut publisher = prepared.publisher;
    let device_stats = prepared.device.stats_handle();
    let audit = Arc::new(Mutex::new(StreamAudit::default()));
    let mut source = AuditedSource::with_handle(prepared.device, audit.clone());

    let mut last_write: Option<Instant> = None;
    let mut written_publish = 0u64;
    let mut epoch_stamped = false;
    let mut observer = |publisher: &KepPublisher, report: &LoopReport| -> Result<()> {
        // Write-ahead the export epoch floor before the first pointer move of
        // an explicit init so a later pointer rollback cannot regress it.
        if args.init && !epoch_stamped && publisher.epoch() > 0 {
            write_epoch_floor(backend.as_ref(), publisher.epoch())?;
            epoch_stamped = true;
        }
        let changed = report.published != written_publish;
        let due = last_write.is_none_or(|at| at.elapsed() >= Duration::from_secs(1));
        if !changed && !due {
            return Ok(());
        }
        last_write = Some(Instant::now());
        written_publish = report.published;
        let audit = audit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let stats = device_stats.snapshot();
        if let Some(path) = &status_path {
            write_status(
                path,
                &compose_status(publisher, report, &audit, &stats, args.init, content_max, None),
            )?;
        }
        if let Some(path) = &metrics_path {
            atomic_write(path, compose_metrics(publisher, &audit, &stats).as_bytes())?;
        }
        Ok(())
    };

    let result = run_export_loop_with(&mut source, &mut publisher, &prepared.options, &mut observer);
    // Final status/metrics and restart state regardless of the outcome.
    {
        let report = result.as_ref().ok().cloned().unwrap_or_default();
        let audit = {
            let mut audit = audit
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if result.is_err() {
                audit.mark_failed();
            }
            audit
        };
        let stats = device_stats.snapshot();
        if let Some(path) = &status_path {
            write_status(
                path,
                &compose_status(
                    &publisher,
                    &report,
                    &audit,
                    &stats,
                    args.init,
                    content_max,
                    result.as_ref().err(),
                ),
            )?;
        }
        if let Some(path) = &metrics_path {
            atomic_write(path, compose_metrics(&publisher, &audit, &stats).as_bytes())?;
        }
        let mut state = StateFile {
            v: 1,
            epoch: publisher.epoch(),
            published_generation: publisher
                .published()
                .map_or(0, |published| published.generation),
            published_manifest: publisher
                .published()
                .map_or_else(String::new, |published| published.manifest.clone()),
            published_ns: publisher.published().map_or(0, |published| published.ns),
        };
        if state.epoch < epoch_floor {
            state.epoch = epoch_floor;
        }
        if let Some(dir) = state_dir.as_deref() {
            std::fs::create_dir_all(dir)?;
            atomic_write(&state_path(dir), &serde_json::to_vec_pretty(&state)?)?;
        }
    }
    result.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtfs_core::bos::layout::LayoutConfig;
    use dtfs_core::kep::publish::StreamStep;
    use dtfs_core::kep::record::*;
    use fixture::{FixtureContent, Scripted};
    use std::collections::VecDeque;

    #[test]
    fn exports_a_synthetic_stream_over_signed_s3_into_five_buckets() {
        fixture::set_credentials();
        let fake = fixture::FakeS3::start();
        let (backend, tree_gran, layout_epoch) = fixture::open_layout(fake.addr(), true).unwrap();
        assert_eq!(tree_gran, 1 << 20);
        let multi = Arc::new(backend);
        let backend: Arc<dyn Backend> = multi.clone();
        let mut publisher = fixture::publisher_for(backend.clone(), layout_epoch);
        let (steps, content, _) = fixture::stream(
            &[("a", b"alpha"), ("b", b"beta-beta"), ("c", b"gamma")],
            5,
        );
        let mut source = Scripted::new(steps, content);
        let options = LoopOptions {
            publish_limit: 1,
            idle_sleep: Duration::ZERO,
            ..LoopOptions::default()
        };
        let report =
            run_export_loop_with(&mut source, &mut publisher, &options, &mut |_, _| Ok(()))
                .unwrap();
        assert_eq!(report.published, 1);
        assert_eq!(publisher.published().unwrap().generation, 5);

        let state = fake.state();
        let state = state.lock().unwrap();
        // Layout identity is dialect-tagged in every bucket.
        for bucket in 0..5 {
            let identity = state
                .get(&format!("b{bucket}/dtfs/test/layout/identity-v1"))
                .expect("layout identity");
            assert!(String::from_utf8_lossy(identity).contains("kernel-kep-v1"));
        }
        // Pointer, manifest and segments live in the metadata authority.
        let pointer = state
            .get("b0/dtfs/test/metadata/current")
            .expect("pointer");
        let pointer = String::from_utf8(pointer.clone()).unwrap();
        let manifest_bytes = state
            .get(&format!("b0/dtfs/test/metadata/{pointer}"))
            .expect("manifest")
            .clone();
        let manifest = dtfs_core::kep::KepManifest::decode(&manifest_bytes, 1 << 20).unwrap();
        assert_eq!(manifest.epoch, 1);
        assert_eq!(manifest.export_generation, 5);
        assert_eq!(manifest.dialect.as_deref(), Some("kernel-kep-v1"));
        for segment in &manifest.inodes {
            assert!(state.contains_key(&format!(
                "b0/dtfs/test/metadata/seg/{}",
                segment.digest
            )));
        }
        // Chunks are routed to the data buckets per the frozen fnv1a32
        // contract; metadata never leaves bucket 0.
        for data in [b"alpha".as_slice(), b"beta-beta".as_slice(), b"gamma".as_slice()] {
            let hex_digest = hex::encode(fixture::sha256(data));
            let key = format!("chunks/{hex_digest}");
            // The frozen routing contract: five targets with the
            // metadata-data bucket as shard table entry 0.
            let index = multi.route_index(&key).unwrap();
            assert!(index < 5);
            let mut found = 0;
            for bucket in 0..5 {
                let present = state.contains_key(&format!("b{bucket}/dtfs/test/chunks/{hex_digest}"));
                if bucket == index {
                    assert!(present, "chunk must live in routed bucket {index}");
                } else {
                    assert!(!present, "chunk must not be duplicated in bucket {bucket}");
                }
                found += usize::from(present);
            }
            assert_eq!(found, 1);
        }
        drop(state);

        // A restart adopts the pinned gran from the stored identity and
        // refuses a different one; the native stack refuses the prefix.
        let reopen: LayoutConfig = serde_json::from_value(fixture::layout_json(fake.addr())).unwrap();
        let (reopened, dialect, _) = reopen.open_kep(false, None).unwrap();
        assert_eq!(dialect.tree_gran, 1 << 20);
        assert!(reopened.get("metadata/current", 128).is_ok());
        let pinned: LayoutConfig = serde_json::from_value(fixture::layout_json(fake.addr())).unwrap();
        assert!(pinned.open_kep(false, Some(4096)).is_err());
        let native: LayoutConfig = serde_json::from_value(fixture::layout_json(fake.addr())).unwrap();
        assert!(native.open(false).is_err());
    }

    #[test]
    fn status_and_metrics_files_are_written_atomically() {
        // Exercise the observer plumbing without a device: the same publisher
        // and audit state render into the exported files.
        fixture::set_credentials();
        let fake = fixture::FakeS3::start();
        let (backend, _, layout_epoch) = fixture::open_layout(fake.addr(), true).unwrap();
        let backend: Arc<dyn Backend> = Arc::new(backend);
        let mut publisher = fixture::publisher_for(backend, layout_epoch);
        let (steps, content, _) = fixture::stream(&[("a", b"alpha")], 3);
        let source = Scripted::new(steps, content);
        let audit = Arc::new(Mutex::new(StreamAudit::default()));
        let mut audited = AuditedSource::with_handle(source, audit.clone());
        let dir = std::env::temp_dir().join(format!(
            "dtfs-kep-exporter-status-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let status = dir.join("status.json");
        let metrics = dir.join("metrics.prom");
        let stats = device::DeviceStatsSnapshot::default();
        let mut observer = |publisher: &KepPublisher, report: &LoopReport| -> Result<()> {
            let audit = audit
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            write_status(
                &status,
                &compose_status(publisher, report, &audit, &stats, true, 1 << 20, None),
            )?;
            atomic_write(&metrics, compose_metrics(publisher, &audit, &stats).as_bytes())?;
            Ok(())
        };
        let options = LoopOptions {
            publish_limit: 1,
            idle_sleep: Duration::ZERO,
            ..LoopOptions::default()
        };
        run_export_loop_with(&mut audited, &mut publisher, &options, &mut observer).unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&status).unwrap()).unwrap();
        assert_eq!(value["publish_generation"], 3);
        assert_eq!(value["ok"], true);
        assert_eq!(value["stream"]["generation"]["last_cut"], 3);
        assert_eq!(value["stream"]["kernel_export_epoch"], 0);
        assert_eq!(value["device"]["idle_reads"], 0);
        let text = String::from_utf8(std::fs::read(&metrics).unwrap()).unwrap();
        assert!(text.contains("dtfs_kep_publish_generation 3"));
        assert!(text.contains("dtfs_kep_stream_last_cut_generation 3"));
        assert!(text.contains("dtfs_kep_device_idle_reads_total 0"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn arguments_and_state_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-kep-exporter-state-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = StateFile {
            v: 1,
            epoch: 7,
            published_generation: 12,
            published_manifest: "ab".repeat(32),
            published_ns: 99,
        };
        atomic_write(&state_path(&dir), &serde_json::to_vec(&state).unwrap()).unwrap();
        let loaded = read_state(Some(&dir)).unwrap();
        assert_eq!(loaded.epoch, 7);
        assert_eq!(loaded.published_generation, 12);
        assert_eq!(loaded.published_manifest, "ab".repeat(32));
        std::fs::remove_dir_all(dir).ok();
        assert_eq!(read_state(None).unwrap().epoch, 0);
        // The layout JSON contract accepts the production BOS template shape.
        let template = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/server.bos.example.json"),
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&template).unwrap();
        let config: ExporterConfig =
            serde_json::from_value(serde_json::json!({"s3": value["s3"].clone()})).unwrap();
        assert!(matches!(config.s3, StorageConfig::Sharded(_)));
    }

    #[test]
    fn error_classification_separates_retryable_from_terminal() {
        let retryable = [libc::EAGAIN, libc::EBUSY, libc::ETIMEDOUT, libc::ECONNRESET];
        for code in retryable {
            let class = classify_error(&Error::new(code, "probe"));
            assert_eq!(class, ErrorClass::Retryable, "errno {code}");
            assert_eq!(class.exit_code(), 75);
        }
        let terminal = [
            libc::EOPNOTSUPP,
            libc::EINVAL,
            libc::EMSGSIZE,
            libc::EIO,
            libc::ENODATA,
        ];
        for code in terminal {
            let class = classify_error(&Error::new(code, "probe"));
            assert_eq!(class, ErrorClass::Terminal, "errno {code}");
            assert_eq!(class.exit_code(), 65);
        }
        assert_eq!(
            classify_error(&Error::new(libc::ENOENT, "probe")),
            ErrorClass::Failed
        );
    }

    #[test]
    fn a_truncated_record_stops_the_loop_without_publishing() {
        fixture::set_credentials();
        let fake = fixture::FakeS3::start();
        let (backend, _, layout_epoch) = fixture::open_layout(fake.addr(), true).unwrap();
        let backend: Arc<dyn Backend> = Arc::new(backend);
        let mut publisher = fixture::publisher_for(backend, layout_epoch);
        let record = encode_node(
            0,
            1,
            1,
            2,
            &NodeBody {
                kind: 1,
                size: 1,
                generation: 1,
                ..NodeBody::default()
            },
        );
        let mut steps = VecDeque::new();
        steps.push_back(StreamStep::Record(record[..record.len() - 3].to_vec()));
        let source = Scripted::new(steps, FixtureContent::default());
        let mut source = AuditedSource::new(source);
        let options = LoopOptions {
            publish_limit: 1,
            idle_sleep: Duration::ZERO,
            ..LoopOptions::default()
        };
        let error = run_export_loop_with(&mut source, &mut publisher, &options, &mut |_, _| Ok(()))
            .expect_err("a truncated record must fail closed");
        assert_eq!(error.code, libc::EINVAL);
        assert!(publisher.published().is_none());
        let state = fake.state();
        assert!(state
            .lock()
            .unwrap()
            .get("b0/dtfs/test/metadata/current")
            .is_none());
    }

    #[test]
    fn self_test_consumer_passes_all_checks() {
        selftest::run().expect("self-test checks must pass");
    }
}
