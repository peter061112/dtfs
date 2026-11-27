//! Machine-readable in-crate self-test consumer (`--self-test`).
//!
//! Exercises the export operations end to end against the crate's local
//! fixtures (in-process S3, synthetic KEP v1 streams, five-bucket layout):
//! the export loop, the content staging path, the publish pipeline, the
//! stream audit and the error taxonomy. Output is one JSON document on
//! stdout:
//!
//! ```json
//! {"tool":"dtfs-kep-exporter","mode":"self-test","ok":true,
//!  "checks":[{"name":"...","ok":true,"detail":"..."}],
//!  "counts":{"checks":8,"passed":8,"failed":0}}
//! ```
//!
//! No device, no mount, no network beyond 127.0.0.1. Exit code 0 when every
//! check passes; otherwise the caller's error classification applies
//! (`EIO` → terminal stream error).
use crate::fixture::{self, FixtureContent, Scripted};
use crate::stream_audit::{peek_record, AuditedSource, StreamAudit};
use crate::{classify_error, compose_status, ErrorClass};
use dtfs_core::kep::manifest::{decode_segment, segment_key, KepManifest};
use dtfs_core::kep::publish::{run_export_loop_with, LoopOptions, StreamStep};
use dtfs_core::kep::record::*;
use dtfs_core::storage::Backend;
use dtfs_core::{Error, Result};
use serde_json::json;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const INO64: u64 = (1u64 << 40) + 7; // LOCAL_META ino-lease base, over u32

fn options(publish_limit: u64) -> LoopOptions {
    LoopOptions {
        publish_limit,
        idle_sleep: Duration::ZERO,
        ..LoopOptions::default()
    }
}

fn expect(condition: bool, message: impl Into<String>) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error::new(libc::EIO, message))
    }
}

fn fake_backend() -> Result<(fixture::FakeS3, Arc<dtfs_core::bos::MultiBucketBackend>, u64)> {
    fixture::set_credentials();
    let fake = fixture::FakeS3::start();
    let (backend, tree_gran, layout_epoch) = fixture::open_layout(fake.addr(), true)?;
    expect(tree_gran == 1 << 20, "fixture layout gran mismatch")?;
    Ok((fake, Arc::new(backend), layout_epoch))
}

fn fake_get(fake: &fixture::FakeS3, key: &str) -> Result<Vec<u8>> {
    fake.get(key)
        .ok_or_else(|| Error::new(libc::ENOENT, format!("fixture object {key} is missing")))
}

fn pointer_text(fake: &fixture::FakeS3, key: &str) -> Result<String> {
    let bytes = fake_get(fake, key)?;
    String::from_utf8(bytes)
        .map_err(|error| Error::new(libc::EIO, format!("{key} is not UTF-8: {error}")))
}

/// Publish the three-file fixture over the five-bucket fake S3 and verify the
/// pointer, manifest, segments and chunk routing.
fn check_publish_fixture() -> Result<String> {
    let (fake, multi, layout_epoch) = fake_backend()?;
    let backend: Arc<dyn Backend> = multi.clone();
    let mut publisher = fixture::publisher_for(backend, layout_epoch);
    let (steps, content, _) =
        fixture::stream(&[("a", b"alpha"), ("b", b"beta-beta"), ("c", b"gamma")], 5);
    let audit = Arc::new(Mutex::new(StreamAudit::default()));
    let mut source = AuditedSource::with_handle(Scripted::new(steps, content), audit.clone());
    let report = run_export_loop_with(&mut source, &mut publisher, &options(1), &mut |_, _| Ok(()))?;
    expect(report.published == 1, "expected exactly one publish")?;

    let pointer = pointer_text(&fake, "b0/dtfs/test/metadata/current")?;
    let manifest_bytes = fake_get(&fake, &format!("b0/dtfs/test/metadata/{pointer}"))?;
    let manifest = KepManifest::decode(&manifest_bytes, 512 << 20)?;
    expect(
        manifest.export_generation == 5 && manifest.dialect.as_deref() == Some("kernel-kep-v1"),
        format!(
            "manifest export generation {} / dialect {:?}",
            manifest.export_generation, manifest.dialect
        ),
    )?;
    for segment in &manifest.inodes {
        let payload = fake_get(&fake, &format!("b0/dtfs/test/{}", segment_key(&segment.digest)))?;
        expect(
            hex::encode(fixture::sha256(&payload)) == segment.digest,
            format!("segment {} does not match its content address", segment.digest),
        )?;
    }
    let mut rooted = 0;
    for data in [b"alpha".as_slice(), b"beta-beta".as_slice(), b"gamma".as_slice()] {
        let hex_digest = hex::encode(fixture::sha256(data));
        let key = format!("chunks/{hex_digest}");
        let index = multi.route_index(&key)?;
        let present = (0..5)
            .filter(|bucket| {
                fake.get(&format!("b{bucket}/dtfs/test/chunks/{hex_digest}"))
                    .is_some()
            })
            .count();
        expect(
            present == 1,
            format!("chunk {hex_digest} present in {present} buckets, expected 1"),
        )?;
        expect(
            fake.get(&format!("b{index}/dtfs/test/chunks/{hex_digest}"))
                .is_some(),
            format!("chunk {hex_digest} not in routed bucket {index}"),
        )?;
        rooted += 1;
    }
    let audit = audit.lock().unwrap();
    expect(
        audit.last_cut_generation() == 5,
        "audit did not observe the cut generation",
    )?;
    Ok(format!(
        "generation {} published over 5 buckets: {} segment(s), {rooted} routed chunk(s), {} record(s)",
        manifest.export_generation,
        manifest.inodes.len(),
        audit.status_json()["records_total"],
    ))
}

/// FILEID_INO64_GEN-adjacent identity: an ino above 2^32 with per-inode
/// generation ordering. A stale replay (older inode generation) must lose;
/// the published segment must carry the 64-bit ino and the newest body.
fn check_ino64_and_generation() -> Result<String> {
    let (fake, multi, layout_epoch) = fake_backend()?;
    let backend: Arc<dyn Backend> = multi;
    let mut publisher = fixture::publisher_for(backend, layout_epoch);
    let mut content = FixtureContent::default();
    let data = b"abcd";
    let digest = content.add(data);
    let stale_digest = [0xEEu8; 32];
    let mut records = Vec::new();
    let mut seq = 0u64;
    seq += 1;
    records.push(StreamStep::Record(fixture::epoch_record(seq, 1, 7, INO64 + 1)));
    seq += 1;
    records.push(StreamStep::Record(encode_node(
        FLAG_BASELINE_CONTEXT,
        seq,
        1,
        1,
        &NodeBody {
            kind: 2,
            mode: 0o755,
            nlink: 2,
            parent: 1,
            generation: 1,
            ..NodeBody::default()
        },
    )));
    seq += 1;
    records.push(StreamStep::Record(encode_dirent_add(
        FLAG_BASELINE_CONTEXT,
        seq,
        1,
        1,
        &DirentBody {
            child_ino: INO64,
            cookie: 0,
            dir_generation: 1,
            name: b"big".to_vec(),
        },
    )));
    seq += 1;
    records.push(StreamStep::Record(encode_node(
        FLAG_BASELINE_CONTEXT,
        seq,
        1,
        INO64,
        &NodeBody {
            kind: 1,
            mode: 0o644,
            nlink: 1,
            parent: 1,
            size: data.len() as u64,
            generation: 1,
            ..NodeBody::default()
        },
    )));
    seq += 1;
    records.push(StreamStep::Record(encode_extent(
        seq,
        1,
        INO64,
        0,
        &ExtentBody {
            cid: 99,
            len: data.len() as u64,
            digest,
            pending: true,
            last: true,
        },
    )));
    seq += 1;
    records.push(StreamStep::Record(encode_baseline_end(seq, 1, INO64 + 1, 2)));
    // Stale replay: an older inode generation must not win over the baseline
    // body, and its extent must be ignored.
    seq += 1;
    records.push(StreamStep::Record(encode_node(
        0,
        seq,
        2,
        INO64,
        &NodeBody {
            kind: 1,
            size: 0,
            generation: 0,
            ..NodeBody::default()
        },
    )));
    seq += 1;
    records.push(StreamStep::Record(encode_extent(
        seq,
        2,
        INO64,
        0,
        &ExtentBody {
            cid: 100,
            len: data.len() as u64,
            digest: stale_digest,
            pending: true,
            last: true,
        },
    )));
    seq += 1;
    records.push(StreamStep::Record(encode_cut(seq, 2, 2)));
    let mut steps: VecDeque<StreamStep> = records.into();
    steps.push_back(StreamStep::Idle);

    let audit = Arc::new(Mutex::new(StreamAudit::default()));
    let mut source = AuditedSource::with_handle(Scripted::new(steps, content), audit.clone());
    let report = run_export_loop_with(&mut source, &mut publisher, &options(1), &mut |_, _| Ok(()))?;
    expect(report.published == 1, "ino64 fixture did not publish")?;
    {
        let audit = audit.lock().unwrap();
        expect(
            audit.kernel_export_epoch() == Some(7),
            "audit did not observe the EPOCH.aux lineage id",
        )?;
        expect(
            audit.last_cut_generation() == 2,
            "audit did not observe the cut generation",
        )?;
    }

    let pointer = pointer_text(&fake, "b0/dtfs/test/metadata/current")?;
    let manifest_bytes = fake_get(&fake, &format!("b0/dtfs/test/metadata/{pointer}"))?;
    let manifest = KepManifest::decode(&manifest_bytes, 512 << 20)?;
    let mut node = None;
    let mut extents = Vec::new();
    for segment in &manifest.inodes {
        let payload = fake_get(&fake, &format!("b0/dtfs/test/{}", segment_key(&segment.digest)))?;
        for record in decode_segment(&payload, 512 << 20)? {
            match record {
                Record::Node { hdr, body } if hdr.ino == INO64 => node = Some((hdr.ino, body)),
                Record::Extent { hdr, body } if hdr.ino == INO64 => extents.push(body.digest),
                _ => {}
            }
        }
    }
    let (ino, body) =
        node.ok_or_else(|| Error::new(libc::ENOENT, "ino64 inode missing from the segments"))?;
    expect(ino == INO64, "ino64 was truncated in the published segment")?;
    expect(ino > u32::MAX as u64, "ino64 is not above the 32-bit range")?;
    expect(body.generation == 1, "stale inode generation won the merge")?;
    expect(body.size == data.len() as u64, "stale NODE body replaced the current one")?;
    expect(
        extents == vec![digest],
        format!("published extents {extents:?} do not match the current state"),
    )?;
    Ok(format!(
        "ino 2^40+7 ({} as u32) kept generation {} and digest {}",
        ino as u32,
        body.generation,
        hex::encode(extents[0]),
    ))
}

/// Two formed cuts must advance the durable S3 generation monotonically
/// (the A13-C4 `s3.generation` hook).
fn check_generation_advance() -> Result<String> {
    let (fake, multi, layout_epoch) = fake_backend()?;
    let backend: Arc<dyn Backend> = multi;
    let mut publisher = fixture::publisher_for(backend, layout_epoch);
    let (mut steps, mut content, seq) = fixture::stream(&[("a", b"alpha")], 5);
    let _next = fixture::append_increment(&mut steps, &mut content, seq, 6, 2, b"alpha-2");
    let audit = Arc::new(Mutex::new(StreamAudit::default()));
    let mut source = AuditedSource::with_handle(Scripted::new(steps, content), audit.clone());
    let report = run_export_loop_with(&mut source, &mut publisher, &options(2), &mut |_, _| Ok(()))?;
    expect(report.published == 2, format!("published {} generations, expected 2", report.published))?;
    let published = publisher
        .published()
        .ok_or_else(|| Error::new(libc::ENOENT, "publisher reported no generation"))?;
    expect(
        published.export_generation == 6 && published.generation == 6,
        format!(
            "final published (fence {}, export {}) is not generation 6",
            published.generation, published.export_generation
        ),
    )?;
    expect(
        publisher.counters().publish_count == 2,
        "publish counters disagree with the loop report",
    )?;
    let pointer = pointer_text(&fake, "b0/dtfs/test/metadata/current")?;
    let manifest = KepManifest::decode(
        &fake_get(&fake, &format!("b0/dtfs/test/metadata/{pointer}"))?,
        512 << 20,
    )?;
    expect(
        manifest.generation == 6 && manifest.export_generation == 6,
        "durable pointer does not name generation 6",
    )?;
    {
        let audit = audit.lock().unwrap();
        expect(
            audit.last_cut_generation() == 6,
            "audit cut watermark did not advance to 6",
        )?;
    }
    Ok(format!(
        "publish_generation advanced 5 → {} (export generation 6)",
        published.generation
    ))
}

/// The stream audit refuses truncated/oversize/gapped records with bounded
/// errors, restarts only on a new EPOCH lineage, and the export loop stops
/// on a malformed record instead of skipping it.
fn check_stream_integrity() -> Result<String> {
    // Declared body over the frozen bound.
    let mut header = vec![0u8; KEP_HDR_BYTES];
    header[0..2].copy_from_slice(&TYPE_NODE.to_be_bytes());
    header[8..12].copy_from_slice(&((KEP_BODY_MAX as u32) + 1).to_be_bytes());
    let oversize = peek_record(&header).unwrap_err();
    expect(
        oversize.code == libc::EMSGSIZE && oversize.message.contains("exceeds"),
        format!("oversize record produced {oversize}"),
    )?;
    // Truncated payload.
    let node = encode_node(
        0,
        2,
        1,
        2,
        &NodeBody {
            kind: 1,
            size: 1,
            generation: 1,
            ..NodeBody::default()
        },
    );
    let truncated = peek_record(&node[..node.len() - 4]).unwrap_err();
    expect(
        truncated.code == libc::EINVAL,
        format!("truncated record produced {truncated}"),
    )?;
    // Sequence gap and duplicate inside one lineage.
    let mut audit = StreamAudit::default();
    audit.observe(&fixture::epoch_record(1, 1, 9, 10))?;
    audit.observe(&node)?;
    let gap = audit.observe(&encode_cut(4, 1, 1)).unwrap_err();
    expect(
        gap.code == libc::EIO && gap.message.contains("skipped 1 record"),
        format!("sequence gap produced {gap}"),
    )?;
    let mut audit = StreamAudit::default();
    audit.observe(&fixture::epoch_record(3, 1, 9, 10))?;
    let duplicate = audit.observe(&fixture::epoch_record(3, 1, 9, 10)).unwrap_err();
    expect(
        duplicate.code == libc::EIO && duplicate.message.contains("did not advance"),
        format!("duplicate sequence produced {duplicate}"),
    )?;
    // A new lineage (module reload) may restart the sequence.
    let mut audit = StreamAudit::default();
    audit.observe(&fixture::epoch_record(7, 1, 9, 10))?;
    audit.observe(&fixture::epoch_record(1, 1, 10, 10))?;
    expect(
        audit.status_json()["lineage_changes"] == 1,
        "lineage change not observed",
    )?;

    // The export loop must fail closed on a malformed record: no publish,
    // no durable pointer, bounded error.
    let (fake, multi, layout_epoch) = fake_backend()?;
    let backend: Arc<dyn Backend> = multi;
    let mut publisher = fixture::publisher_for(backend, layout_epoch);
    let mut steps = VecDeque::new();
    steps.push_back(StreamStep::Record(node[..node.len() - 4].to_vec()));
    let mut source = Scripted::new(steps, FixtureContent::default());
    let error = run_export_loop_with(&mut source, &mut publisher, &options(1), &mut |_, _| Ok(()))
        .expect_err("a truncated record must terminate the loop");
    expect(
        error.code == libc::EINVAL,
        format!("loop error for a truncated record is {}", error.code),
    )?;
    expect(
        publisher.published().is_none() && fake.get("b0/dtfs/test/metadata/current").is_none(),
        "a truncated stream produced a durable pointer",
    )?;
    Ok("bounded EMSGSIZE/EINVAL/EIO, no silent skip, no publish on a truncated stream".to_string())
}

/// `-ENODATA` = cursor expired: the loop requests a baseline and publishing
/// resumes from the fresh baseline.
fn check_enodata_rebaseline() -> Result<String> {
    let (fake, multi, layout_epoch) = fake_backend()?;
    let backend: Arc<dyn Backend> = multi;
    let mut publisher = fixture::publisher_for(backend, layout_epoch);
    let (steps, content, _) = fixture::stream(&[("a", b"alpha")], 3);
    let mut scripted = Scripted::new(steps, content);
    scripted.fail_next = Some(Error::new(libc::ENODATA, "cursor expired"));
    let audit = Arc::new(Mutex::new(StreamAudit::default()));
    let mut source = AuditedSource::with_handle(scripted, audit.clone());
    let report = run_export_loop_with(&mut source, &mut publisher, &options(1), &mut |_, _| Ok(()))?;
    expect(report.baseline_required == 1, "baseline was not requested")?;
    expect(report.published == 1, "publishing did not resume after the baseline")?;
    expect(
        source.inner().baseline_requests == 1,
        "source baseline counter mismatch",
    )?;
    expect(
        audit.lock().unwrap().status_json()["baseline_requests"] == 1,
        "audit baseline counter mismatch",
    )?;
    expect(
        fake.get("b0/dtfs/test/metadata/current").is_some(),
        "the resumed baseline did not publish",
    )?;
    Ok("ENODATA → baseline re-request → publish (1 baseline, 1 generation)".to_string())
}

/// Consumers distinguish retryable from terminal failures by the error
/// class the binary reports (and its exit code).
fn check_error_classification() -> Result<String> {
    for (code, class, exit) in [
        (libc::EAGAIN, ErrorClass::Retryable, 75),
        (libc::EBUSY, ErrorClass::Retryable, 75),
        (libc::EOPNOTSUPP, ErrorClass::Terminal, 65),
        (libc::EINVAL, ErrorClass::Terminal, 65),
        (libc::EMSGSIZE, ErrorClass::Terminal, 65),
        (libc::EIO, ErrorClass::Terminal, 65),
    ] {
        let error = Error::new(code, "probe");
        expect(
            classify_error(&error) == class && class.exit_code() == exit,
            format!("errno {code} classified {class:?} exit {}", class.exit_code()),
        )?;
    }
    Ok("EAGAIN/EBUSY → retryable(75); EOPNOTSUPP/EINVAL/EMSGSIZE/EIO → terminal(65)".to_string())
}

/// The machine-readable status document carries the stream audit, device
/// accounting, limits and the error classification a consumer needs.
fn check_status_schema() -> Result<String> {
    let (fake, multi, layout_epoch) = fake_backend()?;
    let backend: Arc<dyn Backend> = multi;
    let publisher = fixture::publisher_for(backend, layout_epoch);
    let audit = StreamAudit::default();
    let device = crate::device::DeviceStatsSnapshot::default();
    let value = compose_status(
        &publisher,
        &Default::default(),
        &audit,
        &device,
        true,
        1 << 20,
        None,
    );
    for key in [
        "v",
        "role",
        "updated_ns",
        "ok",
        "publish_generation",
        "stream",
        "device",
        "limits",
        "loop",
    ] {
        expect(value.get(key).is_some(), format!("status is missing {key}"))?;
    }
    expect(value["ok"] == true, "healthy status is not ok")?;
    expect(
        value["stream"]["records_total"] == 0 && value["stream"]["integrity"] == "ok",
        "stream audit schema mismatch",
    )?;
    let failing = compose_status(
        &publisher,
        &Default::default(),
        &audit,
        &device,
        true,
        1 << 20,
        Some(&Error::new(libc::EAGAIN, "barrier timed out")),
    );
    expect(
        failing["ok"] == false
            && failing["last_error"]["class"] == "retryable"
            && failing["last_error"]["exit_code"] == 75,
        "failure classification missing from the status document",
    )?;
    drop(fake);
    Ok("status document: stream/device/limits/loop + last_error{class,exit_code}".to_string())
}

type CheckFn = fn() -> Result<String>;

pub fn run() -> Result<()> {
    let checks: &[(&str, CheckFn)] = &[
        ("export-loop-publishes-fixture", check_publish_fixture),
        ("ino64-and-inode-generation", check_ino64_and_generation),
        ("s3-generation-advance", check_generation_advance),
        ("stream-integrity-bounded-errors", check_stream_integrity),
        ("enodata-baseline-recovery", check_enodata_rebaseline),
        ("retryable-vs-terminal-errors", check_error_classification),
        ("machine-readable-status", check_status_schema),
    ];
    let mut results = Vec::with_capacity(checks.len());
    let mut failed = 0usize;
    for (name, check) in checks {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(*check));
        let value = match outcome {
            Ok(Ok(detail)) => json!({"name": name, "ok": true, "detail": detail}),
            Ok(Err(error)) => {
                failed += 1;
                json!({"name": name, "ok": false, "detail": error.to_string()})
            }
            Err(panic) => {
                failed += 1;
                let message = panic
                    .downcast_ref::<&str>()
                    .map(|text| text.to_string())
                    .or_else(|| panic.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "panic".to_string());
                json!({"name": name, "ok": false, "detail": format!("panic: {message}")})
            }
        };
        results.push(value);
    }
    let report = json!({
        "tool": "dtfs-kep-exporter",
        "mode": "self-test",
        "ok": failed == 0,
        "checks": results,
        "counts": {
            "checks": checks.len(),
            "passed": checks.len() - failed,
            "failed": failed,
        },
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    if failed == 0 {
        Ok(())
    } else {
        Err(Error::new(
            libc::EIO,
            format!("{failed} of {} self-test check(s) failed", checks.len()),
        ))
    }
}
