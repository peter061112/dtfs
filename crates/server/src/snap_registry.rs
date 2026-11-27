//! Local-first snapshot registry: pending (LOCAL_ONLY/UPLOADING) snapshots,
//! upload progress with server-enforced throttling, and commit verification.
//!
//! Contract: `prd/snapshot-local-clone.md`. The frozen metadata tree of a
//! pending snapshot lives here, **not** in `Fs::snapshots`: it is server
//! memory state that does not enter checkpoints, so a server crash loses every
//! non-READY record (documented tmp-fs semantics). `snapshot_commit` verifies
//! that every referenced content digest is present and then adopts the tree
//! through `Fs::adopt_snapshot`, after which the snapshot is exactly a durable
//! server snapshot (A21 delete/clone/GC semantics unchanged).
//!
//! Throttling (user requirement ⑤, enforced here and not trusted to clients):
//! at most `MAX_REPORTS` accepted reports per snapshot lifetime, and accepted
//! progress reports are at least `MIN_REPORT_INTERVAL_NS` apart. A rejected
//! report is a successful RPC carrying `accepted:false` — never an error.

use crate::State;
use std::sync::Arc;

/// Rollback context for the legacy durable snapshot ops: the operation
/// mutates memory first, the handler's coalescing flush makes it durable,
/// and a failed flush reverts through the opposite entry.
pub enum SnapshotRollback {
    Created(String),
    Deleted(dtfs_core::model::Snapshot),
}
use base64::{engine::general_purpose::STANDARD, Engine};
use dtfs_core::{
    fs::Fs,
    model::{Identity, Snapshot},
    now_ns, Error, Result,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Hard cap on accepted reports per snapshot (user requirement: ≤100).
pub const MAX_REPORTS: u32 = 100;
/// Minimum spacing between accepted progress reports (user: ≥0.5 s).
pub const MIN_REPORT_INTERVAL_NS: u64 = 500_000_000;
/// Pending records whose owner stopped reporting for this long are failed.
pub const TOKEN_TTL_NS: u64 = 600_000_000_000;
/// Pending snapshot capacity (bounded because each record holds a frozen
/// metadata tree; the tree shares inode `Arc`s with the live tree).
pub const MAX_PENDING: usize = 64;
const MISSING_SAMPLE: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SnapState {
    LocalOnly,
    Uploading,
    Ready,
    Failed,
}

impl SnapState {
    pub fn as_str(self) -> &'static str {
        match self {
            SnapState::LocalOnly => "LOCAL_ONLY",
            SnapState::Uploading => "UPLOADING",
            SnapState::Ready => "READY",
            SnapState::Failed => "FAILED",
        }
    }
    fn terminal(self) -> bool {
        matches!(self, SnapState::Ready | SnapState::Failed)
    }
}

pub struct Record {
    /// Frozen metadata capture; taken (freed) once the record is terminal.
    snapshot: Option<Snapshot>,
    name: String,
    path: String,
    token: String,
    owner: u32,
    origin: String,
    state: SnapState,
    pct: u8,
    reports_accepted: u32,
    rejected_interval: u64,
    rejected_budget: u64,
    last_accept_ns: u64,
    /// `point_in_time` (default) or `bounded` when the capturing client hit
    /// its kernel-writeback quiesce cap (a continuous writer outlasted it).
    consistency: String,
    /// Smallest observed gap between two accepted progress reports (ns).
    /// Server-side self-evidence for the ≥500 ms contract; commit is a state
    /// transition and is not counted here.
    min_observed_interval_ns: u64,
    created_ns: u64,
    updated_ns: u64,
    bytes_done: u64,
    bytes_total: u64,
    fail_reason: Option<String>,
}

impl Record {
    fn visible(&self, id: &Identity) -> bool {
        if id.uid == 0 || id.uid == self.owner {
            return true;
        }
        self.snapshot.as_ref().is_some_and(|s| {
            s.tree
                .inodes
                .get(&s.root)
                .is_some_and(|n| n.acl.check(id, 4).is_ok())
        })
    }

    fn json(&self) -> Value {
        json!({
            "name": self.name,
            "path": self.path,
            "created_ns": self.created_ns,
            "state": self.state.as_str(),
            "pct": self.pct,
            "durable": self.state == SnapState::Ready,
            "origin": self.origin,
            "updated_ns": self.updated_ns,
            "bytes_done": self.bytes_done,
            "bytes_total": self.bytes_total,
            "fail_reason": self.fail_reason,
            "consistency": self.consistency,
            "reports": {
                "accepted": self.reports_accepted,
                "rejected_interval": self.rejected_interval,
                "rejected_budget": self.rejected_budget,
                "max": MAX_REPORTS,
                "min_interval_ms": MIN_REPORT_INTERVAL_NS / 1_000_000,
                "min_observed_interval_ms": self.min_observed_interval_ns / 1_000_000,
            },
        })
    }

    fn token_ok(&self, token: &str) -> bool {
        !self.token.is_empty() && constant_time_eq(self.token.as_bytes(), token.as_bytes())
    }

    fn fail(&mut self, reason: &str) {
        if !self.state.terminal() {
            self.state = SnapState::Failed;
            self.fail_reason = Some(reason.to_owned());
            self.updated_ns = now_ns();
            self.snapshot = None;
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Default)]
pub struct Registry {
    pending: BTreeMap<String, Record>,
    pub accepted_total: u64,
    pub rejected_interval_total: u64,
    pub rejected_budget_total: u64,
    pub ready_total: u64,
}

impl Registry {
    pub fn len(&self) -> usize {
        self.pending.len()
    }
    /// Lazily expire records whose owner stopped reporting. Called from every
    /// registry op instead of a background timer: no timer to wire, and a
    /// stale record can never be observed as cloneable.
    fn sweep(&mut self, now: u64) -> Vec<String> {
        let mut expired = Vec::new();
        for (name, record) in self.pending.iter_mut() {
            if !record.state.terminal() && now.saturating_sub(record.updated_ns) > TOKEN_TTL_NS {
                record.fail("origin_lost");
                expired.push(name.clone());
            }
            // Terminal records keep only status fields; the frozen tree was
            // already dropped by `fail`/commit.
            if record.state.terminal() && record.snapshot.is_some() {
                record.snapshot = None;
            }
        }
        expired
    }
    /// Expire stale records and release their chunk pins in one step.
    fn sweep_releasing(&mut self, fs: &mut Fs, now: u64) {
        for name in self.sweep(now) {
            fs.unpin_pending_capture(&name);
        }
    }
}

fn new_token() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new(libc::EINVAL, format!("missing string {key}")))
}

fn arg_u8(args: &Value, key: &str) -> Result<u8> {
    args.get(key)
        .and_then(Value::as_u64)
        .map(|v| v.min(100) as u8)
        .ok_or_else(|| Error::new(libc::EINVAL, format!("missing unsigned {key}")))
}

fn arg_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(Value::as_u64)
}

fn status_json(fs: &Fs, name: &str) -> Option<Value> {
    let s = fs.snapshots.get(name)?;
    let mut value = json!({
        "name": s.name,
        "path": s.path,
        "created_ns": s.created_ns,
        "state": "READY",
        "pct": 100,
        "durable": true,
        "origin": Value::Null,
        "updated_ns": Value::Null,
        "bytes_done": Value::Null,
        "bytes_total": Value::Null,
        "fail_reason": Value::Null,
        "consistency": "point_in_time",
        "reports": Value::Null,
    });
    // A05 P1: a legacy snapshot kept after a transport-class flush failure is
    // visible here as LOCAL_ONLY until a published generation covers it.
    if let Some(mark) = fs.snapshot_local_only_mark(name) {
        value["state"] = json!("LOCAL_ONLY");
        value["pct"] = json!(0);
        value["durable"] = json!(false);
        value["upload_pending"] = json!(true);
        value["degraded"] = json!(true);
        value["reason"] = json!(mark.reason);
    }
    Some(value)
}

/// Every content digest of the frozen tree that is absent from the chunk
/// store. A digest counts as present when any tier holds it (hot cache, local
/// disk object, checkpoint pack index with the pack object on the backend, or
/// the backend itself), so a snapshot committed before its checkpoint is
/// still verifiable after a restart.
fn missing_chunks(fs: &Fs, snapshot: &Snapshot) -> Result<Vec<String>> {
    let mut missing = Vec::new();
    for id in Fs::snapshot_chunk_hashes(snapshot) {
        if !fs.chunks.exists(&id)? {
            missing.push(id);
        }
    }
    Ok(missing)
}

/// A pinned digest that has disappeared is terminal origin loss (the store
/// lost data the capture was promised); anything else is an overlay chunk the
/// client may still upload.
fn missing_is_origin_loss(pins: Option<&BTreeSet<String>>, missing: &[String]) -> bool {
    match pins {
        Some(pins) => missing.iter().any(|digest| pins.contains(digest)),
        None => false,
    }
}

fn missing_error(missing: &[String]) -> Error {
    let sample = missing
        .iter()
        .take(MISSING_SAMPLE)
        .cloned()
        .collect::<Vec<_>>()
        .join(",");
    Error::new(
        libc::EAGAIN,
        format!(
            "snapshot incomplete: missing={} sample={sample}",
            missing.len()
        ),
    )
}

pub fn begin(
    fs: &mut Fs,
    registry: &mut Registry,
    args: &Value,
    id: &Identity,
) -> Result<Value> {
    let path = arg_str(args, "path")?;
    let name = arg_str(args, "name")?;
    let origin = args
        .get("origin")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let consistency = match args.get("consistency").and_then(Value::as_str) {
        Some("bounded") => "bounded",
        Some("point_in_time") | None => "point_in_time",
        Some(other) => {
            return Err(Error::new(
                libc::EINVAL,
                format!("unknown consistency {other}"),
            ))
        }
    };
    let now = now_ns();
    registry.sweep_releasing(fs, now);
    // Idempotent retry: the capturing client resends its token when a begin
    // response was lost; without the matching token a name collision stands.
    if let Some(existing) = registry.pending.get(name) {
        // Idempotent retry of a lost begin response: same token, same owner.
        let retry = args
            .get("token")
            .and_then(Value::as_str)
            .is_some_and(|token| existing.token_ok(token) && existing.owner == id.uid);
        if retry {
            let mut value = existing.json();
            value["token"] = json!(existing.token);
            return Ok(value);
        }
        // A FAILED record may be replaced explicitly (new token, new capture).
        let replace = args
            .get("replace")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if replace && existing.state == SnapState::Failed && existing.owner == id.uid {
            registry.pending.remove(name);
        } else {
            return Err(Error::new(
                libc::EEXIST,
                format!("snapshot {} already pending ({})", name, existing.state.as_str()),
            ));
        }
    }
    if registry.pending.len() >= MAX_PENDING {
        return Err(Error::new(libc::ENOSPC, "pending snapshot quota"));
    }
    let snapshot = fs.snapshot_capture(path, name, id)?;
    let token = new_token();
    let record = Record {
        name: name.to_owned(),
        path: path.to_owned(),
        created_ns: snapshot.created_ns,
        snapshot: Some(snapshot),
        token: token.clone(),
        owner: id.uid,
        origin: origin.to_owned(),
        state: SnapState::LocalOnly,
        pct: 0,
        consistency: consistency.to_owned(),
        reports_accepted: 0,
        rejected_interval: 0,
        rejected_budget: 0,
        last_accept_ns: 0,
        min_observed_interval_ns: 0,
        updated_ns: now,
        bytes_done: 0,
        bytes_total: 0,
        fail_reason: None,
    };
    let mut value = record.json();
    value["token"] = json!(token);
    value["reports_budget"] = json!(MAX_REPORTS);
    value["min_interval_ms"] = json!(MIN_REPORT_INTERVAL_NS / 1_000_000);
    registry.pending.insert(name.to_owned(), record);
    // H11: hold the frozen tree's digests in the liveness set for the
    // registry lifetime of this pending capture; released on commit/abort/
    // delete/TTL-fail by `sweep_releasing` and the explicit unpins below.
    fs.pin_pending_capture(name)?;
    Ok(value)
}

pub fn progress(fs: &mut Fs, registry: &mut Registry, args: &Value, id: &Identity) -> Result<Value> {
    let name = arg_str(args, "name")?;
    let token = arg_str(args, "token")?;
    let pct = arg_u8(args, "pct")?;
    let now = now_ns();
    registry.sweep_releasing(fs, now);
    let record = registry
        .pending
        .get_mut(name)
        .ok_or_else(|| Error::new(libc::ENOENT, "snapshot missing"))?;
    if !record.token_ok(token) || record.owner != id.uid {
        return Err(Error::new(libc::EACCES, "snapshot token mismatch"));
    }
    if record.state == SnapState::Failed {
        return Ok(json!({
            "accepted": false,
            "reason": "failed",
            "report_seq": record.reports_accepted,
            "state": record.state.as_str(),
            "pct": record.pct,
        }));
    }
    if record.state == SnapState::Ready {
        return Ok(json!({
            "accepted": false,
            "reason": "ready",
            "report_seq": record.reports_accepted,
            "state": record.state.as_str(),
            "pct": record.pct,
        }));
    }
    let outcome = if record.reports_accepted >= MAX_REPORTS {
        record.rejected_budget += 1;
        registry.rejected_budget_total += 1;
        Some("budget")
    } else if record.last_accept_ns != 0
        && now.saturating_sub(record.last_accept_ns) < MIN_REPORT_INTERVAL_NS
    {
        record.rejected_interval += 1;
        registry.rejected_interval_total += 1;
        Some("interval")
    } else {
        None
    };
    if let Some(reason) = outcome {
        return Ok(json!({
            "accepted": false,
            "reason": reason,
            "report_seq": record.reports_accepted,
            "state": record.state.as_str(),
            "pct": record.pct,
        }));
    }
    // Accepted: monotonic, capped below 100 until commit.
    if record.last_accept_ns != 0 {
        let gap = now.saturating_sub(record.last_accept_ns);
        record.min_observed_interval_ns = if record.min_observed_interval_ns == 0 {
            gap
        } else {
            record.min_observed_interval_ns.min(gap)
        };
    }
    record.pct = record.pct.max(pct.min(99));
    record.reports_accepted += 1;
    record.last_accept_ns = now;
    record.updated_ns = now;
    if let Some(done) = arg_u64(args, "bytes_done") {
        record.bytes_done = done;
    }
    if let Some(total) = arg_u64(args, "bytes_total") {
        record.bytes_total = total;
    }
    if record.pct > 0 {
        record.state = SnapState::Uploading;
    }
    registry.accepted_total += 1;
    Ok(json!({
        "accepted": true,
        "report_seq": record.reports_accepted,
        "state": record.state.as_str(),
        "pct": record.pct,
    }))
}

/// H10 three-phase commit bound. Verification probes each physical backend
/// object once (shared packs deduplicated) on a bounded worker pool and must
/// finish inside this budget; overrunning is a retryable EAGAIN, never a
/// silent stall under the fs lock.
const VERIFY_LANES: usize = 8;
const VERIFY_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// Bounded, deduplicated existence check for a frozen tree plus the overlay
/// digests the commit manifest promises. Locks are not held here.
fn verify_chunk_presence(
    chunks: &Arc<dtfs_core::storage::Chunks>,
    snapshot: &Snapshot,
    overlay_digests: &[String],
) -> Result<Vec<String>> {
    let mut digests = Fs::snapshot_chunk_hashes(snapshot);
    digests.extend(overlay_digests.iter().cloned());
    let mut keys: BTreeMap<String, String> = BTreeMap::new();
    for digest in &digests {
        keys.insert(digest.clone(), chunks.existence_key(digest)?);
    }
    let distinct: Vec<String> = keys.values().cloned().collect::<BTreeSet<_>>().into_iter().collect();
    let backend = chunks.backend().clone();
    let started = std::time::Instant::now();
    let absent: BTreeSet<String> = std::thread::scope(|scope| -> Result<BTreeSet<String>> {
        let mut handles = Vec::new();
        let lanes = VERIFY_LANES.min(distinct.len().max(1));
        let distinct_ref = &distinct;
        for lane in 0..lanes {
            let backend = backend.clone();
            handles.push(scope.spawn(move || -> Result<Vec<String>> {
                let mut out = Vec::new();
                for index in (lane..distinct_ref.len()).step_by(lanes) {
                    let key = &distinct_ref[index];
                    // A05 P2: a transport-class probe failure is not "absent".
                    // Swallowing it as absent declared a false incomplete
                    // snapshot (EAGAIN) — or worse, a false origin loss
                    // (ESTALE) whenever a pinned digest was involved.
                    let present = backend.exists(key).map_err(|error| {
                        Error::new(
                            error.code,
                            format!("snapshot verify probe {key}: {}", error.message),
                        )
                    })?;
                    if !present {
                        out.push(key.clone());
                    }
                }
                Ok(out)
            }));
        }
        let mut absent = BTreeSet::new();
        for handle in handles {
            let items = handle
                .join()
                .map_err(|_| Error::new(libc::EIO, "snapshot verify worker panicked"))??;
            absent.extend(items);
        }
        Ok(absent)
    })?;
    if started.elapsed() > VERIFY_BUDGET {
        return Err(Error::new(
            libc::EAGAIN,
            format!(
                "snapshot verify budget exceeded: probes={} elapsed_ms={}",
                distinct.len(),
                started.elapsed().as_millis()
            ),
        ));
    }
    let mut missing = Vec::new();
    for (digest, key) in &keys {
        if !absent.contains(key) {
            continue;
        }
        // A whole-chunk digest may still be resident in the local tiers even
        // when the backend object is gone; a packed digest cannot.
        if key.starts_with("chunks/") {
            if !chunks.exists(digest)? {
                missing.push(digest.clone());
            }
        } else {
            missing.push(digest.clone());
        }
    }
    Ok(missing)
}

/// Phase A product: everything the lock-free verification and the re-checked
/// adoption need, captured under one lock hold.
pub(crate) struct CommitPlan {
    name: String,
    token: String,
    chunks: Arc<dtfs_core::storage::Chunks>,
    snapshot: Snapshot,
    pins: Option<Arc<BTreeSet<String>>>,
    fingerprint: usize,
}

/// Phase A: validate token/state and capture the verification inputs.
/// Returns `Ok(Err(value))` for an already-READY record so the caller can
/// reply without verification.
pub(crate) fn commit_begin(
    state: &State,
    args: &Value,
    id: &Identity,
) -> Result<std::result::Result<CommitPlan, Value>> {
    let name = arg_str(args, "name")?;
    let token = arg_str(args, "token")?;
    let mut fs = state.fs.lock()?;
    let mut registry = lock(&state.snap_registry)?;
    let now = now_ns();
    registry.sweep_releasing(&mut fs, now);
    let record = registry
        .pending
        .get(name)
        .ok_or_else(|| Error::new(libc::ENOENT, "snapshot missing"))?;
    if !record.token_ok(token) || record.owner != id.uid {
        return Err(Error::new(libc::EACCES, "snapshot token mismatch"));
    }
    match record.state {
        SnapState::Failed => {
            return Err(Error::new(
                libc::EINVAL,
                format!(
                    "snapshot failed: {}",
                    record.fail_reason.as_deref().unwrap_or("unknown")
                ),
            ))
        }
        SnapState::Ready => return Ok(Err(record.json())),
        SnapState::LocalOnly | SnapState::Uploading => {}
    }
    let snapshot = record
        .snapshot
        .as_ref()
        .ok_or_else(|| Error::new(libc::EIO, "pending snapshot capture missing"))?
        .clone();
    let fingerprint = Arc::as_ptr(&snapshot.tree) as usize;
    let pins = fs.pending_capture_pins(name);
    Ok(Ok(CommitPlan {
        name: name.to_owned(),
        token: token.to_owned(),
        chunks: fs.chunks.clone(),
        snapshot,
        pins,
        fingerprint,
    }))
}

/// H10: snapshot commit with the chunk verification moved outside the fs and
/// registry locks. Phase A (`commit_begin`) validates under the locks and
/// captures the verification inputs; phase B probes concurrently on a bounded
/// budget; phase C re-acquires both locks, re-verifies the capture is
/// unchanged, then applies overlays and adopts. Missing pinned digests are
/// terminal origin loss (ESTALE); missing overlay digests stay retryable.
pub fn commit_verified(state: &State, args: &Value, id: &Identity) -> Result<Value> {
    let plan = match commit_begin(state, args, id)? {
        Ok(plan) => plan,
        Err(early) => return Ok(early),
    };
    let overlay_digests: Vec<String> = parse_overlays(args)?
        .into_iter()
        .flat_map(|(_, _, chunks)| chunks.into_iter().map(|(_, digest)| digest))
        .collect();
    // Phase B: bounded verification without any lock held.
    let missing = verify_chunk_presence(&plan.chunks, &plan.snapshot, &overlay_digests)?;
    commit_finish(state, args, id, plan, missing)
}

/// Phase C: re-acquire the locks in fs -> registry order, re-verify the
/// capture is unchanged, then apply overlays and adopt.
pub(crate) fn commit_finish(
    state: &State,
    args: &Value,
    id: &Identity,
    plan: CommitPlan,
    missing: Vec<String>,
) -> Result<Value> {
    let mut fs = state.fs.lock()?;
    let mut registry = lock(&state.snap_registry)?;
    let now = now_ns();
    registry.sweep_releasing(&mut fs, now);
    let name = plan.name.as_str();
    let record = registry
        .pending
        .get(name)
        .ok_or_else(|| Error::new(libc::ENOENT, "snapshot missing"))?;
    if !record.token_ok(&plan.token) || record.owner != id.uid {
        return Err(Error::new(libc::EACCES, "snapshot token mismatch"));
    }
    match record.state {
        SnapState::Failed => {
            return Err(Error::new(
                libc::EINVAL,
                format!(
                    "snapshot failed: {}",
                    record.fail_reason.as_deref().unwrap_or("unknown")
                ),
            ))
        }
        SnapState::Ready => return Ok(record.json()),
        SnapState::LocalOnly | SnapState::Uploading => {}
    }
    let current = record
        .snapshot
        .as_ref()
        .ok_or_else(|| Error::new(libc::EIO, "pending snapshot capture missing"))?;
    if Arc::as_ptr(&current.tree) as usize != plan.fingerprint {
        return Err(Error::new(
            libc::EAGAIN,
            "snapshot capture changed during verification",
        ));
    }
    if !missing.is_empty() {
        if missing_is_origin_loss(plan.pins.as_deref(), &missing) {
            if let Some(record) = registry.pending.get_mut(name) {
                record.fail("origin_lost");
            }
            fs.unpin_pending_capture(name);
            return Err(Error::new(
                libc::ESTALE,
                format!("snapshot origin chunks lost: missing={}", missing.len()),
            ));
        }
        return Err(missing_error(&missing));
    }
    let mut snapshot = registry
        .pending
        .get_mut(name)
        .and_then(|record| record.snapshot.take())
        .ok_or_else(|| Error::new(libc::EIO, "pending snapshot capture missing"))?;
    let outcome = (|| -> Result<()> {
        apply_overlays(&mut fs, &mut snapshot, args)?;
        fs.adopt_snapshot_deferred(snapshot.clone())?;
        Ok(())
    })();
    match outcome {
        Ok(()) => {
            let ready_total = {
                let record = registry.pending.get_mut(name).expect("record checked above");
                record.state = SnapState::Ready;
                record.pct = 100;
                record.reports_accepted =
                    record.reports_accepted.saturating_add(1).min(MAX_REPORTS);
                record.updated_ns = now;
                record.snapshot = None;
                registry.ready_total += 1;
                registry.ready_total
            };
            let _ = ready_total;
            fs.unpin_pending_capture(name);
            Ok(registry.pending.get(name).expect("record checked above").json())
        }
        Err(error) => {
            if let Some(record) = registry.pending.get_mut(name) {
                record.snapshot = Some(snapshot);
            }
            Err(error)
        }
    }
}

pub fn commit(fs: &mut Fs, registry: &mut Registry, args: &Value, id: &Identity) -> Result<Value> {
    let name = arg_str(args, "name")?;
    let token = arg_str(args, "token")?;
    let now = now_ns();
    registry.sweep_releasing(fs, now);
    let record = registry
        .pending
        .get(name)
        .ok_or_else(|| Error::new(libc::ENOENT, "snapshot missing"))?;
    if !record.token_ok(token) || record.owner != id.uid {
        return Err(Error::new(libc::EACCES, "snapshot token mismatch"));
    }
    match record.state {
        SnapState::Failed => {
            return Err(Error::new(
                libc::EINVAL,
                format!(
                    "snapshot failed: {}",
                    record.fail_reason.as_deref().unwrap_or("unknown")
                ),
            ))
        }
        SnapState::Ready => return Ok(record.json()),
        SnapState::LocalOnly | SnapState::Uploading => {}
    }
    let mut snapshot = registry
        .pending
        .get_mut(name)
        .and_then(|record| record.snapshot.take())
        .ok_or_else(|| Error::new(libc::EIO, "pending snapshot capture missing"))?;
    // Apply the client overlay manifest (whole-chunk content it uploaded via
    // `snapshot_chunk_put`), then verify every referenced digest is present.
    // Any failure restores the capture so the client can retry the commit.
    let outcome = (|| -> Result<()> {
        apply_overlays(fs, &mut snapshot, args)?;
        let missing = missing_chunks(fs, &snapshot)?;
        if !missing.is_empty() {
            // H11: digests pinned at begin are guaranteed present unless the
            // store lost them — that is terminal data loss, not retryable
            // backpressure. Digests outside the pin set belong to overlay
            // chunks the client may still upload, which stays retryable.
            let pins = fs.pending_capture_pins(name);
            if missing_is_origin_loss(pins.as_deref(), &missing) {
                return Err(Error::new(
                    libc::ESTALE,
                    format!(
                        "snapshot origin chunks lost: missing={}",
                        missing.len()
                    ),
                ));
            }
            return Err(missing_error(&missing));
        }
        // Deferred persistence: the snapshot is in the durable table and the
        // next periodic checkpoint persists it (READY means cross-node
        // clonable now). A synchronous full-tree checkpoint here made every
        // commit wait behind the periodic checkpoint's ~30 s passes on large
        // servers (D-A9: constant ~36 s to READY regardless of tree size).
        fs.adopt_snapshot_deferred(snapshot.clone())?;
        Ok(())
    })();
    let record = registry.pending.get_mut(name).expect("record checked above");
    match outcome {
        Ok(()) => {
            record.state = SnapState::Ready;
            record.pct = 100;
            record.reports_accepted = record.reports_accepted.saturating_add(1).min(MAX_REPORTS);
            record.updated_ns = now;
            record.snapshot = None;
            registry.ready_total += 1;
            // The adopted snapshot keeps the tree live; the pin is redundant.
            fs.unpin_pending_capture(name);
            Ok(record.json())
        }
        Err(error) => {
            if error.code == libc::ESTALE {
                record.fail("origin_lost");
                fs.unpin_pending_capture(name);
            } else {
                record.snapshot = Some(snapshot);
            }
            Err(error)
        }
    }
}

/// (ino, size, [(chunk index, digest)]) parsed from the commit manifest.
type OverlayEntry = (u64, u64, Vec<(u64, String)>);

fn parse_overlays(args: &Value) -> Result<Vec<OverlayEntry>> {
    let Some(list) = args.get("overlays") else {
        return Ok(Vec::new());
    };
    let list = list
        .as_array()
        .ok_or_else(|| Error::new(libc::EINVAL, "overlays must be an array"))?;
    let mut out = Vec::with_capacity(list.len());
    for entry in list {
        let ino = entry
            .get("ino")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::new(libc::EINVAL, "overlay ino missing"))?;
        let size = entry.get("size").and_then(Value::as_u64).unwrap_or(0);
        let chunks = entry
            .get("chunks")
            .and_then(Value::as_array)
            .ok_or_else(|| Error::new(libc::EINVAL, "overlay chunks missing"))?;
        let mut parsed = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            let index = chunk
                .get("index")
                .and_then(Value::as_u64)
                .ok_or_else(|| Error::new(libc::EINVAL, "overlay chunk index missing"))?;
            let digest = chunk
                .get("digest")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::new(libc::EINVAL, "overlay chunk digest missing"))?;
            parsed.push((index, digest.to_owned()));
        }
        out.push((ino, size, parsed));
    }
    Ok(out)
}

fn apply_overlays(fs: &mut Fs, snapshot: &mut Snapshot, args: &Value) -> Result<()> {
    for (ino, size, parsed) in parse_overlays(args)? {
        fs.apply_snapshot_overlay(snapshot, ino, size, &parsed)?;
    }
    Ok(())
}

/// Upload one assembled overlay chunk (whole 1 MiB block content). Content
/// addressed: the digest is recomputed server-side and must match the client's
/// claim, so a retry after a lost response is idempotent.
pub fn chunk_put(fs: &mut Fs, registry: &mut Registry, args: &Value, id: &Identity) -> Result<Value> {
    let name = arg_str(args, "name")?;
    let token = arg_str(args, "token")?;
    let digest = arg_str(args, "digest")?;
    let encoded = arg_str(args, "data")?;
    registry.sweep_releasing(fs, now_ns());
    let record = registry
        .pending
        .get(name)
        .ok_or_else(|| Error::new(libc::ENOENT, "snapshot missing"))?;
    if !record.token_ok(token) || record.owner != id.uid {
        return Err(Error::new(libc::EACCES, "snapshot token mismatch"));
    }
    match record.state {
        SnapState::Failed => return Err(Error::new(libc::EINVAL, "snapshot failed")),
        SnapState::Ready => return Ok(json!({"digest": digest, "duplicate": true})),
        SnapState::LocalOnly | SnapState::Uploading => {}
    }
    if encoded.len() > dtfs_core::model::CHUNK * 4 / 3 + 8 {
        return Err(Error::new(libc::EFBIG, "overlay chunk exceeds bound"));
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| Error::new(libc::EINVAL, "invalid base64 chunk"))?;
    if bytes.is_empty() || bytes.len() > dtfs_core::model::CHUNK {
        return Err(Error::new(libc::EFBIG, "overlay chunk exceeds bound"));
    }
    let stored = fs.chunks.put(&bytes)?;
    if stored != digest {
        return Err(Error::new(libc::EINVAL, "overlay chunk digest mismatch"));
    }
    Ok(json!({"digest": stored}))
}

/// Delete a pending/FAILED record: the capturing client holds the token. A
/// READY name is not in the registry and stays with `Fs::delete_snapshot`.
pub fn delete_pending(fs: &mut Fs, registry: &mut Registry, args: &Value, id: &Identity) -> Result<Value> {
    let name = arg_str(args, "name")?;
    let token = args
        .get("token")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            Error::new(
                libc::EACCES,
                "pending snapshot delete requires the capturing client's token",
            )
        })?;
    registry.sweep_releasing(fs, now_ns());
    let record = registry
        .pending
        .get(name)
        .ok_or_else(|| Error::new(libc::ENOENT, "snapshot missing"))?;
    if !record.token_ok(token) || record.owner != id.uid {
        return Err(Error::new(libc::EACCES, "snapshot token mismatch"));
    }
    registry.pending.remove(name);
    fs.unpin_pending_capture(name);
    Ok(json!({"name": name, "deleted": true}))
}

/// Delete a READY name through the durable table and clear the registry
/// residue (idempotent: an already-removed durable snapshot still clears the
/// record). ACL/ownership rules are `Fs::delete_snapshot`'s, identically to
/// snapshots that never entered this registry.
pub fn delete_ready(
    fs: &mut Fs,
    registry: &mut Registry,
    args: &Value,
    id: &Identity,
) -> Result<(Value, Option<dtfs_core::model::Snapshot>)> {
    let name = arg_str(args, "name")?;
    let snapshot = match fs.delete_snapshot_deferred(name, id) {
        Ok(snapshot) => Some(snapshot),
        Err(error) if error.code == libc::ENOENT => None,
        Err(error) => return Err(error),
    };
    registry.pending.remove(name);
    Ok((json!({"name": name, "deleted": true}), snapshot))
}

pub fn abort(fs: &mut Fs, registry: &mut Registry, args: &Value, id: &Identity) -> Result<Value> {
    let name = arg_str(args, "name")?;
    let token = arg_str(args, "token")?;
    let reason = args
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("aborted");
    let now = now_ns();
    registry.sweep_releasing(fs, now);
    let record = registry
        .pending
        .get_mut(name)
        .ok_or_else(|| Error::new(libc::ENOENT, "snapshot missing"))?;
    if !record.token_ok(token) || record.owner != id.uid {
        return Err(Error::new(libc::EACCES, "snapshot token mismatch"));
    }
    record.fail(reason);
    record.reports_accepted = record.reports_accepted.saturating_add(1).min(MAX_REPORTS);
    fs.unpin_pending_capture(name);
    Ok(record.json())
}

pub fn status(fs: &mut Fs, registry: &mut Registry, args: &Value, id: &Identity) -> Result<Value> {
    let name = arg_str(args, "name")?;
    registry.sweep_releasing(fs, now_ns());
    if let Some(record) = registry.pending.get(name) {
        if !record.visible(id) {
            return Err(Error::new(libc::EACCES, "snapshot status denied"));
        }
        return Ok(record.json());
    }
    match status_json(fs, name) {
        Some(mut value) => {
            // Same ACL rule as the `snapshots` op: readers of the captured
            // root see the ready snapshot.
            let allowed = fs
                .snapshots
                .get(name)
                .and_then(|s| s.tree.inodes.get(&s.root))
                .is_some_and(|n| n.acl.check(id, 4).is_ok());
            if !allowed && id.uid != 0 {
                return Err(Error::new(libc::EACCES, "snapshot status denied"));
            }
            value["token"] = Value::Null;
            Ok(value)
        }
        None => Err(Error::new(libc::ENOENT, "snapshot missing")),
    }
}

pub fn list(fs: &mut Fs, registry: &mut Registry, id: &Identity) -> Result<Value> {
    registry.sweep_releasing(fs, now_ns());
    let mut out = Vec::with_capacity(fs.snapshots.len() + registry.pending.len());
    for s in fs.snapshots.values() {
        if s.tree
            .inodes
            .get(&s.root)
            .is_some_and(|n| n.acl.check(id, 4).is_ok())
        {
            out.push(status_json(fs, &s.name).expect("snapshot present"));
        }
    }
    for record in registry.pending.values() {
        // READY records stay for status/counters; the durable table above is
        // the single list source for them (no duplicate entries).
        if record.state == SnapState::Ready {
            continue;
        }
        if record.visible(id) {
            out.push(record.json());
        }
    }
    Ok(Value::Array(out))
}

fn clone_pending(
    fs: &mut Fs,
    registry: &mut Registry,
    args: &Value,
    id: &Identity,
) -> Result<Value> {
    let source = arg_str(args, "source")?;
    let name = source
        .strip_prefix("snapshot:")
        .ok_or_else(|| Error::new(libc::EINVAL, "source is not a snapshot"))?;
    let target = arg_str(args, "target")?;
    let token = args
        .get("token")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new(libc::EAGAIN, "snapshot not ready"))?;
    registry.sweep_releasing(fs, now_ns());
    let record = registry
        .pending
        .get_mut(name)
        .ok_or_else(|| Error::new(libc::ENOENT, "snapshot missing"))?;
    if !record.token_ok(token) || record.owner != id.uid {
        return Err(Error::new(libc::EAGAIN, "snapshot not ready"));
    }
    if record.state == SnapState::Failed {
        return Err(Error::new(libc::EIO, "snapshot failed"));
    }
    let snapshot = record
        .snapshot
        .as_ref()
        .ok_or_else(|| Error::new(libc::EIO, "pending snapshot capture missing"))?
        .clone();
    let wanted: BTreeSet<u64> = args
        .get("wanted_inodes")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default();
    let (stat, map, parent) = fs.clone_snapshot_tree_with_map(&snapshot, target, id, &wanted)?;
    let inodes: BTreeMap<String, u64> = map
        .into_iter()
        .map(|(old, new)| (old.to_string(), new))
        .collect();
    // `parent` lets the capturing daemon drop its cached listing of the
    // target's parent directory (the clone was a server-side mutation the
    // daemon's own namespace cache never saw).
    Ok(json!({"stat": stat, "inodes": inodes, "parent": parent}))
}

/// Clone of a READY (committed) snapshot through the admin-callable `clone`
/// op, in the same `{stat, inodes, parent}` envelope as `clone_pending`.
/// `wanted_inodes` is normally empty here (no overlay survives a commit), but
/// the mapping still runs so a caller that kept its capture binding sees the
/// same shape.
fn clone_ready(fs: &mut Fs, args: &Value, id: &Identity) -> Result<Value> {
    let source = arg_str(args, "source")?;
    let name = source
        .strip_prefix("snapshot:")
        .ok_or_else(|| Error::new(libc::EINVAL, "source is not a snapshot"))?;
    let target = arg_str(args, "target")?;
    let snapshot = fs
        .snapshots
        .get(name)
        .cloned()
        .ok_or_else(|| Error::new(libc::ENOENT, "snapshot missing"))?;
    let wanted: BTreeSet<u64> = args
        .get("wanted_inodes")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default();
    let (stat, map, parent) = fs.clone_snapshot_tree_with_map(&snapshot, target, id, &wanted)?;
    let inodes: BTreeMap<String, u64> = map
        .into_iter()
        .map(|(old, new)| (old.to_string(), new))
        .collect();
    Ok(json!({"stat": stat, "inodes": inodes, "parent": parent}))
}

/// Intercept snapshot registry ops and same-node clones of pending snapshots.
/// Returns `None` for every other op so callers fall through to
/// `rpc::dispatch`. `fs` is already write-locked by the caller; this function
/// never takes the `Fs` lock itself (lock order stays fs -> registry).
pub fn dispatch_if_snapshot_op(
    state: &State,
    fs: &mut Fs,
    op: &str,
    args: &Value,
    id: &Identity,
) -> Option<Result<Value>> {
    let mut registry = match lock(&state.snap_registry) {
        Ok(registry) => registry,
        Err(error) => return Some(Err(error)),
    };
    match op {
        "snapshot_begin" => Some(begin(fs, &mut registry, args, id)),
        "snapshot_progress" => Some(progress(fs, &mut registry, args, id)),
        "snapshot_chunk_put" => Some(chunk_put(fs, &mut registry, args, id)),
        "snapshot_commit" => Some(commit(fs, &mut registry, args, id)),
        "snapshot_abort" => Some(abort(fs, &mut registry, args, id)),
        "snapshot_status" => Some(status(fs, &mut registry, args, id)),
        "snapshot_list" => Some(list(fs, &mut registry, id)),
        "snapshot_delete" => {
            // Pending (LOCAL_ONLY/UPLOADING/FAILED) names are removed by the
            // capturing client with its token; a READY name takes the durable
            // `fs.delete_snapshot` path (normal ACL rules) and its registry
            // residue is cleared so status stops reporting it.
            let name = args.get("name").and_then(Value::as_str).unwrap_or_default();
            match registry.pending.get(name) {
                Some(record) if record.state != SnapState::Ready => {
                    Some(delete_pending(fs, &mut registry, args, id))
                }
                Some(_) => Some(delete_ready(fs, &mut registry, args, id).map(
                    |(value, snapshot)| {
                        if let Some(snapshot) = snapshot {
                            if let Ok(mut rollback) = lock(&state.snapshot_op_rollback) {
                                *rollback = Some(SnapshotRollback::Deleted(snapshot));
                            }
                        }
                        value
                    },
                )),
                // Durable names unknown to the registry take the same deferred
                // path: the handler's coalescing flush makes the delete
                // durable before the reply and restores on failure.
                None => Some((|| {
                    let name = arg_str(args, "name")?;
                    let snapshot = fs.delete_snapshot_deferred(name, id)?;
                    if let Ok(mut rollback) = lock(&state.snapshot_op_rollback) {
                        *rollback = Some(SnapshotRollback::Deleted(snapshot));
                    }
                    registry.pending.remove(name);
                    Ok(json!({"name": name, "deleted": true}))
                })()),
            }
        }
        "clone" => {
            // A READY record stays in the registry for status/counters, but
            // the clone itself takes the durable `fs.snapshots` path. Both
            // paths answer with the same `{stat, inodes, parent}` envelope:
            // the capturing daemon uses `parent` to invalidate its cached
            // parent listing, and a zero-overlay capture commits to READY
            // immediately (the A01 F-writeback snapshot has no unsent
            // bytes), so the READY path is routine — without `parent` the
            // daemon kept its prefetch-seeded listing and a following
            // `-f clone/file` lookup answered ENOENT from the mount.
            let name = args
                .get("source")
                .and_then(Value::as_str)
                .and_then(|source| source.strip_prefix("snapshot:"));
            match name {
                None => None,
                Some(name)
                    if registry
                        .pending
                        .get(name)
                        .is_some_and(|record| record.state != SnapState::Ready) =>
                {
                    Some(clone_pending(fs, &mut registry, args, id))
                }
                Some(_) => Some(clone_ready(fs, args, id)),
            }
        }
        _ => None,
    }
}

/// True when `op` mutates server-visible state for admission/claim gating.
pub fn mutating(op: &str) -> bool {
    matches!(
        op,
        "snapshot_begin"
            | "snapshot_commit"
            | "snapshot_abort"
            | "snapshot_progress"
            | "snapshot_chunk_put"
            | "snapshot_delete"
    )
}

fn lock<T>(m: &std::sync::Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>> {
    m.lock()
        .map_err(|_| Error::new(libc::EIO, "snapshot registry poisoned"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtfs_core::{
        model::{Kind, Limits},
        storage::{Backend, Chunks, FileBackend},
    };
    use std::{path::PathBuf, sync::Arc};

    struct Fixture {
        dir: PathBuf,
        fs: Fs,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "dtfs-snap-registry-{}-{}",
                std::process::id(),
                now_ns()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let limits = Limits {
                max_snapshots: 8,
                ..Limits::default()
            };
            let backend: Arc<dyn Backend> = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
            let chunks = Arc::new(
                Chunks::new(dir.join("cache"), backend, limits.hot_bytes, limits.disk_bytes)
                    .unwrap(),
            );
            let fs = Fs::new(chunks, limits).unwrap();
            Self { dir, fs }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn root() -> Identity {
        Identity::root()
    }

    fn state_of(reg: &Registry, name: &str) -> Option<SnapState> {
        reg.pending.get(name).map(|r| r.state)
    }

    fn make_dir_and_file(fixture: &mut Fixture) {
        let id = root();
        fixture
            .fs
            .create("/src", Kind::Dir, 0o755, &id, None)
            .unwrap();
        let file = fixture
            .fs
            .create("/src/a", Kind::File, 0o644, &id, None)
            .unwrap();
        fixture.fs.write(file.ino, 0, b"v1", &id, None).unwrap();
    }

    #[test]
    fn begin_progress_commit_roundtrip() {
        let mut fixture = Fixture::new();
        make_dir_and_file(&mut fixture);
        let mut reg = Registry::default();
        let fs = &mut fixture.fs;
        let begin = begin(
            fs,
            &mut reg,
            &json!({"path":"/src","name":"s1","origin":"node-a"}),
            &root(),
        )
        .unwrap();
        let token = begin["token"].as_str().unwrap().to_owned();
        assert_eq!(begin["state"], "LOCAL_ONLY");
        assert_eq!(state_of(&reg, "s1"), Some(SnapState::LocalOnly));

        // First report accepted; a second within 500 ms is throttled.
        let first = progress(
            fs, &mut reg,
            &json!({"name":"s1","token":token,"pct":10,"bytes_done":10,"bytes_total":100}),
            &root(),
        )
        .unwrap();
        assert_eq!(first["accepted"], true);
        let second = progress(fs, &mut reg, &json!({"name":"s1","token":token,"pct":20}), &root())
            .unwrap();
        assert_eq!(second["accepted"], false);
        assert_eq!(second["reason"], "interval");
        assert_eq!(reg.rejected_interval_total, 1);

        let commit = commit(fs, &mut reg, &json!({"name":"s1","token":token}), &root()).unwrap();
        assert_eq!(commit["state"], "READY");
        assert_eq!(commit["pct"], 100);
        assert!(fs.snapshots.contains_key("s1"));
        assert_eq!(reg.ready_total, 1);
        // A READY name is listed exactly once (durable table, not registry).
        let listed = list(fs, &mut reg, &root()).unwrap();
        let names: Vec<&str> = listed
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| entry["name"].as_str())
            .collect();
        assert_eq!(names, vec!["s1"]);
    }

    #[test]
    fn token_mismatch_is_rejected() {
        let mut fixture = Fixture::new();
        make_dir_and_file(&mut fixture);
        let fs = &mut fixture.fs;
        let mut reg = Registry::default();
        begin(fs, &mut reg, &json!({"path":"/src","name":"s1"}), &root()).unwrap();
        let e = progress(
            fs, &mut reg,
            &json!({"name":"s1","token":"bad","pct":1}),
            &root(),
        )
        .unwrap_err();
        assert_eq!(e.code, libc::EACCES);
        let e = commit(fs, &mut reg, &json!({"name":"s1","token":"bad"}), &root()).unwrap_err();
        assert_eq!(e.code, libc::EACCES);
        // Cross-node clone of a pending snapshot is refused without the token.
        let e = clone_pending(
            fs,
            &mut reg,
            &json!({"source":"snapshot:s1","target":"/x"}),
            &root(),
        )
        .unwrap_err();
        assert_eq!(e.code, libc::EAGAIN);
        assert!(e.message.contains("not ready"));
    }

    #[test]
    fn budget_caps_accepted_reports_at_100() {
        let mut fixture = Fixture::new();
        make_dir_and_file(&mut fixture);
        let fs = &mut fixture.fs;
        let mut reg = Registry::default();
        let begin = begin(fs, &mut reg, &json!({"path":"/src","name":"s1"}), &root()).unwrap();
        let token = begin["token"].as_str().unwrap().to_owned();
        {
            let record = reg.pending.get_mut("s1").unwrap();
            record.reports_accepted = MAX_REPORTS;
        }
        let reply = progress(
            fs, &mut reg,
            &json!({"name":"s1","token":token,"pct":50}),
            &root(),
        )
        .unwrap();
        assert_eq!(reply["accepted"], false);
        assert_eq!(reply["reason"], "budget");
        assert_eq!(reg.rejected_budget_total, 1);
    }

    #[test]
    fn pending_clone_uses_frozen_tree_and_then_converges() {
        let mut fixture = Fixture::new();
        make_dir_and_file(&mut fixture);
        let fs = &mut fixture.fs;
        let mut reg = Registry::default();
        let begin = begin(fs, &mut reg, &json!({"path":"/src","name":"s1"}), &root()).unwrap();
        let token = begin["token"].as_str().unwrap().to_owned();
        // Clone while pending, then verify the clone exists as a real tree.
        let clone = clone_pending(
            fs,
            &mut reg,
            &json!({"source":"snapshot:s1","target":"/dst","token":token}),
            &root(),
        )
        .unwrap();
        assert!(clone["stat"]["ino"].as_u64().is_some());
        let dst = fs.resolve("/dst", &root()).unwrap();
        assert_eq!(fs.stat(dst).unwrap().kind, Kind::Dir);
        let file = fs.resolve("/dst/a", &root()).unwrap();
        assert_eq!(fs.read(file, 0, 2, &root(), false).unwrap(), b"v1");
        // Commit and verify the snapshot is in the durable table.
        commit(fs, &mut reg, &json!({"name":"s1","token":token}), &root()).unwrap();
        assert!(fs.snapshots.contains_key("s1"));
        let status = status(fs, &mut reg, &json!({"name":"s1"}), &root()).unwrap();
        assert_eq!(status["state"], "READY");
    }

    // A01 F-writeback snapshot.local: a capture with no unsent bytes commits
    // to READY immediately, so the daemon's clone hits the committed path.
    // Both paths must answer `{stat, inodes, parent}` — `parent` is what lets
    // the daemon drop its cached listing of the target's parent; without it a
    // prefetch-seeded listing answered ENOENT for the new clone.
    #[test]
    fn ready_clone_returns_the_admin_envelope() {
        let mut fixture = Fixture::new();
        make_dir_and_file(&mut fixture);
        let fs = &mut fixture.fs;
        let mut reg = Registry::default();
        let begin = begin(fs, &mut reg, &json!({"path":"/src","name":"s1"}), &root()).unwrap();
        let token = begin["token"].as_str().unwrap().to_owned();
        commit(fs, &mut reg, &json!({"name":"s1","token":token}), &root()).unwrap();
        let value = clone_ready(
            fs,
            &json!({"source":"snapshot:s1","target":"/dst2","wanted_inodes":[]}),
            &root(),
        )
        .unwrap();
        assert!(value["stat"]["ino"].as_u64().is_some(), "{value}");
        assert_eq!(value["inodes"], json!({}), "{value}");
        assert!(value["parent"].as_u64().is_some(), "{value}");
        let file = fs.resolve("/dst2/a", &root()).unwrap();
        assert_eq!(fs.read(file, 0, 2, &root(), false).unwrap(), b"v1");
    }

    #[test]
    fn overlay_commit_rebases_frozen_tree() {
        let mut fixture = Fixture::new();
        make_dir_and_file(&mut fixture);
        let fs = &mut fixture.fs;
        let mut reg = Registry::default();
        let begin = begin(fs, &mut reg, &json!({"path":"/src","name":"s1"}), &root()).unwrap();
        let token = begin["token"].as_str().unwrap().to_owned();
        // The live file moves on after the capture: the frozen tree still
        // references "v1" while the server now holds "v2".
        let file = fs.resolve("/src/a", &root()).unwrap();
        fs.write(file, 0, b"v2", &root(), None).unwrap();
        // Client assembles the whole first chunk at capture time (here "v3"
        // stands for captured-but-unsent bytes) and uploads it.
        let bytes = b"v3";
        let digest = dtfs_core::storage::digest(bytes);
        let put = chunk_put(
            fs,
            &mut reg,
            &json!({
                "name":"s1",
                "token":token,
                "digest":digest,
                "data":STANDARD.encode(bytes),
            }),
            &root(),
        )
        .unwrap();
        assert_eq!(put["digest"], digest);
        let commit = commit(
            fs,
            &mut reg,
            &json!({
                "name":"s1",
                "token":token,
                "overlays":[{
                    "ino":file,
                    "size":2,
                    "chunks":[{"index":0,"digest":digest}],
                }],
            }),
            &root(),
        )
        .unwrap();
        assert_eq!(commit["state"], "READY");
        // A clone of the snapshot reads the captured bytes, not the live ones.
        let target = fs.resolve("/", &root()).unwrap();
        let _ = target;
        let stat = fs
            .clone_tree(&format!("snapshot:s1"), "/dst", &root())
            .unwrap();
        assert_eq!(stat.kind, Kind::Dir);
        let cloned = fs.resolve("/dst/a", &root()).unwrap();
        assert_eq!(fs.read(cloned, 0, 2, &root(), false).unwrap(), b"v3");
        assert_eq!(fs.read(file, 0, 2, &root(), false).unwrap(), b"v2");
    }

    #[test]
    fn missing_is_origin_loss_classifies_pinned_digests() {
        let pins: BTreeSet<String> = std::iter::once("a".repeat(64)).collect();
        assert!(missing_is_origin_loss(
            Some(&pins),
            &["a".repeat(64)]
        ));
        assert!(!missing_is_origin_loss(
            Some(&pins),
            &["b".repeat(64)]
        ));
        assert!(!missing_is_origin_loss(None, &["a".repeat(64)]));
    }

    struct ProbeCountingBackend {
        inner: dtfs_core::storage::FileBackend,
        probes: std::sync::atomic::AtomicU64,
    }

    impl dtfs_core::storage::Backend for ProbeCountingBackend {
        fn get(&self, key: &str, max: usize) -> dtfs_core::Result<Vec<u8>> {
            self.inner.get(key, max)
        }
        fn put(&self, key: &str, value: &[u8]) -> dtfs_core::Result<()> {
            self.inner.put(key, value)
        }
        fn exists(&self, key: &str) -> dtfs_core::Result<bool> {
            self.probes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.exists(key)
        }
        fn name(&self) -> &str {
            "probe-counting"
        }
    }

    #[test]
    fn commit_verified_dedupes_chunk_probes() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-snap-probe-{}-{}",
            std::process::id(),
            now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let limits = Limits::default();
        let backend = Arc::new(ProbeCountingBackend {
            inner: dtfs_core::storage::FileBackend::new(dir.join("objects")).unwrap(),
            probes: std::sync::atomic::AtomicU64::new(0),
        });
        let chunks = Arc::new(
            dtfs_core::storage::Chunks::new(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        fs.create("/src", Kind::Dir, 0o755, &root, None).unwrap();
        // Three files sharing one chunk must probe one physical key.
        for name in ["/src/a", "/src/b", "/src/c"] {
            let ino = fs
                .create(name, Kind::File, 0o644, &root, None)
                .unwrap()
                .ino;
            fs.write(ino, 0, b"shared content", &root, None).unwrap();
        }
        let state = crate::test_support::state(fs, &limits);
        let begin = {
            let mut fs = state.fs.lock().unwrap();
            let mut reg = lock(&state.snap_registry).unwrap();
            begin(&mut fs, &mut reg, &json!({"path":"/src","name":"s1"}), &root).unwrap()
        };
        let token = begin["token"].as_str().unwrap().to_owned();
        let before = backend.probes.load(std::sync::atomic::Ordering::Relaxed);
        let out = commit_verified(&state, &json!({"name":"s1","token":token}), &root).unwrap();
        let probes = backend.probes.load(std::sync::atomic::Ordering::Relaxed) - before;
        assert_eq!(out["state"], "READY");
        assert!(probes <= 2, "expected deduplicated probes, got {probes}");
        assert!(state.fs.lock().unwrap().pending_capture_pins("s1").is_none());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn commit_verified_rejects_changed_capture() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-snap-changed-{}-{}",
            std::process::id(),
            now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let limits = Limits::default();
        let backend: Arc<dyn dtfs_core::storage::Backend> =
            Arc::new(dtfs_core::storage::FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            dtfs_core::storage::Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        fs.create("/src", Kind::Dir, 0o755, &root, None).unwrap();
        let ino = fs
            .create("/src/a", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        fs.write(ino, 0, b"content", &root, None).unwrap();
        let state = crate::test_support::state(fs, &limits);
        let (_, begin) = {
            let mut fs = state.fs.lock().unwrap();
            let mut reg = lock(&state.snap_registry).unwrap();
            let b = begin(&mut fs, &mut reg, &json!({"path":"/src","name":"s1"}), &root).unwrap();
            ((), b)
        };
        let token = begin["token"].as_str().unwrap().to_owned();
        let args = json!({"name":"s1","token":token});
        let plan = match commit_begin(&state, &args, &root).unwrap() {
            Ok(plan) => plan,
            Err(_) => panic!("expected a pending plan"),
        };
        // Replace the frozen capture between phases as an abort+replace would.
        {
            let mut reg = lock(&state.snap_registry).unwrap();
            let record = reg.pending.get_mut("s1").unwrap();
            let mut snapshot = record.snapshot.take().unwrap();
            snapshot.tree = Arc::new(dtfs_core::model::Tree::new());
            record.snapshot = Some(snapshot);
        }
        let error = commit_finish(&state, &args, &root, plan, Vec::new()).unwrap_err();
        assert_eq!(error.code, libc::EAGAIN);
        assert!(error.message.contains("changed"));
    }

    #[test]
    fn pending_captures_pin_chunks_until_terminal() {
        let mut fixture = Fixture::new();
        make_dir_and_file(&mut fixture);
        let mut reg = Registry::default();
        let fs = &mut fixture.fs;
        let b1 = begin(fs, &mut reg, &json!({"path":"/src","name":"s1"}), &root()).unwrap();
        let token = b1["token"].as_str().unwrap().to_owned();
        assert!(fs.pending_capture_pins("s1").is_some());
        commit(fs, &mut reg, &json!({"name":"s1","token":token}), &root()).unwrap();
        assert!(fs.pending_capture_pins("s1").is_none());
        let b2 = begin(fs, &mut reg, &json!({"path":"/src","name":"s2"}), &root()).unwrap();
        let token = b2["token"].as_str().unwrap().to_owned();
        abort(
            fs,
            &mut reg,
            &json!({"name":"s2","token":token,"reason":"cancelled"}),
            &root(),
        )
        .unwrap();
        assert!(fs.pending_capture_pins("s2").is_none());
        let _b3 = begin(fs, &mut reg, &json!({"path":"/src","name":"s3"}), &root()).unwrap();
        assert!(fs.pending_capture_pins("s3").is_some());
        reg.pending.get_mut("s3").unwrap().updated_ns = now_ns() - TOKEN_TTL_NS - 1;
        let _ = status(fs, &mut reg, &json!({"name":"s3"}), &root()).unwrap();
        assert!(fs.pending_capture_pins("s3").is_none());
        let b4 = begin(fs, &mut reg, &json!({"path":"/src","name":"s4"}), &root()).unwrap();
        let token = b4["token"].as_str().unwrap().to_owned();
        delete_pending(
            fs,
            &mut reg,
            &json!({"name":"s4","token":token}),
            &root(),
        )
        .unwrap();
        assert!(fs.pending_capture_pins("s4").is_none());
    }

    #[test]
    fn commit_with_missing_overlay_chunk_is_retryable() {
        let mut fixture = Fixture::new();
        make_dir_and_file(&mut fixture);
        let fs = &mut fixture.fs;
        let mut reg = Registry::default();
        let begin = begin(fs, &mut reg, &json!({"path":"/src","name":"s1"}), &root()).unwrap();
        let token = begin["token"].as_str().unwrap().to_owned();
        let file = fs.resolve("/src/a", &root()).unwrap();
        let bogus = "0".repeat(64);
        let error = commit(
            fs,
            &mut reg,
            &json!({
                "name":"s1",
                "token":token,
                "overlays":[{"ino":file,"size":2,"chunks":[{"index":0,"digest":bogus}]}],
            }),
            &root(),
        )
        .unwrap_err();
        assert_eq!(error.code, libc::EAGAIN);
        assert!(error.message.contains("missing=1"), "{}", error.message);
        // The capture is restored: after uploading the real chunk the commit
        // succeeds (retry path).
        let bytes = b"v9";
        let digest = dtfs_core::storage::digest(bytes);
        chunk_put(
            fs,
            &mut reg,
            &json!({"name":"s1","token":token,"digest":digest,"data":STANDARD.encode(bytes)}),
            &root(),
        )
        .unwrap();
        let commit = commit(
            fs,
            &mut reg,
            &json!({
                "name":"s1",
                "token":token,
                "overlays":[{"ino":file,"size":2,"chunks":[{"index":0,"digest":digest}]}],
            }),
            &root(),
        )
        .unwrap();
        assert_eq!(commit["state"], "READY");
        fs.clone_tree("snapshot:s1", "/dst", &root()).unwrap();
        let cloned = fs.resolve("/dst/a", &root()).unwrap();
        assert_eq!(fs.read(cloned, 0, 2, &root(), false).unwrap(), b"v9");
    }

    #[test]
    fn begin_records_bounded_consistency() {
        let mut fixture = Fixture::new();
        make_dir_and_file(&mut fixture);
        let mut reg = Registry::default();
        let fs = &mut fixture.fs;
        let bounded = begin(
            fs,
            &mut reg,
            &json!({"path":"/src","name":"s1","consistency":"bounded"}),
            &root(),
        )
        .unwrap();
        assert_eq!(bounded["consistency"], "bounded");
        let plain = begin(fs, &mut reg, &json!({"path":"/src","name":"s2"}), &root()).unwrap();
        assert_eq!(plain["consistency"], "point_in_time");
        let error = begin(
            fs,
            &mut reg,
            &json!({"path":"/src","name":"s3","consistency":"eventual"}),
            &root(),
        )
        .unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
    }

    #[test]
    fn delete_ready_removes_durable_and_registry_residue() {
        let mut fixture = Fixture::new();
        make_dir_and_file(&mut fixture);
        let mut reg = Registry::default();
        let fs = &mut fixture.fs;
        let begin = begin(fs, &mut reg, &json!({"path":"/src","name":"s1"}), &root()).unwrap();
        let token = begin["token"].as_str().unwrap().to_owned();
        commit(fs, &mut reg, &json!({"name":"s1","token":token}), &root()).unwrap();
        assert!(fs.snapshots.contains_key("s1"));
        // Plain server-side delete (no token) now reaches the durable path.
        let (out, snapshot) = delete_ready(fs, &mut reg, &json!({"name":"s1"}), &root()).unwrap();
        assert!(snapshot.is_some());
        assert_eq!(out["deleted"], true);
        assert!(!fs.snapshots.contains_key("s1"));
        assert!(!reg.pending.contains_key("s1"));
        let listed = list(fs, &mut reg, &root()).unwrap();
        assert!(listed.as_array().unwrap().is_empty());
        // Idempotent: a second delete still succeeds and leaves no residue.
        assert!(delete_ready(fs, &mut reg, &json!({"name":"s1"}), &root()).is_ok());
    }

    #[test]
    fn pending_delete_requires_the_capturing_token() {
        let mut fixture = Fixture::new();
        make_dir_and_file(&mut fixture);
        let mut reg = Registry::default();
        let fs = &mut fixture.fs;
        let begin = begin(fs, &mut reg, &json!({"path":"/src","name":"s1"}), &root()).unwrap();
        let token = begin["token"].as_str().unwrap().to_owned();
        // Missing token: explicit EACCES contract (the CLI's server-side
        // delete without --mount must not fail with a generic EINVAL).
        let error = delete_pending(&mut fixture.fs, &mut reg, &json!({"name":"s1"}), &root()).unwrap_err();
        assert_eq!(error.code, libc::EACCES);
        assert!(error.message.contains("token"));
        // Wrong token is rejected; the right token removes the record.
        let error = delete_pending(&mut fixture.fs, &mut reg, &json!({"name":"s1","token":"bad"}), &root())
            .unwrap_err();
        assert_eq!(error.code, libc::EACCES);
        let out = delete_pending(&mut fixture.fs, &mut reg, &json!({"name":"s1","token":token}), &root()).unwrap();
        assert_eq!(out["deleted"], true);
        assert!(!reg.pending.contains_key("s1"));
    }

    #[test]
    fn abort_marks_failed_and_drops_capture() {
        let mut fixture = Fixture::new();
        make_dir_and_file(&mut fixture);
        let fs = &mut fixture.fs;
        let mut reg = Registry::default();
        let begin = begin(fs, &mut reg, &json!({"path":"/src","name":"s1"}), &root()).unwrap();
        let token = begin["token"].as_str().unwrap().to_owned();
        let out = abort(
            fs, &mut reg,
            &json!({"name":"s1","token":token,"reason":"cancelled"}),
            &root(),
        )
        .unwrap();
        assert_eq!(out["state"], "FAILED");
        assert_eq!(out["fail_reason"], "cancelled");
        assert!(reg.pending["s1"].snapshot.is_none());
        // A failed snapshot cannot be committed or cloned.
        let e = commit(fs, &mut reg, &json!({"name":"s1","token":token}), &root()).unwrap_err();
        assert_eq!(e.code, libc::EINVAL);
    }
}
