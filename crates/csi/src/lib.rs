//! CSI 1.9 controller and node services. Native mounts require live Spot attestation.
pub mod capabilities;
pub mod kernel;
pub mod registration;
pub mod udsguard;
use kernel::KernelMount;
// Registry state must live on an independent durable local volume, not a DTFS PVC.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsString,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{process::Command, sync::Mutex};
use tonic::{Request, Response, Status};
pub mod csi {
    tonic::include_proto!("csi.v1");
}
use csi::*;
type Reply<T> = Result<Response<T>, Status>;

#[derive(Clone, Serialize, Deserialize)]
struct VolumeRecord {
    id: String,
    name: String,
    path: String,
    capacity: i64,
    parameters: BTreeMap<String, String>,
    source: String,
    #[serde(default)]
    ready: bool,
}
#[derive(Clone, Serialize, Deserialize)]
struct SnapshotRecord {
    id: String,
    name: String,
    source_id: String,
    path: String,
    created: i64,
    size: i64,
    /// Local-first snapshot state (prd/snapshot-local-clone.md §4.3):
    /// LOCAL_ONLY | UPLOADING | READY | FAILED. Legacy records deserialize
    /// with an empty state and are treated as READY (they were synchronous and
    /// durable when written).
    #[serde(default)]
    state: String,
    #[serde(default)]
    pct: u8,
    #[serde(default)]
    local_first: bool,
    /// B11-C4 fail-closed marker: true only after the backend confirmed the
    /// snapshot is durable (`durable:true`: the checkpointed/S3-backed
    /// snapshot table). Legacy records written by the synchronous path before
    /// this field existed were durable when written, so a missing field
    /// deserializes to `true`; every new record states it explicitly.
    #[serde(default = "legacy_snapshot_durable")]
    durable: bool,
}
/// Legacy snapshot records predate the `durable` field and were synchronous
/// (the backend answered `durable:true` before the record was written).
fn legacy_snapshot_durable() -> bool {
    true
}
#[derive(Clone, Serialize, Deserialize)]
struct MountRecord {
    #[serde(default = "default_driver")]
    driver: String,
    #[serde(default)]
    parameters: BTreeMap<String, String>,
    volume_id: String,
    source: String,
    readonly: bool,
    kind: String,
}
impl MountRecord {
    fn owns_stage(
        &self,
        volume_id: &str,
        source: &str,
        driver: &str,
        parameters: &BTreeMap<String, String>,
    ) -> bool {
        self.kind == "stage"
            && self.volume_id == volume_id
            && self.source == source
            && self.driver == driver
            && &self.parameters == parameters
    }
}
#[derive(Default, Serialize, Deserialize)]
struct Registry {
    volumes: BTreeMap<String, VolumeRecord>,
    snapshots: BTreeMap<String, SnapshotRecord>,
    #[serde(default)]
    mounts: BTreeMap<String, MountRecord>,
}
#[derive(Clone)]
pub struct Driver {
    state: Arc<Mutex<Registry>>,
    state_file: PathBuf,
    endpoint: String,
    token: String,
    token_file: PathBuf,
    node_id: String,
    client_binary: PathBuf,
    http: reqwest::Client,
    /// H7: long-deadline client for durable control-plane operations.
    http_long: reqwest::Client,
    /// H6: keyed async locks. Volume/snapshot/path operations serialize only
    /// against the same key; the registry mutex itself is never held across
    /// an HTTP RPC or a mount subprocess.
    op_locks: Arc<std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    /// H6: throttle for refreshing pending local-first snapshot states.
    snapshot_refresh_ms: Arc<AtomicU64>,
    /// H5: set when a mount helper child ignored SIGKILL past the bounded
    /// reap window (a FUSE daemon in uninterruptible D state).  Mount-path
    /// RPCs then fail fast instead of queueing forever behind it; recovery is
    /// a daemonset restart.
    degraded: Arc<AtomicBool>,
    /// False for bind-only nodes: no DTFS HTTP endpoint/token is configured
    /// and every HTTP-dependent path fails with a clear precondition error.
    http_enabled: bool,
    kernel_mount: Option<KernelMount>,
    bind_profiles: Option<BTreeMap<String, String>>,
    _state_lock: Arc<std::fs::File>,
}
fn default_driver() -> String {
    "fuse".into()
}
fn matches_driver(driver: &str, filesystem: &str) -> bool {
    matches!(
        (driver, filesystem),
        ("fuse", "fuse.dtfs") | ("kernel", "dtfs") | ("bind", "dtfs")
    )
}
fn is_dtfs(filesystem: &str) -> bool {
    filesystem == "dtfs" || filesystem == "fuse.dtfs"
}
fn invalid(s: &str) -> Status {
    Status::invalid_argument(s)
}
fn internal(e: impl std::fmt::Display) -> Status {
    Status::internal(e.to_string())
}
/// A3-29: atomically publish the registry. `Driver::open_inner` also calls
/// this at startup so the node registry file always exists — the operator's
/// delete gate treats a missing file as "possibly mounted" (fail closed), and
/// a node that never staged a volume would otherwise wedge every reclaim.
fn write_state_file(state_file: &Path, state: &Registry) -> Result<(), Status> {
    use std::io::Write;
    let parent = state_file
        .parent()
        .ok_or_else(|| internal("state parent missing"))?;
    std::fs::create_dir_all(parent).map_err(internal)?;
    let temp = state_file.with_extension("tmp");
    let mut out = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&temp)
        .map_err(internal)?;
    out.write_all(&serde_json::to_vec(state).map_err(internal)?)
        .map_err(internal)?;
    out.sync_all().map_err(internal)?;
    std::fs::rename(&temp, state_file).map_err(internal)?;
    std::fs::File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(internal)
}
/// H5: how long a mount-helper child gets to honour SIGKILL before the node is
/// marked degraded and the child is handed to a background reaper.
const MOUNT_CHILD_KILL_WAIT: Duration = Duration::from_secs(10);
/// H7: durable control-plane operations (1M-file snapshot/clone/fsync/
/// remove_tree) legitimately run for minutes; they get their own deadline
/// instead of the 30 s metadata budget, and a client deadline is reported as
/// DEADLINE_EXCEEDED rather than "endpoint unreachable".
const LONG_RPC_TIMEOUT: Duration = Duration::from_secs(600);

fn map_rpc_send_error(e: reqwest::Error) -> Status {
    if e.is_timeout() {
        Status::deadline_exceeded("DTFS backend operation deadline exceeded")
    } else if e.is_connect() {
        Status::unavailable("DTFS endpoint unreachable")
    } else {
        Status::unavailable(format!("DTFS endpoint error: {e}"))
    }
}
/// H7: find a durable snapshot that outlived the client deadline in the
/// server listing, so a retry converges instead of resubmitting.
fn find_snapshot(rows: &Value, sid: &str, path: &str) -> Option<Value> {
    rows.as_array()?
        .iter()
        .find(|row| row["name"] == sid && row["path"] == path)
        .cloned()
}

/// H5: bound the kill/wait cycle so no RPC path (and no lock) can wait on a
/// child stuck in uninterruptible D state. On timeout the node is marked
/// degraded and a background reaper keeps waiting outside the request; the
/// mount-path RPCs then fail fast instead of queueing forever.
pub(crate) async fn reap_child_bounded(
    mut child: tokio::process::Child,
    degraded: Arc<AtomicBool>,
    label: String,
) {
    let _ = child.start_kill();
    match tokio::time::timeout(MOUNT_CHILD_KILL_WAIT, child.wait()).await {
        Ok(_) => {}
        Err(_) => {
            degraded.store(true, Ordering::SeqCst);
            eprintln!(
                "dtfs-csi: {label} ignored SIGKILL for {}s; node marked degraded (restart the daemonset to recover)",
                MOUNT_CHILD_KILL_WAIT.as_secs()
            );
            tokio::spawn(async move {
                let _ = child.wait().await;
                eprintln!("dtfs-csi: degraded {label} was finally reaped");
            });
        }
    }
}
/// Map one `statvfs(3)` snapshot to the CSI usage entries (bytes + inodes).
///
/// `<mount>/df` is path-scoped when the node mount uses
/// `statfs_usage=path` (prd/csi-per-pv-df.md): the kernel answers statfs from
/// the queried dentry's subtree, so two `.csidata/<id8>` PV bind mounts under
/// one DTFS mount already return different `used` values here —
/// NodeGetVolumeStats needs no per-PV logic of its own, it reports exactly
/// what statvfs returns for the volume path.  Two-PV isolation is proven
/// end-to-end by the kernel VM gate (`tests/kernel/vm-srv`, `MARK:perpv-*`);
/// this mapping (including the saturating clamp) is unit-tested locally.
fn statvfs_volume_usage(s: &libc::statvfs) -> Vec<VolumeUsage> {
    let clamp = |a: u64, b: u64| -> i64 { a.saturating_mul(b).min(i64::MAX as u64) as i64 };
    vec![
        VolumeUsage {
            available: clamp(s.f_bavail, s.f_frsize),
            total: clamp(s.f_blocks, s.f_frsize),
            used: clamp(s.f_blocks.saturating_sub(s.f_bfree), s.f_frsize),
            unit: 1,
        },
        VolumeUsage {
            available: clamp(s.f_favail, 1),
            total: clamp(s.f_files, 1),
            used: clamp(s.f_files.saturating_sub(s.f_ffree), 1),
            unit: 2,
        },
    ]
}

fn required(s: &str, name: &str) -> Result<(), Status> {
    if s.is_empty() {
        Err(invalid(name))
    } else {
        Ok(())
    }
}
fn id(prefix: &str, name: &str) -> String {
    format!("{}-{:x}", prefix, Sha256::digest(name.as_bytes()))
}
/// `.csidata` PV layout (prd/csidata-pv-design.md): the system-reserved root
/// and its per-PV `[A-Za-z0-9]{8}` child directories carry the volume, while
/// legacy FUSE/kernel volumes keep the `vol-<sha256>` / `/volumes/...` model.
const CSIDATA_PREFIX: &str = "csidata:";
const CSIDATA_ROOT: &str = "/.csidata";
fn is_id8(s: &str) -> bool {
    s.len() == 8 && s.bytes().all(|b| b.is_ascii_alphanumeric())
}
fn csidata_id8(volume_id: &str) -> Option<&str> {
    volume_id.strip_prefix(CSIDATA_PREFIX).filter(|s| is_id8(s))
}
fn is_legacy_volume_id(volume_id: &str) -> bool {
    // Byte-for-byte the pre-csidata NodeStage rule: `vol-` plus 64 hex digits
    // (hex digits include uppercase; that historical acceptance is preserved).
    volume_id.len() == 68
        && volume_id.starts_with("vol-")
        && volume_id[4..].bytes().all(|b| b.is_ascii_hexdigit())
}
/// Backend root path for either CSI volume-handle form.
fn volume_root(volume_id: &str) -> Option<String> {
    if let Some(id8) = csidata_id8(volume_id) {
        Some(format!("{CSIDATA_ROOT}/{id8}"))
    } else if is_legacy_volume_id(volume_id) {
        Some(format!("/volumes/{volume_id}"))
    } else {
        None
    }
}
/// Draw an 8-character `[A-Za-z0-9]` id from the OS CSPRNG (62^8 space).
fn random_id8() -> Result<String, Status> {
    const ALPHABET: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| {
            use std::io::Read;
            f.read_exact(&mut bytes)
        })
        .map_err(internal)?;
    Ok(bytes
        .iter()
        .map(|b| ALPHABET[*b as usize % ALPHABET.len()] as char)
        .collect())
}
/// Canonical absolute path (`/a/b`): no empty or `.` components, no `..`,
/// no trailing slash, not the root.
fn canonical_absolute_path(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.len() > 4096 || path.contains('\0') {
        return None;
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        parts.push(part);
    }
    let cleaned = format!("/{}", parts.join("/"));
    (cleaned != "/").then_some(cleaned)
}

/// True when `base` is covered by a `dtfs` mount in `/proc/self/mountinfo`.
fn mountinfo_covers_dtfs(mountinfo: &str, base: &str) -> bool {
    let base = base.trim_end_matches('/');
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(separator) = fields.iter().position(|field| *field == "-") else {
            continue;
        };
        if fields.len() <= separator + 1 || fields[separator + 1] != "dtfs" {
            continue;
        }
        let mount_point = decode_mount(fields[4]);
        let mount_point = mount_point.trim_end_matches('/');
        if base == mount_point
            || base
                .strip_prefix(mount_point)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return true;
        }
    }
    false
}

const DEFAULT_BIND_BASE: &str = "/srv/dtfs/.csidata";

pub fn is_valid_bind_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Parse administrator-owned `DTFS_CSI_BIND_PROFILES` (`name=/abs/path/.csidata,...`).
/// Rejects malformed entries, invalid names, non-canonical/traversal paths and duplicates.
pub fn parse_bind_profiles(raw: &str) -> Result<BTreeMap<String, String>, Status> {
    let mut profiles = BTreeMap::new();
    if raw.trim().is_empty() {
        return Ok(profiles);
    }
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(invalid("DTFS_CSI_BIND_PROFILES contains an empty entry"));
        }
        let (name, path) = entry.split_once('=').ok_or_else(|| {
            invalid("DTFS_CSI_BIND_PROFILES entries must be name=/abs/path")
        })?;
        let name = name.trim();
        let path = path.trim();
        if !is_valid_bind_profile_name(name) {
            return Err(invalid(&format!(
                "invalid bind profile name {name:?}; expected [A-Za-z0-9_-]{{1,64}}"
            )));
        }
        if canonical_absolute_path(path).as_deref() != Some(path) {
            return Err(invalid(&format!(
                "bind profile {name:?} path must be a canonical absolute non-root path"
            )));
        }
        if profiles.insert(name.to_owned(), path.to_owned()).is_some() {
            return Err(invalid(&format!(
                "duplicate bind profile name {name:?} in DTFS_CSI_BIND_PROFILES"
            )));
        }
    }
    Ok(profiles)
}

fn verify_bind_base_dir(base: &Path) -> Result<(), Status> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // SAFETY: geteuid takes no arguments and has no memory effects.
    let owner = unsafe { libc::geteuid() };
    let metadata = std::fs::symlink_metadata(base).map_err(|error| {
        Status::failed_precondition(format!(
            "bind base {} is unavailable: {error}",
            base.display()
        ))
    })?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(Status::failed_precondition(
            "bind base must be a real directory",
        ));
    }
    if metadata.uid() != 0 && metadata.uid() != owner {
        return Err(Status::failed_precondition(
            "bind base must be administrator-owned",
        ));
    }
    if metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(Status::failed_precondition(
            "bind base must have 0700 permissions",
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct BindPlan {
    source: PathBuf,
}

fn bind_plan_from(
    volume_id: &str,
    subdir: &str,
    params: &BTreeMap<String, String>,
    env_base: Option<&str>,
    profiles: &BTreeMap<String, String>,
    mountinfo: &str,
) -> Result<BindPlan, Status> {
    let id8 = csidata_id8(volume_id)
        .ok_or_else(|| invalid("bind driver requires a csidata:<id8> volume id"))?;
    if params.contains_key("bind_profile") && params.contains_key("bind_base") {
        return Err(invalid("bind_profile and bind_base are mutually exclusive"));
    }
    let base = if let Some(profile_name) = params.get("bind_profile") {
        if !is_valid_bind_profile_name(profile_name) {
            return Err(invalid("bind_profile must match [A-Za-z0-9_-]{1,64}"));
        }
        profiles
            .get(profile_name)
            .map(String::as_str)
            .ok_or_else(|| {
                invalid(&format!(
                    "unknown bind_profile {profile_name:?}; not configured in DTFS_CSI_BIND_PROFILES"
                ))
            })?
    } else {
        params
            .get("bind_base")
            .map(String::as_str)
            .or(env_base)
            .unwrap_or(DEFAULT_BIND_BASE)
    };
    let base = canonical_absolute_path(base)
        .ok_or_else(|| invalid("bind_base must be a canonical absolute non-root path"))?;
    let namespace_root = format!("{CSIDATA_ROOT}/{id8}");
    let source = if subdir == namespace_root {
        Path::new(&base).join(id8)
    } else if let Some(rest) = subdir.strip_prefix(&format!("{base}/")) {
        if rest != id8 {
            return Err(invalid("bind subdir basename must be the volume id8"));
        }
        PathBuf::from(subdir)
    } else {
        return Err(invalid(
            "bind subdir must be /.csidata/<id8> or under bind_base",
        ));
    };
    if !mountinfo_covers_dtfs(mountinfo, &base) {
        return Err(Status::failed_precondition(
            "bind_base is not covered by a dtfs mount",
        ));
    }
    verify_bind_base_dir(Path::new(&base))?;
    let metadata = std::fs::symlink_metadata(&source).map_err(|error| {
        Status::failed_precondition(format!(
            "bind source {} is unavailable: {error}",
            source.display()
        ))
    })?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(Status::failed_precondition(
            "bind source must be a real directory",
        ));
    }
    Ok(BindPlan { source })
}

fn bind_mount_argv(source: &Path, target: &Path) -> Vec<std::ffi::OsString> {
    vec![
        "--bind".into(),
        source.as_os_str().to_owned(),
        target.as_os_str().to_owned(),
    ]
}

fn bind_umount_argv(target: &Path) -> Vec<OsString> {
    vec!["umount".into(), target.as_os_str().to_owned()]
}

type ExecFuture<'a> = Pin<Box<dyn Future<Output = Result<(), Status>> + Send + 'a>>;

/// Injectable command executor for the bind data plane; tests assert argv and
/// failure handling without mounting anything.
trait CommandExec: Send + Sync {
    fn run<'a>(&'a self, argv: Vec<OsString>) -> ExecFuture<'a>;
}

struct SystemExec;

impl CommandExec for SystemExec {
    fn run<'a>(&'a self, argv: Vec<OsString>) -> ExecFuture<'a> {
        Box::pin(async move {
            let mut command = Command::new(&argv[0]);
            command.args(&argv[1..]).kill_on_drop(true);
            let status = tokio::time::timeout(Duration::from_secs(30), command.status())
                .await
                .map_err(|_| Status::deadline_exceeded("mount operation deadline exceeded"))?
                .map_err(internal)?;
            if status.success() {
                Ok(())
            } else {
                Err(internal(format!("mount operation exited {status}")))
            }
        })
    }
}

/// Run `mount --bind`, then require the target mountinfo entry to be the dtfs
/// filesystem. On a missing/wrong mount the bind is rolled back with umount.
async fn run_bind_mount(
    exec: &dyn CommandExec,
    plan: &BindPlan,
    target: &Path,
    probe: impl Fn(&Path) -> Result<Option<String>, Status>,
) -> Result<(), Status> {
    let mut argv = vec![OsString::from("mount")];
    argv.extend(bind_mount_argv(&plan.source, target));
    exec.run(argv).await?;
    if !probe(target)?
        .as_deref()
        .map(|filesystem| matches_driver("bind", filesystem))
        .unwrap_or(false)
    {
        let _ = exec.run(bind_umount_argv(target)).await;
        return Err(Status::failed_precondition(
            "bind mount did not produce a dtfs mount",
        ));
    }
    Ok(())
}

async fn run_bind_unmount(exec: &dyn CommandExec, target: &Path) -> Result<(), Status> {
    exec.run(bind_umount_argv(target)).await
}

fn volume(v: &VolumeRecord) -> Volume {
    Volume {
        capacity_bytes: v.capacity,
        volume_id: v.id.clone(),
        volume_context: v
            .parameters
            .clone()
            .into_iter()
            .chain([("subdir".into(), v.path.clone())])
            .collect(),
        content_source: if let Some(s) = v.source.strip_prefix("snapshot:") {
            Some(VolumeContentSource {
                r#type: Some(volume_content_source::Type::Snapshot(
                    volume_content_source::SnapshotSource {
                        snapshot_id: s.into(),
                    },
                )),
            })
        } else if let Some(s) = v.source.strip_prefix("/volumes/") {
            Some(VolumeContentSource {
                r#type: Some(volume_content_source::Type::Volume(
                    volume_content_source::VolumeSource {
                        volume_id: s.into(),
                    },
                )),
            })
        } else if let Some(id8) = v.source.strip_prefix("/.csidata/").filter(|s| is_id8(s)) {
            Some(VolumeContentSource {
                r#type: Some(volume_content_source::Type::Volume(
                    volume_content_source::VolumeSource {
                        volume_id: format!("{CSIDATA_PREFIX}{id8}"),
                    },
                )),
            })
        } else {
            None
        },
        accessible_topology: vec![],
    }
}
/// B11-C4 fail-closed: a snapshot is ready only when the backend confirmed it
/// durable (`durable:true`) and its recorded state is READY. Legacy records
/// carry an empty state and were synchronously durable when written.
fn snapshot_durable_ready(s: &SnapshotRecord) -> bool {
    s.durable && (s.state.is_empty() || s.state == "READY")
}
/// Map a backend snapshot status/commit document onto the CSI record fields.
/// `durable` is the backend's own confirmation that the snapshot entered the
/// checkpointed/S3-backed table; a READY state without it is demoted to
/// UPLOADING so the list refresh keeps polling and `ready_to_use` stays false
/// instead of advertising a non-durable capture.
fn snapshot_status_fields(status: &Value) -> (String, u8, bool) {
    let backend_state = status["state"]
        .as_str()
        .filter(|state| !state.is_empty())
        .unwrap_or("LOCAL_ONLY");
    let pct = status["pct"].as_u64().unwrap_or(0).min(100) as u8;
    let durable = status["durable"] == true && backend_state == "READY";
    let state = if backend_state == "READY" && !durable {
        "UPLOADING".to_owned()
    } else {
        backend_state.to_owned()
    };
    (state, pct, durable)
}
/// B11-C4 restore gate: CreateVolume from a snapshot may only proceed when the
/// snapshot is durable. A local-only, uploading or failed capture has no
/// restorable point in time, so the restore fails closed instead of cloning
/// non-durable bytes and reporting success.
fn ensure_restorable_snapshot(s: &SnapshotRecord) -> Result<(), Status> {
    if snapshot_durable_ready(s) {
        return Ok(());
    }
    let state = if s.state.is_empty() {
        "UNKNOWN"
    } else {
        s.state.as_str()
    };
    Err(Status::failed_precondition(format!(
        "source snapshot {} is not ready (state={state}, durable={}); restore is refused until ready_to_use=true",
        s.id, s.durable
    )))
}
fn snapshot(s: &SnapshotRecord) -> Snapshot {
    Snapshot {
        size_bytes: s.size,
        snapshot_id: s.id.clone(),
        source_volume_id: s.source_id.clone(),
        creation_time: Some(prost_types::Timestamp {
            seconds: s.created,
            nanos: 0,
        }),
        // B11-C4: ready_to_use is true only after the backend confirmed the
        // snapshot durable; legacy synchronous records stay ready.
        ready_to_use: snapshot_durable_ready(s),
        group_snapshot_id: String::new(),
    }
}
fn parse_mount_group(raw: &str) -> Result<Option<u32>, Status> {
    if raw.is_empty() {
        return Ok(None);
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(
            "volume_mount_group must be a non-negative decimal gid",
        ));
    }
    raw.parse::<u32>()
        .map(Some)
        .map_err(|_| invalid("volume_mount_group must fit in a 32-bit gid"))
}

fn extract_mount_group(cap: &VolumeCapability) -> Result<Option<u32>, Status> {
    match &cap.access_type {
        Some(volume_capability::AccessType::Mount(m)) => parse_mount_group(&m.volume_mount_group),
        _ => Err(invalid("only dtfs filesystem volumes are supported")),
    }
}

fn is_readonly_capability(cap: &VolumeCapability) -> bool {
    cap.access_mode
        .as_ref()
        .map(|m| m.mode == 2 || m.mode == 3)
        .unwrap_or(false)
}

/// Apply CSI `volume_mount_group` (`fsGroup`) on the mounted volume root in O(1).
///
/// Advertised via `NodeServiceCapability.VOLUME_MOUNT_GROUP` so kubelet delegates
/// fsGroup ownership to the driver and skips recursive `SetVolumeOwnership` walks
/// across millions of cached files. Only the mount root directory is checked and
/// updated (at most 1 `chown` + 1 `chmod` syscall); newly created entries inherit
/// `gid` and `setgid` natively through DTFS core (`0o2000`).
fn apply_mount_group_o1(path: &Path, gid: u32) -> Result<(), Status> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(path).map_err(internal)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(Status::failed_precondition(
            "volume mount target must be a real directory",
        ));
    }
    if meta.gid() != gid {
        std::os::unix::fs::chown(path, None, Some(gid)).map_err(internal)?;
    }
    let current_mode = meta.permissions().mode() & 0o7777;
    let desired_mode = current_mode | 0o2070;
    if current_mode != desired_mode {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(desired_mode))
            .map_err(internal)?;
    }
    Ok(())
}

fn capabilities(cs: &[VolumeCapability]) -> Result<(), Status> {
    if cs.is_empty() {
        return Err(invalid("volume_capabilities is required"));
    }
    for c in cs {
        match &c.access_type {
            Some(volume_capability::AccessType::Mount(m))
                if m.fs_type.is_empty() || m.fs_type == "dtfs" =>
            {
                if !m.mount_flags.is_empty() {
                    return Err(invalid(
                        "mount_flags are not supported; use driver parameters",
                    ));
                }
                parse_mount_group(&m.volume_mount_group)?;
            }
            _ => return Err(invalid("only dtfs filesystem volumes are supported")),
        }
        let mode = c.access_mode.as_ref().map(|m| m.mode).unwrap_or(0);
        if !(1..=5).contains(&mode) {
            return Err(invalid("access mode is required"));
        }
    }
    Ok(())
}
/// A01 mount-contract parameters (QA-001 A01). A volume may request the
/// fsync mode, the exclusive claim and the client cache profile through
/// StorageClass parameters or a pre-provisioned PV's volume attributes, and
/// the same values are published back in the volume context so Stage/Publish
/// and the PV can be reconciled.
///
/// Plain (`fsync`, `exclusive`, `cache_profile`/`cache-profile`) and
/// `dtfs.io/`-namespaced spellings are both accepted; a field given twice
/// through different spellings is rejected instead of silently picking one.
/// Absent fields keep today's behavior byte-identical (no extra mount flags).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct MountContract {
    fsync: Option<ContractFsync>,
    exclusive: Option<bool>,
    cache_profile: Option<ContractCacheProfile>,
    local_meta: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContractFsync {
    Durable,
    Memory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContractCacheProfile {
    Compat,
    IsolatedCache,
    IsolatedWriteback,
    MemoryFirst,
}

impl ContractFsync {
    fn as_str(self) -> &'static str {
        match self {
            Self::Durable => "durable",
            Self::Memory => "memory",
        }
    }
}

impl ContractCacheProfile {
    fn as_str(self) -> &'static str {
        match self {
            Self::Compat => "compat",
            Self::IsolatedCache => "isolated-cache",
            Self::IsolatedWriteback => "isolated-writeback",
            Self::MemoryFirst => "memory-first",
        }
    }
}

impl MountContract {
    /// Parse and value-check the contract fields present in `parameters`.
    fn parse(parameters: &BTreeMap<String, String>) -> Result<Self, Status> {
        fn pick<'a>(
            parameters: &'a BTreeMap<String, String>,
            keys: &[&str],
        ) -> Result<Option<&'a str>, Status> {
            let found: Vec<(&str, &str)> = keys
                .iter()
                .filter_map(|key| parameters.get(*key).map(|value| (*key, value.as_str())))
                .collect();
            match found.as_slice() {
                [] => Ok(None),
                [(_, value)] => Ok(Some(value)),
                duplicates => Err(invalid(&format!(
                    "duplicate mount-contract parameter {}; use one spelling",
                    duplicates
                        .iter()
                        .map(|(key, _)| format!("{key:?}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ))),
            }
        }
        let fsync = match pick(parameters, &["fsync", "dtfs.io/fsync"])? {
            None => None,
            Some("durable") => Some(ContractFsync::Durable),
            Some("memory") => Some(ContractFsync::Memory),
            Some(other) => {
                return Err(invalid(&format!(
                    "fsync must be durable or memory, not {other}"
                )))
            }
        };
        let exclusive = match pick(parameters, &["exclusive", "dtfs.io/exclusive"])? {
            None => None,
            Some("true") => Some(true),
            Some("false") => Some(false),
            Some(other) => {
                return Err(invalid(&format!(
                    "exclusive must be true or false, not {other}"
                )))
            }
        };
        let cache_profile = match pick(
            parameters,
            &["cache_profile", "cache-profile", "dtfs.io/cache-profile"],
        )? {
            None => None,
            Some("compat") => Some(ContractCacheProfile::Compat),
            Some("isolated-cache") => Some(ContractCacheProfile::IsolatedCache),
            Some("isolated-writeback") => Some(ContractCacheProfile::IsolatedWriteback),
            Some("memory-first") => Some(ContractCacheProfile::MemoryFirst),
            Some(other) => {
                return Err(invalid(&format!(
                    "cache_profile must be compat, isolated-cache, isolated-writeback \
                     or memory-first, not {other}"
                )))
            }
        };
        let local_meta = match pick(parameters, &["local_meta"])? {
            None => None,
            Some("true") => Some(true),
            Some("false") => Some(false),
            Some(other) => {
                return Err(invalid(&format!(
                    "local_meta must be true or false, not {other}"
                )))
            }
        };
        Ok(Self {
            fsync,
            exclusive,
            cache_profile,
            local_meta,
        })
    }

    /// Reject field combinations the requested driver cannot honor. Every
    /// rejection names the parameter so a PVC stays Pending with an
    /// actionable event instead of failing late at NodeStage.
    fn validate_for_driver(&self, driver: &str) -> Result<(), Status> {
        if *self == Self::default() {
            return Ok(());
        }
        if driver == "bind" {
            return Err(invalid(
                "driver=bind cannot express fsync/exclusive/cache_profile/local_meta",
            ));
        }
        if driver == "kernel" {
            match self.cache_profile {
                Some(
                    profile @ (ContractCacheProfile::IsolatedCache
                    | ContractCacheProfile::IsolatedWriteback),
                ) => {
                    return Err(invalid(&format!(
                        "cache_profile={} requires driver=fuse",
                        profile.as_str()
                    )));
                }
                Some(ContractCacheProfile::MemoryFirst) => {
                    if self.fsync == Some(ContractFsync::Durable) {
                        return Err(invalid("cache_profile=memory-first requires fsync=memory"));
                    }
                    if self.exclusive == Some(false) {
                        return Err(invalid(
                            "cache_profile=memory-first requires exclusive=true",
                        ));
                    }
                }
                Some(ContractCacheProfile::Compat) | None => {}
            }
            return Ok(());
        }
        // FUSE is the default and the only remaining driver.
        if self.local_meta.is_some() {
            return Err(invalid("local_meta is a native kernel parameter"));
        }
        if self.cache_profile == Some(ContractCacheProfile::MemoryFirst) {
            return Err(invalid("cache_profile=memory-first requires driver=kernel"));
        }
        if self.fsync == Some(ContractFsync::Memory) {
            return Err(invalid(
                "fsync=memory is a kernel-only mode; FUSE profiles keep a durable fsync barrier",
            ));
        }
        if self.exclusive == Some(true)
            && self.cache_profile != Some(ContractCacheProfile::IsolatedWriteback)
        {
            return Err(invalid(
                "exclusive=true requires cache_profile=isolated-writeback on the FUSE driver",
            ));
        }
        Ok(())
    }

    /// `--fsync` value for the mount argv. The kernel driver owns the mode;
    /// FUSE keeps a durable barrier in every profile and its CLI rejects the
    /// flag, so an explicit durable request is honored without an argument.
    fn fsync_value(&self, driver: &str) -> Option<&'static str> {
        if driver != "kernel" {
            return None;
        }
        match (self.fsync, self.cache_profile) {
            (Some(mode), _) => Some(mode.as_str()),
            (None, Some(ContractCacheProfile::MemoryFirst)) => Some("memory"),
            (None, _) => None,
        }
    }

    /// `--exclusive` value for the mount argv; `memory-first` implies the
    /// exclusive claim the kernel cache-first mode is gated on.
    fn exclusive_value(&self, driver: &str) -> Option<&'static str> {
        if driver == "bind" {
            return None;
        }
        let implied =
            driver == "kernel" && self.cache_profile == Some(ContractCacheProfile::MemoryFirst);
        match self.exclusive.or(implied.then_some(true)) {
            Some(true) => Some("true"),
            Some(false) => Some("false"),
            None => None,
        }
    }

    /// `--cache-profile` value for the mount argv. Kernel profile selection
    /// is derived from fsync/exclusive by `dtfs_show_options`, so the flag is
    /// FUSE-only; `memory-first` on kernel is expressed by the two flags.
    fn cache_profile_value(&self, driver: &str) -> Option<&'static str> {
        if driver != "fuse" {
            return None;
        }
        self.cache_profile.map(ContractCacheProfile::as_str)
    }

    /// `--local-meta` value for the mount argv (kernel-only).
    fn local_meta_value(&self, driver: &str) -> Option<&'static str> {
        if driver != "kernel" {
            return None;
        }
        match self.local_meta {
            Some(true) => Some("true"),
            Some(false) => Some("false"),
            None => None,
        }
    }
}

fn validate_parameters(p: &BTreeMap<String, String>) -> Result<(), Status> {
    for (k, v) in p {
        // CSI-reserved context keys injected by the external-provisioner and
        // kubelet (csi.storage.k8s.io/…, storage.kubernetes.io/…): not ours to
        // validate. Rejecting them failed every k8s volume at NodeStage with
        // "unsupported volume parameter" (B11 pod-io leg, 2026-11-20).
        if k.starts_with("csi.storage.k8s.io/") || k.starts_with("storage.kubernetes.io/") {
            continue;
        }
        match k.as_str() {
            "driver" if v == "fuse" || v == "kernel" || v == "bind" => {}
            "data_transport"
                if matches!(
                    v.as_str(),
                    "raw-http" | "raw-batch-http" | "raw-rw-batch-http"
                ) => {}
            "max_inflight" => {
                let inflight = v
                    .parse::<u64>()
                    .map_err(|_| invalid("invalid max_inflight"))?;
                if !(1..=64).contains(&inflight) {
                    return Err(invalid("max_inflight must be 1..64"));
                }
            }
            "rpc_slots" => {
                let slots = v.parse::<u64>().map_err(|_| invalid("invalid rpc_slots"))?;
                if !(1..=64).contains(&slots) {
                    return Err(invalid("rpc_slots must be 1..64"));
                }
            }
            "cache_bytes" | "read_bps" | "write_bps" | "link_capacity_bps" | "list_entries" => {
                v.parse::<u64>()
                    .map_err(|_| invalid("invalid numeric volume parameter"))?;
            }
            "read_percent" | "write_percent" => {
                let percent = v
                    .parse::<u64>()
                    .map_err(|_| invalid("invalid percentage"))?;
                if percent > 100 {
                    return Err(invalid("percentage exceeds 100"));
                }
            }
            "csidata" if v == "true" || v == "false" => {}
            // A01 mount-contract parameters (QA-001 A01) plus kernel local_meta.
            // Values and driver combinations are checked by `MountContract` below.
            "fsync" | "dtfs.io/fsync" => {}
            "exclusive" | "dtfs.io/exclusive" => {}
            "cache_profile" | "cache-profile" | "dtfs.io/cache-profile" => {}
            "local_meta" => {}
            // `dtfs mount --driver kernel` does not accept --statfs-usage; fail
            // closed instead of silently dropping the parameter or passing an
            // unknown CLI flag.
            "statfs_usage" => {
                return Err(invalid(
                    "statfs_usage is not supported by the dtfs CLI (driver=kernel already scopes statfs to each PVC root_ino; driver=bind inherits statfs_usage from the host DTFS mount)",
                ));
            }
            // Host path of the kernel-stack reserved root; bind mounts source
            // `<bind_base>/<id8>` into the staging target.
            "bind_base" => {
                if canonical_absolute_path(v).as_deref() != Some(v.as_str()) {
                    return Err(invalid(
                        "bind_base must be a canonical absolute non-root path",
                    ));
                }
            }
            // Named host bind profile resolved against administrator-configured
            // DTFS_CSI_BIND_PROFILES (`name=/abs/path/.csidata,...`).
            "bind_profile" => {
                if !is_valid_bind_profile_name(v) {
                    return Err(invalid("bind_profile must match [A-Za-z0-9_-]{1,64}"));
                }
            }
            // Recorded in the volume context in this batch; the inline
            // provisioner consumes it when it creates the reflink clone.
            "snap-from" => {}
            _ => return Err(invalid("unsupported volume parameter")),
        }
    }
    let driver = p.get("driver").map(String::as_str).unwrap_or("fuse");
    let contract = MountContract::parse(p)?;
    contract.validate_for_driver(driver)?;
    if p.contains_key("bind_profile") && p.contains_key("bind_base") {
        return Err(invalid("bind_profile and bind_base are mutually exclusive"));
    }
    if p.contains_key("bind_profile") && driver != "bind" {
        return Err(invalid("bind_profile requires driver=bind"));
    }
    if driver == "bind" && p.contains_key("cache_bytes") {
        return Err(invalid("cache_bytes is not supported with driver=bind"));
    }
    if driver == "kernel" {
        if p.contains_key("data_transport") || p.contains_key("max_inflight") {
            return Err(invalid(
                "data_transport and max_inflight are FUSE parameters",
            ));
        }
        if let Some(cache) = p.get("cache_bytes") {
            let cache = cache
                .parse::<u64>()
                .map_err(|_| invalid("invalid cache_bytes"))?;
            if !(4096..=1 << 40).contains(&cache) {
                return Err(invalid("kernel cache_bytes must be 4KiB..1TiB"));
            }
        }
    } else if p.contains_key("rpc_slots") {
        return Err(invalid("rpc_slots is a native kernel parameter"));
    }
    if p.get("csidata").map(String::as_str) == Some("true")
        && !matches!(
            p.get("driver").map(String::as_str),
            Some("kernel") | Some("bind")
        )
    {
        return Err(invalid(
            "csidata volumes require driver=kernel or driver=bind",
        ));
    }
    if (p.contains_key("read_percent") || p.contains_key("write_percent"))
        && p.get("link_capacity_bps")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            == 0
    {
        return Err(invalid(
            "percentage limits require explicit measured link_capacity_bps",
        ));
    }
    Ok(())
}

fn append_kernel_mount_args(
    cmd: &mut Command,
    contract: &MountContract,
    params: &BTreeMap<String, String>,
) {
    if let Some(slots) = params.get("rpc_slots") {
        cmd.arg("--rpc-slots").arg(slots);
    }
    if let Some(local_meta) = contract.local_meta_value("kernel") {
        cmd.arg("--local-meta").arg(local_meta);
    }
}

fn append_fuse_transport_args(cmd: &mut Command, params: &BTreeMap<String, String>) {
    if let Some(transport) = params.get("data_transport") {
        cmd.arg("--data-transport").arg(transport);
    }
    if let Some(inflight) = params.get("max_inflight") {
        cmd.arg("--max-inflight").arg(inflight);
    }
}

fn effective_rate(p: &BTreeMap<String, String>, direction: &str) -> Result<Option<u64>, Status> {
    let absolute = p
        .get(&format!("{direction}_bps"))
        .map(|v| v.parse::<u64>().map_err(|_| invalid("invalid rate")))
        .transpose()?;
    let percentage = p
        .get(&format!("{direction}_percent"))
        .map(|v| -> Result<u64, Status> {
            let percent = v
                .parse::<u64>()
                .map_err(|_| invalid("invalid percentage"))?;
            let capacity = p
                .get("link_capacity_bps")
                .ok_or_else(|| invalid("missing link capacity"))?
                .parse::<u64>()
                .map_err(|_| invalid("invalid link capacity"))?;
            Ok(((capacity as u128) * (percent as u128) / 100) as u64)
        })
        .transpose()?;
    Ok(match (absolute, percentage) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, None) => a,
        (None, b) => b,
    })
}
impl Driver {
    pub fn open(
        state_file: PathBuf,
        endpoint: String,
        token_file: PathBuf,
        node_id: String,
        client_binary: PathBuf,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::open_inner(
            state_file,
            Some(endpoint),
            Some(token_file),
            node_id,
            client_binary,
        )
    }

    /// Bind-only nodes have no Rust HTTP control plane: no endpoint or token
    /// is required, and HTTP-dependent operations report a clear error.
    pub fn open_local(
        state_file: PathBuf,
        node_id: String,
        client_binary: PathBuf,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::open_inner(state_file, None, None, node_id, client_binary)
    }

    fn open_inner(
        state_file: PathBuf,
        endpoint: Option<String>,
        token_file: Option<PathBuf>,
        node_id: String,
        client_binary: PathBuf,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        use std::os::fd::AsRawFd;
        if !state_file.is_absolute() {
            return Err("state path must be absolute".into());
        }
        std::fs::create_dir_all(state_file.parent().ok_or("state parent missing")?)?;
        let state_lock = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(state_file.with_extension("lock"))?;
        // SAFETY: live file descriptor, locking flags only. Lock stays held by Driver clones.
        if unsafe { libc::flock(state_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("CSI registry is already owned by another process".into());
        }
        if state_file.exists() && state_file.metadata()?.len() > 16 * 1024 * 1024 {
            return Err("registry exceeds 16 MiB limit".into());
        }
        let state = if state_file.exists() {
            serde_json::from_slice(&std::fs::read(&state_file)?)?
        } else {
            Registry::default()
        };
        // A3-29: seed the registry file at startup (fail-closed delete gate
        // must not wedge a node that has not staged anything yet).
        write_state_file(&state_file, &state)?;
        let http_enabled = endpoint.is_some();
        let endpoint = endpoint.unwrap_or_default();
        let token_file = token_file.unwrap_or_default();
        let token = if http_enabled {
            if token_file.metadata()?.len() > 8192 {
                return Err("token file exceeds limit".into());
            }
            let token = std::fs::read_to_string(&token_file)?.trim().to_owned();
            if token.is_empty() {
                return Err("empty token file".into());
            }
            token
        } else {
            String::new()
        };
        if node_id.is_empty() || node_id.len() > 256 {
            return Err("node id must be between 1 and 256 bytes".into());
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(5))
            .build()?;
        let http_long = reqwest::Client::builder()
            .timeout(LONG_RPC_TIMEOUT)
            .connect_timeout(Duration::from_secs(5))
            .build()?;
        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            state_file,
            endpoint,
            token,
            token_file,
            node_id,
            client_binary,
            http,
            http_long,
            op_locks: Arc::new(std::sync::Mutex::new(HashMap::new())),
            snapshot_refresh_ms: Arc::new(AtomicU64::new(0)),
            degraded: Arc::new(AtomicBool::new(false)),
            http_enabled,
            kernel_mount: None,
            bind_profiles: None,
            _state_lock: Arc::new(state_lock),
        })
    }
    pub fn with_kernel_mount(mut self, config: KernelMount) -> Self {
        self.kernel_mount = Some(config);
        self
    }
    pub fn with_bind_profiles(mut self, profiles: BTreeMap<String, String>) -> Self {
        self.bind_profiles = Some(profiles);
        self
    }
    async fn verify_kernel_node(&self) -> Result<&KernelMount, Status> {
        let config = self.kernel_mount.as_ref().ok_or_else(|| Status::failed_precondition("native mounts require administrator DTFS_KERNEL_SERVER and DTFS_KERNEL_GUARD_BINARY"))?;
        config.verify(&self.node_id, self.degraded.clone()).await?;
        Ok(config)
    }
    /// H5 fast-fail gate for mount-path RPCs.
    fn reject_if_degraded(&self) -> Result<(), Status> {
        if self.degraded.load(Ordering::SeqCst) {
            return Err(Status::unavailable(
                "DTFS CSI node is degraded: a mount helper ignored SIGKILL and awaits manual recovery; restart the daemonset",
            ));
        }
        Ok(())
    }
    /// H6: keyed async lock. Same-key operations serialize; everything else
    /// proceeds independently. The map is pruned once it grows.
    fn op_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let mut map = self
            .op_locks
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if map.len() > 4096 {
            map.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        map.entry(key.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }
    /// H6: refresh pending snapshot states at most once per two seconds.
    fn snapshot_refresh_due(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let last = self.snapshot_refresh_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) < 2000 {
            return false;
        }
        self.snapshot_refresh_ms
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }
    fn bind_plan(
        &self,
        volume_id: &str,
        subdir: &str,
        params: &BTreeMap<String, String>,
    ) -> Result<BindPlan, Status> {
        let env_base = std::env::var("DTFS_CSI_HOST_BASE").ok();
        let env_profiles;
        let profiles = match &self.bind_profiles {
            Some(configured) => configured,
            None => {
                env_profiles = match std::env::var("DTFS_CSI_BIND_PROFILES")
                    .ok()
                    .filter(|value| !value.is_empty())
                {
                    Some(raw) => parse_bind_profiles(&raw)?,
                    None => BTreeMap::new(),
                };
                &env_profiles
            }
        };
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").map_err(internal)?;
        bind_plan_from(
            volume_id,
            subdir,
            params,
            env_base.as_deref(),
            profiles,
            &mountinfo,
        )
    }
    fn persist(&self, s: &Registry) -> Result<(), Status> {
        write_state_file(&self.state_file, s)
    }
    async fn rpc(&self, op: &str, args: Value) -> Result<Value, Status> {
        self.rpc_with(&self.http, op, args).await
    }
    /// H7: long-deadline variant for durable snapshot/clone/fsync/remove.
    async fn rpc_long(&self, op: &str, args: Value) -> Result<Value, Status> {
        self.rpc_with(&self.http_long, op, args).await
    }
    async fn rpc_with(
        &self,
        client: &reqwest::Client,
        op: &str,
        args: Value,
    ) -> Result<Value, Status> {
        if !self.http_enabled {
            return Err(Status::failed_precondition(
                "DTFS HTTP control plane is not configured (DTFS_ENDPOINT/DTFS_TOKEN_FILE missing); bind-only nodes cannot use this operation",
            ));
        }
        let response = client
            .post(format!(
                "{}/api/v1/rpc",
                self.endpoint.trim_end_matches('/')
            ))
            .bearer_auth(&self.token)
            .json(&json!({"op":op,"args":args}))
            .send()
            .await
            .map_err(map_rpc_send_error)?;
        if response.status().as_u16() == 401 {
            return Err(Status::unauthenticated("DTFS session rejected"));
        }
        let value: Value = response.json().await.map_err(|e| {
            if e.is_timeout() {
                Status::deadline_exceeded("DTFS backend operation deadline exceeded")
            } else {
                internal("invalid backend response")
            }
        })?;
        if value["ok"] == true {
            return Ok(value["result"].clone());
        }
        let message = value["error"]["message"]
            .as_str()
            .unwrap_or("backend operation failed");
        Err(match value["error"]["code"].as_i64().unwrap_or(5) {
            2 => Status::not_found(message),
            13 | 1 => Status::permission_denied(message),
            17 => Status::already_exists(message),
            28 | 122 | 12 => Status::resource_exhausted(message),
            11 => Status::unavailable(message),
            116 => Status::aborted(message),
            22 => Status::invalid_argument(message),
            _ => Status::internal(message),
        })
    }
    async fn ensure_dir_mode(&self, path: &str, mode: u64) -> Result<(), Status> {
        match self
            .rpc("mkdir", json!({"path":path,"mode":mode,"uid":0,"gid":0}))
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.code() == tonic::Code::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        }
    }
    async fn ensure_dir(&self, path: &str) -> Result<(), Status> {
        self.ensure_dir_mode(path, 0o755).await
    }
    /// `.csidata` directories are root-owned 0700. An existing entry is only
    /// accepted when it already is a root-owned 0700 directory: a replay is
    /// fine, a squatted path or wrong mode is refused (prd/csidata-pv-design).
    async fn ensure_private_dir(&self, path: &str) -> Result<(), Status> {
        self.ensure_dir_mode(path, 0o700).await?;
        let stat = self.rpc("stat", json!({"path":path})).await?;
        // `dtfs_core::model::Kind` serializes lowercase ("dir").
        let directory = stat["kind"].as_str() == Some("dir");
        let mode = stat["mode"].as_u64().unwrap_or(0) & 0o777;
        let owner = stat["uid"].as_u64() == Some(0) && stat["gid"].as_u64() == Some(0);
        if !directory || mode != 0o700 || !owner {
            return Err(Status::failed_precondition(format!(
                "reserved directory {path} must be a root-owned 0700 directory"
            )));
        }
        Ok(())
    }
    fn mount_path(p: &str) -> Result<PathBuf, Status> {
        let path = Path::new(p);
        if p.len() > 4096
            || p.contains('\0')
            || !path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || p == "/"
        {
            return Err(invalid(
                "mount path must be an absolute non-root path without traversal",
            ));
        }
        Ok(path.to_owned())
    }
    fn mount_info(path: &Path) -> Result<Option<String>, Status> {
        let text = std::fs::read_to_string("/proc/self/mountinfo").map_err(internal)?;
        for line in text.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() > 5 && decode_mount(fields[4]) == path.to_string_lossy() {
                let sep = fields
                    .iter()
                    .position(|x| *x == "-")
                    .ok_or_else(|| internal("invalid mountinfo"))?;
                return Ok(fields.get(sep + 1).map(|s| s.to_string()));
            }
        }
        Ok(None)
    }
    async fn command(c: &mut Command) -> Result<(), Status> {
        c.kill_on_drop(true);
        let status = tokio::time::timeout(Duration::from_secs(30), c.status())
            .await
            .map_err(|_| Status::deadline_exceeded("mount operation deadline exceeded"))?
            .map_err(internal)?;
        if status.success() {
            Ok(())
        } else {
            Err(internal(format!("mount operation exited {status}")))
        }
    }
}
fn decode_mount(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}
#[tonic::async_trait]
impl identity_server::Identity for Driver {
    async fn get_plugin_info(
        &self,
        _: Request<GetPluginInfoRequest>,
    ) -> Reply<GetPluginInfoResponse> {
        Ok(Response::new(GetPluginInfoResponse {
            name: capabilities::DRIVER_NAME.into(),
            vendor_version: env!("CARGO_PKG_VERSION").into(),
            manifest: Default::default(),
        }))
    }
    async fn get_plugin_capabilities(
        &self,
        _: Request<GetPluginCapabilitiesRequest>,
    ) -> Reply<GetPluginCapabilitiesResponse> {
        // B11-C4: the advertised set and `--print-capabilities` come from the
        // same ledger constants, so the manifest cannot drift from what the
        // plugin answers.
        Ok(Response::new(GetPluginCapabilitiesResponse {
            capabilities: capabilities::PLUGIN_SERVICE_CAPABILITIES
                .iter()
                .map(|value| PluginCapability {
                    r#type: Some(plugin_capability::Type::Service(
                        plugin_capability::Service { r#type: *value },
                    )),
                })
                .collect(),
        }))
    }
    async fn probe(&self, _: Request<ProbeRequest>) -> Reply<ProbeResponse> {
        // csi-test v5.6.0 (identity.go:84-100) accepts only OK or
        // FAILED_PRECONDITION from Probe; a backend status-RPC failure used to
        // surface as UNAVAILABLE and failed the spec under any transient
        // blip. CSI semantics prefer reporting not-ready over an error.
        if self.http_enabled {
            match self.rpc("status", json!({})).await {
                Ok(_) => {}
                Err(_) => {
                    return Ok(Response::new(ProbeResponse { ready: Some(false) }));
                }
            }
        }
        Ok(Response::new(ProbeResponse { ready: Some(true) }))
    }
}
#[tonic::async_trait]
impl controller_server::Controller for Driver {
    async fn create_volume(
        &self,
        request: Request<CreateVolumeRequest>,
    ) -> Reply<CreateVolumeResponse> {
        let q = request.into_inner();
        required(&q.name, "name is required")?;
        capabilities(&q.volume_capabilities)?;
        if q.name.len() > 255 {
            return Err(invalid("name too long"));
        }
        if !q.mutable_parameters.is_empty() {
            return Err(invalid("mutable_parameters are not supported"));
        }
        let params: BTreeMap<_, _> = q.parameters.into_iter().collect();
        validate_parameters(&params)?;
        let capacity = q
            .capacity_range
            .as_ref()
            .map(|c| c.required_bytes)
            .unwrap_or(0);
        if capacity < 0
            || q.capacity_range
                .as_ref()
                .map(|c| c.limit_bytes > 0 && capacity > c.limit_bytes)
                .unwrap_or(false)
        {
            return Err(invalid("invalid capacity range"));
        }
        // The `.csidata` layout clones from `snap-from` (next batch), never
        // from an arbitrary VolumeContentSource: server clone_tree would copy
        // the source root's mode/ownership into the reserved root, violating
        // the 0700 root:root contract (prd/csidata-pv-design.md §6).
        let csidata = params.get("csidata").map(String::as_str) == Some("true");
        if csidata && q.volume_content_source.is_some() {
            return Err(Status::failed_precondition(
                "csidata volumes are cloned from snap-from, not volume_content_source",
            ));
        }
        let content_source = q.volume_content_source.clone();
        let source_of = |state: &Registry| -> Result<String, Status> {
            match content_source.as_ref().and_then(|x| x.r#type.as_ref()) {
                Some(volume_content_source::Type::Volume(v)) => {
                    let record = state
                        .volumes
                        .get(&v.volume_id)
                        .ok_or_else(|| Status::not_found("source volume"))?;
                    // Cloning from a volume whose provisioning never completed
                    // (ready=false leftover) would copy a partial tree.
                    if !record.ready {
                        return Err(Status::failed_precondition(
                            "source volume provisioning is not complete",
                        ));
                    }
                    Ok(record.path.clone())
                }
                Some(volume_content_source::Type::Snapshot(s)) => {
                    let record = state
                        .snapshots
                        .get(&s.snapshot_id)
                        .ok_or_else(|| Status::not_found("source snapshot"))?;
                    // B11-C4: restore only from a durable snapshot.
                    ensure_restorable_snapshot(record)?;
                    Ok(record.path.clone())
                }
                None => Ok(String::new()),
            }
        };
        // H6: the common replay path is answered from memory only.
        {
            let state = self.state.lock().await;
            let source = source_of(&state)?;
            let existing = if csidata {
                state.volumes.values().find(|v| v.name == q.name).cloned()
            } else {
                state.volumes.get(&id("vol", &q.name)).cloned()
            };
            if let Some(v) = &existing {
                if v.capacity != capacity || v.parameters != params || v.source != source {
                    return Err(Status::already_exists(
                        "same name has different create parameters",
                    ));
                }
                if v.ready {
                    return Ok(Response::new(CreateVolumeResponse {
                        volume: Some(volume(v)),
                    }));
                }
            }
        }
        // H6: creates for one volume name serialize; the provisioning RPCs
        // run with no registry mutex held.
        let name_key = self.op_lock(&format!("name:{}", q.name));
        let _name_guard = name_key.lock().await;
        let mut state = self.state.lock().await;
        let source = source_of(&state)?;
        let existing = if csidata {
            state.volumes.values().find(|v| v.name == q.name).cloned()
        } else {
            state.volumes.get(&id("vol", &q.name)).cloned()
        };
        if let Some(v) = &existing {
            if v.capacity != capacity || v.parameters != params || v.source != source {
                return Err(Status::already_exists(
                    "same name has different create parameters",
                ));
            }
            if v.ready {
                return Ok(Response::new(CreateVolumeResponse {
                    volume: Some(volume(v)),
                }));
            }
        }
        let retry = existing.is_some();
        if !retry && state.volumes.len() >= 10000 {
            return Err(Status::resource_exhausted("volume registry limit"));
        }
        let mut vid = match &existing {
            Some(v) => v.id.clone(),
            None if csidata => format!("{CSIDATA_PREFIX}{}", random_id8()?),
            None => id("vol", &q.name),
        };
        let mut path = volume_root(&vid)
            .ok_or_else(|| internal("registry carries an invalid volume handle"))?;
        if !retry {
            // Reserve the name before the backend work so a concurrent create
            // observes the ready=false record and resumes instead of racing a
            // second tree.
            state.volumes.insert(
                vid.clone(),
                VolumeRecord {
                    id: vid.clone(),
                    name: q.name.clone(),
                    path: path.clone(),
                    capacity,
                    parameters: params.clone(),
                    source: source.clone(),
                    ready: false,
                },
            );
            self.persist(&state)?;
        }
        drop(state);
        if !retry {
            let mut redraws = 0u32;
            loop {
                match self.rpc("stat", json!({"path":path})).await {
                    Err(e) if e.code() == tonic::Code::NotFound => break,
                    Ok(_) if csidata && redraws < 32 => {
                        redraws += 1;
                        let mut state = self.state.lock().await;
                        state.volumes.remove(&vid);
                        vid = format!("{CSIDATA_PREFIX}{}", random_id8()?);
                        path = volume_root(&vid).expect("csidata handle has a root");
                        state.volumes.insert(
                            vid.clone(),
                            VolumeRecord {
                                id: vid.clone(),
                                name: q.name.clone(),
                                path: path.clone(),
                                capacity,
                                parameters: params.clone(),
                                source: source.clone(),
                                ready: false,
                            },
                        );
                        self.persist(&state)?;
                    }
                    Ok(_) => {
                        let mut state = self.state.lock().await;
                        state.volumes.remove(&vid);
                        let _ = self.persist(&state);
                        return Err(Status::already_exists(
                            "backend target already exists without a provisioning record",
                        ));
                    }
                    Err(e) => {
                        let mut state = self.state.lock().await;
                        state.volumes.remove(&vid);
                        let _ = self.persist(&state);
                        return Err(e);
                    }
                }
            }
            if redraws >= 32 {
                let mut state = self.state.lock().await;
                state.volumes.remove(&vid);
                let _ = self.persist(&state);
                return Err(Status::resource_exhausted("csidata id space exhausted"));
            }
            let root_init = if csidata {
                self.ensure_private_dir(CSIDATA_ROOT).await
            } else {
                self.ensure_dir("/volumes").await
            };
            if let Err(e) = root_init {
                let mut state = self.state.lock().await;
                state.volumes.remove(&vid);
                let _ = self.persist(&state);
                return Err(e);
            }
        }
        let provisioning = async {
            if source.is_empty() {
                if csidata {
                    self.ensure_private_dir(&path).await?;
                } else {
                    self.ensure_dir(&path).await?;
                }
            } else {
                match self
                    .rpc_long("clone", json!({"source":source,"target":path}))
                    .await
                {
                    Ok(_) => {}
                    Err(e) if retry && e.code() == tonic::Code::AlreadyExists => {}
                    Err(e) => return Err(e),
                }
            }
            if capacity > 0 {
                self.rpc("quota_set", json!({"path":path,"bytes":capacity}))
                    .await?;
            }
            if let Some(entries) = params.get("list_entries") {
                self.rpc("list_limit_set",json!({"path":path,"entries":entries.parse::<u64>().map_err(|_|invalid("invalid list entries"))?})).await?;
            }
            if !source.is_empty() {
                // B5: `clone` does not sync server metadata, so ready=true is
                // only reported after an explicit fsync of the cloned tree.
                self.rpc_long("fsync", json!({"path":path})).await?;
            }
            Ok(())
        }
        .await;
        if let Err(e) = provisioning {
            // B3: roll back a failed clone/quota/limit. Leaving the ready=false
            // record behind would lock the volume name forever; the target
            // tree (possibly a completed clone or an empty directory) is
            // removed before the record so a same-name retry starts clean.
            // Keep the ready=false record when the tree could not be removed:
            // deleting it would leave an orphaned backend directory that locks
            // the deterministic name on the next attempt (orphan adoption is
            // refused).
            let cleaned = match self.rpc_long("remove_tree", json!({"path":path})).await {
                Ok(_) => true,
                Err(cleanup) if cleanup.code() == tonic::Code::NotFound => true,
                Err(cleanup) => {
                    eprintln!(
                        "dtfs-csi: rollback cleanup of {path} failed, keeping the record for retry: {}",
                        cleanup.message()
                    );
                    false
                }
            };
            let mut state = self.state.lock().await;
            if cleaned {
                state.volumes.remove(&vid);
            }
            let _ = self.persist(&state);
            return Err(e);
        }
        let v = VolumeRecord {
            id: vid.clone(),
            name: q.name,
            path,
            capacity,
            parameters: params,
            source,
            ready: true,
        };
        let mut state = self.state.lock().await;
        state.volumes.insert(vid, v.clone());
        self.persist(&state)?;
        Ok(Response::new(CreateVolumeResponse {
            volume: Some(volume(&v)),
        }))
    }

    async fn delete_volume(
        &self,
        request: Request<DeleteVolumeRequest>,
    ) -> Reply<DeleteVolumeResponse> {
        let q = request.into_inner();
        required(&q.volume_id, "volume_id")?;
        // H6: read the record under the registry lock, remove the backend tree
        // with no lock held, then commit the registry change.
        let record = {
            let state = self.state.lock().await;
            state.volumes.get(&q.volume_id).cloned()
        };
        if let Some(v) = record {
            let name_key = self.op_lock(&format!("name:{}", v.name));
            let _guard = name_key.lock().await;
            match self.rpc_long("remove_tree", json!({"path":v.path})).await {
                Ok(_) => {}
                Err(e) if e.code() == tonic::Code::NotFound => {}
                Err(e) => return Err(e),
            }
            let mut state = self.state.lock().await;
            state.volumes.remove(&q.volume_id);
            self.persist(&state)?;
        }
        Ok(Response::new(DeleteVolumeResponse {}))
    }

    async fn validate_volume_capabilities(
        &self,
        request: Request<ValidateVolumeCapabilitiesRequest>,
    ) -> Reply<ValidateVolumeCapabilitiesResponse> {
        let q = request.into_inner();
        required(&q.volume_id, "volume_id is required")?;
        if !self
            .state
            .lock()
            .await
            .volumes
            .get(&q.volume_id)
            .map(|v| v.ready)
            .unwrap_or(false)
        {
            return Err(Status::not_found("ready volume"));
        }
        if !q.mutable_parameters.is_empty() {
            return Err(invalid("mutable_parameters are not supported"));
        }
        validate_parameters(&q.parameters.clone().into_iter().collect())?;
        // csi-test v5.6.0: an empty capability list must be INVALID_ARGUMENT
        // ("should fail when no volume capabilities are provided"); the
        // unsupported-capability form below keeps the spec's
        // confirmed=null + message shape.
        if q.volume_capabilities.is_empty() {
            return Err(invalid("volume_capabilities is required"));
        }
        if let Err(e) = capabilities(&q.volume_capabilities) {
            return Ok(Response::new(ValidateVolumeCapabilitiesResponse {
                confirmed: None,
                message: e.message().into(),
            }));
        }
        Ok(Response::new(ValidateVolumeCapabilitiesResponse {
            confirmed: Some(validate_volume_capabilities_response::Confirmed {
                volume_context: q.volume_context,
                volume_capabilities: q.volume_capabilities,
                parameters: q.parameters,
                mutable_parameters: q.mutable_parameters,
            }),
            message: String::new(),
        }))
    }
    async fn list_volumes(
        &self,
        request: Request<ListVolumesRequest>,
    ) -> Reply<ListVolumesResponse> {
        let q = request.into_inner();
        if q.max_entries < 0 {
            return Err(invalid("negative max_entries"));
        }
        let start: usize = if q.starting_token.is_empty() {
            0
        } else {
            q.starting_token
                .parse()
                .map_err(|_| Status::aborted("invalid pagination token"))?
        };
        let s = self.state.lock().await;
        let total = s.volumes.values().filter(|v| v.ready).count();
        if start > total {
            return Err(Status::aborted("pagination token out of range"));
        }
        let limit = if q.max_entries == 0 {
            1000
        } else {
            (q.max_entries as usize).min(1000)
        };
        let entries = s
            .volumes
            .values()
            .filter(|v| v.ready)
            .skip(start)
            .take(limit)
            .map(|v| list_volumes_response::Entry {
                volume: Some(volume(v)),
                status: None,
            })
            .collect::<Vec<_>>();
        let end = start + entries.len();
        Ok(Response::new(ListVolumesResponse {
            entries,
            next_token: if end < total {
                end.to_string()
            } else {
                String::new()
            },
        }))
    }
    async fn controller_get_capabilities(
        &self,
        _: Request<ControllerGetCapabilitiesRequest>,
    ) -> Reply<ControllerGetCapabilitiesResponse> {
        // Advertise the implemented file-volume operations; no block attach
        // capability. Shared with `--print-capabilities` (B11-C4 ledger).
        Ok(Response::new(ControllerGetCapabilitiesResponse {
            capabilities: capabilities::CONTROLLER_RPC_CAPABILITIES
                .iter()
                .map(|value| ControllerServiceCapability {
                    r#type: Some(controller_service_capability::Type::Rpc(
                        controller_service_capability::Rpc { r#type: *value },
                    )),
                })
                .collect(),
        }))
    }
    async fn create_snapshot(
        &self,
        request: Request<CreateSnapshotRequest>,
    ) -> Reply<CreateSnapshotResponse> {
        let q = request.into_inner();
        required(&q.name, "snapshot name")?;
        required(&q.source_volume_id, "source_volume_id")?;
        // VolumeSnapshotClass parameters (snapshot-local-clone.md §4.3):
        // `local-first: true|false` and `upload-policy: sync|async`.
        let mut local_first = false;
        let mut async_policy = false;
        for (key, value) in &q.parameters {
            match key.as_str() {
                "local-first" => match value.as_str() {
                    "true" => {
                        local_first = true;
                        async_policy = true;
                    }
                    "false" => {}
                    _ => return Err(invalid("local-first must be true or false")),
                },
                "upload-policy" => match value.as_str() {
                    "sync" => {}
                    "async" => async_policy = true,
                    _ => return Err(invalid("upload-policy must be sync or async")),
                },
                _ => return Err(invalid("unsupported snapshot parameters")),
            }
        }
        let sid = id("snap", &q.name);
        // H6: same-name snapshots serialize on a keyed lock; the registry
        // mutex only covers memory reads/inserts, never the durable RPCs.
        let snap_key = self.op_lock(&format!("snap:{sid}"));
        let _snap_guard = snap_key.lock().await;
        {
            let mut state = self.state.lock().await;
            if let Some(existing) = state.snapshots.get(&sid) {
                if existing.source_id != q.source_volume_id {
                    return Err(Status::already_exists(
                        "snapshot name belongs to another source",
                    ));
                }
                let record = existing.clone();
                drop(state);
                return Ok(Response::new(CreateSnapshotResponse {
                    snapshot: Some(snapshot(&record)),
                }));
            }
            if state.snapshots.len() >= 10000 {
                return Err(Status::resource_exhausted("snapshot registry limit"));
            }
        }
        let source = {
            let state = self.state.lock().await;
            state
                .volumes
                .get(&q.source_volume_id)
                .ok_or_else(|| Status::not_found("source volume"))?
                .clone()
        };
        let record = if async_policy {
            match self
                .rpc_long("snapshot_begin", json!({"path":source.path,"name":sid}))
                .await
            {
                Ok(begin) => {
                    let token = begin["token"].as_str().unwrap_or_default().to_owned();
                    let created = begin["created_ns"]
                        .as_u64()
                        .map(|t| (t / 1_000_000_000) as i64)
                        .unwrap_or_else(|| {
                            SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs() as i64
                        });
                    // Immediate commit: complete when every referenced chunk
                    // exists (the server-side case); otherwise the snapshot
                    // stays UPLOADING until it is READY. B11-C4: the record is
                    // only READY when the backend reports `durable:true`.
                    let (state_name, pct, durable) = match self
                        .rpc_long("snapshot_commit", json!({"name":sid,"token":token}))
                        .await
                    {
                        Ok(commit) => snapshot_status_fields(&commit),
                        Err(e)
                            if e.code() == tonic::Code::Unavailable
                                || e.code() == tonic::Code::Internal =>
                        {
                            ("UPLOADING".to_owned(), 0u8, false)
                        }
                        Err(e) if e.code() == tonic::Code::FailedPrecondition => {
                            ("UPLOADING".to_owned(), 0u8, false)
                        }
                        Err(e) => return Err(e),
                    };
                    SnapshotRecord {
                        id: sid.clone(),
                        name: sid.clone(),
                        source_id: q.source_volume_id,
                        path: format!("snapshot:{sid}"),
                        created,
                        size: source.capacity,
                        state: state_name,
                        pct,
                        local_first,
                        durable,
                    }
                }
                Err(e)
                    if e.code() == tonic::Code::AlreadyExists
                        || e.code() == tonic::Code::DeadlineExceeded =>
                {
                    // H7: converge on a begin that outlived the deadline.
                    let status = match self.rpc("snapshot_status", json!({"name":sid})).await {
                        Ok(status) => status,
                        Err(status_error) => {
                            return Err(if e.code() == tonic::Code::DeadlineExceeded {
                                e
                            } else {
                                status_error
                            });
                        }
                    };
                    let (state_name, pct, durable) = snapshot_status_fields(&status);
                    let created = status["created_ns"]
                        .as_u64()
                        .map(|t| (t / 1_000_000_000) as i64)
                        .unwrap_or(0);
                    SnapshotRecord {
                        id: sid.clone(),
                        name: sid.clone(),
                        source_id: q.source_volume_id,
                        path: format!("snapshot:{sid}"),
                        created,
                        size: source.capacity,
                        state: state_name,
                        pct,
                        local_first,
                        durable,
                    }
                }
                Err(e) => return Err(e),
            }
        } else {
            let result = match self
                .rpc_long("snapshot", json!({"path":source.path,"name":sid}))
                .await
            {
                Ok(result) => result,
                Err(e)
                    if e.code() == tonic::Code::AlreadyExists
                        || e.code() == tonic::Code::DeadlineExceeded =>
                {
                    // H7: a durable snapshot that outlived the client deadline
                    // may still have completed server-side; converge before
                    // failing or resubmitting.
                    let rows = match self.rpc("snapshots", json!({})).await {
                        Ok(rows) => rows,
                        Err(list_error) => {
                            return Err(if e.code() == tonic::Code::DeadlineExceeded {
                                e
                            } else {
                                list_error
                            });
                        }
                    };
                    match find_snapshot(&rows, &sid, &source.path) {
                        Some(row) => row,
                        None if e.code() == tonic::Code::DeadlineExceeded => return Err(e),
                        None => return Err(Status::already_exists("snapshot identity conflict")),
                    }
                }
                Err(e) => return Err(e),
            };
            if result["durable"] != true {
                return Err(Status::failed_precondition(
                    "backend did not confirm durable snapshot",
                ));
            }
            let created = result["created_ns"]
                .as_u64()
                .map(|t| (t / 1_000_000_000) as i64)
                .unwrap_or_else(|| {
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64
                });
            SnapshotRecord {
                id: sid.clone(),
                name: sid.clone(),
                source_id: q.source_volume_id,
                path: format!("snapshot:{sid}"),
                created,
                size: source.capacity,
                state: "READY".into(),
                pct: 100,
                local_first,
                // Checked above: the backend answered durable:true.
                durable: true,
            }
        };
        let mut state = self.state.lock().await;
        state.snapshots.insert(sid, record.clone());
        self.persist(&state)?;
        Ok(Response::new(CreateSnapshotResponse {
            snapshot: Some(snapshot(&record)),
        }))
    }

    async fn delete_snapshot(
        &self,
        request: Request<DeleteSnapshotRequest>,
    ) -> Reply<DeleteSnapshotResponse> {
        let q = request.into_inner();
        required(&q.snapshot_id, "snapshot_id")?;
        // H6: no registry lock across the server RPC.
        let record = {
            let state = self.state.lock().await;
            state.snapshots.get(&q.snapshot_id).cloned()
        };
        if let Some(snap) = record {
            let snap_key = self.op_lock(&format!("snap:{}", snap.id));
            let _guard = snap_key.lock().await;
            match self
                .rpc_long("snapshot_delete", json!({"name":snap.name}))
                .await
            {
                Ok(_) => {}
                Err(e) if e.code() == tonic::Code::NotFound => {}
                Err(e) => return Err(e),
            }
            let mut state = self.state.lock().await;
            state.snapshots.remove(&q.snapshot_id);
            self.persist(&state)?;
        }
        Ok(Response::new(DeleteSnapshotResponse {}))
    }

    async fn list_snapshots(
        &self,
        request: Request<ListSnapshotsRequest>,
    ) -> Reply<ListSnapshotsResponse> {
        let q = request.into_inner();
        if q.max_entries < 0 {
            return Err(invalid("negative max_entries"));
        }
        let start: usize = if q.starting_token.is_empty() {
            0
        } else {
            q.starting_token
                .parse()
                .map_err(|_| Status::aborted("invalid pagination token"))?
        };
        // H6: collect pending records under the lock, refresh their states
        // outside it (throttled to one pass per two seconds), merge once.
        let pending: Vec<String> = {
            let state = self.state.lock().await;
            state
                .snapshots
                .values()
                .filter(|snap| {
                    !snap.state.is_empty() && snap.state != "READY" && snap.state != "FAILED"
                })
                .map(|snap| snap.name.clone())
                .collect()
        };
        if !pending.is_empty() && self.snapshot_refresh_due() {
            let mut updates = Vec::new();
            for name in pending {
                if let Ok(status) = self.rpc("snapshot_status", json!({"name":name})).await {
                    updates.push((name, status));
                }
            }
            if !updates.is_empty() {
                let mut state = self.state.lock().await;
                for (name, status) in updates {
                    if let Some(snap) = state.snapshots.get_mut(&name) {
                        // B11-C4: only a backend `durable:true` READY status
                        // flips ready_to_use; a READY string alone does not.
                        let (state_name, pct, durable) = snapshot_status_fields(&status);
                        snap.state = state_name;
                        snap.pct = pct;
                        snap.durable = durable;
                    }
                }
                self.persist(&state)?;
            }
        }
        let s = self.state.lock().await;
        let filtered: Vec<_> = s
            .snapshots
            .values()
            .filter(|s| {
                (q.snapshot_id.is_empty() || q.snapshot_id == s.id)
                    && (q.source_volume_id.is_empty() || q.source_volume_id == s.source_id)
            })
            .collect();
        if start > filtered.len() {
            return Err(Status::aborted("pagination token out of range"));
        }
        let limit = if q.max_entries == 0 {
            1000
        } else {
            (q.max_entries as usize).min(1000)
        };
        let entries = filtered
            .iter()
            .skip(start)
            .take(limit)
            .map(|s| list_snapshots_response::Entry {
                snapshot: Some(snapshot(s)),
            })
            .collect::<Vec<_>>();
        let end = start + entries.len();
        Ok(Response::new(ListSnapshotsResponse {
            entries,
            next_token: if end < filtered.len() {
                end.to_string()
            } else {
                String::new()
            },
        }))
    }

    async fn controller_publish_volume(
        &self,
        _: Request<ControllerPublishVolumeRequest>,
    ) -> Reply<ControllerPublishVolumeResponse> {
        Err(capabilities::unimplemented_rpc(
            "Controller",
            "ControllerPublishVolume",
        ))
    }
    async fn controller_unpublish_volume(
        &self,
        _: Request<ControllerUnpublishVolumeRequest>,
    ) -> Reply<ControllerUnpublishVolumeResponse> {
        Err(capabilities::unimplemented_rpc(
            "Controller",
            "ControllerUnpublishVolume",
        ))
    }
    async fn get_capacity(
        &self,
        request: Request<GetCapacityRequest>,
    ) -> Reply<GetCapacityResponse> {
        let q = request.into_inner();
        if !q.volume_capabilities.is_empty() {
            capabilities(&q.volume_capabilities)?;
        }
        validate_parameters(&q.parameters.into_iter().collect())?;
        let c = self.rpc("capacity", json!({})).await?;
        Ok(Response::new(GetCapacityResponse {
            available_capacity: c["available_bytes"]
                .as_u64()
                .unwrap_or(0)
                .min(i64::MAX as u64) as i64,
            maximum_volume_size: None,
            minimum_volume_size: None,
        }))
    }
    async fn controller_expand_volume(
        &self,
        request: Request<ControllerExpandVolumeRequest>,
    ) -> Reply<ControllerExpandVolumeResponse> {
        let q = request.into_inner();
        required(&q.volume_id, "volume_id")?;
        let range = q.capacity_range.ok_or_else(|| invalid("capacity_range"))?;
        if range.required_bytes <= 0
            || (range.limit_bytes > 0 && range.required_bytes > range.limit_bytes)
        {
            return Err(invalid("capacity_range invalid"));
        }
        let mut s = self.state.lock().await;
        let v = s
            .volumes
            .get_mut(&q.volume_id)
            .ok_or_else(|| Status::not_found("volume"))?;
        if range.required_bytes < v.capacity {
            return Err(invalid("volume shrinking is not supported"));
        }
        self.rpc(
            "quota_set",
            json!({"path":v.path,"bytes":range.required_bytes}),
        )
        .await?;
        v.capacity = range.required_bytes;
        self.persist(&s)?;
        Ok(Response::new(ControllerExpandVolumeResponse {
            capacity_bytes: range.required_bytes,
            node_expansion_required: false,
        }))
    }
    async fn controller_get_volume(
        &self,
        _: Request<ControllerGetVolumeRequest>,
    ) -> Reply<ControllerGetVolumeResponse> {
        Err(capabilities::unimplemented_rpc(
            "Controller",
            "ControllerGetVolume",
        ))
    }
    async fn controller_modify_volume(
        &self,
        _: Request<ControllerModifyVolumeRequest>,
    ) -> Reply<ControllerModifyVolumeResponse> {
        Err(capabilities::unimplemented_rpc(
            "Controller",
            "ControllerModifyVolume",
        ))
    }
}
#[tonic::async_trait]
impl node_server::Node for Driver {
    async fn node_stage_volume(
        &self,
        request: Request<NodeStageVolumeRequest>,
    ) -> Reply<NodeStageVolumeResponse> {
        self.reject_if_degraded()?;
        let q = request.into_inner();
        required(&q.volume_id, "volume_id")?;
        let cap = q
            .volume_capability
            .ok_or_else(|| invalid("volume_capability"))?;
        let cap_readonly = is_readonly_capability(&cap);
        let mount_group = extract_mount_group(&cap)?;
        capabilities(&[cap])?;
        let path = Self::mount_path(&q.staging_target_path)?;
        let root = q
            .volume_context
            .get("subdir")
            .ok_or_else(|| invalid("subdir missing from volume context"))?;
        let expected_root = volume_root(&q.volume_id)
            .ok_or_else(|| invalid("volume_id is neither vol-<sha256> nor csidata:<id8>"))?;
        if *root != expected_root {
            return Err(invalid("DTFS root does not match volume identity"));
        }
        let params: BTreeMap<_, _> = q
            .volume_context
            .iter()
            .filter(|(k, _)| k.as_str() != "subdir")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        validate_parameters(&params)?;
        let driver = params.get("driver").map(String::as_str).unwrap_or("fuse");
        if csidata_id8(&q.volume_id).is_some() && !matches!(driver, "kernel" | "bind") {
            return Err(invalid(
                "csidata volumes require driver=kernel or driver=bind",
            ));
        }
        if driver == "kernel" && !self.http_enabled {
            return Err(Status::failed_precondition(
                "kernel driver requires DTFS_ENDPOINT and DTFS_TOKEN_FILE (HTTP control plane); use driver=bind on kernel-only nodes",
            ));
        }
        let bind_plan = if driver == "bind" {
            Some(self.bind_plan(&q.volume_id, root, &params)?)
        } else {
            None
        };
        // H6: per-path lock; a Spot attestation or mount on one staging path
        // no longer serializes every other Stage/Publish/Unstage.
        let path_key = self.op_lock(&format!("path:{}", q.staging_target_path));
        let _guard = path_key.lock().await;
        if driver == "kernel" {
            self.verify_kernel_node().await?;
        }
        if let Some(fs) = Self::mount_info(&path)? {
            let owns = {
                let s = self.state.lock().await;
                s.mounts
                    .get(&q.staging_target_path)
                    .is_some_and(|m| m.owns_stage(&q.volume_id, root, driver, &params))
            };
            if !matches_driver(driver, &fs) {
                return Err(Status::already_exists(
                    "target mount belongs to a different or unrecorded volume",
                ));
            }
            if !owns {
                // Adopt an unrecorded dtfs mount at kubelet's own staging path
                // for THIS volume: after a kubelet/plugin restart the mount
                // survives while the fresh process has no record, and kubelet
                // re-issues NodeStage (gate17 2026-11-20: AlreadyExists
                // "different or unrecorded volume" blocked every MountDevice).
                // The path is kubelet-unique per PV, so a dtfs mount there can
                // only be this volume's.
                let mut s = self.state.lock().await;
                s.mounts.insert(
                    q.staging_target_path.clone(),
                    MountRecord {
                        driver: driver.into(),
                        parameters: params.clone(),
                        volume_id: q.volume_id,
                        source: root.clone(),
                        readonly: false,
                        kind: "stage".into(),
                    },
                );
                self.persist(&s)?;
            }
            if !cap_readonly {
                if let Some(gid) = mount_group {
                    apply_mount_group_o1(&path, gid)?;
                }
            }
            return Ok(Response::new(NodeStageVolumeResponse {}));
        }
        if self
            .state
            .lock()
            .await
            .mounts
            .values()
            .filter(|m| m.kind == "stage")
            .count()
            >= 128
        {
            return Err(Status::resource_exhausted("node volume limit"));
        }
        std::fs::create_dir_all(&path).map_err(internal)?;
        if let Some(plan) = &bind_plan {
            run_bind_mount(&SystemExec, plan, &path, |target| Self::mount_info(target)).await?;
        } else {
            let mut cmd = Command::new(&self.client_binary);
            cmd.arg("mount")
                .arg(&path)
                .arg("--root")
                .arg(root)
                .arg("--driver")
                .arg(driver)
                .arg("--endpoint")
                .arg(&self.endpoint)
                .arg("--token-file")
                .arg(&self.token_file);
            // A01 mount contract: forward the requested contract flags; with
            // no contract parameters these lines add nothing, so the default
            // mount argv stays byte-identical.
            let contract = MountContract::parse(&params)?;
            if let Some(value) = contract.fsync_value(driver) {
                cmd.arg("--fsync").arg(value);
            }
            if let Some(value) = contract.exclusive_value(driver) {
                cmd.arg("--exclusive").arg(value);
            }
            if let Some(value) = contract.cache_profile_value(driver) {
                cmd.arg("--cache-profile").arg(value);
            }
            if let Some(value) = params.get("cache_bytes") {
                cmd.arg("--cache-bytes").arg(value);
            }
            if driver == "kernel" {
                let config = self
                    .kernel_mount
                    .as_ref()
                    .ok_or_else(|| Status::failed_precondition("kernel mount config missing"))?;
                cmd.arg("--kernel-server").arg(config.server.to_string());
                append_kernel_mount_args(&mut cmd, &contract, &params);
            } else {
                append_fuse_transport_args(&mut cmd, &params);
            }
            for direction in ["read", "write"] {
                if let Some(rate) = effective_rate(&params, direction)? {
                    cmd.arg(format!("--{direction}-bps")).arg(rate.to_string());
                }
            }
            cmd.stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::inherit());
            if driver == "kernel" {
                Self::command(&mut cmd).await?;
                if !Self::mount_info(&path)?
                    .as_deref()
                    .map(|fs| matches_driver(driver, fs))
                    .unwrap_or(false)
                {
                    return Err(Status::failed_precondition(
                        "native mount exited without a dtfs mount",
                    ));
                }
            } else {
                let mut child = cmd.spawn().map_err(internal)?;
                let mut mounted = false;
                for _ in 0..100 {
                    if let Some(status) = child.try_wait().map_err(internal)? {
                        return Err(internal(format!("DTFS FUSE mount exited {status}")));
                    }
                    if Self::mount_info(&path)?
                        .as_deref()
                        .map(|fs| matches_driver(driver, fs))
                        .unwrap_or(false)
                    {
                        mounted = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                if !mounted {
                    reap_child_bounded(
                        child,
                        self.degraded.clone(),
                        format!("DTFS FUSE mount helper for {}", path.display()),
                    )
                    .await;
                    return Err(Status::deadline_exceeded(
                        "DTFS FUSE mount did not appear in mountinfo",
                    ));
                }
                tokio::spawn(async move {
                    let _ = child.wait().await;
                });
            }
        }
        if !cap_readonly {
            if let Some(gid) = mount_group {
                apply_mount_group_o1(&path, gid)?;
            }
        }
        let mut state = self.state.lock().await;
        state.mounts.insert(
            q.staging_target_path.clone(),
            MountRecord {
                driver: driver.into(),
                parameters: params.clone(),
                volume_id: q.volume_id,
                source: root.clone(),
                readonly: false,
                kind: "stage".into(),
            },
        );
        self.persist(&state)?;
        Ok(Response::new(NodeStageVolumeResponse {}))
    }
    async fn node_unstage_volume(
        &self,
        request: Request<NodeUnstageVolumeRequest>,
    ) -> Reply<NodeUnstageVolumeResponse> {
        self.reject_if_degraded()?;
        let q = request.into_inner();
        required(&q.volume_id, "volume_id")?;
        let path = Self::mount_path(&q.staging_target_path)?;
        // H6: per-path lock; the registry mutex only covers memory checks and
        // is never held across the unmount subprocess.
        let path_key = self.op_lock(&format!("path:{}", q.staging_target_path));
        let _guard = path_key.lock().await;
        {
            let state = self.state.lock().await;
            if state
                .mounts
                .values()
                .any(|m| m.kind == "publish" && m.source == q.staging_target_path)
            {
                return Err(Status::failed_precondition(
                    "volume still has published bind mounts",
                ));
            }
        }
        if let Some(fs) = Self::mount_info(&path)? {
            let record = {
                let state = self.state.lock().await;
                state.mounts.get(&q.staging_target_path).cloned()
            };
            let owns = record
                .as_ref()
                .map(|m| {
                    m.volume_id == q.volume_id
                        && m.kind == "stage"
                        && matches_driver(&m.driver, &fs)
                })
                .unwrap_or(false);
            if !is_dtfs(&fs) || !owns {
                return Err(Status::failed_precondition(
                    "refusing to unmount foreign or unrecorded filesystem",
                ));
            }
            let bind = record.is_some_and(|record| record.driver == "bind");
            if bind {
                run_bind_unmount(&SystemExec, &path).await?;
            } else {
                Self::command(Command::new(&self.client_binary).arg("unmount").arg(&path)).await?;
            }
        }
        let mut state = self.state.lock().await;
        state.mounts.remove(&q.staging_target_path);
        self.persist(&state)?;
        Ok(Response::new(NodeUnstageVolumeResponse {}))
    }

    async fn node_publish_volume(
        &self,
        request: Request<NodePublishVolumeRequest>,
    ) -> Reply<NodePublishVolumeResponse> {
        self.reject_if_degraded()?;
        let mut q = request.into_inner();
        required(&q.volume_id, "volume_id")?;
        // clone, not take(): the self-heal below re-uses the capability in a
        // synthesized NodeStage request (gate15 2026-11-20: take() left the
        // field None and every self-heal failed with 'volume_capability').
        let cap = q
            .volume_capability
            .clone()
            .ok_or_else(|| invalid("volume_capability"))?;
        if is_readonly_capability(&cap) {
            q.readonly = true;
        }
        let mount_group = extract_mount_group(&cap)?;
        capabilities(&[cap])?;
        let stage = Self::mount_path(&q.staging_target_path)?;
        let target = Self::mount_path(&q.target_path)?;
        // H6: per-target-path lock; the bind/remount subprocesses run with no
        // registry lock held, so unrelated RPCs proceed in parallel.
        let path_key = self.op_lock(&format!("path:{}", q.target_path));
        let _guard = path_key.lock().await;
        if !Self::mount_info(&stage)?
            .as_deref()
            .map(is_dtfs)
            .unwrap_or(false)
        {
            // Self-heal after a plugin restart (gate13 2026-11-20): deleting
            // the plugin Pod tears down the mounts its namespace created,
            // while kubelet still believes the volume is staged and issues
            // only NodePublish. Re-stage from the publish request's own
            // volume context instead of failing with "volume is not staged".
            let stage_req = NodeStageVolumeRequest {
                volume_id: q.volume_id.clone(),
                staging_target_path: q.staging_target_path.clone(),
                volume_capability: q.volume_capability.clone(),
                volume_context: q.volume_context.clone(),
                ..Default::default()
            };
            self.node_stage_volume(Request::new(stage_req)).await?;
            if !Self::mount_info(&stage)?
                .as_deref()
                .map(is_dtfs)
                .unwrap_or(false)
            {
                return Err(Status::failed_precondition("volume is not staged"));
            }
        }
        let stage_record = {
            let state = self.state.lock().await;
            state
                .mounts
                .get(&q.staging_target_path)
                .cloned()
                .ok_or_else(|| Status::failed_precondition("staging record missing"))?
        };
        if stage_record.volume_id != q.volume_id
            || stage_record.kind != "stage"
            || !Self::mount_info(&stage)?
                .as_deref()
                .map(|fs| matches_driver(&stage_record.driver, fs))
                .unwrap_or(false)
        {
            return Err(Status::failed_precondition(
                "staging record does not match volume or filesystem driver",
            ));
        }
        if stage_record.driver == "kernel" {
            self.verify_kernel_node().await?;
        }
        if let Some(fs) = Self::mount_info(&target)? {
            let record = {
                let state = self.state.lock().await;
                state.mounts.get(&q.target_path).cloned()
            };
            let owns = record
                .as_ref()
                .map(|m| {
                    m.volume_id == q.volume_id
                        && m.source == q.staging_target_path
                        && m.readonly == q.readonly
                        && m.kind == "publish"
                        && m.driver == stage_record.driver
                        && matches_driver(&m.driver, &fs)
                })
                .unwrap_or(false);
            if !is_dtfs(&fs) || !owns {
                return Err(Status::already_exists(
                    "different volume or readonly mode at publish path",
                ));
            }
            if !q.readonly {
                if let Some(gid) = mount_group {
                    apply_mount_group_o1(&target, gid)?;
                }
            }
            return Ok(Response::new(NodePublishVolumeResponse {}));
        }
        {
            let state = self.state.lock().await;
            if state.mounts.len() >= 1024 {
                return Err(Status::resource_exhausted("node mount target limit"));
            }
        }
        std::fs::create_dir_all(&target).map_err(internal)?;
        Self::command(Command::new("mount").arg("--bind").arg(&stage).arg(&target)).await?;
        if q.readonly {
            if let Err(e) = Self::command(
                Command::new("mount")
                    .args(["-o", "remount,bind,ro"])
                    .arg(&target),
            )
            .await
            {
                let _ = Self::command(Command::new("umount").arg(&target)).await;
                return Err(e);
            }
        } else if let Some(gid) = mount_group {
            if let Err(e) = apply_mount_group_o1(&target, gid) {
                let _ = Self::command(Command::new("umount").arg(&target)).await;
                return Err(e);
            }
        }
        let mut state = self.state.lock().await;
        state.mounts.insert(
            q.target_path.clone(),
            MountRecord {
                driver: stage_record.driver,
                parameters: stage_record.parameters,
                volume_id: q.volume_id,
                source: q.staging_target_path,
                readonly: q.readonly,
                kind: "publish".into(),
            },
        );
        self.persist(&state)?;
        Ok(Response::new(NodePublishVolumeResponse {}))
    }

    async fn node_unpublish_volume(
        &self,
        request: Request<NodeUnpublishVolumeRequest>,
    ) -> Reply<NodeUnpublishVolumeResponse> {
        self.reject_if_degraded()?;
        let q = request.into_inner();
        required(&q.volume_id, "volume_id")?;
        let path = Self::mount_path(&q.target_path)?;
        // H6: per-path lock; unmount runs without the registry mutex.
        let path_key = self.op_lock(&format!("path:{}", q.target_path));
        let _guard = path_key.lock().await;
        if let Some(fs) = Self::mount_info(&path)? {
            let record = {
                let state = self.state.lock().await;
                state.mounts.get(&q.target_path).cloned()
            };
            let owns = record
                .as_ref()
                .map(|m| {
                    m.volume_id == q.volume_id
                        && m.kind == "publish"
                        && matches_driver(&m.driver, &fs)
                })
                .unwrap_or(false);
            if !is_dtfs(&fs) || !owns {
                return Err(Status::failed_precondition(
                    "refusing to unmount foreign or unrecorded filesystem",
                ));
            }
            Self::command(Command::new("umount").arg(&path)).await?;
        }
        let mut state = self.state.lock().await;
        state.mounts.remove(&q.target_path);
        self.persist(&state)?;
        drop(state);
        // csi-sanity v5 "should remove target path": once unpublished, the
        // target directory must be gone (the CO re-creates it on the next
        // publish). rmdir only — never recursively delete a path that still
        // holds data; a non-empty or absent directory is left as-is.
        if let Ok(path) = Self::mount_path(&q.target_path) {
            match std::fs::remove_dir(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {}
            }
        }
        Ok(Response::new(NodeUnpublishVolumeResponse {}))
    }

    async fn node_get_volume_stats(
        &self,
        request: Request<NodeGetVolumeStatsRequest>,
    ) -> Reply<NodeGetVolumeStatsResponse> {
        let q = request.into_inner();
        required(&q.volume_id, "volume_id")?;
        // An omitted path is INVALID_ARGUMENT before any lookup (csi-test v5
        // "should fail when no volume path is provided").
        if q.volume_path.is_empty() {
            return Err(invalid("volume_path is required"));
        }
        // csi-test v5.6.0 sends a relative path with a nonexistent volume and
        // expects NOT_FOUND for both stats specs; resolve the volume and the
        // mount before validating the path shape so an unknown volume or an
        // unresolvable path is reported as not-found rather than invalid.
        if !self
            .state
            .lock()
            .await
            .volumes
            .contains_key(&q.volume_id)
        {
            return Err(Status::not_found("volume"));
        }
        let path = match Self::mount_path(&q.volume_path) {
            Ok(path) => path,
            Err(_) => return Err(Status::not_found("DTFS mount not found")),
        };
        if !Self::mount_info(&path)?
            .as_deref()
            .map(is_dtfs)
            .unwrap_or(false)
        {
            return Err(Status::not_found("DTFS mount not found"));
        }
        if !self
            .state
            .lock()
            .await
            .mounts
            .get(&q.volume_path)
            .map(|mount| mount.volume_id == q.volume_id)
            .unwrap_or(false)
        {
            return Err(Status::failed_precondition(
                "volume stats path is not owned by this volume",
            ));
        }
        use std::os::unix::ffi::OsStrExt;
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| invalid("NUL in path"))?;
        let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: cpath is NUL terminated; stats points to writable, suitably aligned storage.
        if unsafe { libc::statvfs(cpath.as_ptr(), stats.as_mut_ptr()) } != 0 {
            return Err(internal(std::io::Error::last_os_error()));
        }
        // SAFETY: successful statvfs initialized every field.
        let s = unsafe { stats.assume_init() };
        Ok(Response::new(NodeGetVolumeStatsResponse {
            usage: statvfs_volume_usage(&s),
            volume_condition: None,
        }))
    }
    async fn node_expand_volume(
        &self,
        _: Request<NodeExpandVolumeRequest>,
    ) -> Reply<NodeExpandVolumeResponse> {
        Err(capabilities::unimplemented_rpc("Node", "NodeExpandVolume"))
    }
    async fn node_get_capabilities(
        &self,
        _: Request<NodeGetCapabilitiesRequest>,
    ) -> Reply<NodeGetCapabilitiesResponse> {
        // Shared with `--print-capabilities` (B11-C4 ledger).
        Ok(Response::new(NodeGetCapabilitiesResponse {
            capabilities: capabilities::NODE_RPC_CAPABILITIES
                .iter()
                .map(|t| NodeServiceCapability {
                    r#type: Some(node_service_capability::Type::Rpc(
                        node_service_capability::Rpc { r#type: *t },
                    )),
                })
                .collect(),
        }))
    }
    async fn node_get_info(&self, _: Request<NodeGetInfoRequest>) -> Reply<NodeGetInfoResponse> {
        Ok(Response::new(NodeGetInfoResponse {
            node_id: self.node_id.clone(),
            max_volumes_per_node: 128,
            accessible_topology: None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ids_are_stable_and_namespace_separated() {
        assert_eq!(id("vol", "x"), id("vol", "x"));
        assert_ne!(id("vol", "x"), id("snap", "x"));
        assert!(!id("vol", "../../etc").contains('/'));
    }
    #[test]
    fn mount_paths_reject_traversal() {
        for p in ["/", "relative", "/var/../etc"] {
            assert!(Driver::mount_path(p).is_err());
        }
        assert!(Driver::mount_path("/var/lib/kubelet/volumes/test").is_ok());
    }
    #[test]
    fn decode_mount_escapes() {
        assert_eq!(decode_mount(r"/a\040b\134c"), "/a b\\c");
    }
    #[test]
    fn statvfs_usage_is_per_path_when_the_mount_is_path_scoped() {
        // The kernel's statfs answers from the queried dentry under
        // statfs_usage=path (prd/csi-per-pv-df.md), so two sibling PV bind
        // mounts of one DTFS mount hand NodeGetVolumeStats different
        // statvfs snapshots.  The driver reports them verbatim: identical
        // total (K-08 1024 TiB) and different used.  A live two-PV check
        // needs a real DTFS mount and lives in tests/kernel/vm-srv; this
        // unit test pins the mapping for synthetic PV snapshots.
        let mut pv_a: libc::statvfs = unsafe { std::mem::zeroed() };
        pv_a.f_bsize = 4096;
        pv_a.f_frsize = 4096;
        pv_a.f_blocks = 1 << 38; // 2^38 * 4 KiB = 2^50 bytes = 1024 TiB
        pv_a.f_bfree = (1 << 38) - 256; // 256 blocks written in PV A
        pv_a.f_bavail = pv_a.f_bfree;
        pv_a.f_files = 1 << 48;
        pv_a.f_ffree = (1 << 48) - 3;
        pv_a.f_favail = pv_a.f_ffree;
        let mut pv_b = unsafe { std::mem::zeroed::<libc::statvfs>() };
        pv_b.f_bsize = 4096;
        pv_b.f_frsize = 4096;
        pv_b.f_blocks = 1 << 38;
        pv_b.f_bfree = 1 << 38; // nothing written in PV B
        pv_b.f_bavail = pv_b.f_bfree;
        pv_b.f_files = 1 << 48;
        pv_b.f_ffree = 1 << 48;
        pv_b.f_favail = pv_b.f_ffree;

        let a = statvfs_volume_usage(&pv_a);
        let b = statvfs_volume_usage(&pv_b);
        assert_eq!(a[0].total, 1 << 50);
        assert_eq!(b[0].total, 1 << 50);
        assert_eq!(a[0].used, 256 * 4096);
        assert_eq!(b[0].used, 0);
        assert_eq!(a[0].unit, 1);
        assert_eq!(a[1].used, 3);
        assert_eq!(b[1].used, 0);
        assert_eq!(a[1].total, 1 << 48);
    }
    #[test]
    fn statvfs_usage_saturates_instead_of_overflowing() {
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        s.f_frsize = u64::MAX / 2;
        s.f_blocks = 4;
        s.f_bfree = 0;
        s.f_bavail = 4;
        let usage = statvfs_volume_usage(&s);
        assert_eq!(usage[0].total, i64::MAX);
        assert_eq!(usage[0].used, i64::MAX);
        assert_eq!(usage[0].available, i64::MAX);
    }
    #[test]
    fn parameters_fail_closed() {
        assert!(validate_parameters(&BTreeMap::from([("driver".into(), "kernel".into())])).is_ok());
        assert!(
            validate_parameters(&BTreeMap::from([("read_percent".into(), "50".into())])).is_err()
        );
        assert!(validate_parameters(&BTreeMap::from([("read_bps".into(), "-1".into())])).is_err());
    }
    #[test]
    fn fuse_transport_parameters_are_allowlisted_and_bounded() {
        for transport in ["raw-http", "raw-batch-http", "raw-rw-batch-http"] {
            let mut params = BTreeMap::from([("data_transport".into(), transport.into())]);
            assert!(validate_parameters(&params).is_ok());
            params.insert("driver".into(), "fuse".into());
            for inflight in ["1", "64"] {
                params.insert("max_inflight".into(), inflight.into());
                assert!(validate_parameters(&params).is_ok());
            }
        }
        for (key, value) in [
            ("data_transport", "json"),
            ("data_transport", "peer-page-write-rw-batch-http"),
            ("max_inflight", "0"),
            ("max_inflight", "65"),
            ("max_inflight", "-1"),
            ("max_inflight", "invalid"),
            ("endpoint", "http://example.test"),
        ] {
            let params = BTreeMap::from([(key.into(), value.into())]);
            assert_eq!(
                validate_parameters(&params).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "{key}={value}"
            );
        }
        for (key, value) in [("data_transport", "raw-http"), ("max_inflight", "1")] {
            let params = BTreeMap::from([
                ("driver".into(), "kernel".into()),
                (key.into(), value.into()),
            ]);
            assert_eq!(
                validate_parameters(&params).unwrap_err().code(),
                tonic::Code::InvalidArgument
            );
        }
    }
    #[test]
    fn fuse_transport_mount_argv_preserves_defaults_and_exact_options() {
        let mut cmd = Command::new("dtfs");
        cmd.arg("mount");
        append_fuse_transport_args(&mut cmd, &BTreeMap::new());
        assert!(cmd.as_std().get_args().eq(["mount"]));

        let params = BTreeMap::from([
            ("data_transport".into(), "raw-rw-batch-http".into()),
            ("max_inflight".into(), "64".into()),
        ]);
        append_fuse_transport_args(&mut cmd, &params);
        assert!(cmd.as_std().get_args().eq([
            "mount",
            "--data-transport",
            "raw-rw-batch-http",
            "--max-inflight",
            "64",
        ]));
    }
    // ---- A01 mount-contract parameter plumbing (QA-001 A01) --------------

    fn contract_args(contract: &MountContract, driver: &str) -> Vec<String> {
        let mut args = Vec::new();
        if let Some(value) = contract.fsync_value(driver) {
            args.extend(["--fsync".to_string(), value.to_string()]);
        }
        if let Some(value) = contract.exclusive_value(driver) {
            args.extend(["--exclusive".to_string(), value.to_string()]);
        }
        if let Some(value) = contract.cache_profile_value(driver) {
            args.extend(["--cache-profile".to_string(), value.to_string()]);
        }
        args
    }

    fn contract(params: &[(&str, &str)]) -> Result<MountContract, Status> {
        let params: BTreeMap<String, String> = params
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        validate_parameters(&params)?;
        MountContract::parse(&params)
    }

    #[test]
    fn contract_parameters_are_accepted_in_plain_and_namespaced_spellings() {
        // Kernel cache-first: fsync=memory + the exclusive claim. The A01
        // probe derives cache_profile=kernel-local-first from exactly the
        // mountinfo options these argv flags make dtfs_show_options echo.
        let c = contract(&[
            ("driver", "kernel"),
            ("fsync", "memory"),
            ("exclusive", "true"),
            ("cache_profile", "memory-first"),
        ])
        .unwrap();
        assert_eq!(
            contract_args(&c, "kernel"),
            ["--fsync", "memory", "--exclusive", "true"]
        );
        // The same contract through the namespaced aliases, and memory-first
        // deriving the fsync/claim pair when it is not spelled out.
        let c = contract(&[
            ("driver", "kernel"),
            ("dtfs.io/cache-profile", "memory-first"),
        ])
        .unwrap();
        assert_eq!(
            contract_args(&c, "kernel"),
            ["--fsync", "memory", "--exclusive", "true"]
        );
        let c = contract(&[
            ("driver", "kernel"),
            ("dtfs.io/fsync", "durable"),
            ("dtfs.io/exclusive", "false"),
            ("cache-profile", "compat"),
        ])
        .unwrap();
        assert_eq!(
            contract_args(&c, "kernel"),
            ["--fsync", "durable", "--exclusive", "false"]
        );
        // FUSE profiles pass through as --cache-profile; fsync=durable is the
        // FUSE default and needs no flag (the CLI rejects --fsync on FUSE).
        let c = contract(&[
            ("driver", "fuse"),
            ("cache_profile", "isolated-writeback"),
            ("exclusive", "true"),
            ("fsync", "durable"),
        ])
        .unwrap();
        assert_eq!(
            contract_args(&c, "fuse"),
            [
                "--exclusive",
                "true",
                "--cache-profile",
                "isolated-writeback"
            ]
        );
        for profile in ["compat", "isolated-cache"] {
            let c = contract(&[("driver", "fuse"), ("cache_profile", profile)]).unwrap();
            assert_eq!(contract_args(&c, "fuse"), ["--cache-profile", profile]);
        }
    }

    #[test]
    fn contract_defaults_leave_the_mount_argv_untouched() {
        assert!(validate_parameters(&BTreeMap::new()).is_ok());
        let c = MountContract::parse(&BTreeMap::new()).unwrap();
        for driver in ["fuse", "kernel", "bind"] {
            assert!(contract_args(&c, driver).is_empty(), "{driver}");
        }
    }

    #[test]
    fn kernel_contract_argv_matches_the_a01_mountinfo_tuple() {
        // a01_probe.py:extract_contract reads mountinfo `fsync=memory`
        // (absent => durable), `exclusive=1` (absent => shared) and derives
        // cache_profile=kernel-local-first only when both are set. A kernel
        // memory-first volume must therefore stage with exactly these flags.
        let c = contract(&[("driver", "kernel"), ("cache_profile", "memory-first")]).unwrap();
        assert_eq!(c.fsync_value("kernel"), Some("memory"));
        assert_eq!(c.exclusive_value("kernel"), Some("true"));
        assert_eq!(c.cache_profile_value("kernel"), None);
        // A default kernel mount flags nothing and stays durable+shared
        // (kernel-page-cache), the pre-contract behavior.
        let default = MountContract::default();
        assert_eq!(default.fsync_value("kernel"), None);
        assert_eq!(default.exclusive_value("kernel"), None);
        assert_eq!(default.cache_profile_value("kernel"), None);
    }

    #[test]
    fn contract_parameters_fail_closed() {
        let cases: Vec<(Vec<(&str, &str)>, &str)> = vec![
            (vec![("fsync", "yes")], "fsync must be durable or memory"),
            (
                vec![("exclusive", "maybe")],
                "exclusive must be true or false",
            ),
            (
                vec![("cache_profile", "writeback")],
                "cache_profile must be compat",
            ),
            (
                vec![("dtfs.io/cache-profile", "writeback")],
                "cache_profile must be compat",
            ),
            (
                vec![("fsync", "memory"), ("dtfs.io/fsync", "memory")],
                "duplicate mount-contract parameter",
            ),
            (
                vec![
                    ("driver", "kernel"),
                    ("cache_profile", "isolated-writeback"),
                ],
                "requires driver=fuse",
            ),
            (
                vec![("driver", "fuse"), ("cache_profile", "memory-first")],
                "requires driver=kernel",
            ),
            (
                vec![("driver", "fuse"), ("fsync", "memory")],
                "kernel-only mode",
            ),
            (
                vec![("driver", "fuse"), ("exclusive", "true")],
                "requires cache_profile=isolated-writeback",
            ),
            (
                vec![
                    ("driver", "kernel"),
                    ("cache_profile", "memory-first"),
                    ("fsync", "durable"),
                ],
                "requires fsync=memory",
            ),
            (
                vec![
                    ("driver", "kernel"),
                    ("cache_profile", "memory-first"),
                    ("exclusive", "false"),
                ],
                "requires exclusive=true",
            ),
            (
                vec![("driver", "bind"), ("exclusive", "true")],
                "cannot express",
            ),
        ];
        for (params, needle) in cases {
            let params: BTreeMap<String, String> = params
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect();
            let error = validate_parameters(&params).unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument, "{params:?}");
            assert!(
                error.message().contains(needle),
                "{params:?}: {}",
                error.message()
            );
        }
    }

    #[test]
    fn staged_fuse_transport_requires_exact_parameters_on_retry() {
        let params = BTreeMap::from([
            ("data_transport".into(), "raw-batch-http".into()),
            ("max_inflight".into(), "8".into()),
        ]);
        let stage = MountRecord {
            driver: "fuse".into(),
            parameters: params.clone(),
            volume_id: "vol-x".into(),
            source: "/volumes/vol-x".into(),
            readonly: false,
            kind: "stage".into(),
        };
        assert!(stage.owns_stage("vol-x", "/volumes/vol-x", "fuse", &params));
        assert!(!stage.owns_stage("vol-x", "/volumes/vol-x", "fuse", &BTreeMap::new()));
        for (key, value) in [("data_transport", "raw-http"), ("max_inflight", "9")] {
            let mut changed = params.clone();
            changed.insert(key.into(), value.into());
            assert!(!stage.owns_stage("vol-x", "/volumes/vol-x", "fuse", &changed));
        }
    }
    #[test]
    fn native_parameters_do_not_redirect_credentials_or_accept_invalid_limits() {
        let native = BTreeMap::from([
            ("driver".into(), "kernel".into()),
            ("rpc_slots".into(), "8".into()),
            ("cache_bytes".into(), "67108864".into()),
        ]);
        assert!(validate_parameters(&native).is_ok());
        for (key, value) in [
            ("kernel_server", "10.1.1.1:9"),
            ("guard_binary", "/tmp/guard"),
            ("read_bps", "-1"),
            ("write_percent", "101"),
            ("rpc_slots", "65"),
            ("cache_bytes", "1"),
        ] {
            let mut invalid = native.clone();
            invalid.insert(key.into(), value.into());
            assert!(validate_parameters(&invalid).is_err(), "accepted {key}");
        }
        assert!(validate_parameters(&BTreeMap::from([("rpc_slots".into(), "8".into())])).is_err());
    }
    #[test]
    fn native_and_fuse_mount_types_cannot_impersonate_each_other() {
        assert!(matches_driver("kernel", "dtfs"));
        assert!(matches_driver("fuse", "fuse.dtfs"));
        assert!(matches_driver("bind", "dtfs"));
        assert!(!matches_driver("bind", "fuse.dtfs"));
        for (driver, fs) in [
            ("kernel", "fuse.dtfs"),
            ("fuse", "dtfs"),
            ("fuse", "fuse.dtfs-fake"),
            ("kernel", "ext4"),
        ] {
            assert!(!matches_driver(driver, fs));
        }
        let old: MountRecord = serde_json::from_value(json!({"volume_id":"vol-x", "source":"/volumes/vol-x", "readonly":false, "kind":"stage"})).unwrap();
        assert_eq!(old.driver, "fuse");
        assert!(old.parameters.is_empty());
    }
    #[test]
    fn percentage_rate_uses_minimum() {
        let p = BTreeMap::from([
            ("link_capacity_bps".into(), "20000000000".into()),
            ("read_percent".into(), "50".into()),
            ("read_bps".into(), "1000".into()),
        ]);
        assert_eq!(effective_rate(&p, "read").unwrap(), Some(1000));
        let zero = BTreeMap::from([("read_bps".into(), "0".into())]);
        assert_eq!(effective_rate(&zero, "read").unwrap(), Some(0));
    }
    #[test]
    fn block_mode_is_rejected() {
        assert!(capabilities(&[VolumeCapability {
            access_type: Some(volume_capability::AccessType::Block(Default::default())),
            access_mode: Some(volume_capability::AccessMode { mode: 1 })
        }])
        .is_err());
    }
    #[test]
    fn volume_handles_accept_legacy_and_csidata_forms() {
        let legacy = format!("vol-{}", "Ab12".repeat(16));
        assert!(is_legacy_volume_id(&legacy));
        assert_eq!(volume_root(&legacy), Some(format!("/volumes/{legacy}")));
        assert_eq!(
            volume_root("csidata:Kf7QaZ2m").as_deref(),
            Some("/.csidata/Kf7QaZ2m")
        );
        assert_eq!(
            volume_root("csidata:abcd1234").as_deref(),
            Some("/.csidata/abcd1234")
        );
        let bad = [
            String::new(),
            "vol-".into(),
            format!("vol-{}", "g".repeat(64)),
            format!("vol-{}", "0".repeat(63)),
            "csidata:".into(),
            "csidata:short".into(),
            "csidata:toolong12".into(),
            "csidata:abcd-234".into(),
            "csidata:abcd 234".into(),
            "csidata:abcd/234".into(),
        ];
        for handle in &bad {
            assert_eq!(volume_root(handle), None, "{handle:?}");
        }
    }
    #[test]
    fn csidata_parameters_are_allowlisted_and_data_plane_bound() {
        let kernel = BTreeMap::from([
            ("csidata".into(), "true".into()),
            ("driver".into(), "kernel".into()),
        ]);
        assert!(validate_parameters(&kernel).is_ok());
        let bind = BTreeMap::from([
            ("csidata".into(), "true".into()),
            ("driver".into(), "bind".into()),
            ("bind_base".into(), "/srv/dtfs/.csidata".into()),
        ]);
        assert!(validate_parameters(&bind).is_ok());
        let mut with_snap = kernel.clone();
        with_snap.insert("snap-from".into(), "snap-abc".into());
        assert!(validate_parameters(&with_snap).is_ok());
        // The empty placeholder rendered into the StorageClass is legal too.
        assert!(
            validate_parameters(&BTreeMap::from([("snap-from".into(), String::new())])).is_ok()
        );
        assert!(validate_parameters(&BTreeMap::from([("csidata".into(), "false".into())])).is_ok());
        for value in ["yes", "TRUE", ""] {
            let params = BTreeMap::from([("csidata".into(), value.into())]);
            assert_eq!(
                validate_parameters(&params).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "csidata={value:?}"
            );
        }
        // The `.csidata` layout is kernel-only; the FUSE default is refused.
        assert_eq!(
            validate_parameters(&BTreeMap::from([("csidata".into(), "true".into())]))
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            validate_parameters(&BTreeMap::from([
                ("csidata".into(), "true".into()),
                ("driver".into(), "fuse".into()),
            ]))
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument
        );
    }
    #[test]
    fn csidata_volume_context_reports_subdir_and_provenance() {
        let record = VolumeRecord {
            id: "csidata:Kf7QaZ2m".into(),
            name: "pvc".into(),
            path: "/.csidata/Kf7QaZ2m".into(),
            capacity: 0,
            parameters: BTreeMap::from([
                ("csidata".into(), "true".into()),
                ("driver".into(), "kernel".into()),
            ]),
            source: String::new(),
            ready: true,
        };
        let plain = volume(&record);
        assert_eq!(
            plain.volume_context.get("subdir").map(String::as_str),
            Some("/.csidata/Kf7QaZ2m")
        );
        assert!(plain.content_source.is_none());
        let cloned = VolumeRecord {
            id: "csidata:Zz9Yy8Xx".into(),
            source: "/.csidata/Kf7QaZ2m".into(),
            ..record
        };
        match volume(&cloned).content_source.and_then(|s| s.r#type) {
            Some(volume_content_source::Type::Volume(v)) => {
                assert_eq!(v.volume_id, "csidata:Kf7QaZ2m")
            }
            other => panic!("expected volume provenance, got {other:?}"),
        }
    }
    #[tokio::test]
    async fn rollback_keeps_the_record_when_cleanup_fails_and_retry_succeeds() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let quota_failures = Arc::new(AtomicUsize::new(1));
        let quota_failures_server = quota_failures.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let quota_failures_conn = quota_failures_server.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 4096];
                    let header_end = loop {
                        let n = socket.read(&mut buf).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        request.extend_from_slice(&buf[..n]);
                        if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let headers = String::from_utf8_lossy(&request[..header_end]).to_string();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.split_once(':').and_then(|(name, value)| {
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                        })
                        .unwrap_or(0);
                    while request.len() < header_end + length {
                        let n = socket.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        request.extend_from_slice(&buf[..n]);
                    }
                    let body: serde_json::Value =
                        serde_json::from_slice(&request[header_end..header_end + length]).unwrap();
                    let op = body["op"].as_str().unwrap_or_default();
                    let failure = match op {
                        "stat" => Some((2, "missing")),
                        "quota_set"
                            if quota_failures_conn
                                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                                    left.checked_sub(1)
                                })
                                .is_ok() =>
                        {
                            Some((122, "quota below usage"))
                        }
                        "remove_tree" => Some((5, "cleanup denied")),
                        _ => None,
                    };
                    let response = match failure {
                        Some((code, message)) => {
                            json!({"ok": false, "error": {"code": code, "message": message}})
                        }
                        None => json!({"ok": true, "result": {}}),
                    };
                    let body = serde_json::to_vec(&response).unwrap();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    socket.write_all(head.as_bytes()).await.unwrap();
                    socket.write_all(&body).await.unwrap();
                });
            }
        });
        let root = std::env::temp_dir().join(format!("dtfs-csi-rollback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let token_file = root.join("token");
        std::fs::write(&token_file, "test-token\n").unwrap();
        let state_file = root.join("state.json");
        let driver = Driver::open(
            state_file.clone(),
            endpoint,
            token_file,
            "node".into(),
            PathBuf::from("/bin/true"),
        )
        .unwrap();
        let request = || CreateVolumeRequest {
            name: "rollback-retry".into(),
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0,
            }),
            volume_capabilities: vec![VolumeCapability {
                access_type: Some(volume_capability::AccessType::Mount(Default::default())),
                access_mode: Some(volume_capability::AccessMode { mode: 1 }),
            }],
            ..Default::default()
        };
        let error = <Driver as controller_server::Controller>::create_volume(
            &driver,
            Request::new(request()),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::ResourceExhausted);
        let vid = id("vol", "rollback-retry");
        let registry: Registry =
            serde_json::from_slice(&std::fs::read(&state_file).unwrap()).unwrap();
        let record = registry
            .volumes
            .get(&vid)
            .expect("a failed cleanup must retain the record");
        assert!(!record.ready);
        // The retained record lets the same name resume and converge instead
        // of hitting the orphan-adoption refusal.
        let volume = <Driver as controller_server::Controller>::create_volume(
            &driver,
            Request::new(request()),
        )
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
        assert_eq!(volume.volume_id, vid);
        let registry: Registry =
            serde_json::from_slice(&std::fs::read(&state_file).unwrap()).unwrap();
        assert!(registry.volumes.get(&vid).unwrap().ready);
        let _ = std::fs::remove_dir_all(&root);
    }

    struct FakeExec {
        calls: std::sync::Mutex<Vec<Vec<OsString>>>,
        fail: bool,
    }

    impl FakeExec {
        fn new(fail: bool) -> Self {
            Self {
                calls: std::sync::Mutex::new(Vec::new()),
                fail,
            }
        }
        fn calls(&self) -> Vec<Vec<OsString>> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl CommandExec for FakeExec {
        fn run<'a>(&'a self, argv: Vec<OsString>) -> ExecFuture<'a> {
            self.calls.lock().unwrap().push(argv);
            let fail = self.fail;
            Box::pin(async move {
                if fail {
                    Err(Status::internal("exec failed"))
                } else {
                    Ok(())
                }
            })
        }
    }

    #[tokio::test]
    async fn bind_command_executor_covers_argv_rollback_and_failure_paths() {
        let plan = BindPlan {
            source: PathBuf::from("/base/Ab3dE9xZ"),
        };
        let target = Path::new("/stage");

        let exec = FakeExec::new(false);
        run_bind_mount(&exec, &plan, target, |_| Ok(Some("dtfs".into())))
            .await
            .unwrap();
        assert_eq!(
            exec.calls(),
            vec![vec![
                OsString::from("mount"),
                OsString::from("--bind"),
                OsString::from("/base/Ab3dE9xZ"),
                OsString::from("/stage"),
            ]]
        );

        // A mount that does not show dtfs is rolled back with umount.
        let exec = FakeExec::new(false);
        let error = run_bind_mount(&exec, &plan, target, |_| Ok(Some("ext4".into())))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            exec.calls(),
            vec![
                vec![
                    OsString::from("mount"),
                    OsString::from("--bind"),
                    OsString::from("/base/Ab3dE9xZ"),
                    OsString::from("/stage"),
                ],
                vec![OsString::from("umount"), OsString::from("/stage")],
            ]
        );

        // A failing executor stops before the mountinfo probe.
        let exec = FakeExec::new(true);
        let error = run_bind_mount(&exec, &plan, target, |_| {
            panic!("probe must not run after an exec failure")
        })
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Internal);
        assert_eq!(exec.calls().len(), 1);

        let exec = FakeExec::new(false);
        run_bind_unmount(&exec, target).await.unwrap();
        assert_eq!(
            exec.calls(),
            vec![vec![OsString::from("umount"), OsString::from("/stage")]]
        );
    }

    #[tokio::test]
    async fn local_driver_starts_without_a_token_and_probes_ready() {
        let root = std::env::temp_dir().join(format!("dtfs-csi-local-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let driver = Driver::open_local(
            root.join("state.json"),
            "node-a".into(),
            PathBuf::from("/bin/true"),
        )
        .unwrap();
        let ready =
            <Driver as identity_server::Identity>::probe(&driver, Request::new(ProbeRequest {}))
                .await
                .unwrap()
                .into_inner()
                .ready;
        assert_eq!(ready, Some(true), "bind-only nodes are ready without HTTP");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn kernel_stage_without_http_backend_fails_with_a_clear_error() {
        let root =
            std::env::temp_dir().join(format!("dtfs-csi-local-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let driver = Driver::open_local(
            root.join("state.json"),
            "node-a".into(),
            PathBuf::from("/bin/true"),
        )
        .unwrap();
        let id8 = "Kf7QaZ2m";
        let request = NodeStageVolumeRequest {
            volume_id: format!("csidata:{id8}"),
            staging_target_path: root.join("stage").to_string_lossy().into_owned(),
            volume_capability: Some(VolumeCapability {
                access_type: Some(volume_capability::AccessType::Mount(Default::default())),
                access_mode: Some(volume_capability::AccessMode { mode: 1 }),
            }),
            volume_context: [
                ("subdir".to_string(), format!("/.csidata/{id8}")),
                ("driver".to_string(), "kernel".to_string()),
                ("csidata".to_string(), "true".to_string()),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        let error =
            <Driver as node_server::Node>::node_stage_volume(&driver, Request::new(request))
                .await
                .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(
            error.message().contains("DTFS_ENDPOINT"),
            "{}",
            error.message()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bind_plan_validates_base_and_id8_and_builds_bind_argv() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("dtfs-csi-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let base = root.join("base");
        std::fs::create_dir_all(base.join("Kf7QaZ2m")).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mountinfo = format!("36 25 0:32 / {} rw - dtfs dtfs rw\n", root.display());
        let no_profiles = BTreeMap::new();
        let mut params =
            BTreeMap::from([("bind_base".into(), base.to_string_lossy().into_owned())]);
        let plan = bind_plan_from(
            "csidata:Kf7QaZ2m",
            "/.csidata/Kf7QaZ2m",
            &params,
            None,
            &no_profiles,
            &mountinfo,
        )
        .unwrap();
        assert_eq!(plan.source, base.join("Kf7QaZ2m"));
        // A literal host path under the base is accepted too.
        let host_subdir = base.join("Kf7QaZ2m");
        let plan = bind_plan_from(
            "csidata:Kf7QaZ2m",
            &host_subdir.to_string_lossy(),
            &params,
            None,
            &no_profiles,
            &mountinfo,
        )
        .unwrap();
        assert_eq!(plan.source, host_subdir);
        assert_eq!(
            bind_mount_argv(&plan.source, Path::new("/stage")),
            vec![
                std::ffi::OsString::from("--bind"),
                plan.source.as_os_str().to_owned(),
                std::ffi::OsString::from("/stage"),
            ]
        );
        // Environment base is used when the parameter is absent.
        let env_plan = bind_plan_from(
            "csidata:Kf7QaZ2m",
            "/.csidata/Kf7QaZ2m",
            &BTreeMap::new(),
            Some(&base.to_string_lossy()),
            &no_profiles,
            &mountinfo,
        )
        .unwrap();
        assert_eq!(env_plan.source, base.join("Kf7QaZ2m"));

        for (volume_id, subdir, base_value, info) in [
            (
                "vol-x",
                "/.csidata/Kf7QaZ2m",
                base.to_string_lossy().into_owned(),
                mountinfo.clone(),
            ),
            (
                "csidata:short",
                "/.csidata/Kf7QaZ2m",
                base.to_string_lossy().into_owned(),
                mountinfo.clone(),
            ),
            (
                "csidata:Kf7QaZ2m",
                "/.csidata/Other123",
                base.to_string_lossy().into_owned(),
                mountinfo.clone(),
            ),
            (
                "csidata:Kf7QaZ2m",
                "/etc/passwd",
                base.to_string_lossy().into_owned(),
                mountinfo.clone(),
            ),
            (
                "csidata:Kf7QaZ2m",
                "/.csidata/Kf7QaZ2m",
                "/srv/../etc".into(),
                mountinfo.clone(),
            ),
            (
                "csidata:Kf7QaZ2m",
                "/.csidata/Kf7QaZ2m",
                base.to_string_lossy().into_owned(),
                "36 25 0:32 / /tmp rw - ext4 /dev/vda1 rw\n".into(),
            ),
        ] {
            params.insert("bind_base".into(), base_value.clone());
            assert!(
                bind_plan_from(volume_id, subdir, &params, None, &no_profiles, &info).is_err(),
                "{volume_id} {subdir} {base_value}"
            );
        }
        // Missing source directory is a failed precondition.
        params.insert("bind_base".into(), base.to_string_lossy().into_owned());
        std::fs::remove_dir_all(base.join("Kf7QaZ2m")).unwrap();
        assert!(bind_plan_from(
            "csidata:Kf7QaZ2m",
            "/.csidata/Kf7QaZ2m",
            &params,
            None,
            &no_profiles,
            &mountinfo
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bind_profiles_resolve_multiple_mounts_and_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "dtfs-csi-profiles-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let eph_mount = root.join("dtfs");
        let bos_mount = root.join("dtfs-bos");
        let eph_base = eph_mount.join(".csidata");
        let bos_base = bos_mount.join(".csidata");
        std::fs::create_dir_all(eph_base.join("EphVol01")).unwrap();
        std::fs::create_dir_all(bos_base.join("BosVol02")).unwrap();
        std::fs::set_permissions(&eph_base, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&bos_base, std::fs::Permissions::from_mode(0o700)).unwrap();

        let spec = format!(
            "ephemeral={},bos={}",
            eph_base.display(),
            bos_base.display()
        );
        let profiles = parse_bind_profiles(&spec).unwrap();
        assert_eq!(profiles.len(), 2);

        let mountinfo = format!(
            "36 25 0:32 / {} rw - dtfs dtfs rw\n\
             37 25 0:33 / {} rw - dtfs dtfs rw\n",
            eph_mount.display(),
            bos_mount.display()
        );
        let bos_params = BTreeMap::from([
            ("driver".into(), "bind".into()),
            ("csidata".into(), "true".into()),
            ("bind_profile".into(), "bos".into()),
        ]);
        assert!(validate_parameters(&bos_params).is_ok());
        let bos_plan = bind_plan_from(
            "csidata:BosVol02",
            "/.csidata/BosVol02",
            &bos_params,
            Some(&eph_base.to_string_lossy()),
            &profiles,
            &mountinfo,
        )
        .unwrap();
        assert_eq!(bos_plan.source, bos_base.join("BosVol02"));

        let eph_params = BTreeMap::from([
            ("driver".into(), "bind".into()),
            ("csidata".into(), "true".into()),
            ("bind_profile".into(), "ephemeral".into()),
        ]);
        let eph_plan = bind_plan_from(
            "csidata:EphVol01",
            "/.csidata/EphVol01",
            &eph_params,
            None,
            &profiles,
            &mountinfo,
        )
        .unwrap();
        assert_eq!(eph_plan.source, eph_base.join("EphVol01"));

        // Unknown profile fails closed with InvalidArgument.
        let unknown = BTreeMap::from([("bind_profile".into(), "missing".into())]);
        let err = bind_plan_from(
            "csidata:BosVol02",
            "/.csidata/BosVol02",
            &unknown,
            None,
            &profiles,
            &mountinfo,
        )
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // Profile not covered by a live dtfs mount fails closed.
        let only_eph_mountinfo = format!("36 25 0:32 / {} rw - dtfs dtfs rw\n", eph_mount.display());
        let err = bind_plan_from(
            "csidata:BosVol02",
            "/.csidata/BosVol02",
            &bos_params,
            None,
            &profiles,
            &only_eph_mountinfo,
        )
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);

        // Non-0700 base directory fails closed.
        std::fs::set_permissions(&bos_base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = bind_plan_from(
            "csidata:BosVol02",
            "/.csidata/BosVol02",
            &bos_params,
            None,
            &profiles,
            &mountinfo,
        )
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        std::fs::set_permissions(&bos_base, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Malformed DTFS_CSI_BIND_PROFILES fail closed.
        for bad in [
            "bos",
            "bos=",
            "bad/name=/srv/dtfs/.csidata",
            "bos=/srv/../etc",
            "bos=relative/path",
            "bos=/srv/dtfs/.csidata/",
            "bos=/srv/dtfs/.csidata,bos=/srv/dtfs-bos/.csidata",
        ] {
            assert_eq!(
                parse_bind_profiles(bad).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "{bad:?}"
            );
        }

        // Parameter validation rejects bind_profile on non-bind drivers and with bind_base.
        for bad_params in [
            BTreeMap::from([
                ("driver".into(), "kernel".into()),
                ("bind_profile".into(), "bos".into()),
            ]),
            BTreeMap::from([
                ("driver".into(), "bind".into()),
                ("bind_profile".into(), "bos".into()),
                ("bind_base".into(), "/srv/dtfs-bos/.csidata".into()),
            ]),
            BTreeMap::from([
                ("driver".into(), "bind".into()),
                ("bind_profile".into(), "bad/profile".into()),
            ]),
        ] {
            assert_eq!(
                validate_parameters(&bad_params).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "{bad_params:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn kernel_optional_mount_parameters_validate_and_build_argv() {
        let params = BTreeMap::from([
            ("driver".into(), "kernel".into()),
            ("csidata".into(), "true".into()),
            ("local_meta".into(), "true".into()),
            ("rpc_slots".into(), "32".into()),
            ("cache_bytes".into(), "268435456".into()),
        ]);
        assert!(validate_parameters(&params).is_ok());
        let contract = MountContract::parse(&params).unwrap();
        assert_eq!(contract.local_meta_value("kernel"), Some("true"));
        assert_eq!(contract.local_meta_value("fuse"), None);
        let mut cmd = Command::new("dtfs");
        cmd.arg("mount");
        append_kernel_mount_args(&mut cmd, &contract, &params);
        assert!(cmd.as_std().get_args().eq([
            "mount",
            "--rpc-slots",
            "32",
            "--local-meta",
            "true",
        ]));

        // Default kernel params add no extra kernel args.
        let empty = BTreeMap::new();
        let mut default_cmd = Command::new("dtfs");
        default_cmd.arg("mount");
        append_kernel_mount_args(&mut default_cmd, &MountContract::default(), &empty);
        assert!(default_cmd.as_std().get_args().eq(["mount"]));

        // owns_stage distinguishes local_meta, rpc_slots, cache_bytes, and bind_profile.
        let stage = MountRecord {
            driver: "kernel".into(),
            parameters: params.clone(),
            volume_id: "csidata:Kf7QaZ2m".into(),
            source: "/.csidata/Kf7QaZ2m".into(),
            readonly: false,
            kind: "stage".into(),
        };
        assert!(stage.owns_stage("csidata:Kf7QaZ2m", "/.csidata/Kf7QaZ2m", "kernel", &params));
        for (key, value) in [
            ("local_meta", "false"),
            ("rpc_slots", "16"),
            ("cache_bytes", "67108864"),
        ] {
            let mut changed = params.clone();
            changed.insert(key.into(), value.into());
            assert!(!stage.owns_stage(
                "csidata:Kf7QaZ2m",
                "/.csidata/Kf7QaZ2m",
                "kernel",
                &changed
            ));
        }

        // statfs_usage is explicitly refused fail-closed (unsupported by dtfs CLI).
        for driver in ["kernel", "bind", "fuse"] {
            let bad = BTreeMap::from([
                ("driver".into(), driver.into()),
                ("statfs_usage".into(), "path".into()),
            ]);
            let err = validate_parameters(&bad).unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
            assert!(err.message().contains("statfs_usage"), "{}", err.message());
        }
        // local_meta is kernel-only and must be true|false.
        for bad in [
            BTreeMap::from([
                ("driver".into(), "kernel".into()),
                ("local_meta".into(), "on".into()),
            ]),
            BTreeMap::from([
                ("driver".into(), "fuse".into()),
                ("local_meta".into(), "true".into()),
            ]),
            BTreeMap::from([
                ("driver".into(), "bind".into()),
                ("local_meta".into(), "true".into()),
            ]),
            BTreeMap::from([
                ("driver".into(), "bind".into()),
                ("cache_bytes".into(), "67108864".into()),
            ]),
        ] {
            assert_eq!(
                validate_parameters(&bad).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn bind_base_parameter_fails_closed() {
        for bad in ["relative", "/", "//", "/srv/../etc", "/srv/dtfs/"] {
            let params = BTreeMap::from([
                ("csidata".into(), "true".into()),
                ("driver".into(), "bind".into()),
                ("bind_base".into(), bad.into()),
            ]);
            assert!(validate_parameters(&params).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn encoded_authority_probe_reaches_the_csi_service_through_the_guard() {
        use prost::Message;
        let root = std::env::temp_dir().join(format!("dtfs-csi-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let driver = Driver::open_local(
            root.join("state.json"),
            "node-a".into(),
            PathBuf::from("/bin/true"),
        )
        .unwrap();
        let public = root.join("csi.sock");
        let internal_dir = root.join("internal");
        let internal = crate::udsguard::internal_socket(&internal_dir, &public).unwrap();
        let listener = crate::udsguard::bind_private_socket(&internal)
            .await
            .unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(identity_server::IdentityServer::new(driver))
                .serve_with_incoming_shutdown(
                    tokio_stream::wrappers::UnixListenerStream::new(listener),
                    crate::udsguard::wait_for_shutdown(stop_rx.clone()),
                ),
        );
        let proxy = tokio::spawn(crate::udsguard::serve_proxy(
            public.clone(),
            internal.clone(),
            0o600,
            crate::udsguard::wait_for_shutdown(stop_rx),
        ));
        for _ in 0..100 {
            if public.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let data = crate::udsguard::raw_h2::unary(
            &public,
            "%2Fvar%2Flib%2Fkubelet%2Fplugins_registry%2Fcsi.sock",
            "/csi.v1.Identity/Probe",
            &[],
        )
        .await
        .expect("guarded Probe");
        let probe = ProbeResponse::decode(&data[5..]).expect("ProbeResponse");
        assert_eq!(probe.ready, Some(true));

        let _ = stop_tx.send(true);
        let server_result = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("csi server hung")
            .expect("csi task panicked");
        assert!(server_result.is_ok(), "{server_result:?}");
        let proxy_result = tokio::time::timeout(Duration::from_secs(10), proxy)
            .await
            .expect("proxy hung")
            .expect("proxy task panicked");
        assert!(proxy_result.is_ok(), "{proxy_result:?}");
        assert!(!public.exists(), "public guard socket must be removed");
        assert!(
            !internal.starts_with(crate::udsguard::KUBELET_PLUGINS_REGISTRY),
            "private socket must not live in the kubelet watch dir"
        );
        crate::udsguard::cleanup_internal(&internal);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn random_id8_draws_eight_alphanumerics() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..64 {
            let id = random_id8().unwrap();
            assert!(is_id8(&id), "{id}");
            seen.insert(id);
        }
        assert!(seen.len() > 1, "the CSPRNG must not be constant");
    }

    // ---- H5: bounded mount-child reaping and the degraded-node gate ------

    fn test_driver(tag: &str) -> Driver {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-csi-h5-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Driver::open_local(
            dir.join("registry.json"),
            "node-a".into(),
            "/bin/true".into(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn degraded_node_fails_mount_rpcs_fast() {
        let driver = test_driver("degraded");
        driver.degraded.store(true, Ordering::SeqCst);
        let status = node_server::Node::node_stage_volume(
            &driver,
            Request::new(NodeStageVolumeRequest::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
        let status = node_server::Node::node_publish_volume(
            &driver,
            Request::new(NodePublishVolumeRequest::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
        let status = node_server::Node::node_unstage_volume(
            &driver,
            Request::new(NodeUnstageVolumeRequest::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
        let status = node_server::Node::node_unpublish_volume(
            &driver,
            Request::new(NodeUnpublishVolumeRequest::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
    }

    #[tokio::test]
    async fn reap_child_bounded_reaps_a_killable_child() {
        let mut cmd = Command::new("sleep");
        cmd.arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let child = cmd.spawn().unwrap();
        let degraded = Arc::new(AtomicBool::new(false));
        let started = std::time::Instant::now();
        reap_child_bounded(child, degraded.clone(), "test child".into()).await;
        assert!(!degraded.load(Ordering::SeqCst));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "bounded reap must not wait for the child's natural lifetime"
        );
    }

    // ---- A3-29: the registry file exists from the first start ------------

    #[test]
    fn local_driver_seeds_an_empty_registry_file() {
        let driver = test_driver("seed-registry");
        let path = driver.state_file.clone();
        assert!(
            path.exists(),
            "Driver::open_local must seed registry.json so the operator delete gate can read it"
        );
        let registry: Registry = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(registry.mounts.is_empty());
        assert!(registry.volumes.is_empty());
    }

    // ---- H6: keyed locks keep slow RPCs off the registry -----------------

    #[tokio::test]
    async fn keyed_locks_serialize_only_the_same_key() {
        let driver = test_driver("op-locks");
        let first = driver.op_lock("vol:x");
        let guard = first.lock().await;
        let other = driver.op_lock("vol:y");
        tokio::time::timeout(Duration::from_millis(100), other.lock())
            .await
            .expect("different keys must not serialize");
        let same = driver.op_lock("vol:x");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), same.lock())
                .await
                .is_err(),
            "the same key must serialize"
        );
        drop(guard);
        tokio::time::timeout(Duration::from_millis(100), same.lock())
            .await
            .expect("the same key frees after the holder drops");
    }

    #[tokio::test]
    async fn slow_rpc_on_one_volume_does_not_block_registry_reads() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 4096];
                    let header_end = loop {
                        let n = socket.read(&mut buf).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        request.extend_from_slice(&buf[..n]);
                        if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let headers = String::from_utf8_lossy(&request[..header_end]).to_string();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.split_once(':').and_then(|(name, value)| {
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                        })
                        .unwrap_or(0);
                    while request.len() < header_end + length {
                        let n = socket.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        request.extend_from_slice(&buf[..n]);
                    }
                    let body: serde_json::Value =
                        serde_json::from_slice(&request[header_end..header_end + length]).unwrap();
                    let op = body["op"].as_str().unwrap_or_default();
                    // Delay the backend identity probe: with the registry
                    // mutex held across RPCs this would stall every other RPC.
                    if op == "stat" {
                        tokio::time::sleep(Duration::from_millis(600)).await;
                    }
                    let response = if op == "stat" {
                        json!({"ok": false, "error": {"code": 2, "message": "missing"}})
                    } else {
                        json!({"ok": true, "result": {}})
                    };
                    let body = serde_json::to_vec(&response).unwrap();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    socket.write_all(head.as_bytes()).await.unwrap();
                    socket.write_all(&body).await.unwrap();
                });
            }
        });
        let root = std::env::temp_dir().join(format!(
            "dtfs-csi-h6-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let token_file = root.join("token");
        std::fs::write(&token_file, "test-token\n").unwrap();
        let driver = Driver::open(
            root.join("state.json"),
            endpoint,
            token_file,
            "node".into(),
            PathBuf::from("/bin/true"),
        )
        .unwrap();
        let request = || CreateVolumeRequest {
            name: "slow-volume".into(),
            capacity_range: Some(CapacityRange {
                required_bytes: 0,
                limit_bytes: 0,
            }),
            volume_capabilities: vec![VolumeCapability {
                access_type: Some(volume_capability::AccessType::Mount(Default::default())),
                access_mode: Some(volume_capability::AccessMode { mode: 1 }),
            }],
            ..Default::default()
        };
        let creating = {
            let driver = driver.clone();
            tokio::spawn(async move {
                <Driver as controller_server::Controller>::create_volume(
                    &driver,
                    Request::new(request()),
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        // H6 regression: the registry read must not queue behind the in-flight
        // create's slow stat RPC.
        let started = std::time::Instant::now();
        let listed = <Driver as controller_server::Controller>::list_volumes(
            &driver,
            Request::new(ListVolumesRequest::default()),
        )
        .await
        .unwrap();
        let elapsed = started.elapsed();
        assert!(listed.into_inner().entries.is_empty());
        assert!(
            elapsed < Duration::from_millis(300),
            "registry read blocked for {elapsed:?} behind a slow provisioning RPC"
        );
        let created = creating
            .await
            .unwrap()
            .unwrap()
            .into_inner()
            .volume
            .unwrap();
        assert_eq!(created.volume_id, id("vol", "slow-volume"));
        let _ = std::fs::remove_dir_all(&root);
    }

    // ---- H7: deadline vs unreachable and snapshot convergence ------------

    #[test]
    fn deadline_convergence_matches_snapshot_name_and_path() {
        let rows = json!([
            {"name": "snap-a", "path": "/volumes/a", "durable": true},
            {"name": "snap-b", "path": "/volumes/b", "durable": true},
        ]);
        assert!(find_snapshot(&rows, "snap-a", "/volumes/a").is_some());
        assert!(find_snapshot(&rows, "snap-a", "/volumes/b").is_none());
        assert!(find_snapshot(&rows, "snap-c", "/volumes/a").is_none());
    }

    #[tokio::test]
    async fn rpc_errors_distinguish_deadline_from_unreachable() {
        // A listener that accepts and never answers -> client timeout.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = silent.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_socket, _) = silent.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let error = client
            .post(format!("http://{addr}/api/v1/rpc"))
            .json(&json!({"op": "status"}))
            .send()
            .await
            .expect_err("the silent server cannot answer");
        assert!(error.is_timeout(), "{error:?}");
        assert_eq!(
            map_rpc_send_error(error).code(),
            tonic::Code::DeadlineExceeded
        );
        server.abort();
        // A closed port -> connect error -> unavailable.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let error = client
            .post(format!("http://{closed_addr}/api/v1/rpc"))
            .json(&json!({"op": "status"}))
            .send()
            .await
            .expect_err("the closed port cannot connect");
        assert_eq!(map_rpc_send_error(error).code(), tonic::Code::Unavailable);
    }

    // ---- B11-C4: capability ledger and snapshot fail-closed ----------------

    fn local_driver_for_test(tag: &str) -> (Driver, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "dtfs-csi-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let driver = Driver::open_local(
            root.join("state.json"),
            "node-test".into(),
            PathBuf::from("/bin/true"),
        )
        .unwrap();
        (driver, root)
    }

    fn snapshot_record(id: &str, state: &str, durable: bool) -> SnapshotRecord {
        SnapshotRecord {
            id: id.into(),
            name: id.into(),
            source_id: "vol-source".into(),
            path: format!("snapshot:{id}"),
            created: 0,
            size: 1 << 20,
            state: state.into(),
            pct: if state == "READY" { 100 } else { 0 },
            local_first: false,
            durable,
        }
    }

    fn restore_request(name: &str, snapshot_id: &str) -> CreateVolumeRequest {
        CreateVolumeRequest {
            name: name.into(),
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0,
            }),
            volume_capabilities: vec![VolumeCapability {
                access_type: Some(volume_capability::AccessType::Mount(Default::default())),
                access_mode: Some(volume_capability::AccessMode { mode: 1 }),
            }],
            volume_content_source: Some(VolumeContentSource {
                r#type: Some(volume_content_source::Type::Snapshot(
                    volume_content_source::SnapshotSource {
                        snapshot_id: snapshot_id.into(),
                    },
                )),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn ready_to_use_requires_backend_durability() {
        // Legacy synchronous records carry no `durable` field and no state;
        // they deserialize as durable and stay ready.
        let legacy: SnapshotRecord = serde_json::from_value(json!({
            "id": "snap-legacy",
            "name": "snap-legacy",
            "source_id": "vol-x",
            "path": "snapshot:snap-legacy",
            "created": 0,
            "size": 0,
            "state": "",
            "pct": 0,
            "local_first": false
        }))
        .unwrap();
        assert!(legacy.durable, "legacy records were synchronously durable");
        assert!(snapshot(&legacy).ready_to_use);
        // Everything without a backend durability confirmation reports
        // ready_to_use=false, including a READY state without `durable:true`.
        for (state, durable) in [
            ("LOCAL_ONLY", false),
            ("UPLOADING", false),
            ("FAILED", false),
            ("READY", false),
        ] {
            let record = snapshot_record("snap-x", state, durable);
            assert!(
                !snapshot(&record).ready_to_use,
                "state={state} durable={durable} must not be ready"
            );
        }
        assert!(snapshot(&snapshot_record("snap-x", "READY", true)).ready_to_use);
    }

    #[test]
    fn backend_snapshot_status_fails_closed_without_durable() {
        let (state, pct, durable) = snapshot_status_fields(&json!({
            "state": "READY", "pct": 100, "durable": true
        }));
        assert_eq!((state.as_str(), pct, durable), ("READY", 100, true));
        // READY without durable:true is demoted to UPLOADING so the refresh
        // loop keeps polling and ready_to_use never flips on a string alone.
        for status in [
            json!({"state": "READY", "pct": 100}),
            json!({"state": "READY", "pct": 100, "durable": false}),
        ] {
            let (state, _, durable) = snapshot_status_fields(&status);
            assert_eq!((state.as_str(), durable), ("UPLOADING", false), "{status}");
        }
        let (state, pct, durable) = snapshot_status_fields(&json!({
            "state": "UPLOADING", "pct": 37, "durable": false
        }));
        assert_eq!((state.as_str(), pct, durable), ("UPLOADING", 37, false));
        let (state, _, durable) = snapshot_status_fields(&json!({}));
        assert_eq!((state.as_str(), durable), ("LOCAL_ONLY", false));
    }

    #[tokio::test]
    async fn restore_from_a_nondurable_snapshot_fails_closed() {
        let (driver, root) = local_driver_for_test("restore-fail-closed");
        {
            let mut state = driver.state.lock().await;
            state.volumes.insert(
                "vol-source".into(),
                VolumeRecord {
                    id: "vol-source".into(),
                    name: "source".into(),
                    path: "/volumes/vol-source".into(),
                    capacity: 1 << 20,
                    parameters: BTreeMap::new(),
                    source: String::new(),
                    ready: true,
                },
            );
            for (id, snap_state, durable) in [
                ("snap-local", "LOCAL_ONLY", false),
                ("snap-uploading", "UPLOADING", false),
                ("snap-ready-no-durable", "READY", false),
                ("snap-failed", "FAILED", false),
            ] {
                state
                    .snapshots
                    .insert(id.into(), snapshot_record(id, snap_state, durable));
            }
        }
        for snapshot_id in [
            "snap-local",
            "snap-uploading",
            "snap-ready-no-durable",
            "snap-failed",
        ] {
            let name = format!("restore-{snapshot_id}");
            let error = <Driver as controller_server::Controller>::create_volume(
                &driver,
                Request::new(restore_request(&name, snapshot_id)),
            )
            .await
            .unwrap_err();
            assert_eq!(
                error.code(),
                tonic::Code::FailedPrecondition,
                "{snapshot_id}: {error:?}"
            );
            assert!(
                error.message().contains("restore is refused"),
                "{snapshot_id}: {}",
                error.message()
            );
            // Fail-closed means no provisioning record is left behind.
            assert!(
                !driver
                    .state
                    .lock()
                    .await
                    .volumes
                    .contains_key(&id("vol", &name)),
                "{snapshot_id}: a refused restore must not reserve the volume name"
            );
        }
        // A durable READY snapshot passes the restore gate. Without an HTTP
        // control plane the clone then fails on the missing control plane —
        // a different failure than the snapshot gate, proving it advanced.
        driver.state.lock().await.snapshots.insert(
            "snap-durable".into(),
            snapshot_record("snap-durable", "READY", true),
        );
        let error = <Driver as controller_server::Controller>::create_volume(
            &driver,
            Request::new(restore_request("restore-durable", "snap-durable")),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(
            error
                .message()
                .contains("HTTP control plane is not configured"),
            "durable restore must advance past the snapshot gate: {}",
            error.message()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn clone_from_a_non_ready_volume_is_refused() {
        let (driver, root) = local_driver_for_test("clone-not-ready");
        driver.state.lock().await.volumes.insert(
            "vol-halfbuilt".into(),
            VolumeRecord {
                id: "vol-halfbuilt".into(),
                name: "halfbuilt".into(),
                path: "/volumes/vol-halfbuilt".into(),
                capacity: 1 << 20,
                parameters: BTreeMap::new(),
                source: String::new(),
                ready: false,
            },
        );
        let mut request = restore_request("clone-not-ready", "");
        request.volume_content_source = Some(VolumeContentSource {
            r#type: Some(volume_content_source::Type::Volume(
                volume_content_source::VolumeSource {
                    volume_id: "vol-halfbuilt".into(),
                },
            )),
        });
        let error = <Driver as controller_server::Controller>::create_volume(
            &driver,
            Request::new(request),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(error.message().contains("not complete"), "{error:?}");
        // An unknown source volume stays NotFound, matching csi-sanity.
        let mut missing = restore_request("clone-missing", "");
        missing.volume_content_source = Some(VolumeContentSource {
            r#type: Some(volume_content_source::Type::Volume(
                volume_content_source::VolumeSource {
                    volume_id: "vol-does-not-exist".into(),
                },
            )),
        });
        let error = <Driver as controller_server::Controller>::create_volume(
            &driver,
            Request::new(missing),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::NotFound);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn advertised_capabilities_match_the_ledger_manifest() {
        let (driver, root) = local_driver_for_test("capability-ledger");
        let manifest = capabilities::manifest();

        let plugin = <Driver as identity_server::Identity>::get_plugin_capabilities(
            &driver,
            Request::new(GetPluginCapabilitiesRequest {}),
        )
        .await
        .unwrap()
        .into_inner()
        .capabilities;
        let plugin_values: Vec<i32> = plugin
            .iter()
            .map(|cap| match &cap.r#type {
                Some(plugin_capability::Type::Service(service)) => service.r#type,
                other => panic!("unexpected plugin capability {other:?}"),
            })
            .collect();
        assert_eq!(plugin_values, capabilities::PLUGIN_SERVICE_CAPABILITIES);
        let manifest_plugin: Vec<i64> = manifest["plugin_capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|cap| cap["type"].as_i64().unwrap())
            .collect();
        assert_eq!(
            manifest_plugin,
            plugin_values.iter().map(|v| *v as i64).collect::<Vec<_>>()
        );

        let controller = <Driver as controller_server::Controller>::controller_get_capabilities(
            &driver,
            Request::new(ControllerGetCapabilitiesRequest {}),
        )
        .await
        .unwrap()
        .into_inner()
        .capabilities;
        let controller_values: Vec<i32> = controller
            .iter()
            .map(|cap| match &cap.r#type {
                Some(controller_service_capability::Type::Rpc(rpc)) => rpc.r#type,
                other => panic!("unexpected controller capability {other:?}"),
            })
            .collect();
        assert_eq!(controller_values, capabilities::CONTROLLER_RPC_CAPABILITIES);
        let manifest_controller: Vec<i64> = manifest["controller_capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|cap| cap["rpc"].as_i64().unwrap())
            .collect();
        assert_eq!(
            manifest_controller,
            controller_values
                .iter()
                .map(|v| *v as i64)
                .collect::<Vec<_>>()
        );

        let node = <Driver as node_server::Node>::node_get_capabilities(
            &driver,
            Request::new(NodeGetCapabilitiesRequest {}),
        )
        .await
        .unwrap()
        .into_inner()
        .capabilities;
        let node_values: Vec<i32> = node
            .iter()
            .map(|cap| match &cap.r#type {
                Some(node_service_capability::Type::Rpc(rpc)) => rpc.r#type,
                other => panic!("unexpected node capability {other:?}"),
            })
            .collect();
        assert_eq!(node_values, capabilities::NODE_RPC_CAPABILITIES);
        let manifest_node: Vec<i64> = manifest["node_capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|cap| cap["rpc"].as_i64().unwrap())
            .collect();
        assert_eq!(
            manifest_node,
            node_values.iter().map(|v| *v as i64).collect::<Vec<_>>()
        );

        // Every RPC the ledger refuses answers UNIMPLEMENTED with the ledger
        // reason (no silent "not implemented" drift).
        let publish = <Driver as controller_server::Controller>::controller_publish_volume(
            &driver,
            Request::new(ControllerPublishVolumeRequest::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(publish.code(), tonic::Code::Unimplemented);
        assert!(publish.message().contains("attachRequired=false"));
        for (service, rpc) in [
            ("Controller", "ControllerGetVolume"),
            ("Controller", "ControllerModifyVolume"),
        ] {
            let entry = capabilities::rpc_row(service, rpc).unwrap();
            assert_eq!(entry.verdict, capabilities::Verdict::NotAdvertised);
            assert!(!entry.reason.is_empty());
        }
        let expand = <Driver as node_server::Node>::node_expand_volume(
            &driver,
            Request::new(NodeExpandVolumeRequest::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(expand.code(), tonic::Code::Unimplemented);
        assert!(expand.message().contains("node_expansion_required=false"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn volume_mount_group_parser_and_o1_root_apply_never_recurse() {
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

        assert_eq!(parse_mount_group("").unwrap(), None);
        assert_eq!(parse_mount_group("0").unwrap(), Some(0));
        assert_eq!(parse_mount_group("1000").unwrap(), Some(1000));
        assert_eq!(parse_mount_group("4294967295").unwrap(), Some(u32::MAX));
        for bad in ["-1", "+1000", "abc", "1000 ", " 1000", "4294967296", "10\0"] {
            assert_eq!(
                parse_mount_group(bad).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "invalid mount group {bad:?} must be rejected"
            );
        }

        let root = std::env::temp_dir().join(format!(
            "dtfs-csi-mount-group-o1-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let nested = root.join("nested");
        let child = nested.join("keep-mode.txt");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(&child, b"data").unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Use current process egid so the test works for both root and non-root runners.
        // SAFETY: getegid has no preconditions or side effects.
        let gid = unsafe { libc::getegid() };
        apply_mount_group_o1(&root, gid).unwrap();

        let root_meta = std::fs::symlink_metadata(&root).unwrap();
        assert_eq!(root_meta.gid(), gid);
        assert_eq!(root_meta.permissions().mode() & 0o2777, 0o2770);

        // Strictly O(1): descendants must NOT be walked or modified.
        assert_eq!(
            std::fs::symlink_metadata(&nested)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(&child)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );

        // Idempotent second call succeeds and preserves mode bits.
        apply_mount_group_o1(&root, gid).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&root)
                .unwrap()
                .permissions()
                .mode()
                & 0o2777,
            0o2770
        );

        // Symlink targets must be rejected fail-closed.
        let link = root.join("link");
        symlink(&nested, &link).unwrap();
        assert_eq!(
            apply_mount_group_o1(&link, gid).unwrap_err().code(),
            tonic::Code::FailedPrecondition
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
