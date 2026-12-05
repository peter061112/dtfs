//! Inline `.csidata` provisioner (DaemonSet-only, zero extra Pods).
//!
//! Each node's operator watches StorageClasses and PVCs through the minimal
//! in-cluster REST client. Leadership is per node: only the operator whose
//! `DTFS_NODE_ID` equals the PVC's
//! `volume.kubernetes.io/selected-node` annotation processes the claim, so no
//! cluster-wide leader election (and no Lease traffic) is needed. A Lease RBAC
//! rule is still rendered for future controllers.
//!
//! Provisioning is idempotent at every step:
//! 1. `csidata::pv_name` + a random id8, claimed on the DTFS server with a
//!    0700 root:root `mkdir`; a server `EEXIST` re-draws the id8.
//! 2. `snap-from` (PVC annotation overrides the StorageClass parameter) clones
//!    `snapshot:<snap>` to `/.csidata/<id8>` through the server `clone` RPC,
//!    then normalizes the target to 0700 root:root (clone copies the source
//!    root's mode/ownership).
//! 3. The PV is created with claimRef/accessModes/reclaimPolicy from PVC/SC and
//!    nodeAffinity pinned to this node; an existing PV with the same claimRef
//!    is convergence, and a create `AlreadyExists` re-checks the claimRef.
//! 4. Deletion: a PV with our cleanup finalizer, `reclaimPolicy: Delete` and
//!    nodeAffinity for this node is cleaned only after VolumeAttachments and
//!    the local CSI registry report no use; then `remove_tree` runs and the
//!    finalizer is removed.

use crate::{
    csidata,
    dtfs_rpc::{DtfsError, DtfsRpc, EEXIST, ENOENT},
    k8s, render,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const DRIVER_NAME: &str = render::DRIVER_NAME;
pub const CSIDATA_FINALIZER: &str = "csi.dtfs.io/csidata-cleanup";
pub const SNAP_FROM_ANNOTATION: &str = "dtfs.io/snap-from";
pub const SELECTED_NODE_ANNOTATION: &str = "volume.kubernetes.io/selected-node";
pub const HOSTNAME_LABEL: &str = "kubernetes.io/hostname";
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(2);
/// A3-30: bound the snapshot-progress mirror to one pass per interval so a
/// node never issues one snapshot_status RPC per content per reconcile tick.
const SNAPSHOT_MIRROR_INTERVAL: Duration = Duration::from_secs(10);

/// Byte source for id8 draws; production reads `/dev/urandom`, tests inject a
/// fixed queue so collision/redraw paths stay deterministic.
pub trait ByteSource: Send {
    fn take(&mut self, len: usize) -> Result<Vec<u8>, String>;
}

pub struct OsByteSource;

impl ByteSource for OsByteSource {
    fn take(&mut self, len: usize) -> Result<Vec<u8>, String> {
        use std::io::Read;
        let mut bytes = vec![0u8; len];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut bytes))
            .map_err(|e| format!("read /dev/urandom: {e}"))?;
        Ok(bytes)
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Report {
    pub provisioned: Vec<String>,
    pub deleted: Vec<String>,
    pub skipped: usize,
    pub errors: Vec<String>,
}

/// Backend for control-plane operations. `Rpc` talks to the Rust DTFS HTTP
/// server (FUSE test stacks); `Fs` performs local POSIX operations on the
/// hostPath base mount and is the only mode available on the kernel stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerMode {
    Rpc,
    Fs,
}

/// H8: outcome of the node-registry delete gate. A missing/unreadable
/// registry is NOT "no mounts"; reclaiming the tree on that assumption
/// deletes a possibly live PV after attachRequired=false removed the
/// VolumeAttachment signal.
#[derive(Debug, PartialEq, Eq)]
enum RegistryGate {
    Clear,
    Mounted,
    Unknown(String),
}

pub struct Provisioner {
    node: String,
    namespace: String,
    state_dir: PathBuf,
    kube: k8s::Client,
    dtfs: Arc<dyn DtfsRpc>,
    bytes: Box<dyn ByteSource>,
    mode: ServerMode,
    fs_base: PathBuf,
    /// Optional named host bind profiles from `DTFS_CSI_BIND_PROFILES`
    /// (`name=/abs/path/.csidata,...`).
    bind_profiles: BTreeMap<String, PathBuf>,
    default_driver: String,
    /// Age before an orphan candidate recorded after an uncertain PV create
    /// may be removed once a recheck confirms the PV is absent.
    orphan_grace: Duration,
    /// Minimum interval between identical per-object Events.
    event_throttle: Duration,
    event_state: BTreeMap<String, (String, Instant)>,
    /// H8 second delete gate: mountinfo source (tests inject a fixture).
    mountinfo_path: PathBuf,
    /// A3-30 mirror throttle.
    snapshot_mirror_last: Option<Instant>,
    /// Test-only owner override so non-root unit tests can exercise real POSIX
    /// multi-profile directory creation and deletion; production always enforces 0:0.
    #[cfg(test)]
    fs_owner: (u32, u32),
}

impl Provisioner {
    pub fn new(
        node: String,
        namespace: String,
        state_dir: PathBuf,
        kube: k8s::Client,
        dtfs: Arc<dyn DtfsRpc>,
        bytes: Box<dyn ByteSource>,
    ) -> Self {
        Self {
            node,
            namespace,
            state_dir,
            kube,
            dtfs,
            bytes,
            mode: ServerMode::Rpc,
            fs_base: PathBuf::new(),
            bind_profiles: BTreeMap::new(),
            default_driver: "kernel".into(),
            orphan_grace: Duration::from_secs(300),
            event_throttle: Duration::from_secs(300),
            event_state: BTreeMap::new(),
            mountinfo_path: PathBuf::from("/proc/self/mountinfo"),
            snapshot_mirror_last: None,
            #[cfg(test)]
            fs_owner: (0, 0),
        }
    }

    /// H8 test hook: point the mountinfo gate at a fixture file.
    pub fn with_mountinfo_path(mut self, path: PathBuf) -> Self {
        self.mountinfo_path = path;
        self
    }

    /// Configure named host bind profiles (`DTFS_CSI_BIND_PROFILES`).
    pub fn with_bind_profiles(mut self, profiles: BTreeMap<String, PathBuf>) -> Self {
        self.bind_profiles = profiles;
        self
    }

    /// Switch to the kernel-stack backend: all namespace operations map to
    /// local POSIX calls below `base` (the node's `<host_path>/.csidata`
    /// mount). Paths are validated by `fs_path` before any syscall.
    pub fn with_fs_backend(mut self, base: PathBuf) -> Self {
        self.mode = ServerMode::Fs;
        self.fs_base = base;
        // A kernel mount without the HTTP control plane cannot resolve inodes;
        // never let the fs backend emit a kernel-driver PV.
        self.default_driver = "bind".into();
        self
    }

    pub fn with_default_driver(mut self, driver: String) -> Self {
        self.default_driver = driver;
        self
    }

    #[cfg(test)]
    pub fn with_timings(mut self, orphan_grace: Duration, event_throttle: Duration) -> Self {
        self.orphan_grace = orphan_grace;
        self.event_throttle = event_throttle;
        self
    }

    #[cfg(test)]
    pub fn with_test_fs_owner(mut self, uid: u32, gid: u32) -> Self {
        self.fs_owner = (uid, gid);
        self
    }

    #[cfg(test)]
    fn expected_fs_owner(&self) -> (u32, u32) {
        self.fs_owner
    }

    #[cfg(not(test))]
    fn expected_fs_owner(&self) -> (u32, u32) {
        (0, 0)
    }

    fn uses_fs_for(&self, profile_base: Option<&Path>) -> bool {
        profile_base.is_some() || self.mode == ServerMode::Fs
    }

    fn effective_fs_base<'a>(&'a self, profile_base: Option<&'a Path>) -> &'a Path {
        profile_base.unwrap_or(&self.fs_base)
    }

    fn resolve_bind_profile_base(&self, profile: &str) -> Result<PathBuf, String> {
        if !csidata::is_valid_bind_profile_name(profile) {
            return Err(format!(
                "invalid bind_profile {profile:?}; expected [A-Za-z0-9_-]{{1,64}}"
            ));
        }
        let base = self.bind_profiles.get(profile).cloned().ok_or_else(|| {
            format!(
                "unknown bind_profile {profile:?}; not configured in DTFS_CSI_BIND_PROFILES"
            )
        })?;
        let mountinfo = std::fs::read_to_string(&self.mountinfo_path)
            .map_err(|error| format!("read {}: {error}", self.mountinfo_path.display()))?;
        if !mountinfo_covers_dtfs(&mountinfo, &base) {
            return Err(format!(
                "bind_profile {profile:?} base {} is not covered by a dtfs mount",
                base.display()
            ));
        }
        Ok(base)
    }

    /// Poll loop: reconcile immediately, then every `interval` until shutdown.
    pub async fn run(
        &mut self,
        interval: Duration,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), String> {
        tokio::pin!(shutdown);
        loop {
            if let Err(error) = self.reconcile_once().await {
                eprintln!("dtfs-provisioner: reconcile failed: {error}");
            }
            tokio::select! {
                _ = &mut shutdown => return Ok(()),
                _ = tokio::time::sleep(interval) => {}
            }
        }
    }

    /// Mirror the server's local-first snapshot state onto the Kubernetes
    /// snapshot objects (prd/snapshot-local-clone.md §4.3): every
    /// VolumeSnapshotContent whose `status.snapshotHandle` is `snap:<name>`
    /// carries `dtfs.io/upload-state` / `dtfs.io/upload-pct` /
    /// `dtfs.io/upload-updated-ns`, and the VolumeSnapshot that references it
    /// carries the same. READY clears the annotations (readiness is expressed
    /// by the controller's own status). Missing snapshot CRDs are a no-op.
    async fn annotate_snapshot_progress(&mut self) -> Result<usize, String> {
        let now = Instant::now();
        if self
            .snapshot_mirror_last
            .is_some_and(|last| now.duration_since(last) < SNAPSHOT_MIRROR_INTERVAL)
        {
            return Ok(0);
        }
        self.snapshot_mirror_last = Some(now);
        let contents = match self
            .kube
            .list("/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents")
            .await
        {
            Ok(contents) => contents,
            // Snapshot CRDs absent or listing forbidden: this pass is optional.
            Err(_) => return Ok(0),
        };
        if contents.is_empty() {
            return Ok(0);
        }
        let snapshots = self
            .kube
            .list("/apis/snapshot.storage.k8s.io/v1/volumesnapshots")
            .await
            .unwrap_or_default();
        let mut by_content: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        for snapshot in &snapshots {
            let namespace = snapshot
                .pointer("/metadata/namespace")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let name = snapshot
                .pointer("/metadata/name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            // A3-31: dynamically provisioned snapshots carry the content
            // binding in status.boundVolumeSnapshotContentName; only
            // pre-provisioned ones use spec.source.volumeSnapshotContentName.
            let content = snapshot
                .pointer("/status/boundVolumeSnapshotContentName")
                .and_then(Value::as_str)
                .or_else(|| {
                    snapshot
                        .pointer("/spec/source/volumeSnapshotContentName")
                        .and_then(Value::as_str)
                })
                .unwrap_or_default()
                .to_owned();
            if !name.is_empty() && !content.is_empty() {
                by_content
                    .entry(content)
                    .or_default()
                    .push((namespace, name));
            }
        }
        let mut patched = 0usize;
        for content in contents {
            let name = content
                .pointer("/metadata/name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let handle = content
                .pointer("/status/snapshotHandle")
                .and_then(Value::as_str)
                .unwrap_or_default();
            // A3-30: dtfs-csi snapshot ids are `snap-<sha256hex>`; the server
            // query name is the full handle. Accept the legacy `snap:` form
            // too, but never derive an empty name.
            let snapshot = if let Some(rest) = handle.strip_prefix("snap:") {
                rest
            } else if handle.starts_with("snap-") {
                handle
            } else {
                continue;
            };
            let status = match self
                .dtfs
                .rpc("snapshot_status", json!({"name": snapshot}))
                .await
            {
                Ok(status) => status,
                Err(_) => continue,
            };
            let state = status["state"].as_str().unwrap_or_default();
            if state.is_empty() {
                continue;
            }
            // B11-C4: READY is only terminal when the backend also confirms
            // `durable:true`. A READY string without that confirmation stays
            // mirrored as UPLOADING so the snapshot never looks settled.
            let state = if state == "READY" && status["durable"] != true {
                "UPLOADING"
            } else {
                state
            };
            let pct = status["pct"].as_u64().unwrap_or(0);
            let updated = status["updated_ns"].as_u64().unwrap_or(0);
            let current = content
                .pointer("/metadata/annotations/dtfs.io~1upload-state")
                .and_then(Value::as_str);
            let annotations = if state == "READY" {
                if current.is_none() {
                    continue;
                }
                json!({
                    "dtfs.io/upload-state": Value::Null,
                    "dtfs.io/upload-pct": Value::Null,
                    "dtfs.io/upload-updated-ns": Value::Null,
                })
            } else {
                if current == Some(state)
                    && content
                        .pointer("/metadata/annotations/dtfs.io~1upload-pct")
                        .and_then(Value::as_str)
                        == Some(pct.to_string().as_str())
                {
                    continue;
                }
                json!({
                    "dtfs.io/upload-state": state,
                    "dtfs.io/upload-pct": pct.to_string(),
                    "dtfs.io/upload-updated-ns": updated.to_string(),
                })
            };
            let body = json!({"metadata": {"annotations": annotations}});
            let path = format!(
                "/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents/{}",
                k8s::segment(name)
            );
            if self.kube.patch(&path, &body).await.is_err() {
                continue;
            }
            patched += 1;
            for (namespace, vs_name) in by_content.get(name).cloned().unwrap_or_default() {
                let path = format!(
                    "/apis/snapshot.storage.k8s.io/v1/namespaces/{}/volumesnapshots/{}",
                    k8s::segment(&namespace),
                    k8s::segment(&vs_name)
                );
                if self.kube.patch(&path, &body).await.is_ok() {
                    patched += 1;
                }
            }
        }
        Ok(patched)
    }

    pub async fn reconcile_once(&mut self) -> Result<Report, String> {
        let mut report = Report::default();
        let storage_classes = self
            .kube
            .list("/apis/storage.k8s.io/v1/storageclasses")
            .await
            .map_err(|e| format!("list StorageClasses: {e}"))?;
        let mut sc_by_name = BTreeMap::new();
        for sc in &storage_classes {
            if let Some(name) = sc.pointer("/metadata/name").and_then(Value::as_str) {
                sc_by_name.insert(name.to_owned(), sc.clone());
            }
        }
        let pvcs = self
            .kube
            .list("/api/v1/persistentvolumeclaims")
            .await
            .map_err(|e| format!("list PVCs: {e}"))?;
        let pvs = self
            .kube
            .list("/api/v1/persistentvolumes")
            .await
            .map_err(|e| format!("list PVs: {e}"))?;
        // Deletion must fail safe: without an authoritative attachment list we
        // do not clean anything this round.
        let volume_attachments = self
            .kube
            .list("/apis/storage.k8s.io/v1/volumeattachments")
            .await
            .map_err(|e| format!("list VolumeAttachments: {e}"))?;

        if let Err(error) = self.annotate_snapshot_progress().await {
            eprintln!("dtfs-provisioner: snapshot progress annotation skipped: {error}");
        }
        let mut pvc_index: BTreeMap<(String, String), Value> = BTreeMap::new();
        for pvc in &pvcs {
            if let (Some(namespace), Some(name)) = (
                pvc.pointer("/metadata/namespace").and_then(Value::as_str),
                pvc.pointer("/metadata/name").and_then(Value::as_str),
            ) {
                pvc_index.insert((namespace.to_owned(), name.to_owned()), pvc.clone());
            }
        }
        let mut claims: BTreeMap<(String, String), Value> = BTreeMap::new();
        for pv in &pvs {
            if let Some(key) = claim_key(pv) {
                claims.insert(key, pv.clone());
            }
        }

        for pvc in &pvcs {
            let Some((sc, snap)) = self.eligible(pvc, &sc_by_name, &claims) else {
                continue;
            };
            if self.mode == ServerMode::Fs && !matches!(snap, SnapRequest::None) {
                self.event(
                    pvc,
                    "ProvisioningFailed",
                    "Warning",
                    "snap-from is not supported by the kernel fs backend (kernel v1); \
                     remove the dtfs.io/snap-from annotation or StorageClass parameter",
                )
                .await;
                continue;
            }
            // `dataSource`/`dataSourceRef` (VolumeSnapshot restore) is not
            // implemented here; silently provisioning an empty volume would
            // violate the claim. The `.csidata` restore entry is snap-from.
            if data_source_requested(pvc) {
                self.event(
                    pvc,
                    "ProvisioningFailed",
                    "Warning",
                    "PVC spec.dataSource/dataSourceRef is not supported by dtfs-csidata; \
                     use the dtfs.io/snap-from annotation",
                )
                .await;
                continue;
            }
            match self.provision(pvc, &sc, &snap).await {
                Ok(pv) => {
                    let pv_name = pv
                        .pointer("/metadata/name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    report.provisioned.push(pv_name.clone());
                    self.event(
                        pvc,
                        "Provisioned",
                        "Normal",
                        &format!("provisioned PersistentVolume {pv_name}"),
                    )
                    .await;
                }
                Err(error) => {
                    report.errors.push(error.clone());
                    self.event(pvc, "ProvisioningFailed", "Warning", &error)
                        .await;
                }
            }
        }

        for pv in &pvs {
            match self
                .cleanup_deletion(pv, &volume_attachments, &pvc_index)
                .await
            {
                Ok(true) => report.deleted.push(
                    pv.pointer("/metadata/name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                ),
                Ok(false) => {}
                Err(error) => report.errors.push(error),
            }
        }
        self.sweep_orphans().await;
        Ok(report)
    }

    fn eligible(
        &self,
        pvc: &Value,
        sc_by_name: &BTreeMap<String, Value>,
        claims: &BTreeMap<(String, String), Value>,
    ) -> Option<(Value, SnapRequest)> {
        if !pvc
            .pointer("/metadata/deletionTimestamp")
            .map(Value::is_null)
            .unwrap_or(true)
        {
            return None;
        }
        if pvc
            .pointer("/spec/volumeName")
            .and_then(Value::as_str)
            .is_some_and(|name| !name.is_empty())
        {
            return None;
        }
        if pvc.pointer("/status/phase").and_then(Value::as_str) == Some("Bound") {
            return None;
        }
        let namespace = pvc.pointer("/metadata/namespace")?.as_str()?;
        let name = pvc.pointer("/metadata/name")?.as_str()?;
        if let Some(existing) = claims.get(&(namespace.to_owned(), name.to_owned())) {
            // A stale PV that points at an older PVC with the same name (uid
            // mismatch) must not block provisioning for the new claim.
            if claim_uid_matches(existing, pvc) {
                return None;
            }
        }
        let sc_name = pvc.pointer("/spec/storageClassName")?.as_str()?;
        let sc = sc_by_name.get(sc_name)?;
        if sc["provisioner"].as_str() != Some(DRIVER_NAME) {
            return None;
        }
        if sc.pointer("/parameters/csidata").and_then(Value::as_str) != Some("true") {
            return None;
        }
        if sc["volumeBindingMode"].as_str() != Some("WaitForFirstConsumer") {
            return None;
        }
        let selected = pvc
            .pointer("/metadata/annotations")
            .and_then(|annotations| annotations.get(SELECTED_NODE_ANNOTATION))
            .and_then(Value::as_str)?;
        if selected != self.node {
            return None;
        }
        Some((sc.clone(), snap_from(sc, pvc)))
    }

    async fn provision(
        &mut self,
        pvc: &Value,
        sc: &Value,
        snap: &SnapRequest,
    ) -> Result<Value, String> {
        let namespace = pvc
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .ok_or("PVC namespace missing")?
            .to_owned();
        let name = pvc
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .ok_or("PVC name missing")?
            .to_owned();
        let listed_uid = pvc
            .pointer("/metadata/uid")
            .and_then(Value::as_str)
            .map(str::to_owned);
        // Resolve the data-plane driver, mount contract, kernel/bind
        // parameters and optional bind_profile before any backend side effect:
        // an invalid parameter combination or unknown/unmounted bind_profile
        // must fail the PVC with an actionable event, not touch a backend first.
        let driver = self.pv_driver(sc)?;
        let contract = Self::pv_mount_contract(sc, pvc, &driver)?;
        let extra = Self::pv_extra_attributes(sc, &driver)?;
        let bind_profile = extra.get("bind_profile").cloned();
        let effective_bind_profile = match bind_profile.as_deref() {
            Some(profile) => Some(profile),
            None if driver == "bind"
                && self.mode == ServerMode::Rpc
                && self.bind_profiles.contains_key("default") =>
            {
                Some("default")
            }
            None => None,
        };
        let profile_base = match effective_bind_profile {
            Some(profile) => {
                if !matches!(snap, SnapRequest::None) {
                    return Err(
                        "snap-from is not supported with bind_profile (host-mounted profile base has no snapshot clone RPC)".into(),
                    );
                }
                Some(self.resolve_bind_profile_base(profile)?)
            }
            None => None,
        };
        // A3-28: the PVC annotation is user-controlled while the backend
        // clone runs with the node's admin token (uid 0 bypasses server ACLs).
        // Accept an annotation-sourced snapshot only when the snapshot
        // controller published that handle on a VolumeSnapshot in the
        // caller's namespace; the StorageClass parameter is admin-set.
        let snap_name = match snap {
            SnapRequest::None => None,
            SnapRequest::Annotation(name) => {
                if !self
                    .snapshot_visible_in_namespace(&namespace, name)
                    .await
                    .map_err(|error| format!("snap-from annotation {name:?}: {error}"))?
                {
                    return Err(format!(
                        "snap-from annotation {name:?} is not a VolumeSnapshot handle in namespace {namespace}"
                    ));
                }
                Some(name.clone())
            }
            SnapRequest::StorageClass(name) => Some(name.clone()),
        };
        self.ensure_reserved_root(profile_base.as_deref()).await?;

        for _ in 0..csidata::ID8_ATTEMPTS {
            let id8 = self.next_id8()?;
            let dir = csidata::volume_dir(&id8).ok_or_else(|| format!("invalid id8: {id8}"))?;
            let handle = csidata::volume_id(&id8).ok_or_else(|| format!("invalid id8: {id8}"))?;
            let pv_name = csidata::pv_name(&name, &id8)?;

            // A deterministic name already bound to this claim converges; a
            // name bound to another claim is an id8 collision, so re-draw
            // before touching the backend.
            if let Some(existing) = self
                .kube
                .get(&k8s::pv_path(&pv_name))
                .await
                .map_err(|e| format!("get PV {pv_name}: {e}"))?
            {
                if pv_claim_matches(&existing, &namespace, &name, listed_uid.as_deref()) {
                    return Ok(existing);
                }
                continue;
            }

            // A3-32: durable claim record before the backend is touched.
            self.record_claim_with_profile(&pv_name, &dir, effective_bind_profile);
            let claimed = match &snap_name {
                Some(_) if self.uses_fs_for(profile_base.as_deref()) => Err(DtfsError {
                    code: 38,
                    message: "snap-from is not supported by the kernel fs backend".into(),
                }),
                Some(snapshot) => self
                    .dtfs
                    .rpc_long(
                        "clone",
                        json!({"source": format!("snapshot:{snapshot}"), "target": dir.clone()}),
                    )
                    .await
                    .map(|_| ()),
                None => self.backend_mkdir(&dir, profile_base.as_deref()).await,
            };
            match claimed {
                Ok(_) => {}
                Err(error) if error.code == EEXIST => {
                    self.clear_claim_with_profile(&dir, effective_bind_profile);
                    continue;
                }
                Err(error) => {
                    self.remove_dir(&dir, profile_base.as_deref()).await;
                    return Err(format!("claim {dir}: {error}"));
                }
            }
            // clone copies the source root's mode/ownership; mkdir may be
            // altered by ACLs/umask. Only a cloned tree is normalized —
            // an existing 0700 mismatch on a fresh mkdir is a squat and is
            // refused instead.
            if let Err(error) = self
                .enforce_private(&dir, snap_name.is_some(), profile_base.as_deref())
                .await
            {
                self.remove_dir(&dir, profile_base.as_deref()).await;
                return Err(error);
            }

            // Capacity: rpc mode enforces the PVC request through the server
            // quota (unparseable requests abort); the kernel fs backend (and
            // host-mounted bind_profile volumes) has no quota operation, so
            // every request is advisory and only emits an Event, even when the
            // quantity cannot be parsed.
            let capacity = pvc
                .pointer("/spec/resources/requests/storage")
                .and_then(Value::as_str)
                .unwrap_or("0");
            if self.uses_fs_for(profile_base.as_deref()) {
                let detail = match parse_quantity(capacity) {
                    Ok(bytes) => {
                        format!("does not enforce the {capacity} request ({bytes} bytes)")
                    }
                    Err(error) => {
                        format!("cannot enforce the capacity request {capacity:?} ({error})")
                    }
                };
                self.event(
                    pvc,
                    "CapacityNotEnforced",
                    "Warning",
                    &format!(
                        "kernel fs backend {detail}; capacity is advisory in kernel v1 \
                         and the PV reports the store's statfs size instead"
                    ),
                )
                .await;
            } else {
                let quota = match parse_quantity(capacity) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        self.remove_dir(&dir, profile_base.as_deref()).await;
                        return Err(format!("PVC storage request {capacity:?}: {error}"));
                    }
                };
                if quota > 0 {
                    if let Err(error) = self
                        .dtfs
                        .rpc("quota_set", json!({"path": dir.clone(), "bytes": quota}))
                        .await
                    {
                        self.remove_dir(&dir, profile_base.as_deref()).await;
                        return Err(format!("quota_set {dir}: {error}"));
                    }
                }
            }

            // The PVC list is a snapshot; re-read the claim right before the
            // PV create so claimRef/uid cannot come from a stale object.
            let fresh = match self.kube.get(&k8s::pvc_path(&namespace, &name)).await {
                Ok(Some(fresh)) => fresh,
                Ok(None) => {
                    self.remove_dir(&dir, profile_base.as_deref()).await;
                    return Err(format!(
                        "PVC {namespace}/{name} disappeared before PV create"
                    ));
                }
                Err(error) => {
                    self.record_orphan_with_profile(&pv_name, &dir, effective_bind_profile);
                    return Err(format!(
                        "re-read PVC {namespace}/{name}: {error}; directory {dir} retained for orphan sweep"
                    ));
                }
            };
            let fresh_uid = fresh
                .pointer("/metadata/uid")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if listed_uid.is_some() && fresh_uid != listed_uid {
                self.remove_dir(&dir, profile_base.as_deref()).await;
                return Err(format!(
                    "PVC {namespace}/{name} identity changed before PV create"
                ));
            }
            if fresh
                .pointer("/spec/volumeName")
                .and_then(Value::as_str)
                .is_some_and(|bound| !bound.is_empty())
            {
                self.remove_dir(&dir, profile_base.as_deref()).await;
                return Err(format!(
                    "PVC {namespace}/{name} became bound before PV create"
                ));
            }
            let selected = fresh
                .pointer("/metadata/annotations")
                .and_then(|annotations| annotations.get(SELECTED_NODE_ANNOTATION))
                .and_then(Value::as_str);
            if selected != Some(self.node.as_str()) {
                self.remove_dir(&dir, profile_base.as_deref()).await;
                return Err(format!(
                    "PVC {namespace}/{name} is no longer selected for this node"
                ));
            }

            let pv = self.build_pv(
                &fresh,
                sc,
                &pv_name,
                &handle,
                &dir,
                snap_name.as_deref(),
                &driver,
                profile_base.as_deref(),
                &extra,
                &contract,
            );
            match self.kube.create("/api/v1/persistentvolumes", &pv).await {
                Ok(created) => {
                    self.clear_claim_with_profile(&dir, effective_bind_profile);
                    return Ok(created);
                }
                Err(error) => {
                    // Any create error is ambiguous (the server may have
                    // committed before the response was lost). Re-read the PV
                    // by name before touching the claimed directory.
                    match self.kube.get(&k8s::pv_path(&pv_name)).await {
                        Ok(Some(existing))
                            if pv_claim_matches(
                                &existing,
                                &namespace,
                                &name,
                                fresh_uid.as_deref(),
                            ) =>
                        {
                            self.clear_claim_with_profile(&dir, effective_bind_profile);
                            return Ok(existing);
                        }
                        Ok(Some(existing)) => {
                            // A concurrent create won with the same generated
                            // name. Keep the directory only when that PV owns
                            // the same handle; otherwise re-draw and clean our
                            // abandoned candidate.
                            let same_handle = existing
                                .pointer("/spec/csi/volumeHandle")
                                .and_then(Value::as_str)
                                == Some(handle.as_str());
                            if !same_handle {
                                self.remove_dir(&dir, profile_base.as_deref()).await;
                            }
                            continue;
                        }
                        Ok(None) => {
                            self.remove_dir(&dir, profile_base.as_deref()).await;
                            return Err(format!(
                                "create PV {pv_name}: {error} (recheck confirmed absence)"
                            ));
                        }
                        Err(recheck) => {
                            self.record_orphan_with_profile(
                                &pv_name,
                                &dir,
                                effective_bind_profile,
                            );
                            return Err(format!(
                                "create PV {pv_name}: {error}; recheck failed: {recheck}; \
                                 directory {dir} retained for orphan sweep"
                            ));
                        }
                    }
                }
            }
        }
        Err("csidata id space exhausted".into())
    }

    async fn ensure_reserved_root(&self, profile_base: Option<&Path>) -> Result<(), String> {
        match self
            .backend_mkdir(csidata::CSIDATA_ROOT, profile_base)
            .await
        {
            Ok(_) => {}
            Err(error) if error.code == EEXIST => {}
            Err(error) => return Err(format!("create {}: {error}", csidata::CSIDATA_ROOT)),
        }
        let stat = self
            .backend_stat(csidata::CSIDATA_ROOT, profile_base)
            .await
            .map_err(|e| format!("stat {}: {e}", csidata::CSIDATA_ROOT))?;
        let (uid, gid) = if self.uses_fs_for(profile_base) {
            self.expected_fs_owner()
        } else {
            (0, 0)
        };
        if private_stat_for(&stat, uid, gid) {
            Ok(())
        } else {
            Err(format!(
                "reserved directory {} must be a root-owned 0700 directory",
                csidata::CSIDATA_ROOT
            ))
        }
    }

    async fn enforce_private(
        &self,
        path: &str,
        allow_normalize: bool,
        profile_base: Option<&Path>,
    ) -> Result<(), String> {
        let (uid, gid) = if self.uses_fs_for(profile_base) {
            self.expected_fs_owner()
        } else {
            (0, 0)
        };
        let stat = self
            .backend_stat(path, profile_base)
            .await
            .map_err(|e| format!("stat {path}: {e}"))?;
        if private_stat_for(&stat, uid, gid) {
            return Ok(());
        }
        if !allow_normalize {
            return Err(format!(
                "reserved directory {path} is not a root-owned 0700 directory"
            ));
        }
        self.backend_setattr(path, profile_base)
            .await
            .map_err(|e| format!("normalize {path}: {e}"))?;
        let stat = self
            .backend_stat(path, profile_base)
            .await
            .map_err(|e| format!("stat {path}: {e}"))?;
        if private_stat_for(&stat, uid, gid) {
            Ok(())
        } else {
            Err(format!(
                "cloned directory {path} could not be normalized to root-owned 0700"
            ))
        }
    }

    async fn remove_dir(&self, dir: &str, profile_base: Option<&Path>) {
        match self.backend_remove_tree(dir, profile_base).await {
            Ok(_) => {}
            Err(error) if error.code == ENOENT => {}
            Err(error) => eprintln!("dtfs-provisioner: cleanup of {dir} failed: {error}"),
        }
    }

    /// Map a DTFS namespace path (`/.csidata` or `/.csidata/<id8>`) to a
    /// hostPath base. Anything else, traversal, or a non-id8 basename is
    /// refused before any filesystem syscall.
    fn fs_path_for(base: &Path, path: &str) -> Result<PathBuf, String> {
        if base.as_os_str().is_empty() {
            return Err("fs backend base is not configured".into());
        }
        if path == csidata::CSIDATA_ROOT {
            return Ok(base.to_path_buf());
        }
        let id8 = path
            .strip_prefix("/.csidata/")
            .filter(|value| csidata::is_id8(value))
            .ok_or_else(|| format!("path {path:?} is outside the reserved root"))?;
        Ok(base.join(id8))
    }

    #[allow(dead_code)]
    fn fs_path(&self, path: &str) -> Result<PathBuf, String> {
        Self::fs_path_for(&self.fs_base, path)
    }

    async fn backend_mkdir(
        &self,
        path: &str,
        profile_base: Option<&Path>,
    ) -> Result<(), DtfsError> {
        if self.uses_fs_for(profile_base) {
            let target = Self::fs_path_for(self.effective_fs_base(profile_base), path)
                .map_err(|message| DtfsError { code: 22, message })?;
            let (uid, gid) = self.expected_fs_owner();
            fs_mkdir_private_owned(&target, uid, gid)
        } else {
            self.dtfs
                .rpc(
                    "mkdir",
                    json!({"path": path, "mode": 0o700, "uid": 0, "gid": 0}),
                )
                .await
                .map(|_| ())
        }
    }

    async fn backend_stat(
        &self,
        path: &str,
        profile_base: Option<&Path>,
    ) -> Result<Value, DtfsError> {
        if self.uses_fs_for(profile_base) {
            let target = Self::fs_path_for(self.effective_fs_base(profile_base), path)
                .map_err(|message| DtfsError { code: 22, message })?;
            fs_stat_path(&target)
        } else {
            self.dtfs.rpc("stat", json!({"path": path})).await
        }
    }

    async fn backend_setattr(
        &self,
        path: &str,
        profile_base: Option<&Path>,
    ) -> Result<(), DtfsError> {
        if self.uses_fs_for(profile_base) {
            let target = Self::fs_path_for(self.effective_fs_base(profile_base), path)
                .map_err(|message| DtfsError { code: 22, message })?;
            let (uid, gid) = self.expected_fs_owner();
            fs_chmod_chown_owned(&target, uid, gid)
        } else {
            self.dtfs
                .rpc(
                    "setattr",
                    json!({"path": path, "mode": 0o700, "uid": 0, "gid": 0}),
                )
                .await
                .map(|_| ())
        }
    }

    async fn backend_remove_tree(
        &self,
        path: &str,
        profile_base: Option<&Path>,
    ) -> Result<(), DtfsError> {
        if self.uses_fs_for(profile_base) {
            let target = Self::fs_path_for(self.effective_fs_base(profile_base), path)
                .map_err(|message| DtfsError { code: 22, message })?;
            fs_remove_tree(&target)
        } else {
            self.dtfs
                .rpc_long("remove_tree", json!({"path": path}))
                .await
                .map(|_| ())
        }
    }

    fn next_id8(&mut self) -> Result<String, String> {
        let bytes = self.bytes.take(csidata::ID8_LEN)?;
        let mut index = 0;
        Ok(csidata::id8_from_bytes(|| {
            let byte = bytes[index];
            index += 1;
            byte
        }))
    }

    /// PV data-plane driver: the StorageClass `driver` parameter when set,
    /// else the configured default. The fs backend can only emit `bind`;
    /// `driver=fuse` requires FUSE v2 StorageClass parameters.
    fn pv_driver(&self, sc: &Value) -> Result<String, String> {
        let driver = sc
            .pointer("/parameters/driver")
            .and_then(Value::as_str)
            .unwrap_or(&self.default_driver)
            .to_owned();
        if !matches!(driver.as_str(), "kernel" | "bind" | "fuse") {
            return Err(format!("invalid StorageClass driver {driver:?}"));
        }
        if self.mode == ServerMode::Fs && driver != "bind" {
            return Err(format!(
                "fs backend requires driver=bind, StorageClass requested {driver}"
            ));
        }
        if driver == "fuse" && !render::is_fuse_v2_params(&Self::sc_parameters(sc), "fuse") {
            return Err(
                "csidata with driver=fuse requires FUSE v2 parameters \
                 (e.g. fuse_engine=v2 or data_plane=embedded)"
                    .into(),
            );
        }
        Ok(driver)
    }

    /// Total bytes of the backing filesystem under `base`, as a Kubernetes
    /// quantity. The fs backend has no quota operation: the PV reports what
    /// the DTFS store can actually hold instead of echoing the advisory PVC
    /// request (kernel v1 capacity contract, 2026-11-16).
    fn fs_capacity_quantity_for(base: &Path) -> Option<String> {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(base.as_os_str().as_bytes()).ok()?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } != 0 {
            return None;
        }
        let frsize = if st.f_frsize != 0 {
            st.f_frsize
        } else {
            st.f_bsize
        } as u64;
        let bytes = (st.f_blocks as u64).saturating_mul(frsize);
        (bytes > 0).then(|| bytes.to_string())
    }

    fn sc_parameters(sc: &Value) -> BTreeMap<String, String> {
        sc.pointer("/parameters")
            .and_then(Value::as_object)
            .map(|object| {
                object
                    .iter()
                    .filter_map(|(key, value)| {
                        value.as_str().map(|value| (key.clone(), value.to_owned()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn pv_extra_attributes(sc: &Value, driver: &str) -> Result<BTreeMap<String, String>, String> {
        let parameters = Self::sc_parameters(sc);
        render::extra_volume_attributes(&parameters, driver)
            .map_err(|error| format!("storage class parameters: {error}"))
    }

    /// A01 mount-contract attributes (QA-001 A01) for one claim: StorageClass
    /// parameters with per-PVC `dtfs.io/` annotation overrides (the same
    /// precedence `snap-from` uses), validated for the selected driver and
    /// canonicalized to the plain attribute names the CSI driver accepts.
    fn pv_mount_contract(
        sc: &Value,
        pvc: &Value,
        driver: &str,
    ) -> Result<BTreeMap<String, String>, String> {
        let parameters = Self::sc_parameters(sc);
        let mut overrides = BTreeMap::new();
        for (annotation, field) in [
            ("dtfs.io/fsync", "fsync"),
            ("dtfs.io/exclusive", "exclusive"),
            ("dtfs.io/cache-profile", "cache_profile"),
        ] {
            if let Some(value) = pvc
                .pointer("/metadata/annotations")
                .and_then(|annotations| annotations.get(annotation))
                .and_then(Value::as_str)
            {
                overrides.insert(field.to_owned(), value.to_owned());
            }
        }
        render::mount_contract_attributes(&parameters, &overrides, driver)
            .map_err(|error| format!("mount contract: {error}"))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_pv(
        &self,
        pvc: &Value,
        sc: &Value,
        pv_name: &str,
        handle: &str,
        dir: &str,
        snap: Option<&str>,
        driver: &str,
        profile_base: Option<&Path>,
        extra: &BTreeMap<String, String>,
        contract: &BTreeMap<String, String>,
    ) -> Value {
        let namespace = pvc
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let name = pvc
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let capacity_request = pvc
            .pointer("/spec/resources/requests/storage")
            .and_then(Value::as_str)
            .unwrap_or("1Gi");
        // fs mode (and host-mounted bind_profile volumes): report the store's
        // real size (statfs on the base), never the advisory request; rpc mode
        // keeps the request as the enforced per-volume quota.
        let (capacity, enforced) = if self.uses_fs_for(profile_base) {
            (
                Self::fs_capacity_quantity_for(self.effective_fs_base(profile_base))
                    .unwrap_or_else(|| capacity_request.to_owned()),
                "false",
            )
        } else {
            (capacity_request.to_owned(), "true")
        };
        let access_modes = pvc
            .pointer("/spec/accessModes")
            .cloned()
            .unwrap_or_else(|| json!(["ReadWriteOnce"]));
        let volume_mode = pvc
            .pointer("/spec/volumeMode")
            .cloned()
            .unwrap_or_else(|| json!("Filesystem"));
        let reclaim = sc
            .get("reclaimPolicy")
            .and_then(Value::as_str)
            .unwrap_or("Delete");
        let storage_class = sc
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let mut attributes = json!({
            "subdir": dir,
            "driver": driver,
            "csidata": "true",
        });
        // A01 mount-contract attributes ride the volume context into
        // NodeStage; absent parameters leave the PV byte-identical.
        for (key, value) in contract {
            attributes[key.as_str()] = json!(value);
        }
        if let Some(snapshot) = snap {
            attributes["snap-from"] = json!(snapshot);
        }
        // Validated kernel/bind parameters (bind_profile, bind_base,
        // local_meta, rpc_slots, cache_bytes, rate limits) propagate onto PV.
        for (key, value) in extra {
            attributes[key.as_str()] = json!(value);
        }
        let mut claim_ref = json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "namespace": namespace,
            "name": name,
        });
        if let Some(uid) = pvc.pointer("/metadata/uid") {
            claim_ref["uid"] = uid.clone();
        }
        let mut pv = json!({
            "apiVersion": "v1",
            "kind": "PersistentVolume",
            "metadata": {
                "name": pv_name,
                "labels": {"app.kubernetes.io/managed-by": "dtfs-csi-operator"},
                "annotations": {"dtfs.io/capacity-enforced": enforced},
                "finalizers": [CSIDATA_FINALIZER],
            },
            "spec": {
                "capacity": {"storage": capacity},
                "accessModes": access_modes,
                "persistentVolumeReclaimPolicy": reclaim,
                "storageClassName": storage_class,
                "volumeMode": volume_mode,
                "claimRef": claim_ref,
                "nodeAffinity": {
                    "required": {
                        "nodeSelectorTerms": [{
                            "matchExpressions": [{
                                "key": HOSTNAME_LABEL,
                                "operator": "In",
                                "values": [self.node.clone()],
                            }],
                        }],
                    },
                },
                "csi": {
                    "driver": DRIVER_NAME,
                    "volumeHandle": handle,
                    "fsType": "dtfs",
                    "volumeAttributes": attributes,
                },
            },
        });
        if let Some(mount_options) = sc.get("mountOptions") {
            pv["spec"]["mountOptions"] = mount_options.clone();
        }
        pv
    }

    async fn cleanup_deletion(
        &mut self,
        pv: &Value,
        volume_attachments: &[Value],
        pvc_index: &BTreeMap<(String, String), Value>,
    ) -> Result<bool, String> {
        if !pv_on_node(pv, &self.node) {
            return Ok(false);
        }
        let pv_name = pv
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .ok_or("PV has no name")?
            .to_owned();
        let deleting = !pv
            .pointer("/metadata/deletionTimestamp")
            .map(Value::is_null)
            .unwrap_or(true);
        let reclaim = pv
            .pointer("/spec/persistentVolumeReclaimPolicy")
            .and_then(Value::as_str)
            .unwrap_or("Retain");
        if deleting {
            if !has_finalizer(pv, CSIDATA_FINALIZER) {
                return Ok(false);
            }
            // Never delete an active claim's data: cleanup only after the
            // claim is gone, its PV is Released, or its uid no longer matches.
            if !claim_released(pv, pvc_index) {
                return Ok(false);
            }
            if reclaim == "Delete"
                && !self
                    .remove_backend(pv, &pv_name, volume_attachments)
                    .await?
            {
                return Ok(false);
            }
            // Retain keeps the data but must still release our finalizer, or
            // the PV deletion would block forever.
            return self.remove_our_finalizer(&pv_name).await;
        }

        // Live PV object: dynamic CSI Delete is the provisioner's job. The
        // pv-controller does not delete CSI PVs; without this branch a PVC
        // deletion leaves the PV Released forever and the backend tree orphaned.
        let ours = has_finalizer(pv, CSIDATA_FINALIZER) || is_csidata_volume(pv);
        if !ours || reclaim != "Delete" || !claim_released(pv, pvc_index) {
            return Ok(false);
        }
        if !self
            .remove_backend(pv, &pv_name, volume_attachments)
            .await?
        {
            return Ok(false);
        }
        if has_finalizer(pv, CSIDATA_FINALIZER) {
            self.remove_our_finalizer(&pv_name).await?;
        }
        // The finalizer may already be gone after a crash between the patch
        // and this delete; retrying the delete is idempotent.
        match self.kube.delete(&k8s::pv_path(&pv_name)).await {
            Ok(_) => Ok(true),
            Err(crate::k8s::ApiError::NotFound) => Ok(true),
            Err(error) => Err(format!("delete PV {pv_name}: {error}")),
        }
    }

    /// Backend safety chain for reclaimPolicy=Delete: validate the csidata
    /// handle, require no VolumeAttachment and no local stage/publish record,
    /// then remove the reserved tree. Returns false when still in use.
    async fn remove_backend(
        &mut self,
        pv: &Value,
        pv_name: &str,
        volume_attachments: &[Value],
    ) -> Result<bool, String> {
        let handle = pv
            .pointer("/spec/csi/volumeHandle")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("PV {pv_name} has no CSI volumeHandle"))?;
        let Some(id8) = handle
            .strip_prefix("csidata:")
            .filter(|value| csidata::is_id8(value))
        else {
            self.event_for_pv(
                pv,
                "CleanupBlocked",
                "Warning",
                "refusing remove_tree for a malformed csidata volumeHandle",
            )
            .await;
            return Ok(false);
        };
        let pv_driver = pv
            .pointer("/spec/csi/volumeAttributes/driver")
            .and_then(Value::as_str);
        let bind_profile = pv
            .pointer("/spec/csi/volumeAttributes/bind_profile")
            .and_then(Value::as_str)
            .or_else(|| {
                (pv_driver == Some("bind")
                    && self.mode == ServerMode::Rpc
                    && self.bind_profiles.contains_key("default"))
                .then_some("default")
            });
        let profile_base = match bind_profile {
            Some(profile) => match self.resolve_bind_profile_base(profile) {
                Ok(base) => Some(base),
                Err(reason) => {
                    self.event_for_pv(
                        pv,
                        "CleanupBlocked",
                        "Warning",
                        &format!("refusing remove_tree: {reason}; verify bind_profile and retry"),
                    )
                    .await;
                    return Ok(false);
                }
            },
            None => None,
        };
        if volume_attachments.iter().any(|attachment| {
            attachment
                .pointer("/spec/source/persistentVolumeName")
                .and_then(Value::as_str)
                == Some(pv_name)
        }) {
            return Ok(false);
        }
        match self.registry_gate(handle) {
            RegistryGate::Clear => {}
            RegistryGate::Mounted => return Ok(false),
            RegistryGate::Unknown(reason) => {
                self.event_for_pv(
                    pv,
                    "CleanupBlocked",
                    "Warning",
                    &format!(
                        "refusing remove_tree: {reason}; verify the volume is unmounted, then retry"
                    ),
                )
                .await;
                return Ok(false);
            }
        }
        // H8 second gate: an independent mountinfo signal. An unreadable
        // mountinfo is treated as "possibly mounted" (fail closed).
        match self.mountinfo_references(id8, pv_name, profile_base.as_deref()) {
            Ok(false) => {}
            Ok(true) => {
                self.event_for_pv(
                    pv,
                    "CleanupBlocked",
                    "Warning",
                    "refusing remove_tree: the volume subtree is still referenced in mountinfo",
                )
                .await;
                return Ok(false);
            }
            Err(reason) => {
                self.event_for_pv(
                    pv,
                    "CleanupBlocked",
                    "Warning",
                    &format!(
                        "refusing remove_tree: mountinfo gate unavailable ({reason}); verify manually"
                    ),
                )
                .await;
                return Ok(false);
            }
        }
        let dir = format!("{}/{}", csidata::CSIDATA_ROOT, id8);
        match self.backend_remove_tree(&dir, profile_base.as_deref()).await {
            Ok(_) => {}
            Err(error) if error.code == ENOENT => {}
            Err(error) => return Err(format!("remove {dir}: {error}")),
        }
        Ok(true)
    }

    /// Remove only our cleanup finalizer from a fresh read of the PV.
    async fn remove_our_finalizer(&mut self, pv_name: &str) -> Result<bool, String> {
        let current = match self.kube.get(&k8s::pv_path(pv_name)).await {
            Ok(Some(current)) => current,
            Ok(None) => return Ok(true),
            Err(error) => return Err(format!("re-read PV {pv_name}: {error}")),
        };
        if !has_finalizer(&current, CSIDATA_FINALIZER) {
            return Ok(true);
        }
        let remaining: Vec<Value> = current
            .pointer("/metadata/finalizers")
            .and_then(Value::as_array)
            .map(|finalizers| {
                finalizers
                    .iter()
                    .filter(|value| value.as_str() != Some(CSIDATA_FINALIZER))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        self.kube
            .patch(
                &k8s::pv_path(pv_name),
                &json!({"metadata": {"finalizers": remaining}}),
            )
            .await
            .map_err(|e| format!("remove finalizer from {pv_name}: {e}"))?;
        Ok(true)
    }

    /// The CSI node registry is the authoritative node-local stage/publish
    /// view. H8: a missing or unreadable registry is Unknown (fail closed),
    /// never "no mounts" — attachRequired=false removed the
    /// VolumeAttachment signal, so this is the last in-use evidence.
    fn registry_gate(&self, handle: &str) -> RegistryGate {
        let path = self.state_dir.join("registry.json");
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return RegistryGate::Unknown("node registry file is missing".into());
            }
            Err(error) => {
                return RegistryGate::Unknown(format!("node registry unreadable: {error}"));
            }
        };
        let registry: Value = match serde_json::from_slice(&bytes) {
            Ok(value) => value,
            Err(error) => {
                return RegistryGate::Unknown(format!("node registry unparsable: {error}"));
            }
        };
        let mounted = registry
            .get("mounts")
            .and_then(Value::as_object)
            .map(|mounts| mounts.values().any(|record| record["volume_id"] == handle))
            .unwrap_or(false);
        if mounted {
            RegistryGate::Mounted
        } else {
            RegistryGate::Clear
        }
    }

    /// H8 second gate: any mountinfo mention of `/.csidata/<id8>` (or
    /// `<profile_base>/<id8>`), or a live `dtfs`/`fuse.dtfs` kubelet publish
    /// mount for `pv_name`, means the volume may still be mounted (stage or
    /// bind), independent of the registry. An unreadable mountinfo is an error
    /// (fail closed).
    fn mountinfo_references(
        &self,
        id8: &str,
        pv_name: &str,
        profile_base: Option<&Path>,
    ) -> Result<bool, String> {
        let text = std::fs::read_to_string(&self.mountinfo_path)
            .map_err(|error| format!("read {}: {error}", self.mountinfo_path.display()))?;
        Ok(mountinfo_mentions_volume(&text, id8, profile_base)
            || mountinfo_mentions_pv(&text, pv_name))
    }

    /// A3-28: a user-supplied snap-from value must correspond to a snapshot
    /// handle published on a VolumeSnapshot in the caller's namespace. An
    /// unreadable list fails closed (the caller reports it as provisioning
    /// failure).
    async fn snapshot_visible_in_namespace(
        &self,
        namespace: &str,
        handle: &str,
    ) -> Result<bool, String> {
        let path = format!(
            "/apis/snapshot.storage.k8s.io/v1/namespaces/{}/volumesnapshots",
            k8s::segment(namespace)
        );
        let snapshots = self
            .kube
            .list(&path)
            .await
            .map_err(|error| format!("list VolumeSnapshots in {namespace}: {error}"))?;
        Ok(snapshots.iter().any(|snapshot| {
            snapshot
                .pointer("/status/snapshotHandle")
                .and_then(Value::as_str)
                == Some(handle)
        }))
    }

    fn orphan_path(&self) -> PathBuf {
        self.state_dir.join("csidata-orphans.json")
    }

    fn load_orphans(&self) -> Vec<Value> {
        std::fs::read(self.orphan_path())
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|value| value.get("orphans").and_then(Value::as_array).cloned())
            .unwrap_or_default()
    }

    fn store_orphans(&self, orphans: &[Value]) {
        if orphans.is_empty() {
            let _ = std::fs::remove_file(self.orphan_path());
            return;
        }
        if std::fs::create_dir_all(&self.state_dir).is_err() {
            return;
        }
        let tmp = self.orphan_path().with_extension("tmp");
        if let Ok(bytes) = serde_json::to_vec(&json!({"orphans": orphans})) {
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, self.orphan_path());
            }
        }
    }

    /// Record a directory whose PV create outcome is unknown: the PV recheck
    /// itself failed, so the directory cannot be removed or adopted safely now.
    #[allow(dead_code)]
    fn record_orphan(&self, pv_name: &str, dir: &str) {
        self.record_orphan_with_profile(pv_name, dir, None);
    }

    fn record_orphan_with_profile(&self, pv_name: &str, dir: &str, bind_profile: Option<&str>) {
        let mut orphans = self.load_orphans();
        if orphans.iter().any(|orphan| {
            orphan["dir"].as_str() == Some(dir)
                && orphan.get("bind_profile").and_then(Value::as_str) == bind_profile
        }) {
            return;
        }
        let mut entry = json!({
            "pv_name": pv_name,
            "dir": dir,
            "recorded_ns": now_ns(),
        });
        if let Some(profile) = bind_profile {
            entry["bind_profile"] = json!(profile);
        }
        orphans.push(entry);
        self.store_orphans(&orphans);
    }

    /// A3-32: record the backend claim BEFORE touching the backend, so a
    /// process death between mkdir/clone and the PV create still leaves a
    /// sweepable record (the random id8 is otherwise forgotten forever).
    #[allow(dead_code)]
    fn record_claim(&self, pv_name: &str, dir: &str) {
        self.record_claim_with_profile(pv_name, dir, None);
    }

    fn record_claim_with_profile(&self, pv_name: &str, dir: &str, bind_profile: Option<&str>) {
        let mut orphans = self.load_orphans();
        if orphans.iter().any(|orphan| {
            orphan["dir"].as_str() == Some(dir)
                && orphan.get("bind_profile").and_then(Value::as_str) == bind_profile
        }) {
            return;
        }
        let mut entry = json!({
            "pv_name": pv_name,
            "dir": dir,
            "state": "claimed",
            "recorded_ns": now_ns(),
        });
        if let Some(profile) = bind_profile {
            entry["bind_profile"] = json!(profile);
        }
        orphans.push(entry);
        self.store_orphans(&orphans);
    }

    /// Drop the claim once the PV exists (or the directory belongs elsewhere).
    #[allow(dead_code)]
    fn clear_claim(&self, dir: &str) {
        self.clear_claim_with_profile(dir, None);
    }

    fn clear_claim_with_profile(&self, dir: &str, bind_profile: Option<&str>) {
        let mut orphans = self.load_orphans();
        let before = orphans.len();
        orphans.retain(|orphan| {
            !(orphan["dir"].as_str() == Some(dir)
                && orphan.get("bind_profile").and_then(Value::as_str) == bind_profile)
        });
        if orphans.len() != before {
            self.store_orphans(&orphans);
        }
    }

    /// Remove recorded orphans only after a later recheck confirms the PV is
    /// absent and the grace period passed.
    async fn sweep_orphans(&self) {
        let orphans = self.load_orphans();
        if orphans.is_empty() {
            return;
        }
        let now = now_ns();
        let mut keep = Vec::new();
        for orphan in orphans {
            let recorded = orphan["recorded_ns"].as_u64().unwrap_or(now);
            if now.saturating_sub(recorded) < self.orphan_grace.as_nanos() as u64 {
                keep.push(orphan);
                continue;
            }
            let (Some(pv_name), Some(dir)) = (orphan["pv_name"].as_str(), orphan["dir"].as_str())
            else {
                continue;
            };
            let profile_base = match orphan.get("bind_profile").and_then(Value::as_str) {
                Some(profile) => match self.resolve_bind_profile_base(profile) {
                    Ok(base) => Some(base),
                    Err(reason) => {
                        eprintln!(
                            "dtfs-provisioner: orphan cleanup of {dir} deferred ({reason})"
                        );
                        keep.push(orphan);
                        continue;
                    }
                },
                None => None,
            };
            match self.kube.get(&k8s::pv_path(pv_name)).await {
                // The PV exists: the directory belongs to it.
                Ok(Some(_)) => {}
                Ok(None) => match self
                    .backend_remove_tree(dir, profile_base.as_deref())
                    .await
                {
                    Ok(_) => {}
                    Err(error) if error.code == ENOENT => {}
                    Err(error) => {
                        eprintln!("dtfs-provisioner: orphan cleanup of {dir} failed: {error}");
                        keep.push(orphan);
                    }
                },
                Err(_) => keep.push(orphan),
            }
        }
        self.store_orphans(&keep);
    }

    async fn event(&mut self, pvc: &Value, reason: &str, kind: &str, message: &str) {
        let namespace = pvc
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or(&self.namespace)
            .to_owned();
        let name = pvc
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let mut involved = json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "namespace": namespace,
            "name": name,
        });
        if let Some(uid) = pvc.pointer("/metadata/uid") {
            involved["uid"] = uid.clone();
        }
        self.maybe_event(
            format!("pvc/{namespace}/{name}"),
            involved,
            reason,
            kind,
            message,
        )
        .await;
    }

    async fn event_for_pv(&mut self, pv: &Value, reason: &str, kind: &str, message: &str) {
        let name = pv
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let involved = json!({
            "apiVersion": "v1",
            "kind": "PersistentVolume",
            "name": name,
        });
        self.maybe_event(format!("pv/{name}"), involved, reason, kind, message)
            .await;
    }

    async fn maybe_event(
        &mut self,
        key: String,
        involved: Value,
        reason: &str,
        kind: &str,
        message: &str,
    ) {
        let text = format!("{reason}: {message}");
        if let Some((last, at)) = self.event_state.get(&key) {
            if last == &text && at.elapsed() < self.event_throttle {
                return;
            }
        }
        let namespace = involved["namespace"]
            .as_str()
            .unwrap_or(&self.namespace)
            .to_owned();
        let name = involved["name"].as_str().unwrap_or_default();
        let event = json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": {
                "generateName": format!("{name}-"),
                "namespace": namespace,
            },
            "involvedObject": involved,
            "reason": reason,
            "message": message,
            "type": kind,
            "source": {"component": "dtfs-csi-operator"},
        });
        if let Err(error) = self
            .kube
            .create(&k8s::events_path(&namespace), &event)
            .await
        {
            eprintln!("dtfs-provisioner: event for {key} failed: {error}");
        } else {
            self.event_state.insert(key, (text, Instant::now()));
        }
    }
}

fn private_stat_for(stat: &Value, expected_uid: u32, expected_gid: u32) -> bool {
    stat["kind"].as_str() == Some("dir")
        && stat["mode"].as_u64().unwrap_or(0) & 0o777 == 0o700
        && stat["uid"].as_u64() == Some(u64::from(expected_uid))
        && stat["gid"].as_u64() == Some(u64::from(expected_gid))
}

fn claim_key(pv: &Value) -> Option<(String, String)> {
    let namespace = pv.pointer("/spec/claimRef/namespace")?.as_str()?;
    let name = pv.pointer("/spec/claimRef/name")?.as_str()?;
    Some((namespace.to_owned(), name.to_owned()))
}

fn pv_claim_matches(pv: &Value, namespace: &str, name: &str, uid: Option<&str>) -> bool {
    if pv
        .pointer("/spec/claimRef/namespace")
        .and_then(Value::as_str)
        != Some(namespace)
        || pv.pointer("/spec/claimRef/name").and_then(Value::as_str) != Some(name)
    {
        return false;
    }
    match (
        pv.pointer("/spec/claimRef/uid").and_then(Value::as_str),
        uid,
    ) {
        (Some(pv_uid), Some(uid)) => pv_uid == uid,
        _ => true,
    }
}

/// The PV points at this exact PVC identity. Missing uids fall back to name
/// matching; a present-and-different uid means an older PVC with the same name.
fn claim_uid_matches(pv: &Value, pvc: &Value) -> bool {
    match (
        pv.pointer("/spec/claimRef/uid").and_then(Value::as_str),
        pvc.pointer("/metadata/uid").and_then(Value::as_str),
    ) {
        (Some(pv_uid), Some(pvc_uid)) => pv_uid == pvc_uid,
        _ => true,
    }
}

/// Cleanup may proceed only when the claimRef target is gone, the PV is
/// Released, or the claim name now belongs to a different PVC uid.
fn claim_released(pv: &Value, pvc_index: &BTreeMap<(String, String), Value>) -> bool {
    if pv.pointer("/status/phase").and_then(Value::as_str) == Some("Released") {
        return true;
    }
    let Some((namespace, name)) = claim_key(pv) else {
        return true;
    };
    match pvc_index.get(&(namespace, name)) {
        None => true,
        Some(pvc) => !claim_uid_matches(pv, pvc),
    }
}

/// A PV produced by this provisioner, identified even after our finalizer was
/// already removed (crash between finalizer patch and object delete).
fn is_csidata_volume(pv: &Value) -> bool {
    pv.pointer("/spec/csi/driver").and_then(Value::as_str) == Some(DRIVER_NAME)
        && pv
            .pointer("/spec/csi/volumeHandle")
            .and_then(Value::as_str)
            .is_some_and(|handle| handle.strip_prefix("csidata:").is_some_and(csidata::is_id8))
}

fn has_finalizer(pv: &Value, finalizer: &str) -> bool {
    pv.pointer("/metadata/finalizers")
        .and_then(Value::as_array)
        .map(|finalizers| {
            finalizers
                .iter()
                .any(|value| value.as_str() == Some(finalizer))
        })
        .unwrap_or(false)
}

fn pv_on_node(pv: &Value, node: &str) -> bool {
    pv.pointer("/spec/nodeAffinity/required/nodeSelectorTerms")
        .and_then(Value::as_array)
        .map(|terms| {
            terms.iter().any(|term| {
                term.get("matchExpressions")
                    .and_then(Value::as_array)
                    .map(|expressions| {
                        expressions.iter().any(|expression| {
                            expression["key"].as_str() == Some(HOSTNAME_LABEL)
                                && match expression["operator"].as_str() {
                                    Some("In") => expression["values"]
                                        .as_array()
                                        .map(|values| {
                                            values.iter().any(|value| value.as_str() == Some(node))
                                        })
                                        .unwrap_or(false),
                                    Some("Exists") => true,
                                    _ => false,
                                }
                        })
                    })
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

/// Where a csidata restore source came from (A3-28): only the admin-set
/// StorageClass parameter is trusted as-is; a PVC annotation must match a
/// VolumeSnapshot handle published in the caller's namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SnapRequest {
    None,
    Annotation(String),
    StorageClass(String),
}

/// PVC annotation `dtfs.io/snap-from` overrides the StorageClass parameter.
fn snap_from(sc: &Value, pvc: &Value) -> SnapRequest {
    let annotation = pvc
        .pointer("/metadata/annotations")
        .and_then(|annotations| annotations.get(SNAP_FROM_ANNOTATION))
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !annotation.trim().is_empty() {
        return SnapRequest::Annotation(annotation.to_owned());
    }
    let parameter = sc
        .pointer("/parameters/snap-from")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if parameter.trim().is_empty() {
        SnapRequest::None
    } else {
        SnapRequest::StorageClass(parameter.to_owned())
    }
}

/// `dataSource`/`dataSourceRef` requests a restore from another object
/// (VolumeSnapshot/Volume). csidata clones only through snap-from.
fn data_source_requested(pvc: &Value) -> bool {
    ["dataSource", "dataSourceRef"].iter().any(|field| {
        pvc.pointer(&format!("/spec/{field}"))
            .map(|value| {
                if value.is_null() {
                    false
                } else {
                    value
                        .as_object()
                        .map(|object| !object.is_empty())
                        .unwrap_or(true)
                }
            })
            .unwrap_or(false)
    })
}

/// Kubernetes quantity to bytes for the PVC storage request. Supports plain
/// bytes and the decimal/binary suffixes used for storage requests.
fn parse_quantity(value: &str) -> Result<u64, String> {
    let value = value.trim();
    let split = value
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(value.len());
    let (number, suffix) = value.split_at(split);
    if number.is_empty() {
        return Err(format!("invalid quantity {value:?}"));
    }
    let number: f64 = number
        .parse()
        .map_err(|_| format!("invalid quantity {value:?}"))?;
    let multiplier: f64 = match suffix {
        "" => 1.0,
        "m" => 1e-3,
        "k" => 1e3,
        "M" => 1e6,
        "G" => 1e9,
        "T" => 1e12,
        "P" => 1e15,
        "E" => 1e18,
        "Ki" => 1024.0,
        "Mi" => 1024.0 * 1024.0,
        "Gi" => 1024.0 * 1024.0 * 1024.0,
        "Ti" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "Pi" => 1024.0f64.powi(5),
        "Ei" => 1024.0f64.powi(6),
        _ => return Err(format!("unsupported quantity suffix {suffix:?}")),
    };
    let bytes = number * multiplier;
    if !bytes.is_finite() || bytes < 0.0 || bytes > u64::MAX as f64 {
        return Err(format!("quantity {value:?} out of range"));
    }
    Ok(bytes as u64)
}

fn fs_error(error: std::io::Error) -> DtfsError {
    DtfsError {
        code: error.raw_os_error().unwrap_or(5) as i64,
        message: error.to_string(),
    }
}

fn fs_mkdir_private_owned(path: &Path, uid: u32, gid: u32) -> Result<(), DtfsError> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::create_dir(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(DtfsError {
                code: EEXIST,
                message: error.to_string(),
            })
        }
        Err(error) => return Err(fs_error(error)),
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(fs_error)?;
    std::os::unix::fs::chown(path, Some(uid), Some(gid)).map_err(fs_error)
}

fn fs_chmod_chown_owned(path: &Path, uid: u32, gid: u32) -> Result<(), DtfsError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(fs_error)?;
    std::os::unix::fs::chown(path, Some(uid), Some(gid)).map_err(fs_error)
}

fn fs_stat_path(path: &Path) -> Result<Value, DtfsError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path).map_err(fs_error)?;
    let kind = if metadata.file_type().is_symlink() {
        "symlink"
    } else if metadata.is_dir() {
        "dir"
    } else if metadata.is_file() {
        "file"
    } else {
        "other"
    };
    Ok(json!({
        "kind": kind,
        "mode": metadata.mode() & 0o7777,
        "uid": metadata.uid(),
        "gid": metadata.gid(),
        "size": metadata.size(),
    }))
}

fn mountinfo_contains_segment(mountinfo: &str, needle: &str) -> bool {
    mountinfo.match_indices(needle).any(|(index, _)| {
        // The id8 must end at a path boundary: `/.csidata/AbCd1234/sub`
        // references the volume, `/.csidata/AbCd12345` is a different name.
        !mountinfo[index + needle.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
    })
}

/// H8: does any mountinfo line reference `/.csidata/<id8>`?
fn mountinfo_mentions_id8(mountinfo: &str, id8: &str) -> bool {
    let needle = format!("{}/{id8}", csidata::CSIDATA_ROOT);
    mountinfo_contains_segment(mountinfo, &needle)
}

/// H8: check both `/.csidata/<id8>` and an optional `<profile_base>/<id8>`.
fn mountinfo_mentions_volume(mountinfo: &str, id8: &str, profile_base: Option<&Path>) -> bool {
    if mountinfo_mentions_id8(mountinfo, id8) {
        return true;
    }
    if let Some(base) = profile_base {
        let base_str = base.to_string_lossy();
        let needle = format!("{}/{id8}", base_str.trim_end_matches('/'));
        if mountinfo_contains_segment(mountinfo, &needle) {
            return true;
        }
    }
    false
}

/// H8: detect a live `dtfs` or `fuse.dtfs` kubelet CSI publish mount for
/// `pv_name` (`/kubernetes.io~csi/<pv_name>`), covering FUSE mounts whose
/// mountinfo entry does not embed `/.csidata/<id8>`.
fn mountinfo_mentions_pv(mountinfo: &str, pv_name: &str) -> bool {
    if pv_name.is_empty() {
        return false;
    }
    let needle = format!("/kubernetes.io~csi/{pv_name}");
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() <= 5 {
            continue;
        }
        let Some(separator) = fields.iter().position(|field| *field == "-") else {
            continue;
        };
        let Some(fstype) = fields.get(separator + 1).copied() else {
            continue;
        };
        if !matches!(fstype, "dtfs" | "fuse.dtfs") {
            continue;
        }
        let mount_point = decode_mountinfo(fields[4]);
        if mount_point.match_indices(&needle).any(|(index, _)| {
            matches!(
                mount_point[index + needle.len()..].chars().next(),
                None | Some('/')
            )
        }) {
            return true;
        }
    }
    false
}

fn fs_remove_tree(path: &Path) -> Result<(), DtfsError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            std::fs::remove_dir_all(path).map_err(fs_error)
        }
        Ok(_) => Err(DtfsError {
            code: 20,
            message: "reserved path is not a directory".into(),
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(DtfsError {
            code: ENOENT,
            message: error.to_string(),
        }),
        Err(error) => Err(fs_error(error)),
    }
}

/// True when `base` is covered by a topmost `dtfs` or `fuse.dtfs` mount in
/// `/proc/self/mountinfo` (longest mountpoint prefix, ties broken by the last
/// matching entry for stacked mounts).
pub fn mountinfo_covers_dtfs(mountinfo: &str, base: &Path) -> bool {
    let base = base.to_string_lossy();
    let base = base.trim_end_matches('/');
    let mut best: Option<(usize, &str)> = None;
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() <= 5 {
            continue;
        }
        let Some(separator) = fields.iter().position(|field| *field == "-") else {
            continue;
        };
        let Some(fstype) = fields.get(separator + 1).copied() else {
            continue;
        };
        let mount_point = decode_mountinfo(fields[4]);
        let mount_point = mount_point.trim_end_matches('/');
        let covers = if mount_point.is_empty() {
            base.starts_with('/')
        } else {
            base == mount_point
                || base
                    .strip_prefix(mount_point)
                    .is_some_and(|rest| rest.starts_with('/'))
        };
        if covers {
            let len = mount_point.len();
            if best.map(|(best_len, _)| len >= best_len).unwrap_or(true) {
                best = Some((len, fstype));
            }
        }
    }
    best.is_some_and(|(_, fs)| matches!(fs, "dtfs" | "fuse.dtfs"))
}

fn decode_mountinfo(value: &str) -> String {
    value
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dtfs_rpc::DtfsError;
    use crate::k8s::{BoxFuture, HttpRequest, HttpResponse, Transport};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::Mutex;

    static SERIAL: AtomicU64 = AtomicU64::new(0);

    // ---------------- fake Kubernetes API ----------------

    struct FakeKube {
        storage_classes: Mutex<Vec<Value>>,
        pvcs: Mutex<Vec<Value>>,
        pvs: Mutex<Vec<Value>>,
        volume_attachments: Mutex<Vec<Value>>,
        /// POST PV returns 409 after inserting this PV (concurrent create race).
        conflict_pv: Mutex<Option<Value>>,
        /// POST PV commits this PV and then fails like a lost response.
        create_transport_commits: Mutex<Option<Value>>,
        /// POST PV fails with a transport error without committing.
        fail_create_transport: AtomicBool,
        /// POST PV returns 500 without committing.
        fail_next_create_500: AtomicBool,
        /// Fail individual PV GETs after this many successful attempts.
        pv_gets: AtomicUsize,
        fail_pv_get_after: AtomicUsize,
        extra_finalizer_on_get: Mutex<Option<String>>,
        pvc_get_override: Mutex<Option<Value>>,
        created_pvs: Mutex<Vec<Value>>,
        patched_pvs: Mutex<Vec<(String, Value)>>,
        deleted_pvs: Mutex<Vec<String>>,
        events: Mutex<Vec<Value>>,
        requests: Mutex<Vec<HttpRequest>>,
        snapshot_contents: Mutex<Vec<Value>>,
        volumesnapshots: Mutex<Vec<Value>>,
    }

    impl FakeKube {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                storage_classes: Mutex::new(Vec::new()),
                pvcs: Mutex::new(Vec::new()),
                pvs: Mutex::new(Vec::new()),
                volume_attachments: Mutex::new(Vec::new()),
                conflict_pv: Mutex::new(None),
                create_transport_commits: Mutex::new(None),
                fail_create_transport: AtomicBool::new(false),
                fail_next_create_500: AtomicBool::new(false),
                pv_gets: AtomicUsize::new(0),
                fail_pv_get_after: AtomicUsize::new(usize::MAX),
                extra_finalizer_on_get: Mutex::new(None),
                pvc_get_override: Mutex::new(None),
                created_pvs: Mutex::new(Vec::new()),
                patched_pvs: Mutex::new(Vec::new()),
                deleted_pvs: Mutex::new(Vec::new()),
                events: Mutex::new(Vec::new()),
                requests: Mutex::new(Vec::new()),
                snapshot_contents: Mutex::new(Vec::new()),
                volumesnapshots: Mutex::new(Vec::new()),
            })
        }
        fn push_sc(&self, sc: Value) {
            self.storage_classes.lock().unwrap().push(sc);
        }
        fn push_pvc(&self, pvc: Value) {
            self.pvcs.lock().unwrap().push(pvc);
        }
        fn push_pv(&self, pv: Value) {
            self.pvs.lock().unwrap().push(pv);
        }
        fn push_attachment(&self, attachment: Value) {
            self.volume_attachments.lock().unwrap().push(attachment);
        }
        fn push_snapshot_content(&self, content: Value) {
            self.snapshot_contents.lock().unwrap().push(content);
        }
        fn push_volume_snapshot(&self, snapshot: Value) {
            self.volumesnapshots.lock().unwrap().push(snapshot);
        }
        fn fail_next_create_with(&self, pv: Value) {
            *self.conflict_pv.lock().unwrap() = Some(pv);
        }
        fn pvc_get_override(&self, pvc: Value) {
            *self.pvc_get_override.lock().unwrap() = Some(pvc);
        }
        fn extra_finalizer_on_get(&self, finalizer: &str) {
            *self.extra_finalizer_on_get.lock().unwrap() = Some(finalizer.to_owned());
        }
        fn fail_pv_gets_after(&self, successful: usize) {
            self.pv_gets.store(0, Ordering::SeqCst);
            self.fail_pv_get_after.store(successful, Ordering::SeqCst);
        }
        fn respond(&self, request: &HttpRequest) -> Result<HttpResponse, String> {
            self.requests.lock().unwrap().push(request.clone());
            let base = request.path.split('?').next().unwrap_or_default();
            match (request.method, base) {
                ("GET", "/apis/storage.k8s.io/v1/storageclasses") => Ok(json_response(
                    json!({"items": self.storage_classes.lock().unwrap().clone()}),
                )),
                ("GET", "/api/v1/persistentvolumeclaims") => Ok(json_response(
                    json!({"items": self.pvcs.lock().unwrap().clone()}),
                )),
                ("GET", "/api/v1/persistentvolumes") => Ok(json_response(
                    json!({"items": self.pvs.lock().unwrap().clone()}),
                )),
                ("GET", "/apis/storage.k8s.io/v1/volumeattachments") => Ok(json_response(
                    json!({"items": self.volume_attachments.lock().unwrap().clone()}),
                )),
                ("GET", path) if path.starts_with("/api/v1/persistentvolumes/") => {
                    let attempt = self.pv_gets.fetch_add(1, Ordering::SeqCst) + 1;
                    if attempt > self.fail_pv_get_after.load(Ordering::SeqCst) {
                        return Err("pv get timeout".into());
                    }
                    let name = path.rsplit('/').next().unwrap_or_default();
                    match self.pvs.lock().unwrap().iter().find(|pv| {
                        pv.pointer("/metadata/name").and_then(Value::as_str) == Some(name)
                    }) {
                        Some(pv) => {
                            let mut pv = pv.clone();
                            if let Some(extra) = self.extra_finalizer_on_get.lock().unwrap().clone()
                            {
                                pv["metadata"]["finalizers"]
                                    .as_array_mut()
                                    .unwrap()
                                    .push(json!(extra));
                            }
                            Ok(json_response(pv))
                        }
                        None => Ok(HttpResponse {
                            status: 404,
                            body: br#"{"message":"not found"}"#.to_vec(),
                        }),
                    }
                }
                ("GET", "/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents") => Ok(
                    json_response(json!({"items": self.snapshot_contents.lock().unwrap().clone()})),
                ),
                ("GET", "/apis/snapshot.storage.k8s.io/v1/volumesnapshots") => Ok(json_response(
                    json!({"items": self.volumesnapshots.lock().unwrap().clone()}),
                )),
                ("GET", path)
                    if path.starts_with("/apis/snapshot.storage.k8s.io/v1/namespaces/")
                        && path.ends_with("/volumesnapshots") =>
                {
                    let namespace = path.split('/').nth(5).unwrap_or_default();
                    let items: Vec<Value> = self
                        .volumesnapshots
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|snapshot| {
                            snapshot
                                .pointer("/metadata/namespace")
                                .and_then(Value::as_str)
                                == Some(namespace)
                        })
                        .cloned()
                        .collect();
                    Ok(json_response(json!({"items": items})))
                }
                ("GET", path)
                    if path.starts_with("/api/v1/namespaces/")
                        && path.contains("/persistentvolumeclaims/") =>
                {
                    if let Some(pvc) = self.pvc_get_override.lock().unwrap().clone() {
                        return Ok(json_response(pvc));
                    }
                    let name = path.rsplit('/').next().unwrap_or_default();
                    match self.pvcs.lock().unwrap().iter().find(|pvc| {
                        pvc.pointer("/metadata/name").and_then(Value::as_str) == Some(name)
                    }) {
                        Some(pvc) => Ok(json_response(pvc.clone())),
                        None => Ok(HttpResponse {
                            status: 404,
                            body: br#"{"message":"not found"}"#.to_vec(),
                        }),
                    }
                }
                ("POST", "/api/v1/persistentvolumes") => {
                    if let Some(pv) = self.create_transport_commits.lock().unwrap().take() {
                        self.pvs.lock().unwrap().push(pv);
                        return Err("create timeout after commit".into());
                    }
                    if self.fail_create_transport.swap(false, Ordering::SeqCst) {
                        return Err("create timeout".into());
                    }
                    if self.fail_next_create_500.swap(false, Ordering::SeqCst) {
                        return Ok(HttpResponse {
                            status: 500,
                            body: br#"{"message":"server error"}"#.to_vec(),
                        });
                    }
                    if let Some(pv) = self.conflict_pv.lock().unwrap().take() {
                        self.pvs.lock().unwrap().push(pv);
                        return Ok(HttpResponse {
                            status: 409,
                            body: br#"{"message":"already exists"}"#.to_vec(),
                        });
                    }
                    let body: Value =
                        serde_json::from_slice(request.body.as_deref().unwrap()).unwrap();
                    self.pvs.lock().unwrap().push(body.clone());
                    self.created_pvs.lock().unwrap().push(body.clone());
                    Ok(json_response(body))
                }
                ("PATCH", path) if path.starts_with("/api/v1/persistentvolumes/") => {
                    let name = path.rsplit('/').next().unwrap_or_default().to_owned();
                    let body: Value =
                        serde_json::from_slice(request.body.as_deref().unwrap()).unwrap();
                    self.patched_pvs.lock().unwrap().push((name, body.clone()));
                    Ok(json_response(body))
                }
                ("DELETE", path) if path.starts_with("/api/v1/persistentvolumes/") => {
                    let name = path.rsplit('/').next().unwrap_or_default().to_owned();
                    self.pvs.lock().unwrap().retain(|pv| {
                        pv.pointer("/metadata/name").and_then(Value::as_str) != Some(name.as_str())
                    });
                    self.deleted_pvs.lock().unwrap().push(name);
                    Ok(json_response(
                        json!({"kind": "Status", "status": "Success"}),
                    ))
                }
                ("PATCH", path) if path.starts_with("/apis/snapshot.storage.k8s.io/v1/") => {
                    let body: Value =
                        serde_json::from_slice(request.body.as_deref().unwrap()).unwrap();
                    Ok(json_response(body))
                }
                ("POST", path) if path.ends_with("/events") => {
                    let body: Value =
                        serde_json::from_slice(request.body.as_deref().unwrap()).unwrap();
                    self.events.lock().unwrap().push(body.clone());
                    Ok(json_response(body))
                }
                _ => Ok(HttpResponse {
                    status: 500,
                    body: format!("unexpected {} {base}", request.method).into_bytes(),
                }),
            }
        }
    }

    fn json_response(value: Value) -> HttpResponse {
        HttpResponse {
            status: 200,
            body: serde_json::to_vec(&value).unwrap(),
        }
    }

    impl Transport for FakeKube {
        fn request<'a>(
            &'a self,
            request: HttpRequest,
        ) -> BoxFuture<'a, Result<HttpResponse, String>> {
            let response = self.respond(&request);
            Box::pin(async move { response })
        }
    }

    // ---------------- fake DTFS server ----------------

    struct FakeDtfs {
        dirs: Mutex<std::collections::BTreeSet<String>>,
        snapshots: Mutex<std::collections::BTreeSet<String>>,
        calls: Mutex<Vec<(String, Value)>>,
        statuses: Mutex<std::collections::BTreeMap<String, Value>>,
        fail_clone: AtomicBool,
        fail_quota: AtomicBool,
    }

    impl FakeDtfs {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                dirs: Mutex::new(std::collections::BTreeSet::from(["/.csidata".to_string()])),
                snapshots: Mutex::new(std::collections::BTreeSet::new()),
                calls: Mutex::new(Vec::new()),
                statuses: Mutex::new(std::collections::BTreeMap::new()),
                fail_clone: AtomicBool::new(false),
                fail_quota: AtomicBool::new(false),
            })
        }
        fn add_snapshot(&self, snapshot: &str) {
            self.snapshots.lock().unwrap().insert(snapshot.to_owned());
        }
        fn set_snapshot_status(&self, name: &str, status: Value) {
            self.statuses
                .lock()
                .unwrap()
                .insert(name.to_owned(), status);
        }
        fn calls(&self) -> Vec<(String, Value)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl DtfsRpc for FakeDtfs {
        fn rpc<'a>(&'a self, op: &'a str, args: Value) -> BoxFuture<'a, Result<Value, DtfsError>> {
            self.calls
                .lock()
                .unwrap()
                .push((op.to_owned(), args.clone()));
            let path = args["path"]
                .as_str()
                .or_else(|| args["target"].as_str())
                .unwrap_or_default()
                .to_owned();
            let result = match op {
                "mkdir" => {
                    if self.dirs.lock().unwrap().contains(&path) {
                        Err(DtfsError {
                            code: EEXIST,
                            message: "exists".into(),
                        })
                    } else {
                        self.dirs.lock().unwrap().insert(path);
                        Ok(json!({"ino": 2}))
                    }
                }
                "stat" => {
                    if self.dirs.lock().unwrap().contains(&path) {
                        Ok(json!({"kind": "dir", "mode": 0o700, "uid": 0, "gid": 0}))
                    } else {
                        Err(DtfsError {
                            code: ENOENT,
                            message: "missing".into(),
                        })
                    }
                }
                "setattr" => Ok(json!({"kind": "dir", "mode": 0o700, "uid": 0, "gid": 0})),
                "quota_set" => {
                    if self.fail_quota.load(Ordering::SeqCst) {
                        Err(DtfsError {
                            code: 122,
                            message: "quota below usage".into(),
                        })
                    } else {
                        Ok(json!({}))
                    }
                }
                "clone" => {
                    if self.fail_clone.load(Ordering::SeqCst) {
                        Err(DtfsError {
                            code: ENOENT,
                            message: "snapshot missing".into(),
                        })
                    } else {
                        let source = args["source"].as_str().unwrap_or_default();
                        let snapshot = source.strip_prefix("snapshot:").unwrap_or_default();
                        if !self.snapshots.lock().unwrap().contains(snapshot) {
                            Err(DtfsError {
                                code: ENOENT,
                                message: "snapshot missing".into(),
                            })
                        } else if self.dirs.lock().unwrap().contains(&path) {
                            Err(DtfsError {
                                code: EEXIST,
                                message: "target exists".into(),
                            })
                        } else {
                            self.dirs.lock().unwrap().insert(path);
                            Ok(json!({"ino": 3}))
                        }
                    }
                }
                "remove_tree" => {
                    if self.dirs.lock().unwrap().remove(&path) {
                        Ok(json!({}))
                    } else {
                        Err(DtfsError {
                            code: ENOENT,
                            message: "missing".into(),
                        })
                    }
                }
                "fsync" => Ok(json!({"durable": true})),
                "snapshot_status" => {
                    let name = args["name"].as_str().unwrap_or_default();
                    match self.statuses.lock().unwrap().get(name) {
                        Some(status) => Ok(status.clone()),
                        None => Err(DtfsError {
                            code: ENOENT,
                            message: "snapshot missing".into(),
                        }),
                    }
                }
                other => Err(DtfsError {
                    code: 38,
                    message: format!("unsupported {other}"),
                }),
            };
            Box::pin(async move { result })
        }
    }

    // ---------------- fixtures ----------------

    struct FixedBytes(Vec<u8>);
    impl ByteSource for FixedBytes {
        fn take(&mut self, len: usize) -> Result<Vec<u8>, String> {
            let take = self.0.drain(..len.min(self.0.len())).collect::<Vec<_>>();
            if take.len() != len {
                return Err("byte source exhausted".into());
            }
            Ok(take)
        }
    }

    fn state_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-provisioner-{tag}-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn storage_class(csidata: bool) -> Value {
        json!({
            "metadata": {"name": "dtfs-csidata"},
            "provisioner": DRIVER_NAME,
            "parameters": {
                "csidata": if csidata { "true" } else { "false" },
                "driver": "kernel",
                "snap-from": "",
            },
            "volumeBindingMode": "WaitForFirstConsumer",
            "reclaimPolicy": "Delete",
        })
    }

    fn pvc(namespace: &str, name: &str, selected: &str) -> Value {
        json!({
            "metadata": {
                "namespace": namespace,
                "name": name,
                "uid": "uid-1",
                "annotations": {SELECTED_NODE_ANNOTATION: selected},
            },
            "spec": {
                "storageClassName": "dtfs-csidata",
                "accessModes": ["ReadWriteOnce"],
                "volumeMode": "Filesystem",
                "resources": {"requests": {"storage": "1Gi"}},
            },
            "status": {"phase": "Pending"},
        })
    }

    fn provisioner(
        kube: Arc<FakeKube>,
        dtfs: Arc<FakeDtfs>,
        bytes: Vec<u8>,
        state_dir: PathBuf,
    ) -> Provisioner {
        // H8: a real node always has a registry; tests default to a node that
        // reports no mounts unless the case writes its own registry.
        if !state_dir.join("registry.json").exists() {
            std::fs::write(state_dir.join("registry.json"), br#"{"mounts":{}}"#).unwrap();
        }
        Provisioner::new(
            "node-a".into(),
            "dtfs".into(),
            state_dir,
            k8s::Client::new(kube),
            dtfs,
            Box::new(FixedBytes(bytes)),
        )
    }

    fn id8(byte: u8) -> String {
        csidata::id8_from_bytes(|| byte)
    }

    fn id_bytes(byte: u8) -> Vec<u8> {
        vec![byte; 8]
    }

    fn pv_for(name: &str, pvc_namespace: &str, pvc_name: &str, node: &str) -> Value {
        json!({
            "metadata": {"name": name, "uid": "pv-uid"},
            "spec": {
                "claimRef": {
                    "apiVersion": "v1",
                    "kind": "PersistentVolumeClaim",
                    "namespace": pvc_namespace,
                    "name": pvc_name,
                },
                "csi": {
                    "driver": DRIVER_NAME,
                    "volumeHandle": format!("csidata:{}", id8(0)),
                },
                "nodeAffinity": {
                    "required": {
                        "nodeSelectorTerms": [{
                            "matchExpressions": [{
                                "key": HOSTNAME_LABEL,
                                "operator": "In",
                                "values": [node],
                            }],
                        }],
                    },
                },
            },
        })
    }

    #[tokio::test]
    async fn provisions_selected_node_pvc_and_creates_pinned_pv() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        kube.push_pvc(pvc("team", "build-cache", "node-a"));
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(kube.clone(), dtfs.clone(), id_bytes(0), state_dir("basic"));
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        let created = kube.created_pvs.lock().unwrap();
        assert_eq!(created.len(), 1);
        let pv = &created[0];
        let expected = csidata::pv_name("build-cache", &id8(0)).unwrap();
        assert_eq!(pv["metadata"]["name"], expected);
        assert_eq!(pv["metadata"]["finalizers"][0], CSIDATA_FINALIZER);
        assert_eq!(pv["spec"]["claimRef"]["namespace"], "team");
        assert_eq!(pv["spec"]["claimRef"]["name"], "build-cache");
        assert_eq!(pv["spec"]["claimRef"]["uid"], "uid-1");
        assert_eq!(
            pv["spec"]["csi"]["volumeHandle"],
            format!("csidata:{}", id8(0))
        );
        assert_eq!(
            pv["spec"]["csi"]["volumeAttributes"]["subdir"],
            format!("/.csidata/{}", id8(0))
        );
        assert_eq!(pv["spec"]["csi"]["volumeAttributes"]["driver"], "kernel");
        assert_eq!(pv["spec"]["csi"]["volumeAttributes"]["csidata"], "true");
        assert!(pv["spec"]["csi"]["volumeAttributes"]
            .get("snap-from")
            .is_none());
        assert_eq!(pv["spec"]["persistentVolumeReclaimPolicy"], "Delete");
        assert_eq!(pv["spec"]["accessModes"], json!(["ReadWriteOnce"]));
        assert_eq!(
            pv["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"][0]["matchExpressions"][0]
                ["values"][0],
            "node-a"
        );
        assert!(dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{}", id8(0))));
        let quota = dtfs
            .calls()
            .into_iter()
            .find(|(op, _)| op == "quota_set")
            .expect("quota_set call");
        assert_eq!(quota.1["bytes"], 1u64 << 30);
        assert!(kube
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|event| event["reason"] == "Provisioned"));
    }

    // ---- A01 mount-contract plumbing (QA-001 A01) -----------------------

    #[tokio::test]
    async fn storage_class_mount_contract_lands_in_pv_attributes() {
        let kube = FakeKube::new();
        let mut sc = storage_class(true);
        sc["parameters"]["fsync"] = json!("memory");
        sc["parameters"]["exclusive"] = json!("true");
        sc["parameters"]["cache_profile"] = json!("memory-first");
        kube.push_sc(sc);
        kube.push_pvc(pvc("team", "kernel-first", "node-a"));
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(
            kube.clone(),
            dtfs,
            id_bytes(0),
            state_dir("contract-kernel"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "{:?}", report.errors);
        let created = kube.created_pvs.lock().unwrap();
        let attributes = &created[0]["spec"]["csi"]["volumeAttributes"];
        // The volume context carries the contract into NodeStage: the kernel
        // mount echoes fsync=memory and exclusive=1, and a01_probe.py derives
        // cache_profile=kernel-local-first from that mountinfo tuple.
        assert_eq!(attributes["fsync"], "memory");
        assert_eq!(attributes["exclusive"], "true");
        assert_eq!(attributes["cache_profile"], "memory-first");
        assert_eq!(attributes["driver"], "kernel");
    }

    #[tokio::test]
    async fn mount_contract_defaults_leave_pv_attributes_unchanged() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        kube.push_pvc(pvc("team", "defaults", "node-a"));
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(
            kube.clone(),
            dtfs,
            id_bytes(0),
            state_dir("contract-defaults"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "{:?}", report.errors);
        let created = kube.created_pvs.lock().unwrap();
        let attributes = &created[0]["spec"]["csi"]["volumeAttributes"];
        for key in ["fsync", "exclusive", "cache_profile"] {
            assert!(attributes.get(key).is_none(), "{key} must stay absent");
        }
    }

    #[tokio::test]
    async fn pvc_mount_contract_annotations_override_storage_class_parameters() {
        let kube = FakeKube::new();
        let mut sc = storage_class(true);
        sc["parameters"]["cache_profile"] = json!("compat");
        kube.push_sc(sc);
        let mut claim = pvc("team", "annotated", "node-a");
        claim["metadata"]["annotations"]["dtfs.io/cache-profile"] = json!("memory-first");
        claim["metadata"]["annotations"]["dtfs.io/fsync"] = json!("memory");
        claim["metadata"]["annotations"]["dtfs.io/exclusive"] = json!("true");
        kube.push_pvc(claim);
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(
            kube.clone(),
            dtfs,
            id_bytes(0),
            state_dir("contract-annotation"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "{:?}", report.errors);
        let created = kube.created_pvs.lock().unwrap();
        let attributes = &created[0]["spec"]["csi"]["volumeAttributes"];
        // The annotation wins over the StorageClass parameter, mirroring
        // dtfs.io/snap-from precedence.
        assert_eq!(attributes["cache_profile"], "memory-first");
        assert_eq!(attributes["fsync"], "memory");
        assert_eq!(attributes["exclusive"], "true");
    }

    #[tokio::test]
    async fn invalid_mount_contract_fails_closed_before_backend_work() {
        let cases: Vec<(BTreeMap<String, String>, &str)> = vec![
            (
                BTreeMap::from([("fsync".to_string(), "yes".to_string())]),
                "fsync",
            ),
            (
                BTreeMap::from([(
                    "cache_profile".to_string(),
                    "isolated-writeback".to_string(),
                )]),
                "requires driver=fuse",
            ),
            (
                BTreeMap::from([
                    ("cache_profile".to_string(), "memory-first".to_string()),
                    ("exclusive".to_string(), "false".to_string()),
                ]),
                "requires exclusive=true",
            ),
        ];
        for (parameters, needle) in cases {
            let kube = FakeKube::new();
            let mut sc = storage_class(true);
            for (key, value) in parameters {
                sc["parameters"][key.as_str()] = json!(value);
            }
            kube.push_sc(sc);
            kube.push_pvc(pvc("team", "rejected", "node-a"));
            let dtfs = FakeDtfs::new();
            let mut p = provisioner(
                kube.clone(),
                dtfs.clone(),
                id_bytes(0),
                state_dir("contract-invalid"),
            );
            let report = p.reconcile_once().await.unwrap();
            assert!(report.provisioned.is_empty());
            assert!(
                report.errors.iter().any(|error| error.contains(needle)),
                "{:?}",
                report.errors
            );
            assert!(kube.created_pvs.lock().unwrap().is_empty());
            // Validation runs before the id8 claim: no volume directory and
            // no quota work, only the idempotent reserved-root fixture.
            assert!(dtfs
                .calls()
                .iter()
                .all(|(op, _)| !matches!(op.as_str(), "quota_set" | "clone")));
            assert_eq!(dtfs.dirs.lock().unwrap().len(), 1);
            assert!(kube.events.lock().unwrap().iter().any(|event| {
                event["reason"] == "ProvisioningFailed"
                    && event["message"]
                        .as_str()
                        .is_some_and(|message| message.contains(needle))
            }));
        }
    }

    #[tokio::test]
    async fn filters_unselected_nodes_other_drivers_and_bound_claims() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        kube.push_pvc(pvc("team", "other-node", "node-b"));
        let mut bound = pvc("team", "bound", "node-a");
        bound["spec"]["volumeName"] = json!("some-pv");
        kube.push_pvc(bound);
        let served_name = csidata::pv_name("served", &id8(7)).unwrap();
        kube.push_pv(pv_for(&served_name, "team", "served", "node-a"));
        kube.push_pvc(pvc("team", "served", "node-a"));
        let mut plain = storage_class(false);
        plain["metadata"]["name"] = json!("dtfs-plain");
        kube.push_sc(plain);
        let mut plain_pvc = pvc("team", "plain", "node-a");
        plain_pvc["spec"]["storageClassName"] = json!("dtfs-plain");
        kube.push_pvc(plain_pvc);
        let mut foreign = storage_class(true);
        foreign["metadata"]["name"] = json!("foreign");
        foreign["provisioner"] = json!("example.com/other");
        kube.push_sc(foreign);
        let mut foreign_pvc = pvc("team", "foreign", "node-a");
        foreign_pvc["spec"]["storageClassName"] = json!("foreign");
        kube.push_pvc(foreign_pvc);

        let dtfs = FakeDtfs::new();
        let mut p = provisioner(kube.clone(), dtfs.clone(), id_bytes(0), state_dir("filter"));
        let report = p.reconcile_once().await.unwrap();
        assert!(report.provisioned.is_empty());
        assert!(report.errors.is_empty());
        assert!(kube.created_pvs.lock().unwrap().is_empty());
        assert!(dtfs.calls().is_empty(), "no backend work for filtered PVCs");
    }

    #[tokio::test]
    async fn stale_pv_with_different_uid_does_not_block_the_new_claim() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        kube.push_pvc(pvc("team", "reused", "node-a"));
        let mut stale = pv_for("dtfsreused00000000", "team", "reused", "node-a");
        stale["spec"]["claimRef"]["uid"] = json!("old-uid");
        kube.push_pv(stale);
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            id_bytes(5),
            state_dir("stale-uid"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "{:?}", report.errors);
        assert_eq!(kube.created_pvs.lock().unwrap().len(), 1);
        assert_eq!(
            kube.created_pvs.lock().unwrap()[0]["spec"]["claimRef"]["uid"],
            "uid-1"
        );
    }

    #[tokio::test]
    async fn data_source_claim_is_rejected_with_an_explicit_event() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        let mut claim = pvc("team", "snapshot-restore", "node-a");
        claim["spec"]["dataSource"] = json!({
            "apiGroup": "snapshot.storage.k8s.io",
            "kind": "VolumeSnapshot",
            "name": "snap-1",
        });
        kube.push_pvc(claim);
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            id_bytes(0),
            state_dir("datasource"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert!(report.provisioned.is_empty());
        assert!(kube.created_pvs.lock().unwrap().is_empty());
        assert!(dtfs.calls().is_empty());
        let events = kube.events.lock().unwrap();
        assert!(events.iter().any(|event| {
            event["reason"] == "ProvisioningFailed"
                && event["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("dtfs.io/snap-from"))
        }));
    }

    #[tokio::test]
    async fn snap_from_annotation_overrides_storage_class_and_clones() {
        let kube = FakeKube::new();
        let mut sc = storage_class(true);
        sc["parameters"]["snap-from"] = json!("sc-snap");
        kube.push_sc(sc);
        let mut annotated = pvc("team", "annotated", "node-a");
        annotated["metadata"]["annotations"][SNAP_FROM_ANNOTATION] = json!("pvc-snap");
        kube.push_pvc(annotated);
        // A3-28: the annotation is only honoured for a handle published on a
        // VolumeSnapshot in the caller's namespace.
        kube.push_volume_snapshot(json!({
            "metadata": {"name": "vs-owned", "namespace": "team"},
            "status": {"snapshotHandle": "pvc-snap"},
        }));
        let dtfs = FakeDtfs::new();
        dtfs.add_snapshot("pvc-snap");
        dtfs.add_snapshot("sc-snap");
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            [id_bytes(0), id_bytes(1)].concat(),
            state_dir("snap"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "{:?}", report.errors);
        let calls = dtfs.calls();
        let (_, clone_args) = calls
            .iter()
            .find(|(op, _)| op == "clone")
            .expect("clone call");
        assert_eq!(clone_args["source"], "snapshot:pvc-snap");
        let created = kube.created_pvs.lock().unwrap();
        assert_eq!(
            created[0]["spec"]["csi"]["volumeAttributes"]["snap-from"],
            "pvc-snap"
        );
    }

    #[tokio::test]
    async fn snap_from_annotation_requires_a_handle_in_the_callers_namespace() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        let mut annotated = pvc("team", "foreign", "node-a");
        annotated["metadata"]["annotations"][SNAP_FROM_ANNOTATION] = json!("snap-victim");
        kube.push_pvc(annotated);
        // The victim's handle is published on a VolumeSnapshot in another
        // namespace only.
        kube.push_volume_snapshot(json!({
            "metadata": {"name": "vs-victim", "namespace": "other"},
            "status": {"snapshotHandle": "snap-victim"},
        }));
        let dtfs = FakeDtfs::new();
        dtfs.add_snapshot("snap-victim");
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            id_bytes(0),
            state_dir("snap-foreign"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert!(report.provisioned.is_empty());
        assert!(kube.created_pvs.lock().unwrap().is_empty());
        assert!(
            !dtfs.calls().iter().any(|(op, _)| op == "clone"),
            "a foreign snapshot must never be cloned with the admin token"
        );
        let events = kube.events.lock().unwrap();
        assert!(events.iter().any(|event| {
            event["reason"] == "ProvisioningFailed"
                && event["message"].as_str().is_some_and(|message| {
                    message.contains("not a VolumeSnapshot handle in namespace team")
                })
        }));
    }

    #[tokio::test]
    async fn storage_class_snap_from_is_used_without_annotation() {
        let kube = FakeKube::new();
        let mut sc = storage_class(true);
        sc["parameters"]["snap-from"] = json!("sc-snap");
        kube.push_sc(sc);
        kube.push_pvc(pvc("team", "from-sc", "node-a"));
        let dtfs = FakeDtfs::new();
        dtfs.add_snapshot("sc-snap");
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            id_bytes(2),
            state_dir("snap-sc"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1);
        assert!(dtfs
            .calls()
            .iter()
            .any(|(op, args)| op == "clone" && args["source"] == "snapshot:sc-snap"));
    }

    // ---- A3-30/A3-31: snapshot progress mirror ---------------------------

    fn snapshot_handle(byte: u8) -> String {
        format!("snap-{}", format!("{byte:02x}").repeat(32))
    }

    #[tokio::test]
    async fn snapshot_progress_mirror_matches_snap_prefixed_handles() {
        let kube = FakeKube::new();
        let handle = snapshot_handle(0xab);
        kube.push_snapshot_content(json!({
            "metadata": {"name": "content-1"},
            "status": {"snapshotHandle": handle.clone()},
        }));
        kube.push_volume_snapshot(json!({
            "metadata": {"name": "vs-1", "namespace": "team"},
            "status": {"boundVolumeSnapshotContentName": "content-1"},
        }));
        let dtfs = FakeDtfs::new();
        dtfs.set_snapshot_status(
            &handle,
            json!({"state": "UPLOADING", "pct": 42, "updated_ns": 7u64}),
        );
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            Vec::new(),
            state_dir("mirror-handle"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        let requests = kube.requests.lock().unwrap().clone();
        assert!(
            requests.iter().any(|request| request.method == "PATCH"
                && request.path.contains("/volumesnapshotcontents/content-1")
                && String::from_utf8_lossy(request.body.as_deref().unwrap_or_default())
                    .contains("UPLOADING")),
            "the snap- handle must be mirrored: {requests:?}"
        );
        assert!(
            requests.iter().any(|request| request.method == "PATCH"
                && request
                    .path
                    .contains("/namespaces/team/volumesnapshots/vs-1")),
            "the dynamic VolumeSnapshot must be found through status.boundVolumeSnapshotContentName: {requests:?}"
        );
        assert!(dtfs
            .calls()
            .iter()
            .any(|(op, args)| op == "snapshot_status" && args["name"] == handle.as_str()));
        // A3-30 throttle: an immediate second pass issues no new status RPC.
        let before = dtfs.calls().len();
        p.reconcile_once().await.unwrap();
        assert_eq!(
            dtfs.calls().len(),
            before,
            "mirror passes must be throttled"
        );
    }

    #[tokio::test]
    async fn snapshot_progress_mirror_requires_durable_ready() {
        // B11-C4: a backend READY string without `durable:true` must not look
        // settled; it is mirrored as UPLOADING instead of clearing progress.
        let kube = FakeKube::new();
        let handle = snapshot_handle(0xcd);
        kube.push_snapshot_content(json!({
            "metadata": {
                "name": "content-d",
                "annotations": {"dtfs.io/upload-state": "UPLOADING"},
            },
            "status": {"snapshotHandle": handle.clone()},
        }));
        let dtfs = FakeDtfs::new();
        dtfs.set_snapshot_status(
            &handle,
            json!({"state": "READY", "pct": 100, "durable": false, "updated_ns": 9u64}),
        );
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            Vec::new(),
            state_dir("mirror-durable-gate"),
        );
        p.reconcile_once().await.unwrap();
        let body = {
            let requests = kube.requests.lock().unwrap().clone();
            requests
                .iter()
                .find(|request| {
                    request.method == "PATCH"
                        && request.path.contains("/volumesnapshotcontents/content-d")
                })
                .and_then(|request| request.body.clone())
                .map(|body| String::from_utf8_lossy(&body).into_owned())
                .expect("READY without durable must still be mirrored as UPLOADING")
        };
        assert!(body.contains("UPLOADING"), "{body}");
        assert!(
            !body.contains("\"dtfs.io/upload-state\":null"),
            "a non-durable READY must not clear the progress annotation: {body}"
        );

        // The same record with the backend's durable confirmation clears the
        // progress annotations (the snapshot controller then owns readiness).
        let kube = FakeKube::new();
        kube.push_snapshot_content(json!({
            "metadata": {
                "name": "content-d",
                "annotations": {"dtfs.io/upload-state": "UPLOADING"},
            },
            "status": {"snapshotHandle": handle.clone()},
        }));
        let dtfs = FakeDtfs::new();
        dtfs.set_snapshot_status(
            &handle,
            json!({"state": "READY", "pct": 100, "durable": true, "updated_ns": 9u64}),
        );
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            Vec::new(),
            state_dir("mirror-durable-gate-ok"),
        );
        p.reconcile_once().await.unwrap();
        let body = {
            let requests = kube.requests.lock().unwrap().clone();
            requests
                .iter()
                .find(|request| {
                    request.method == "PATCH"
                        && request.path.contains("/volumesnapshotcontents/content-d")
                })
                .and_then(|request| request.body.clone())
                .map(|body| String::from_utf8_lossy(&body).into_owned())
                .expect("durable READY clears the progress annotations")
        };
        assert!(body.contains("\"dtfs.io/upload-state\":null"), "{body}");
    }

    #[tokio::test]
    async fn existing_claimref_pv_converges_without_backend_work() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        kube.push_pvc(pvc("team", "already", "node-a"));
        let pv_name = csidata::pv_name("already", &id8(9)).unwrap();
        let mut existing = pv_for(&pv_name, "team", "already", "node-a");
        existing["spec"]["claimRef"]["uid"] = json!("uid-1");
        kube.push_pv(existing);
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(kube.clone(), dtfs.clone(), id_bytes(9), state_dir("idem"));
        let report = p.reconcile_once().await.unwrap();
        assert!(report.provisioned.is_empty());
        assert!(kube.created_pvs.lock().unwrap().is_empty());
        assert!(dtfs.calls().is_empty());
    }

    #[tokio::test]
    async fn create_already_exists_converges_after_claimref_check() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        kube.push_pvc(pvc("team", "race", "node-a"));
        let pv_name = csidata::pv_name("race", &id8(3)).unwrap();
        let mut existing = pv_for(&pv_name, "team", "race", "node-a");
        existing["spec"]["claimRef"]["uid"] = json!("uid-1");
        kube.fail_next_create_with(existing);
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(kube.clone(), dtfs.clone(), id_bytes(3), state_dir("race"));
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(kube.created_pvs.lock().unwrap().is_empty());
        assert!(dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{}", id8(3))));
    }

    #[tokio::test]
    async fn create_transport_error_after_commit_converges_and_keeps_the_directory() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        kube.push_pvc(pvc("team", "lost-reply", "node-a"));
        let pv_name = csidata::pv_name("lost-reply", &id8(6)).unwrap();
        let mut committed = pv_for(&pv_name, "team", "lost-reply", "node-a");
        committed["spec"]["claimRef"]["uid"] = json!("uid-1");
        *kube.create_transport_commits.lock().unwrap() = Some(committed);
        let dtfs = FakeDtfs::new();
        let dir = state_dir("lost-reply");
        let mut p = provisioner(kube.clone(), dtfs.clone(), id_bytes(6), dir.clone());
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "{:?}", report.errors);
        assert!(dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{}", id8(6))));
        assert!(!dir.join("csidata-orphans.json").exists());
    }

    #[tokio::test]
    async fn create_failure_confirmed_absent_removes_the_directory() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        kube.push_pvc(pvc("team", "rejected", "node-a"));
        kube.fail_next_create_500.store(true, Ordering::SeqCst);
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            id_bytes(8),
            state_dir("rejected"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert!(report.provisioned.is_empty());
        assert!(!report.errors.is_empty());
        assert!(
            !dtfs
                .dirs
                .lock()
                .unwrap()
                .contains(&format!("/.csidata/{}", id8(8))),
            "a confirmed-absent PV must clean the claimed directory"
        );
        assert!(kube.events.lock().unwrap().iter().any(|event| {
            event["reason"] == "ProvisioningFailed" && event["type"] == "Warning"
        }));
    }

    #[tokio::test]
    async fn orphan_candidate_is_retained_then_swept_after_grace() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        kube.push_pvc(pvc("team", "uncertain", "node-a"));
        kube.fail_create_transport.store(true, Ordering::SeqCst);
        // The initial PV GET succeeds, the POST fails, and the recheck GET
        // also fails: the create outcome is unknown.
        kube.fail_pv_gets_after(1);
        let dtfs = FakeDtfs::new();
        let dir = state_dir("orphan");
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            [id_bytes(1), id_bytes(2)].concat(),
            dir.clone(),
        )
        .with_timings(Duration::ZERO, Duration::ZERO);
        let report = p.reconcile_once().await.unwrap();
        assert!(report.provisioned.is_empty());
        assert!(
            dtfs.dirs
                .lock()
                .unwrap()
                .contains(&format!("/.csidata/{}", id8(1))),
            "an uncertain create must keep the directory"
        );
        assert!(dir.join("csidata-orphans.json").exists());
        // The next reconcile re-provisions (new id8) and sweeps the recorded
        // orphan once the PV is confirmed absent.
        kube.fail_pv_get_after.store(usize::MAX, Ordering::SeqCst);
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "{:?}", report.errors);
        assert!(
            !dtfs
                .dirs
                .lock()
                .unwrap()
                .contains(&format!("/.csidata/{}", id8(1))),
            "the orphan directory must be removed after the grace period"
        );
        assert!(!dir.join("csidata-orphans.json").exists());
    }

    // ---- A3-32: in-flight claim records ---------------------------------

    #[test]
    fn claim_records_carry_state_and_clear_by_directory() {
        let dir = state_dir("claim-record");
        let p = provisioner(FakeKube::new(), FakeDtfs::new(), Vec::new(), dir.clone());
        p.record_claim("dtfsclaimabc", "/.csidata/Claim123");
        let raw: Value =
            serde_json::from_slice(&std::fs::read(dir.join("csidata-orphans.json")).unwrap())
                .unwrap();
        let claims = raw["orphans"].as_array().unwrap();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0]["state"], "claimed");
        assert_eq!(claims[0]["pv_name"], "dtfsclaimabc");
        assert_eq!(claims[0]["dir"], "/.csidata/Claim123");
        // Dedupe by directory.
        p.record_claim("dtfsclaimabc", "/.csidata/Claim123");
        let raw: Value =
            serde_json::from_slice(&std::fs::read(dir.join("csidata-orphans.json")).unwrap())
                .unwrap();
        assert_eq!(raw["orphans"].as_array().unwrap().len(), 1);
        p.clear_claim("/.csidata/Claim123");
        assert!(!dir.join("csidata-orphans.json").exists());
    }

    #[tokio::test]
    async fn stale_claim_records_are_swept_when_the_pv_is_absent() {
        let kube = FakeKube::new();
        let dtfs = FakeDtfs::new();
        dtfs.dirs
            .lock()
            .unwrap()
            .insert("/.csidata/Stale123".into());
        let dir = state_dir("claim-sweep");
        std::fs::write(
            dir.join("csidata-orphans.json"),
            serde_json::to_vec(&json!({"orphans": [{
                "pv_name": "dtfsstale123",
                "dir": "/.csidata/Stale123",
                "state": "claimed",
                "recorded_ns": 1u64,
            }]}))
            .unwrap(),
        )
        .unwrap();
        let mut p = provisioner(kube, dtfs.clone(), Vec::new(), dir.clone())
            .with_timings(Duration::ZERO, Duration::ZERO);
        p.reconcile_once().await.unwrap();
        assert!(
            !dtfs.dirs.lock().unwrap().contains("/.csidata/Stale123"),
            "a stale claim must be swept after the PV is confirmed absent"
        );
        assert!(!dir.join("csidata-orphans.json").exists());
    }

    #[tokio::test]
    async fn quota_failure_cleans_up_the_claim_directory() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        kube.push_pvc(pvc("team", "over-quota", "node-a"));
        let dtfs = FakeDtfs::new();
        dtfs.fail_quota.store(true, Ordering::SeqCst);
        let mut p = provisioner(kube.clone(), dtfs.clone(), id_bytes(4), state_dir("quota"));
        let report = p.reconcile_once().await.unwrap();
        assert!(report.provisioned.is_empty());
        assert!(!report.errors.is_empty());
        assert!(!dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{}", id8(4))));
        assert!(kube.created_pvs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn pv_name_conflict_redraws_id8_and_cleans_candidate_dir() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        kube.push_pvc(pvc("team", "redraw", "node-a"));
        let first_name = csidata::pv_name("redraw", &id8(4)).unwrap();
        kube.push_pv(pv_for(&first_name, "other-ns", "other-pvc", "node-a"));
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            [id_bytes(4), id_bytes(5)].concat(),
            state_dir("redraw"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "{:?}", report.errors);
        let created = kube.created_pvs.lock().unwrap();
        assert_eq!(created.len(), 1);
        assert_eq!(
            created[0]["metadata"]["name"],
            csidata::pv_name("redraw", &id8(5)).unwrap()
        );
        assert!(
            !dtfs
                .dirs
                .lock()
                .unwrap()
                .contains(&format!("/.csidata/{}", id8(4))),
            "the abandoned candidate directory must be removed"
        );
    }

    #[tokio::test]
    async fn concurrent_owner_with_same_handle_keeps_the_directory() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        kube.push_pvc(pvc("team", "same-handle", "node-a"));
        let first_name = csidata::pv_name("same-handle", &id8(7)).unwrap();
        let mut existing = pv_for(&first_name, "other-ns", "other-pvc", "node-a");
        existing["spec"]["csi"]["volumeHandle"] = json!(format!("csidata:{}", id8(7)));
        kube.fail_next_create_with(existing);
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            [id_bytes(7), id_bytes(8)].concat(),
            state_dir("same-handle"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "{:?}", report.errors);
        assert!(
            dtfs.dirs
                .lock()
                .unwrap()
                .contains(&format!("/.csidata/{}", id8(7))),
            "the concurrent owner's directory must not be removed"
        );
        assert_eq!(
            kube.created_pvs.lock().unwrap()[0]["metadata"]["name"],
            csidata::pv_name("same-handle", &id8(8)).unwrap()
        );
    }

    #[tokio::test]
    async fn clone_failure_cleans_up_and_events_are_throttled() {
        let kube = FakeKube::new();
        let mut sc = storage_class(true);
        sc["parameters"]["snap-from"] = json!("missing-snap");
        kube.push_sc(sc);
        kube.push_pvc(pvc("team", "broken", "node-a"));
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            [id_bytes(6), id_bytes(6)].concat(),
            state_dir("clonefail"),
        );
        let first = p.reconcile_once().await.unwrap();
        assert!(first.provisioned.is_empty());
        assert!(!first.errors.is_empty());
        let second = p.reconcile_once().await.unwrap();
        assert!(!second.errors.is_empty());
        assert!(kube.created_pvs.lock().unwrap().is_empty());
        assert!(!dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{}", id8(6))));
        let failures = kube
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event["reason"] == "ProvisioningFailed")
            .count();
        assert_eq!(
            failures, 1,
            "identical failures must be throttled between reconciles"
        );
    }

    #[tokio::test]
    async fn pvc_identity_change_before_pv_create_aborts_and_cleans_up() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        kube.push_pvc(pvc("team", "changing", "node-a"));
        let mut fresh = pvc("team", "changing", "node-a");
        fresh["metadata"]["uid"] = json!("uid-2");
        kube.pvc_get_override(fresh);
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            id_bytes(0),
            state_dir("stale-pvc"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert!(report.provisioned.is_empty());
        assert!(kube.created_pvs.lock().unwrap().is_empty());
        assert!(
            !dtfs
                .dirs
                .lock()
                .unwrap()
                .contains(&format!("/.csidata/{}", id8(0))),
            "a stale claimRef candidate must be cleaned"
        );
    }

    fn deleting_pv(name: &str, handle: &str, node: &str) -> Value {
        let mut pv = pv_for(name, "team", "gone", node);
        pv["metadata"]["deletionTimestamp"] = json!("2026-11-12T00:00:00Z");
        pv["metadata"]["finalizers"] = json!([CSIDATA_FINALIZER, "kubernetes.io/pv-protection"]);
        pv["spec"]["persistentVolumeReclaimPolicy"] = json!("Delete");
        pv["spec"]["csi"]["volumeHandle"] = json!(handle);
        pv
    }

    #[tokio::test]
    async fn deletes_unbound_pv_after_attachment_and_registry_checks() {
        let kube = FakeKube::new();
        let target_id8 = "Ab3dE9xZ";
        kube.push_pv(deleting_pv(
            "dtfsgoneab3de9xz",
            &format!("csidata:{target_id8}"),
            "node-a",
        ));
        let dtfs = FakeDtfs::new();
        dtfs.dirs
            .lock()
            .unwrap()
            .insert(format!("/.csidata/{target_id8}"));
        let mut p = provisioner(kube.clone(), dtfs.clone(), Vec::new(), state_dir("delete"));
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.deleted, vec!["dtfsgoneab3de9xz".to_string()]);
        assert!(!dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{target_id8}")));
        let patches = kube.patched_pvs.lock().unwrap();
        assert_eq!(patches.len(), 1);
        assert_eq!(
            patches[0].1["metadata"]["finalizers"],
            json!(["kubernetes.io/pv-protection"])
        );
    }

    #[tokio::test]
    async fn bound_live_claim_blocks_pv_deletion() {
        let kube = FakeKube::new();
        let target_id8 = "LiveClai";
        let mut pv = deleting_pv("dtfsliveclai", &format!("csidata:{target_id8}"), "node-a");
        pv["spec"]["claimRef"]["name"] = json!("live");
        pv["spec"]["claimRef"]["uid"] = json!("uid-1");
        kube.push_pv(pv);
        let mut live = pvc("team", "live", "node-a");
        live["spec"]["volumeName"] = json!("dtfsliveclai");
        kube.push_pvc(live);
        let dtfs = FakeDtfs::new();
        dtfs.dirs
            .lock()
            .unwrap()
            .insert(format!("/.csidata/{target_id8}"));
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            Vec::new(),
            state_dir("live-claim"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert!(report.deleted.is_empty());
        assert!(
            dtfs.dirs
                .lock()
                .unwrap()
                .contains(&format!("/.csidata/{target_id8}")),
            "an active claim's data must not be deleted"
        );
        assert!(kube.patched_pvs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn deletion_waits_for_volume_attachment_stage_and_node() {
        let kube = FakeKube::new();
        let attached_id8 = "Attached1";
        let staged_id8 = "Staged123";
        let other_node_id8 = "OtherNod";
        kube.push_pv(deleting_pv(
            "dtfsattached1",
            &format!("csidata:{attached_id8}"),
            "node-a",
        ));
        kube.push_pv(deleting_pv(
            "dtfsstaged123",
            &format!("csidata:{staged_id8}"),
            "node-a",
        ));
        kube.push_pv(deleting_pv(
            "dtfsothernod",
            &format!("csidata:{other_node_id8}"),
            "node-b",
        ));
        kube.push_attachment(json!({
            "metadata": {"name": "va-1"},
            "spec": {"source": {"persistentVolumeName": "dtfsattached1"}},
        }));
        let dir = state_dir("delete-guard");
        std::fs::write(
            dir.join("registry.json"),
            serde_json::to_vec(&json!({
                "mounts": {
                    "/var/lib/kubelet/pods/x/volumes/dtfs/stage": {
                        "volume_id": format!("csidata:{staged_id8}"),
                        "kind": "stage",
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let dtfs = FakeDtfs::new();
        for value in [attached_id8, staged_id8, other_node_id8] {
            dtfs.dirs
                .lock()
                .unwrap()
                .insert(format!("/.csidata/{value}"));
        }
        let mut p = provisioner(kube.clone(), dtfs.clone(), Vec::new(), dir);
        let report = p.reconcile_once().await.unwrap();
        assert!(report.deleted.is_empty());
        assert!(kube.patched_pvs.lock().unwrap().is_empty());
        for value in [attached_id8, staged_id8, other_node_id8] {
            assert!(dtfs
                .dirs
                .lock()
                .unwrap()
                .contains(&format!("/.csidata/{value}")));
        }
    }

    #[tokio::test]
    async fn retain_pv_releases_finalizer_without_deleting_data() {
        let kube = FakeKube::new();
        let retained_id8 = "Retain12";
        let mut pv = deleting_pv("dtfsretain12", &format!("csidata:{retained_id8}"), "node-a");
        pv["spec"]["persistentVolumeReclaimPolicy"] = json!("Retain");
        kube.push_pv(pv);
        let dtfs = FakeDtfs::new();
        dtfs.dirs
            .lock()
            .unwrap()
            .insert(format!("/.csidata/{retained_id8}"));
        let mut p = provisioner(kube.clone(), dtfs.clone(), Vec::new(), state_dir("retain"));
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.deleted.len(), 1);
        assert!(dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{retained_id8}")));
        assert!(!dtfs.calls().iter().any(|(op, _)| op == "remove_tree"));
        assert_eq!(kube.patched_pvs.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn malformed_handle_blocks_cleanup_and_events() {
        let kube = FakeKube::new();
        kube.push_pv(deleting_pv("dtfsbadhandle", "vol-not-csidata", "node-a"));
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            Vec::new(),
            state_dir("bad-handle"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert!(report.deleted.is_empty());
        assert!(!dtfs.calls().iter().any(|(op, _)| op == "remove_tree"));
        assert!(kube.patched_pvs.lock().unwrap().is_empty());
        assert!(kube
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|event| event["reason"] == "CleanupBlocked"));
    }

    #[test]
    fn mountinfo_gate_matches_whole_id8_components() {
        assert!(mountinfo_mentions_id8(
            "1234 5678 0:42 / /.csidata/AbCd1234 rw - dtfs dtfs rw",
            "AbCd1234"
        ));
        assert!(mountinfo_mentions_id8(
            "9 10 0:42 /.csidata/AbCd1234/sub /mnt/pv rw - dtfs dtfs rw",
            "AbCd1234"
        ));
        assert!(!mountinfo_mentions_id8(
            "9 10 0:42 /.csidata/AbCd12345 /mnt/pv rw - dtfs dtfs rw",
            "AbCd1234"
        ));
        assert!(!mountinfo_mentions_id8(
            "/srv/dtfs/.csidata/Other123",
            "AbCd1234"
        ));
    }

    #[tokio::test]
    async fn missing_registry_blocks_cleanup_fail_closed() {
        let kube = FakeKube::new();
        let target_id8 = "NoReg123";
        kube.push_pv(deleting_pv(
            "dtfsnoreg12",
            &format!("csidata:{target_id8}"),
            "node-a",
        ));
        let dtfs = FakeDtfs::new();
        dtfs.dirs
            .lock()
            .unwrap()
            .insert(format!("/.csidata/{target_id8}"));
        let dir = state_dir("no-registry");
        // Deliberately no registry.json: the gate must fail closed.
        let mut p = Provisioner::new(
            "node-a".into(),
            "dtfs".into(),
            dir,
            k8s::Client::new(kube.clone()),
            dtfs.clone(),
            Box::new(FixedBytes(Vec::new())),
        );
        let report = p.reconcile_once().await.unwrap();
        assert!(report.deleted.is_empty());
        assert!(dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{target_id8}")));
        assert!(!dtfs.calls().iter().any(|(op, _)| op == "remove_tree"));
        assert!(kube
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|event| event["reason"] == "CleanupBlocked"));
    }

    #[tokio::test]
    async fn mountinfo_reference_blocks_cleanup() {
        let kube = FakeKube::new();
        let target_id8 = "MntRef12";
        kube.push_pv(deleting_pv(
            "dtfsmntref12",
            &format!("csidata:{target_id8}"),
            "node-a",
        ));
        let dtfs = FakeDtfs::new();
        dtfs.dirs
            .lock()
            .unwrap()
            .insert(format!("/.csidata/{target_id8}"));
        let dir = state_dir("mountinfo-ref");
        let mountinfo = dir.join("mountinfo");
        std::fs::write(
            &mountinfo,
            format!("100 1 0:42 / /.csidata/{target_id8} rw - dtfs dtfs rw\n"),
        )
        .unwrap();
        let mut p =
            provisioner(kube.clone(), dtfs.clone(), Vec::new(), dir).with_mountinfo_path(mountinfo);
        let report = p.reconcile_once().await.unwrap();
        assert!(report.deleted.is_empty());
        assert!(dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{target_id8}")));
        assert!(!dtfs.calls().iter().any(|(op, _)| op == "remove_tree"));
    }

    #[tokio::test]
    async fn finalizer_patch_uses_a_fresh_pv_read() {
        let kube = FakeKube::new();
        let target_id8 = "FreshFin";
        kube.push_pv(deleting_pv(
            "dtfsfreshfin",
            &format!("csidata:{target_id8}"),
            "node-a",
        ));
        kube.extra_finalizer_on_get("example.com/extra");
        let dtfs = FakeDtfs::new();
        dtfs.dirs
            .lock()
            .unwrap()
            .insert(format!("/.csidata/{target_id8}"));
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            Vec::new(),
            state_dir("fresh-fin"),
        );
        p.reconcile_once().await.unwrap();
        let patches = kube.patched_pvs.lock().unwrap();
        assert_eq!(
            patches[0].1["metadata"]["finalizers"],
            json!(["kubernetes.io/pv-protection", "example.com/extra"]),
            "a finalizer added after the list snapshot must be preserved"
        );
    }

    fn released_pv(name: &str, handle: &str, reclaim: &str, claim_uid: Option<&str>) -> Value {
        let mut pv = deleting_pv(name, handle, "node-a");
        pv["metadata"]
            .as_object_mut()
            .unwrap()
            .remove("deletionTimestamp");
        pv["status"] = json!({"phase": "Released"});
        pv["spec"]["persistentVolumeReclaimPolicy"] = json!(reclaim);
        if let Some(uid) = claim_uid {
            pv["spec"]["claimRef"]["name"] = json!("live");
            pv["spec"]["claimRef"]["uid"] = json!(uid);
        } else {
            pv["spec"]["claimRef"] = json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "namespace": "team",
                "name": "gone",
            });
        }
        pv
    }

    #[tokio::test]
    async fn released_pv_is_cleaned_and_deleted() {
        let kube = FakeKube::new();
        let target_id8 = "Clean123";
        kube.push_pv(released_pv(
            "dtfsclean123",
            &format!("csidata:{target_id8}"),
            "Delete",
            None,
        ));
        let dtfs = FakeDtfs::new();
        dtfs.dirs
            .lock()
            .unwrap()
            .insert(format!("/.csidata/{target_id8}"));
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            Vec::new(),
            state_dir("released"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.deleted, vec!["dtfsclean123".to_string()]);
        assert!(!dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{target_id8}")));
        assert_eq!(
            kube.patched_pvs.lock().unwrap()[0].1["metadata"]["finalizers"],
            json!(["kubernetes.io/pv-protection"])
        );
        assert_eq!(
            kube.deleted_pvs.lock().unwrap().clone(),
            vec!["dtfsclean123".to_string()]
        );
    }

    #[tokio::test]
    async fn active_bound_claim_blocks_released_cleanup() {
        let kube = FakeKube::new();
        let target_id8 = "LiveClai";
        let mut pv = released_pv(
            "dtfsliveclai",
            &format!("csidata:{target_id8}"),
            "Delete",
            Some("uid-1"),
        );
        pv["status"] = json!({"phase": "Available"});
        kube.push_pv(pv);
        let mut live = pvc("team", "live", "node-a");
        live["spec"]["volumeName"] = json!("/dtfsliveclai");
        kube.push_pvc(live);
        let dtfs = FakeDtfs::new();
        dtfs.dirs
            .lock()
            .unwrap()
            .insert(format!("/.csidata/{target_id8}"));
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            Vec::new(),
            state_dir("released-bound"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert!(report.deleted.is_empty());
        assert!(dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{target_id8}")));
        assert!(kube.patched_pvs.lock().unwrap().is_empty());
        assert!(kube.deleted_pvs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn released_retain_pv_is_left_alone() {
        let kube = FakeKube::new();
        let target_id8 = "Retain12";
        kube.push_pv(released_pv(
            "dtfsretain12",
            &format!("csidata:{target_id8}"),
            "Retain",
            None,
        ));
        let dtfs = FakeDtfs::new();
        dtfs.dirs
            .lock()
            .unwrap()
            .insert(format!("/.csidata/{target_id8}"));
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            Vec::new(),
            state_dir("released-retain"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert!(report.deleted.is_empty());
        assert!(dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{target_id8}")));
        assert!(kube.patched_pvs.lock().unwrap().is_empty());
        assert!(kube.deleted_pvs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn released_pv_without_finalizer_is_deleted_for_retry() {
        let kube = FakeKube::new();
        let target_id8 = "Retry123";
        let mut pv = released_pv(
            "dtfsretry123",
            &format!("csidata:{target_id8}"),
            "Delete",
            None,
        );
        pv["metadata"]["finalizers"] = json!(["kubernetes.io/pv-protection"]);
        kube.push_pv(pv);
        let dtfs = FakeDtfs::new();
        dtfs.dirs
            .lock()
            .unwrap()
            .insert(format!("/.csidata/{target_id8}"));
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            Vec::new(),
            state_dir("released-retry"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.deleted, vec!["dtfsretry123".to_string()]);
        assert!(!dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{target_id8}")));
        assert!(kube.patched_pvs.lock().unwrap().is_empty());
        assert_eq!(
            kube.deleted_pvs.lock().unwrap().clone(),
            vec!["dtfsretry123".to_string()]
        );
    }

    #[test]
    fn quantity_parsing_covers_storage_requests() {
        assert_eq!(parse_quantity("1Gi").unwrap(), 1 << 30);
        assert_eq!(parse_quantity("500Mi").unwrap(), 500 << 20);
        assert_eq!(parse_quantity("1024").unwrap(), 1024);
        assert_eq!(parse_quantity("1.5Gi").unwrap(), 3 << 29);
        assert!(parse_quantity("").is_err());
        assert!(parse_quantity("abc").is_err());
        assert!(parse_quantity("1Xi").is_err());
    }

    // ---------------- fs (kernel stack) backend ----------------

    fn fs_base(tag: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "dtfs-provisioner-fsbase-{tag}-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        if let Err(error) = std::os::unix::fs::chown(&dir, Some(0), Some(0)) {
            // Provisioned directories must be root-owned; without root the
            // fs-backend state machine cannot be exercised. Skip explicitly so
            // `cargo test -p dtfs-csi-operator` stays green for non-root users.
            eprintln!("skipping fs-backend test: chown 0:0 requires root ({error})");
            return PathBuf::new();
        }
        dir
    }

    fn storage_class_fs() -> Value {
        let mut sc = storage_class(true);
        sc["parameters"]["driver"] = json!("bind");
        sc["parameters"]["bind_base"] = json!("/srv/dtfs/.csidata");
        sc
    }

    fn fs_provisioner(
        kube: Arc<FakeKube>,
        bytes: Vec<u8>,
        base: PathBuf,
        tag: &str,
    ) -> Provisioner {
        provisioner(kube, FakeDtfs::new(), bytes, state_dir(tag)).with_fs_backend(base)
    }

    #[tokio::test]
    async fn fs_mode_provisions_local_directory_and_reports_capacity() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class_fs());
        kube.push_pvc(pvc("team", "kernel-cache", "node-a"));
        let base = fs_base("basic");
        if base.as_os_str().is_empty() {
            return;
        }
        let mut p = fs_provisioner(kube.clone(), id_bytes(0), base.clone(), "fs-basic");
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "{:?}", report.errors);
        let dir = base.join(id8(0));
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = std::fs::symlink_metadata(&dir).unwrap();
        assert!(metadata.is_dir());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        assert_eq!(metadata.uid(), 0);
        assert_eq!(metadata.gid(), 0);
        assert!(kube.events.lock().unwrap().iter().any(|event| {
            event["reason"] == "CapacityNotEnforced" && event["type"] == "Warning"
        }));
        let created = kube.created_pvs.lock().unwrap();
        assert_eq!(
            created[0]["spec"]["csi"]["volumeAttributes"]["subdir"],
            format!("/.csidata/{}", id8(0))
        );
        assert_eq!(
            created[0]["spec"]["csi"]["volumeAttributes"]["driver"], "bind",
            "the fs backend must never emit a kernel-driver PV"
        );
        assert_eq!(
            created[0]["spec"]["csi"]["volumeAttributes"]["bind_base"],
            "/srv/dtfs/.csidata"
        );
        // Kernel v1 capacity contract: the PV reports the store's statfs
        // size and is explicitly marked unenforced; the advisory PVC
        // request (1Gi) never becomes the PV capacity.
        assert_eq!(
            created[0]["metadata"]["annotations"]["dtfs.io/capacity-enforced"],
            "false"
        );
        let capacity = created[0]["spec"]["capacity"]["storage"]
            .as_str()
            .expect("PV capacity is a quantity string");
        assert_ne!(capacity, "1Gi", "PV capacity must not echo the PVC request");
        let bytes: u64 = capacity
            .parse()
            .expect("fs-mode PV capacity is a decimal byte count");
        assert!(bytes >= 1 << 30, "statfs capacity {bytes} too small");
    }

    #[tokio::test]
    async fn rpc_mode_pv_driver_and_bind_base_come_from_the_storage_class() {
        let kube = FakeKube::new();
        let mut sc = storage_class(true);
        sc["parameters"]["driver"] = json!("bind");
        sc["parameters"]["bind_base"] = json!("/srv/dtfs/.csidata");
        kube.push_sc(sc);
        kube.push_pvc(pvc("team", "sc-bind", "node-a"));
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(kube.clone(), dtfs, id_bytes(2), state_dir("sc-bind"));
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "{:?}", report.errors);
        let created = kube.created_pvs.lock().unwrap();
        let attributes = &created[0]["spec"]["csi"]["volumeAttributes"];
        assert_eq!(attributes["driver"], "bind");
        assert_eq!(attributes["bind_base"], "/srv/dtfs/.csidata");
        // rpc mode enforces the request through the server quota, so the
        // capacity is authoritative there.
        assert_eq!(
            created[0]["metadata"]["annotations"]["dtfs.io/capacity-enforced"],
            "true"
        );
        assert_eq!(created[0]["spec"]["capacity"]["storage"], "1Gi");
    }

    #[tokio::test]
    async fn fs_mode_refuses_a_kernel_driver_storage_class() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class(true));
        kube.push_pvc(pvc("team", "kernel-forbidden", "node-a"));
        let base = fs_base("kernel-forbidden");
        if base.as_os_str().is_empty() {
            return;
        }
        let mut p = fs_provisioner(kube.clone(), id_bytes(1), base.clone(), "fs-kernel");
        let report = p.reconcile_once().await.unwrap();
        assert!(report.provisioned.is_empty());
        assert!(kube.created_pvs.lock().unwrap().is_empty());
        assert!(!base.join(id8(1)).exists());
        assert!(report
            .errors
            .iter()
            .any(|error| error.contains("driver=bind")));
    }

    #[tokio::test]
    async fn fs_mode_treats_unparseable_capacity_as_advisory() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class_fs());
        let mut claim = pvc("team", "odd-capacity", "node-a");
        claim["spec"]["resources"]["requests"]["storage"] = json!("1.5Xi");
        kube.push_pvc(claim);
        let base = fs_base("odd-capacity");
        if base.as_os_str().is_empty() {
            return;
        }
        let mut p = fs_provisioner(kube.clone(), id_bytes(3), base.clone(), "fs-odd");
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "{:?}", report.errors);
        assert!(base.join(id8(3)).is_dir());
        assert!(kube.events.lock().unwrap().iter().any(|event| {
            event["reason"] == "CapacityNotEnforced"
                && event["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("cannot enforce"))
        }));
    }

    #[tokio::test]
    async fn fs_mode_redraws_when_the_target_already_exists() {
        let kube = FakeKube::new();
        kube.push_sc(storage_class_fs());
        kube.push_pvc(pvc("team", "redraw-fs", "node-a"));
        let base = fs_base("redraw");
        if base.as_os_str().is_empty() {
            return;
        }
        std::fs::create_dir(base.join(id8(0))).unwrap();
        let mut p = fs_provisioner(
            kube.clone(),
            [id_bytes(0), id_bytes(1)].concat(),
            base.clone(),
            "fs-redraw",
        );
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "{:?}", report.errors);
        assert!(base.join(id8(1)).is_dir());
        assert_eq!(
            kube.created_pvs.lock().unwrap()[0]["metadata"]["name"],
            csidata::pv_name("redraw-fs", &id8(1)).unwrap()
        );
    }

    #[tokio::test]
    async fn fs_mode_rejects_snap_from() {
        let kube = FakeKube::new();
        let mut sc = storage_class_fs();
        sc["parameters"]["snap-from"] = json!("kernel-v1-no-snapshots");
        kube.push_sc(sc);
        kube.push_pvc(pvc("team", "snap-fs", "node-a"));
        let base = fs_base("snap");
        if base.as_os_str().is_empty() {
            return;
        }
        let mut p = fs_provisioner(kube.clone(), id_bytes(0), base.clone(), "fs-snap");
        let report = p.reconcile_once().await.unwrap();
        assert!(report.provisioned.is_empty());
        assert!(kube.created_pvs.lock().unwrap().is_empty());
        assert!(!base.join(id8(0)).exists());
        assert!(kube.events.lock().unwrap().iter().any(|event| {
            event["reason"] == "ProvisioningFailed"
                && event["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("kernel v1"))
        }));
    }

    #[tokio::test]
    async fn fs_mode_cleanup_removes_the_local_tree() {
        let kube = FakeKube::new();
        let target_id8 = "KernelV1";
        let mut pv = deleting_pv("dtfskernelv1", &format!("csidata:{target_id8}"), "node-a");
        pv["spec"]["claimRef"] = json!({});
        kube.push_pv(pv);
        let base = fs_base("cleanup");
        if base.as_os_str().is_empty() {
            return;
        }
        let dir = base.join(target_id8);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("payload"), b"data").unwrap();
        let mut p = fs_provisioner(kube.clone(), Vec::new(), base.clone(), "fs-cleanup");
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.deleted.len(), 1);
        assert!(!dir.exists());
        assert_eq!(kube.patched_pvs.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn fs_mode_bound_claim_blocks_cleanup() {
        let kube = FakeKube::new();
        let target_id8 = "KernelV2";
        let mut pv = deleting_pv("dtfskernelv2", &format!("csidata:{target_id8}"), "node-a");
        pv["spec"]["claimRef"]["name"] = json!("live");
        pv["spec"]["claimRef"]["uid"] = json!("uid-1");
        kube.push_pv(pv);
        let mut live = pvc("team", "live", "node-a");
        live["spec"]["volumeName"] = json!("dtfskernelv2");
        kube.push_pvc(live);
        let base = fs_base("cleanup-bound");
        if base.as_os_str().is_empty() {
            return;
        }
        let dir = base.join(target_id8);
        std::fs::create_dir(&dir).unwrap();
        let mut p = fs_provisioner(kube.clone(), Vec::new(), base.clone(), "fs-bound");
        let report = p.reconcile_once().await.unwrap();
        assert!(report.deleted.is_empty());
        assert!(dir.exists(), "an active claim must block local cleanup");
        assert!(kube.patched_pvs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn fs_path_rejects_escapes_and_non_id8_basenames() {
        let base =
            std::env::temp_dir().join(format!("dtfs-provisioner-paths-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let p = fs_provisioner(FakeKube::new(), Vec::new(), base.clone(), "fs-paths");
        assert_eq!(p.fs_path("/.csidata").unwrap(), base);
        assert_eq!(
            p.fs_path("/.csidata/Ab3dE9xZ").unwrap(),
            base.join("Ab3dE9xZ")
        );
        for bad in [
            "",
            "/",
            "/etc/passwd",
            "/.csidata/",
            "/.csidata/abc",
            "/.csidata/Ab3dE9xZ/child",
            "/.csidata/../etc",
            "/.csidata/Ab3dE9xZ/..",
        ] {
            assert!(p.fs_path(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn mountinfo_requires_a_dtfs_ancestor_of_the_base() {
        let info = "36 25 0:32 / /srv/dtfs rw,relatime - dtfs dtfs rw\n\
                    37 36 0:33 / /var/lib/kubelet rw - ext4 /dev/vda1 rw\n";
        assert!(mountinfo_covers_dtfs(info, Path::new("/srv/dtfs")));
        assert!(mountinfo_covers_dtfs(info, Path::new("/srv/dtfs/.csidata")));
        assert!(mountinfo_covers_dtfs(
            info,
            Path::new("/srv/dtfs/.csidata/")
        ));
        assert!(!mountinfo_covers_dtfs(info, Path::new("/srv/other")));
        assert!(!mountinfo_covers_dtfs(info, Path::new("/srv/dtfs-old")));
        assert!(!mountinfo_covers_dtfs(
            "36 25 0:32 / /srv/dtfs rw - ext4 /dev/vda1 rw\n",
            Path::new("/srv/dtfs/.csidata")
        ));
    }

    fn current_uid_gid() -> (u32, u32) {
        // SAFETY: geteuid/getegid take no arguments and have no memory effects.
        unsafe { (libc::geteuid(), libc::getegid()) }
    }

    fn make_profile_base(root: &Path, name: &str) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let mount = root.join(name);
        let base = mount.join(".csidata");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        (mount, base)
    }

    #[tokio::test]
    async fn single_rpc_daemonset_provisions_both_kernel_and_multi_profile_bind_pvcs() {
        use std::os::unix::fs::PermissionsExt;
        let root = state_dir("dual-mode");
        let (eph_mount, eph_base) = make_profile_base(&root, "dtfs-eph");
        let (bos_mount, bos_base) = make_profile_base(&root, "dtfs-bos");
        let mountinfo = root.join("mountinfo");
        std::fs::write(
            &mountinfo,
            format!(
                "36 25 0:32 / {} rw,relatime - dtfs dtfs rw\n\
                 37 25 0:33 / {} rw,relatime - dtfs dtfs rw\n",
                eph_mount.display(),
                bos_mount.display()
            ),
        )
        .unwrap();

        let kube = FakeKube::new();
        // SC 1: dynamic per-PVC kernel mount with optional kernel tuning params.
        let mut sc_kernel = storage_class(true);
        sc_kernel["metadata"]["name"] = json!("dtfs-bos-kernel");
        sc_kernel["parameters"]["driver"] = json!("kernel");
        sc_kernel["parameters"]["local_meta"] = json!("true");
        sc_kernel["parameters"]["rpc_slots"] = json!("32");
        sc_kernel["parameters"]["cache_bytes"] = json!("268435456");
        sc_kernel["parameters"]["fsync"] = json!("memory");
        sc_kernel["parameters"]["exclusive"] = json!("true");
        kube.push_sc(sc_kernel);

        // SC 2: shared host mount bind profile `bos`.
        let mut sc_bos = storage_class(true);
        sc_bos["metadata"]["name"] = json!("dtfs-bos-bind");
        sc_bos["parameters"]["driver"] = json!("bind");
        sc_bos["parameters"]["bind_profile"] = json!("bos");
        kube.push_sc(sc_bos);

        // SC 3: shared host mount bind profile `ephemeral`.
        let mut sc_eph = storage_class(true);
        sc_eph["metadata"]["name"] = json!("dtfs-eph-bind");
        sc_eph["parameters"]["driver"] = json!("bind");
        sc_eph["parameters"]["bind_profile"] = json!("ephemeral");
        kube.push_sc(sc_eph);

        let mut pvc_kernel = pvc("team", "kern-vol", "node-a");
        pvc_kernel["spec"]["storageClassName"] = json!("dtfs-bos-kernel");
        pvc_kernel["metadata"]["uid"] = json!("uid-k");
        kube.push_pvc(pvc_kernel);

        let mut pvc_bos = pvc("team", "bos-vol", "node-a");
        pvc_bos["spec"]["storageClassName"] = json!("dtfs-bos-bind");
        pvc_bos["metadata"]["uid"] = json!("uid-b");
        kube.push_pvc(pvc_bos);

        let mut pvc_eph = pvc("team", "eph-vol", "node-a");
        pvc_eph["spec"]["storageClassName"] = json!("dtfs-eph-bind");
        pvc_eph["metadata"]["uid"] = json!("uid-e");
        kube.push_pvc(pvc_eph);

        let dtfs = FakeDtfs::new();
        let profiles = BTreeMap::from([
            ("ephemeral".to_string(), eph_base.clone()),
            ("bos".to_string(), bos_base.clone()),
        ]);
        let (uid, gid) = current_uid_gid();
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            [id_bytes(0), id_bytes(1), id_bytes(2)].concat(),
            state_dir("dual-mode-state"),
        )
        .with_bind_profiles(profiles)
        .with_mountinfo_path(mountinfo)
        .with_test_fs_owner(uid, gid);

        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 3, "{:?}", report.errors);
        assert!(report.errors.is_empty(), "{:?}", report.errors);

        let created = kube.created_pvs.lock().unwrap().clone();
        assert_eq!(created.len(), 3);

        // Kernel PV: created via HTTP RPC and carries all kernel mount params.
        let pv_k = created
            .iter()
            .find(|pv| pv["spec"]["storageClassName"] == "dtfs-bos-kernel")
            .unwrap();
        let attr_k = &pv_k["spec"]["csi"]["volumeAttributes"];
        assert_eq!(attr_k["driver"], "kernel");
        assert_eq!(attr_k["local_meta"], "true");
        assert_eq!(attr_k["rpc_slots"], "32");
        assert_eq!(attr_k["cache_bytes"], "268435456");
        assert_eq!(attr_k["fsync"], "memory");
        assert_eq!(attr_k["exclusive"], "true");
        assert!(attr_k.get("bind_profile").is_none());
        assert!(dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{}", id8(0))));

        // BOS bind PV: directory created under bos_base (0700), PV carries bind_profile=bos.
        let pv_b = created
            .iter()
            .find(|pv| pv["spec"]["storageClassName"] == "dtfs-bos-bind")
            .unwrap();
        let attr_b = &pv_b["spec"]["csi"]["volumeAttributes"];
        assert_eq!(attr_b["driver"], "bind");
        assert_eq!(attr_b["bind_profile"], "bos");
        assert!(attr_b.get("bind_base").is_none());
        let bos_dir = bos_base.join(id8(1));
        assert!(bos_dir.is_dir());
        assert_eq!(
            std::fs::symlink_metadata(&bos_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(!eph_base.join(id8(1)).exists());
        assert!(!dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{}", id8(1))));

        // Ephemeral bind PV: directory created under eph_base (0700), PV carries bind_profile=ephemeral.
        let pv_e = created
            .iter()
            .find(|pv| pv["spec"]["storageClassName"] == "dtfs-eph-bind")
            .unwrap();
        let attr_e = &pv_e["spec"]["csi"]["volumeAttributes"];
        assert_eq!(attr_e["driver"], "bind");
        assert_eq!(attr_e["bind_profile"], "ephemeral");
        let eph_dir = eph_base.join(id8(2));
        assert!(eph_dir.is_dir());
        assert!(!bos_base.join(id8(2)).exists());

        // Delete the two bind PVCs -> PVs released -> each deletes from its own profile base.
        kube.pvcs.lock().unwrap().retain(|claim| {
            claim["metadata"]["name"] == "kern-vol"
        });
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.deleted.len(), 2, "{:?}", report.errors);
        assert!(!bos_dir.exists(), "bos profile dir must be removed on PV delete");
        assert!(!eph_dir.exists(), "ephemeral profile dir must be removed on PV delete");
        assert!(
            dtfs.dirs
                .lock()
                .unwrap()
                .contains(&format!("/.csidata/{}", id8(0))),
            "live kernel PV directory must remain untouched"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn bind_profile_provisioning_and_deletion_fail_closed() {
        let root = state_dir("profile-failclosed");
        let (bos_mount, bos_base) = make_profile_base(&root, "dtfs-bos");
        let empty_mountinfo = root.join("empty-mountinfo");
        std::fs::write(&empty_mountinfo, "36 25 0:32 / /tmp rw - ext4 /dev/vda1 rw\n").unwrap();

        let profiles = BTreeMap::from([("bos".to_string(), bos_base.clone())]);
        let (uid, gid) = current_uid_gid();

        // Case 1: unknown bind_profile -> fails closed before touching backend.
        let kube = FakeKube::new();
        let mut sc = storage_class(true);
        sc["parameters"]["driver"] = json!("bind");
        sc["parameters"]["bind_profile"] = json!("nonexistent");
        kube.push_sc(sc);
        kube.push_pvc(pvc("team", "bad-prof", "node-a"));
        let dtfs = FakeDtfs::new();
        let mut p = provisioner(
            kube.clone(),
            dtfs.clone(),
            id_bytes(0),
            state_dir("pf-unknown"),
        )
        .with_bind_profiles(profiles.clone())
        .with_mountinfo_path(empty_mountinfo.clone())
        .with_test_fs_owner(uid, gid);
        let report = p.reconcile_once().await.unwrap();
        assert!(report.provisioned.is_empty());
        assert!(report
            .errors
            .iter()
            .any(|e| e.contains("unknown bind_profile")));
        assert!(dtfs.calls().is_empty());

        // Case 2: known bind_profile not covered by a live dtfs mount -> fails closed.
        let kube = FakeKube::new();
        let mut sc = storage_class(true);
        sc["parameters"]["driver"] = json!("bind");
        sc["parameters"]["bind_profile"] = json!("bos");
        kube.push_sc(sc);
        kube.push_pvc(pvc("team", "unmounted-prof", "node-a"));
        let mut p = provisioner(
            kube.clone(),
            FakeDtfs::new(),
            id_bytes(1),
            state_dir("pf-unmounted"),
        )
        .with_bind_profiles(profiles.clone())
        .with_mountinfo_path(empty_mountinfo.clone())
        .with_test_fs_owner(uid, gid);
        let report = p.reconcile_once().await.unwrap();
        assert!(report.provisioned.is_empty());
        assert!(report
            .errors
            .iter()
            .any(|e| e.contains("not covered by a dtfs mount")));
        assert!(!bos_base.join(id8(1)).exists());

        // Case 3: statfs_usage rejected fail-closed on driver=kernel.
        let kube = FakeKube::new();
        let mut sc = storage_class(true);
        sc["parameters"]["driver"] = json!("kernel");
        sc["parameters"]["statfs_usage"] = json!("path");
        kube.push_sc(sc);
        kube.push_pvc(pvc("team", "bad-statfs", "node-a"));
        let mut p = provisioner(
            kube.clone(),
            FakeDtfs::new(),
            id_bytes(2),
            state_dir("pf-statfs"),
        );
        let report = p.reconcile_once().await.unwrap();
        assert!(report.provisioned.is_empty());
        assert!(report.errors.iter().any(|e| e.contains("statfs_usage")));

        // Case 4: deletion of a PV whose bind_profile is not covered by dtfs mount is blocked.
        let target_id8 = "BosBlk01";
        let target_dir = bos_base.join(target_id8);
        std::fs::create_dir(&target_dir).unwrap();
        let kube = FakeKube::new();
        let mut pv = deleting_pv("dtfsbosblk01", &format!("csidata:{target_id8}"), "node-a");
        pv["spec"]["csi"]["volumeAttributes"] = json!({
            "driver": "bind",
            "csidata": "true",
            "bind_profile": "bos",
            "subdir": format!("/.csidata/{target_id8}"),
        });
        kube.push_pv(pv);
        let mut p = provisioner(
            kube.clone(),
            FakeDtfs::new(),
            Vec::new(),
            state_dir("pf-del-blocked"),
        )
        .with_bind_profiles(profiles.clone())
        .with_mountinfo_path(empty_mountinfo)
        .with_test_fs_owner(uid, gid);
        let report = p.reconcile_once().await.unwrap();
        assert!(report.deleted.is_empty());
        assert!(target_dir.exists(), "blocked deletion must not delete directory");
        assert!(kube
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|event| event["reason"] == "CleanupBlocked"));

        // Case 5: orphan sweep with bind_profile removes only from that profile base.
        let live_mountinfo = root.join("live-mountinfo");
        std::fs::write(
            &live_mountinfo,
            format!("37 25 0:33 / {} rw - dtfs dtfs rw\n", bos_mount.display()),
        )
        .unwrap();
        let orphan_state = state_dir("pf-orphan");
        std::fs::write(
            orphan_state.join("csidata-orphans.json"),
            serde_json::to_vec(&json!({"orphans": [{
                "pv_name": "dtfsbosorphan1",
                "dir": format!("/.csidata/{target_id8}"),
                "bind_profile": "bos",
                "state": "claimed",
                "recorded_ns": 1u64,
            }]}))
            .unwrap(),
        )
        .unwrap();
        let mut p = provisioner(FakeKube::new(), FakeDtfs::new(), Vec::new(), orphan_state)
            .with_bind_profiles(profiles)
            .with_mountinfo_path(live_mountinfo)
            .with_timings(Duration::ZERO, Duration::ZERO)
            .with_test_fs_owner(uid, gid);
        p.reconcile_once().await.unwrap();
        assert!(!target_dir.exists(), "profile orphan must be swept from bos_base");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn rpc_mode_routes_legacy_unprofiled_bind_sc_to_default_profile() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "dtfs-default-bind-profile-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let default_mount = root.join("srv-dtfs");
        let default_base = default_mount.join(".csidata");
        std::fs::create_dir_all(&default_base).unwrap();
        std::fs::set_permissions(&default_base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mountinfo = root.join("mountinfo");
        std::fs::write(
            &mountinfo,
            format!("36 25 0:32 / {} rw - dtfs dtfs rw\n", default_mount.display()),
        )
        .unwrap();
        let mut profiles = BTreeMap::new();
        profiles.insert("default".into(), default_base.clone());
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };

        let kube = FakeKube::new();
        let mut legacy_sc = storage_class(true);
        legacy_sc["metadata"]["name"] = json!("dtfs-csidata");
        legacy_sc["parameters"] = json!({"csidata": "true", "driver": "bind", "snap-from": ""});
        kube.push_sc(legacy_sc);
        kube.push_pvc(pvc("team", "legacy-bind", "node-a"));

        let dtfs = FakeDtfs::new();
        let st = state_dir("rpc-default-bind");
        std::fs::write(st.join("registry.json"), b"{\"mounts\":{}}").unwrap();
        let mut p = provisioner(kube.clone(), dtfs.clone(), id_bytes(1), st)
            .with_bind_profiles(profiles)
            .with_mountinfo_path(mountinfo)
            .with_test_fs_owner(uid, gid);

        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "errors: {:?}", report.errors);
        assert!(
            dtfs.calls().is_empty(),
            "legacy driver=bind with default profile must not hit remote RPC backend"
        );
        let pv = kube.pvs.lock().unwrap()[0].clone();
        let id8 = pv["spec"]["csi"]["volumeHandle"]
            .as_str()
            .unwrap()
            .strip_prefix("csidata:")
            .unwrap()
            .to_owned();
        assert!(default_base.join(&id8).is_dir());
        assert!(pv.pointer("/spec/csi/volumeAttributes/bind_profile").is_none());

        // Delete the PVC -> PV released -> cleanup removes dir from default_base without RPC.
        kube.pvcs.lock().unwrap().clear();
        kube.pvs.lock().unwrap()[0]["status"] = json!({"phase": "Released"});
        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.deleted.len(), 1, "errors: {:?}", report.errors);
        assert!(!default_base.join(&id8).exists());
        assert!(dtfs.calls().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn rpc_mode_provisions_dtfs_bos_fuse_v2_and_blocks_delete_while_fuse_mounted() {
        let kube = FakeKube::new();
        let mut sc = storage_class(true);
        sc["metadata"]["name"] = json!("dtfs-bos-fuse");
        sc["parameters"] = json!({
            "csidata": "true",
            "driver": "fuse",
            "fuse_engine": "v2",
            "data_plane": "embedded",
            "rpc_endpoint": "192.0.2.10:7941",
            "cache_dir": "/data/dtfs-fuse-v2-cache",
            "exclusive": "true",
            "allow_other": "true",
            "allow_weakened_fsync": "true",
            "fuse_io_uring": "on",
            "fuse_splice": "on",
            "metrics_listen": "127.0.0.1:0",
            "coherence_endpoint": "http://192.0.2.10:7940",
        });
        kube.push_sc(sc);
        let mut claim = pvc("team", "bos-fuse-pvc", "node-a");
        claim["spec"]["storageClassName"] = json!("dtfs-bos-fuse");
        kube.push_pvc(claim);

        let dtfs = FakeDtfs::new();
        let st = state_dir("bos-fuse-v2");
        let mountinfo = st.join("mountinfo");
        std::fs::write(&mountinfo, "36 25 0:32 / /tmp rw - ext4 /dev/vda1 rw\n").unwrap();
        let mut p = provisioner(kube.clone(), dtfs.clone(), id_bytes(7), st.clone())
            .with_mountinfo_path(mountinfo.clone());

        let report = p.reconcile_once().await.unwrap();
        assert_eq!(report.provisioned.len(), 1, "errors: {:?}", report.errors);
        let pv = kube.created_pvs.lock().unwrap()[0].clone();
        let pv_name = pv["metadata"]["name"].as_str().unwrap().to_owned();
        let handle = pv["spec"]["csi"]["volumeHandle"].as_str().unwrap();
        let expected_id8 = id8(7);
        assert_eq!(handle, format!("csidata:{expected_id8}"));
        let attrs = &pv["spec"]["csi"]["volumeAttributes"];
        for (k, v) in [
            ("csidata", "true"),
            ("driver", "fuse"),
            ("subdir", &format!("/.csidata/{expected_id8}")),
            ("fuse_engine", "v2"),
            ("data_plane", "embedded"),
            ("rpc_endpoint", "192.0.2.10:7941"),
            ("cache_dir", "/data/dtfs-fuse-v2-cache"),
            ("exclusive", "true"),
            ("allow_other", "true"),
            ("allow_weakened_fsync", "true"),
            ("fuse_io_uring", "on"),
            ("fuse_splice", "on"),
            ("metrics_listen", "127.0.0.1:0"),
            ("coherence_endpoint", "http://192.0.2.10:7940"),
        ] {
            assert_eq!(attrs[k].as_str(), Some(v), "volumeAttributes[{k}] mismatch");
        }

        // Deletion safety: an active fuse.dtfs kubelet publish mount for this PV blocks cleanup
        // even if registry.json is empty.
        kube.pvcs.lock().unwrap().clear();
        kube.pvs.lock().unwrap()[0]["status"] = json!({"phase": "Released"});
        std::fs::write(
            &mountinfo,
            format!(
                "90 25 0:55 / /var/lib/kubelet/pods/pod-1/volumes/kubernetes.io~csi/{pv_name}/mount rw - fuse.dtfs dtfs rw\n"
            ),
        )
        .unwrap();
        let blocked = p.reconcile_once().await.unwrap();
        assert!(blocked.deleted.is_empty());
        assert!(dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{expected_id8}")));

        // Once the fuse.dtfs mount disappears, cleanup removes the backend tree and PV cleanly.
        std::fs::write(&mountinfo, "36 25 0:32 / /tmp rw - ext4 /dev/vda1 rw\n").unwrap();
        let cleaned = p.reconcile_once().await.unwrap();
        assert_eq!(cleaned.deleted.len(), 1, "errors: {:?}", cleaned.errors);
        assert!(!dtfs
            .dirs
            .lock()
            .unwrap()
            .contains(&format!("/.csidata/{expected_id8}")));

        // mountinfo_covers_dtfs also accepts fuse.dtfs and respects stacked overmounts.
        assert!(mountinfo_covers_dtfs(
            "36 25 0:42 / /srv/dtfs rw - fuse.dtfs dtfs rw\n",
            Path::new("/srv/dtfs/.csidata"),
        ));
        assert!(!mountinfo_covers_dtfs(
            "36 25 0:42 / /srv/dtfs rw - fuse.dtfs dtfs rw\n\
             37 36 0:43 / /srv/dtfs rw - tmpfs tmpfs rw\n",
            Path::new("/srv/dtfs/.csidata"),
        ));
    }

    #[tokio::test]
    async fn rpc_mode_refuses_legacy_fuse_without_v2_params_and_fs_mode_refuses_fuse() {
        for (name, params) in [
            (
                "legacy-fuse-plain",
                json!({"csidata": "true", "driver": "fuse"}),
            ),
            (
                "legacy-fuse-explicit",
                json!({"csidata": "true", "driver": "fuse", "fuse_engine": "legacy"}),
            ),
        ] {
            let kube = FakeKube::new();
            let mut sc = storage_class(true);
            sc["parameters"] = params;
            kube.push_sc(sc);
            kube.push_pvc(pvc("team", name, "node-a"));
            let dtfs = FakeDtfs::new();
            let mut p = provisioner(kube.clone(), dtfs.clone(), id_bytes(4), state_dir(name));
            let report = p.reconcile_once().await.unwrap();
            assert!(report.provisioned.is_empty(), "{name} must be rejected");
            assert!(kube.created_pvs.lock().unwrap().is_empty());
            assert!(dtfs.calls().is_empty());
            assert!(
                report
                    .errors
                    .iter()
                    .any(|e| e.contains("FUSE v2 parameters")),
                "{name}: {:?}",
                report.errors
            );
        }

        // fs mode must still reject driver=fuse even with FUSE v2 params.
        let base = fs_base("fuse-forbidden");
        if !base.as_os_str().is_empty() {
            let kube = FakeKube::new();
            let mut sc = storage_class(true);
            sc["parameters"] = json!({
                "csidata": "true",
                "driver": "fuse",
                "fuse_engine": "v2",
                "data_plane": "embedded",
            });
            kube.push_sc(sc);
            kube.push_pvc(pvc("team", "fs-fuse", "node-a"));
            let mut p = fs_provisioner(kube.clone(), id_bytes(5), base, "fs-fuse");
            let report = p.reconcile_once().await.unwrap();
            assert!(report.provisioned.is_empty());
            assert!(report.errors.iter().any(|e| e.contains("driver=bind")));
        }
    }
}
