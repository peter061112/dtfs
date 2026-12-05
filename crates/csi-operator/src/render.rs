//! CSI stack manifest rendering and validation.
//!
//! Renders the complete DTFS CSI driver stack as JSON manifests (accepted by
//! `kubectl apply -f`): CSIDriver, controller Deployment, node DaemonSet,
//! StorageClass, VolumeSnapshotClass and the RBAC they need. Every image
//! reference must be pinned to a SHA-256 digest; validation re-parses the
//! rendered output and enforces that contract.
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const DRIVER_NAME: &str = "csi.dtfs.io";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Config {
    pub namespace: String,
    pub driver_name: String,
    pub csi_operator_image: String,
    #[serde(default)]
    pub service_account: String,
    pub csi_socket: String,
    pub csi_state_dir: String,
    pub server_endpoint: String,
    pub token_file: String,
    /// Host kubelet root directory. Nodes booted with `--root-dir=/data/kubelet`
    /// must set this so the rendered host paths (`plugins_registry`,
    /// `plugins/<driver>`, `pods`) and the advertised CSI socket match what
    /// kubelet dials and mounts into. Defaults to `/var/lib/kubelet` and is
    /// omitted from the ConfigMap when unset so pre-existing installs keep a
    /// byte-identical config.
    #[serde(default = "default_kubelet_root",
            skip_serializing_if = "is_default_kubelet_root")]
    pub kubelet_root: String,
    #[serde(default)]
    pub node_selector: BTreeMap<String, String>,
    /// Pod tolerations rendered verbatim into the node DaemonSet and, when
    /// present, the controller Deployment. Empty keeps manifests unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tolerations: Vec<Toleration>,
    #[serde(default)]
    pub storage_class: StorageClassConfig,
    #[serde(default)]
    pub snapshot_class: SnapshotClassConfig,
    /// DaemonSet-only `.csidata` layout (prd/csidata-pv-design.md). Disabled
    /// keeps the legacy controller Deployment + `/volumes/<vid>` stack.
    #[serde(default, skip_serializing_if = "CsidataConfig::is_disabled")]
    pub csidata: CsidataConfig,
    #[serde(default)]
    pub controller_processes: Vec<ProcessConfig>,
    #[serde(default)]
    pub node_processes: Vec<ProcessConfig>,
    #[serde(default)]
    pub limits: LimitsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Toleration {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toleration_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StorageClassConfig {
    pub name: String,
    #[serde(default)]
    pub parameters: BTreeMap<String, String>,
    #[serde(default = "default_reclaim")]
    pub reclaim_policy: String,
    #[serde(default = "default_binding")]
    pub volume_binding_mode: String,
    #[serde(default = "default_true")]
    pub allow_volume_expansion: bool,
}
impl Default for StorageClassConfig {
    fn default() -> Self {
        Self {
            name: "dtfs".into(),
            parameters: BTreeMap::new(),
            reclaim_policy: default_reclaim(),
            volume_binding_mode: default_binding(),
            allow_volume_expansion: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnapshotClassConfig {
    pub name: String,
    #[serde(default = "default_delete")]
    pub deletion_policy: String,
}
impl Default for SnapshotClassConfig {
    fn default() -> Self {
        Self {
            name: "dtfs-snap".into(),
            deletion_policy: default_delete(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CsidataConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Node path of the single kernel DTFS superblock mount.
    #[serde(default = "default_csidata_host_path")]
    pub host_path: String,
    /// Secret carrying the DTFS server admin token for the CSI/provisioner
    /// RPC channel; keyed by `token_key` and mounted at `token_file`.
    #[serde(default = "default_token_secret")]
    pub token_secret: String,
    #[serde(default = "default_token_key")]
    pub token_key: String,
    /// Backend for provisioner control operations: `rpc` (Rust HTTP server,
    /// FUSE test stacks) or `fs` (local POSIX on the hostPath base, kernel
    /// stack). Default `rpc` keeps existing deployments unchanged.
    #[serde(default = "default_server_mode")]
    pub server_mode: String,
    /// CSI data plane default for the StorageClass `driver` parameter:
    /// `kernel` (DTFS client mount, needs the HTTP control plane for inode
    /// resolution) or `bind` (bind-mount the host subtree, kernel stack).
    #[serde(default = "default_csidata_driver")]
    pub driver: String,
    /// Mount the plugin directory at the host path kubelet uses
    /// (`/var/lib/kubelet/plugins/<driver>`) and advertise that same path as
    /// the CSI socket. Defaults to true in `.csidata` mode, false in legacy
    /// mode; an explicit `false` keeps the historical `/plugin` mount.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_host_path: Option<bool>,
}
impl Default for CsidataConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host_path: default_csidata_host_path(),
            token_secret: default_token_secret(),
            token_key: default_token_key(),
            server_mode: default_server_mode(),
            driver: default_csidata_driver(),
            plugin_host_path: None,
        }
    }
}
impl CsidataConfig {
    /// Keep the serialized ConfigMap byte-identical to the pre-csidata shape
    /// while the mode is off with the default path.
    fn is_disabled(&self) -> bool {
        !self.enabled
            && self.host_path == default_csidata_host_path()
            && self.token_secret == default_token_secret()
            && self.token_key == default_token_key()
            && self.server_mode == default_server_mode()
            && self.driver == default_csidata_driver()
            && self.plugin_host_path.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProcessConfig {
    pub name: String,
    pub argv: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Supervision normally treats exit 0 as a finished process. Daemon child
    /// processes that must never finish (the inline provisioner) set this so
    /// a clean exit is restarted under the same backoff/budget.
    #[serde(default)]
    pub restart_on_clean_exit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LimitsConfig {
    pub cpu_request: String,
    pub memory_request: String,
    pub cpu_limit: String,
    pub memory_limit: String,
}
impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            cpu_request: "100m".into(),
            memory_request: "128Mi".into(),
            cpu_limit: "2".into(),
            memory_limit: "2Gi".into(),
        }
    }
}

fn default_reclaim() -> String {
    "Delete".into()
}
fn default_kubelet_root() -> String {
    "/var/lib/kubelet".into()
}
fn is_default_kubelet_root(root: &str) -> bool {
    root == "/var/lib/kubelet"
}
fn kubelet_root(config: &Config) -> &str {
    let root = config.kubelet_root.trim_end_matches('/');
    if root.is_empty() {
        "/"
    } else {
        root
    }
}
fn default_csidata_host_path() -> String {
    "/srv/dtfs".into()
}
fn default_token_secret() -> String {
    "dtfs-csi-rpc-token".into()
}
fn default_token_key() -> String {
    "token".into()
}
fn default_server_mode() -> String {
    "rpc".into()
}
fn default_csidata_driver() -> String {
    "kernel".into()
}
fn default_binding() -> String {
    "Immediate".into()
}
fn default_delete() -> String {
    "Delete".into()
}
fn default_true() -> bool {
    true
}

pub fn parse_config(path: &Path) -> Result<Config, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("config {}: {e}", path.display()))?;
    parse_config_str(&text)
}

pub fn parse_config_str(text: &str) -> Result<Config, String> {
    let config: Config =
        serde_json::from_str(text).map_err(|e| format!("config parse: {e}"))?;
    validate_config(&config)?;
    Ok(config)
}

/// A01 mount-contract parameter names (QA-001 A01): the plain spellings the
/// CSI driver accepts in a StorageClass plus the `dtfs.io/`-namespaced
/// aliases a StorageClass or PVC annotation may use. The mapped value is the
/// canonical attribute name rendered into a volume's attributes.
const MOUNT_CONTRACT_PARAMETERS: [(&str, &str); 7] = [
    ("fsync", "fsync"),
    ("dtfs.io/fsync", "fsync"),
    ("exclusive", "exclusive"),
    ("dtfs.io/exclusive", "exclusive"),
    ("cache_profile", "cache_profile"),
    ("cache-profile", "cache_profile"),
    ("dtfs.io/cache-profile", "cache_profile"),
];

fn contract_field(key: &str) -> Option<&'static str> {
    MOUNT_CONTRACT_PARAMETERS
        .iter()
        .find_map(|(parameter, field)| (*parameter == key).then_some(*field))
}

const FUSE_V2_PARAMS: &[&str] = &[
    "fuse_engine",
    "data_plane",
    "clientd_addr",
    "rpc_endpoint",
    "cache_dir",
    "allow_other",
    "allow_weakened_fsync",
    "fuse_passthrough",
    "fuse_io_uring",
    "fuse_splice",
    "metrics_listen",
    "coherence_endpoint",
];

const FUSE_V2_ONLY_PARAMS: &[&str] = &[
    "clientd_addr",
    "cache_dir",
    "fuse_passthrough",
    "fuse_io_uring",
    "fuse_splice",
    "metrics_listen",
    "coherence_endpoint",
];

/// True when `driver == "fuse"` and the StorageClass parameters opt into the
/// FUSE v2 Direct-BOS data plane (mirroring `dtfs-csi`'s `is_fuse_v2_params`).
pub(crate) fn is_fuse_v2_params(parameters: &BTreeMap<String, String>, driver: &str) -> bool {
    driver == "fuse"
        && parameters.get("fuse_engine").map(String::as_str) != Some("legacy")
        && parameters.get("data_plane").map(String::as_str) != Some("legacy")
        && (matches!(
            parameters.get("fuse_engine").map(String::as_str),
            Some("v2" | "auto")
        ) || matches!(
            parameters.get("data_plane").map(String::as_str),
            Some("embedded" | "clientd")
        ) || FUSE_V2_ONLY_PARAMS
            .iter()
            .any(|key| parameters.contains_key(*key)))
}

/// Validate and canonicalize the A01 mount-contract parameters for `driver`.
/// `overrides` (per-PVC `dtfs.io/` annotations) win over `parameters`, the
/// same precedence `snap-from` uses. Only present fields are returned, so a
/// default volume renders byte-identically; every invalid value or driver
/// combination is a hard error naming the parameter.
pub(crate) fn mount_contract_attributes(
    parameters: &BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
    driver: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut requested: BTreeMap<&'static str, (&str, &str)> = BTreeMap::new();
    for (key, value) in parameters {
        if let Some(field) = contract_field(key) {
            if let Some((previous, _)) = requested.insert(field, (key.as_str(), value.as_str())) {
                return Err(format!(
                    "duplicate mount-contract parameter {previous:?} and {key:?}; \
                     use one spelling"
                ));
            }
        }
    }
    for (key, value) in overrides {
        let Some(field) = contract_field(key) else {
            continue;
        };
        requested.insert(field, (key.as_str(), value.as_str()));
    }
    let mut checked: BTreeMap<&'static str, &str> = BTreeMap::new();
    for (field, (key, value)) in &requested {
        let allowed: &[&str] = match *field {
            "fsync" => &["durable", "memory"],
            "exclusive" => &["true", "false"],
            _ => &[
                "compat",
                "isolated-cache",
                "isolated-writeback",
                "memory-first",
            ],
        };
        if !allowed.contains(value) {
            return Err(format!(
                "{key}={value:?} is invalid; allowed values are {}",
                allowed.join("|")
            ));
        }
        checked.insert(field, value);
    }
    if !checked.is_empty() {
        let fuse_v2_capable = is_fuse_v2_params(parameters, driver);
        validate_mount_contract_driver(driver, fuse_v2_capable, &checked)?;
    }
    Ok(checked
        .into_iter()
        .map(|(field, value)| (field.to_owned(), value.to_owned()))
        .collect())
}

/// Driver compatibility, identical to the CSI driver's `validate_parameters`:
/// kernel expresses the profile through fsync/exclusive, FUSE through
/// `--cache-profile`, and driver=bind can express none of them.
fn validate_mount_contract_driver(
    driver: &str,
    fuse_v2_capable: bool,
    checked: &BTreeMap<&'static str, &str>,
) -> Result<(), String> {
    let fsync = checked.get("fsync").copied();
    let exclusive = checked.get("exclusive").copied();
    let profile = checked.get("cache_profile").copied();
    match driver {
        "bind" => Err("driver=bind cannot express fsync/exclusive/cache_profile".into()),
        "kernel" => {
            match profile {
                Some(profile @ ("isolated-cache" | "isolated-writeback")) => {
                    return Err(format!("cache_profile={profile} requires driver=fuse"));
                }
                Some("memory-first") => {
                    if fsync == Some("durable") {
                        return Err("cache_profile=memory-first requires fsync=memory".into());
                    }
                    if exclusive == Some("false") {
                        return Err("cache_profile=memory-first requires exclusive=true".into());
                    }
                }
                _ => {}
            }
            Ok(())
        }
        _ => {
            if profile == Some("memory-first") {
                return Err("cache_profile=memory-first requires driver=kernel".into());
            }
            if fsync == Some("memory") {
                return Err(
                    "fsync=memory is a kernel-only mode; FUSE profiles keep a durable fsync barrier"
                        .into(),
                );
            }
            if exclusive == Some("true")
                && !fuse_v2_capable
                && profile != Some("isolated-writeback")
            {
                return Err(
                    "exclusive=true requires cache_profile=isolated-writeback on the FUSE driver"
                        .into(),
                );
            }
            Ok(())
        }
    }
}

/// Validate non-contract StorageClass parameters (`bind_profile`, `bind_base`,
/// `local_meta`, `rpc_slots`, `cache_bytes`, rate limits, FUSE v2 & pool
/// parameters) and return the validated attributes to propagate onto
/// dynamically provisioned PVs.
pub(crate) fn extra_volume_attributes(
    parameters: &BTreeMap<String, String>,
    driver: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut attrs = BTreeMap::new();
    if parameters.contains_key("statfs_usage") {
        return Err(
            "statfs_usage is not supported by the dtfs CLI (driver=kernel already scopes \
             statfs to each PVC root_ino; driver=bind inherits statfs_usage from the host DTFS mount)"
                .into(),
        );
    }
    if parameters.contains_key("bind_profile") && parameters.contains_key("bind_base") {
        return Err("bind_profile and bind_base are mutually exclusive".into());
    }
    if let Some(profile) = parameters.get("bind_profile") {
        if !crate::csidata::is_valid_bind_profile_name(profile) {
            return Err(format!(
                "invalid bind_profile {profile:?}; expected [A-Za-z0-9_-]{{1,64}}"
            ));
        }
        if driver != "bind" {
            return Err("bind_profile requires driver=bind".into());
        }
        attrs.insert("bind_profile".into(), profile.clone());
    }
    if let Some(base) = parameters.get("bind_base") {
        if canonical_absolute_path(base).as_deref() != Some(base.as_str()) {
            return Err("bind_base must be a canonical absolute non-root path".into());
        }
        if driver != "bind" {
            return Err("bind_base requires driver=bind".into());
        }
        attrs.insert("bind_base".into(), base.clone());
    }
    if let Some(local_meta) = parameters.get("local_meta") {
        if !matches!(local_meta.as_str(), "true" | "false") {
            return Err(format!(
                "local_meta must be true or false, not {local_meta:?}"
            ));
        }
        if driver != "kernel" {
            return Err("local_meta is a native kernel parameter".into());
        }
        attrs.insert("local_meta".into(), local_meta.clone());
    }
    if let Some(slots) = parameters.get("rpc_slots") {
        let parsed = slots
            .parse::<u64>()
            .map_err(|_| format!("invalid rpc_slots {slots:?}"))?;
        if !(1..=64).contains(&parsed) {
            return Err("rpc_slots must be 1..64".into());
        }
        if driver != "kernel" {
            return Err("rpc_slots is a native kernel parameter".into());
        }
        attrs.insert("rpc_slots".into(), slots.clone());
    }
    if let Some(cache) = parameters.get("cache_bytes") {
        let parsed = cache
            .parse::<u64>()
            .map_err(|_| format!("invalid cache_bytes {cache:?}"))?;
        if driver == "bind" {
            return Err("cache_bytes is not supported with driver=bind".into());
        }
        if driver == "kernel" && !(4096..=1 << 40).contains(&parsed) {
            return Err("kernel cache_bytes must be 4KiB..1TiB".into());
        }
        attrs.insert("cache_bytes".into(), cache.clone());
    }
    for key in ["read_bps", "write_bps", "link_capacity_bps"] {
        if let Some(value) = parameters.get(key) {
            value
                .parse::<u64>()
                .map_err(|_| format!("invalid {key} {value:?}"))?;
            if driver == "bind" {
                return Err(format!("{key} is not supported with driver=bind"));
            }
            attrs.insert(key.into(), value.clone());
        }
    }
    for key in ["read_percent", "write_percent"] {
        if let Some(value) = parameters.get(key) {
            let percent = value
                .parse::<u64>()
                .map_err(|_| format!("invalid {key} {value:?}"))?;
            if percent > 100 {
                return Err(format!("{key} exceeds 100"));
            }
            if driver == "bind" {
                return Err(format!("{key} is not supported with driver=bind"));
            }
            if parameters
                .get("link_capacity_bps")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
                == 0
            {
                return Err("percentage limits require explicit measured link_capacity_bps".into());
            }
            attrs.insert(key.into(), value.clone());
        }
    }

    // FUSE v2 Direct-BOS StorageClass parameters (mirroring dtfs-csi validate_parameters).
    if let Some(v) = parameters.get("fuse_engine") {
        if !matches!(v.as_str(), "auto" | "v2" | "legacy") {
            return Err("fuse_engine must be auto, v2, or legacy".into());
        }
        attrs.insert("fuse_engine".into(), v.clone());
    }
    if let Some(v) = parameters.get("data_plane") {
        if !matches!(v.as_str(), "auto" | "embedded" | "clientd" | "legacy") {
            return Err("data_plane must be auto, embedded, clientd, or legacy".into());
        }
        attrs.insert("data_plane".into(), v.clone());
    }
    if let Some(v) = parameters.get("clientd_addr") {
        v.parse::<std::net::SocketAddr>()
            .map_err(|_| "clientd_addr must be a valid IP:port SocketAddr".to_owned())?;
        attrs.insert("clientd_addr".into(), v.clone());
    }
    if let Some(v) = parameters.get("rpc_endpoint") {
        let valid = !v.is_empty()
            && v.len() <= 512
            && !v.chars().any(|c| c.is_whitespace() || c == '\0')
            && match v.split_once("://") {
                Some((scheme, rest)) => {
                    matches!(scheme, "http" | "https") && !rest.trim_end_matches('/').is_empty()
                }
                None => !v.trim_end_matches('/').is_empty() && !v.contains('/'),
            };
        if !valid {
            return Err("invalid rpc_endpoint".into());
        }
        attrs.insert("rpc_endpoint".into(), v.clone());
    }
    if let Some(v) = parameters.get("cache_dir") {
        if canonical_absolute_path(v).as_deref() != Some(v.as_str()) {
            return Err("cache_dir must be a canonical absolute non-root path".into());
        }
        attrs.insert("cache_dir".into(), v.clone());
    }
    if let Some(v) = parameters.get("allow_other") {
        if !matches!(v.as_str(), "true" | "false") {
            return Err("allow_other must be true or false".into());
        }
        attrs.insert("allow_other".into(), v.clone());
    }
    if let Some(v) = parameters.get("allow_weakened_fsync") {
        if !matches!(v.as_str(), "true" | "false") {
            return Err("allow_weakened_fsync must be true or false".into());
        }
        attrs.insert("allow_weakened_fsync".into(), v.clone());
    }
    for key in ["fuse_passthrough", "fuse_io_uring", "fuse_splice"] {
        if let Some(v) = parameters.get(key) {
            if !matches!(v.as_str(), "auto" | "on" | "off") {
                return Err(format!("{key} must be auto, on, or off"));
            }
            attrs.insert(key.into(), v.clone());
        }
    }
    if let Some(v) = parameters.get("metrics_listen") {
        v.parse::<std::net::SocketAddr>()
            .map_err(|_| "metrics_listen must be a valid IP:port SocketAddr".to_owned())?;
        attrs.insert("metrics_listen".into(), v.clone());
    }
    if let Some(v) = parameters.get("coherence_endpoint") {
        if !matches!(v.as_str(), "off" | "none" | "false") {
            let rest = v
                .strip_prefix("http://")
                .or_else(|| v.strip_prefix("https://"))
                .unwrap_or(v.as_str());
            if rest.is_empty()
                || rest.contains("://")
                || rest.chars().any(|c| c.is_whitespace() || c == '\0')
                || !rest.contains(':')
            {
                return Err(
                    "coherence_endpoint must be off or a valid host:port / http(s)://host:port"
                        .into(),
                );
            }
        }
        attrs.insert("coherence_endpoint".into(), v.clone());
    }
    if let Some(v) = parameters.get("data_transport") {
        if !matches!(
            v.as_str(),
            "raw-http" | "raw-batch-http" | "raw-rw-batch-http"
        ) {
            return Err(format!("invalid data_transport {v:?}"));
        }
        if driver != "fuse" {
            return Err("data_transport requires driver=fuse".into());
        }
        attrs.insert("data_transport".into(), v.clone());
    }
    if let Some(v) = parameters.get("max_inflight") {
        let inflight = v
            .parse::<u64>()
            .map_err(|_| format!("invalid max_inflight {v:?}"))?;
        if !(1..=64).contains(&inflight) {
            return Err("max_inflight must be 1..64".into());
        }
        if driver != "fuse" {
            return Err("max_inflight requires driver=fuse".into());
        }
        attrs.insert("max_inflight".into(), v.clone());
    }
    if let Some(v) = parameters.get("rpc_connections") {
        let conns = v
            .parse::<u64>()
            .map_err(|_| format!("invalid rpc_connections {v:?}"))?;
        if !(1..=64).contains(&conns) {
            return Err("rpc_connections must be 1..=64".into());
        }
        if driver != "fuse" {
            return Err("rpc_connections requires driver=fuse".into());
        }
        attrs.insert("rpc_connections".into(), v.clone());
    }
    if let Some(v) = parameters.get("fuse_workers") {
        let workers = v
            .parse::<u64>()
            .map_err(|_| format!("invalid fuse_workers {v:?}"))?;
        if !(1..=32).contains(&workers) {
            return Err("fuse_workers must be 1..=32".into());
        }
        if driver != "fuse" {
            return Err("fuse_workers requires driver=fuse".into());
        }
        attrs.insert("fuse_workers".into(), v.clone());
    }
    if let Some(v) = parameters.get("max_conn_pool") {
        let pool = v
            .parse::<u64>()
            .map_err(|_| format!("invalid max_conn_pool {v:?}"))?;
        if !(1..=512).contains(&pool) {
            return Err("max_conn_pool must be 1..=512".into());
        }
        if driver == "bind" {
            return Err("max_conn_pool is not supported with driver=bind".into());
        }
        attrs.insert("max_conn_pool".into(), v.clone());
    }
    for key in ["bos_max_concurrency", "bos_pool_idle_per_host"] {
        if let Some(v) = parameters.get(key) {
            let n = v
                .parse::<u64>()
                .map_err(|_| format!("invalid {key} {v:?}"))?;
            if !(1..=1024).contains(&n) {
                return Err(format!("{key} must be 1..=1024"));
            }
            if driver == "bind" {
                return Err(format!("{key} is not supported with driver=bind"));
            }
            attrs.insert(key.into(), v.clone());
        }
    }

    if driver != "fuse" {
        if let Some(param) = FUSE_V2_PARAMS.iter().find(|key| parameters.contains_key(**key)) {
            return Err(format!("{param} requires driver=fuse"));
        }
    } else {
        let fuse_engine = parameters.get("fuse_engine").map(String::as_str);
        let data_plane = parameters.get("data_plane").map(String::as_str);
        if fuse_engine == Some("v2") && data_plane == Some("legacy") {
            return Err("fuse_engine=v2 conflicts with data_plane=legacy".into());
        }
        if fuse_engine == Some("legacy") && matches!(data_plane, Some("embedded" | "clientd")) {
            return Err("fuse_engine=legacy conflicts with FUSE v2 data_plane".into());
        }
        if data_plane == Some("embedded") && parameters.contains_key("clientd_addr") {
            return Err("clientd_addr cannot be used with data_plane=embedded".into());
        }
        if (fuse_engine == Some("legacy") || data_plane == Some("legacy"))
            && FUSE_V2_ONLY_PARAMS
                .iter()
                .any(|key| parameters.contains_key(*key))
        {
            return Err("FUSE v2 parameters conflict with legacy engine/data_plane".into());
        }
    }
    Ok(attrs)
}

pub fn validate_config(config: &Config) -> Result<(), String> {
    if !is_dns1123_label(&config.namespace) {
        return Err(format!("invalid namespace: {}", config.namespace));
    }
    if !config.service_account.is_empty()
        && !is_dns1123_subdomain(&config.service_account)
    {
        return Err(format!("invalid service_account: {}", config.service_account));
    }
    if config.driver_name != DRIVER_NAME {
        return Err(format!(
            "driver_name must be {DRIVER_NAME}, got {}",
            config.driver_name
        ));
    }
    check_pinned_image("csi_operator_image", &config.csi_operator_image)?;
    if !config.csi_socket.starts_with('/') {
        return Err("csi_socket must be absolute".into());
    }
    if !config.csi_state_dir.starts_with('/') {
        return Err("csi_state_dir must be absolute".into());
    }
    if canonical_absolute_path(&config.kubelet_root).as_deref()
        != Some(config.kubelet_root.as_str())
    {
        return Err(format!(
            "kubelet_root must be a canonical absolute path: {}",
            config.kubelet_root
        ));
    }
    if !config.token_file.starts_with('/') {
        return Err("token_file must be absolute".into());
    }
    if !(config.server_endpoint.starts_with("http://")
        || config.server_endpoint.starts_with("https://"))
    {
        return Err("server_endpoint must be an http(s) URL".into());
    }
    for p in config
        .controller_processes
        .iter()
        .chain(config.node_processes.iter())
    {
        if p.name.is_empty() || p.argv.is_empty() {
            return Err(format!("process entry incomplete: {}", p.name));
        }
        if !p.argv[0].starts_with('/') {
            return Err(format!("process {} argv[0] must be absolute", p.name));
        }
        for (k, v) in &p.env {
            if k.is_empty() || v.contains('\0') {
                return Err(format!("process {} has invalid env", p.name));
            }
            if k == "DTFS_CSI_BIND_PROFILES" && !v.is_empty() {
                crate::csidata::parse_bind_profiles(v)
                    .map_err(|e| format!("process {} DTFS_CSI_BIND_PROFILES: {e}", p.name))?;
            }
        }
    }
    if config.node_processes.is_empty() {
        return Err("node_processes must be non-empty".into());
    }
    if !config.csidata.enabled && config.controller_processes.is_empty() {
        return Err(
            "controller_processes and node_processes must both be non-empty".into(),
        );
    }
    if config.csidata.enabled {
        let host = &config.csidata.host_path;
        // Reject root-equivalent and non-canonical spellings (`/`, `//`,
        // `/.`, `/srv/dtfs/`, `//srv//dtfs`, `/srv/./dtfs`): the hostPath and
        // its `/.csidata` child are derived by string concatenation.
        if canonical_absolute_path(host).as_deref() != Some(host.as_str()) {
            return Err(format!("invalid csidata.host_path: {host}"));
        }
        // The kernel-only `.csidata` contract is fixed by the rendered stack;
        // letting StorageClass parameters override it would render a stack
        // that validate_rendered (and the CSI driver) refuse.
        for (key, required) in [
            ("csidata", "true".to_string()),
            ("driver", config.csidata.driver.clone()),
        ] {
            if let Some(value) = config.storage_class.parameters.get(key) {
                if value != &required {
                    return Err(format!(
                        "csidata mode fixes StorageClass parameter {key}={required}, got {value}"
                    ));
                }
            }
        }
        if !matches!(config.csidata.server_mode.as_str(), "rpc" | "fs") {
            return Err(format!(
                "csidata.server_mode must be rpc or fs, got {}",
                config.csidata.server_mode
            ));
        }
        if !matches!(config.csidata.driver.as_str(), "kernel" | "bind" | "fuse") {
            return Err(format!(
                "csidata.driver must be kernel, bind, or fuse, got {}",
                config.csidata.driver
            ));
        }
        if config.csidata.server_mode == "fs" && config.csidata.driver != "bind" {
            return Err(
                "csidata.server_mode=fs requires csidata.driver=bind (kernel v1 stack)".into(),
            );
        }
        if config.csidata.driver == "fuse"
            && !is_fuse_v2_params(&config.storage_class.parameters, "fuse")
        {
            return Err(
                "csidata.driver=fuse requires FUSE v2 StorageClass parameters \
                 (e.g. fuse_engine=v2 or data_plane=embedded)"
                    .into(),
            );
        }
        if !is_dns1123_subdomain(&config.csidata.token_secret) {
            return Err(format!(
                "invalid csidata.token_secret: {}",
                config.csidata.token_secret
            ));
        }
        let key = &config.csidata.token_key;
        if key.is_empty()
            || key.len() > 253
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!("invalid csidata.token_key: {key}"));
        }
    }
    if !is_dns1123_subdomain(&config.storage_class.name) {
        return Err(format!(
            "invalid storage_class.name: {}",
            config.storage_class.name
        ));
    }
    // A01 mount-contract parameters (QA-001 A01) must be expressible by the
    // rendered StorageClass: validate values and the driver combination here
    // so `render`/`validate` fail closed instead of emitting a stack whose
    // PVCs the CSI driver rejects at CreateVolume time.
    let rendered_driver = if config.csidata.enabled {
        config.csidata.driver.as_str()
    } else {
        config
            .storage_class
            .parameters
            .get("driver")
            .map(String::as_str)
            .unwrap_or("fuse")
    };
    mount_contract_attributes(
        &config.storage_class.parameters,
        &BTreeMap::new(),
        rendered_driver,
    )?;
    extra_volume_attributes(&config.storage_class.parameters, rendered_driver)?;
    if !is_dns1123_subdomain(&config.snapshot_class.name) {
        return Err(format!(
            "invalid snapshot_class.name: {}",
            config.snapshot_class.name
        ));
    }
    if !matches!(
        config.storage_class.reclaim_policy.as_str(),
        "Delete" | "Retain"
    ) {
        return Err(format!(
            "reclaim_policy must be Delete or Retain, got {}",
            config.storage_class.reclaim_policy
        ));
    }
    if !matches!(
        config.storage_class.volume_binding_mode.as_str(),
        "Immediate" | "WaitForFirstConsumer"
    ) {
        return Err(format!(
            "volume_binding_mode must be Immediate or WaitForFirstConsumer, got {}",
            config.storage_class.volume_binding_mode
        ));
    }
    if !matches!(
        config.snapshot_class.deletion_policy.as_str(),
        "Delete" | "Retain"
    ) {
        return Err(format!(
            "deletion_policy must be Delete or Retain, got {}",
            config.snapshot_class.deletion_policy
        ));
    }
    for (field, q) in [
        ("cpu_request", &config.limits.cpu_request),
        ("memory_request", &config.limits.memory_request),
        ("cpu_limit", &config.limits.cpu_limit),
        ("memory_limit", &config.limits.memory_limit),
    ] {
        if !is_quantity(q) {
            return Err(format!("limits.{field} is not a quantity: {q}"));
        }
    }
    Ok(())
}

/// Validate a pinned image reference of the form
/// `<registry>/<repo-path>[:tag]@sha256:<64 hex>`: valid registry host (containing
/// `.` or `:`), lowercase repository path with legal characters, exactly one
/// `@sha256:` digest and nothing trailing after the digest.
pub fn check_pinned_image(field: &str, image: &str) -> Result<(), String> {
    let (registry, rest) = image.split_once('/').ok_or_else(|| {
        format!("{field}: image must include an explicit registry host: {image}")
    })?;
    let valid_registry = !registry.is_empty()
        && (registry.contains('.') || registry.contains(':'))
        && registry
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':'))
        && registry.as_bytes()[0].is_ascii_alphanumeric()
        && registry.as_bytes()[registry.len() - 1].is_ascii_alphanumeric();
    if !valid_registry {
        return Err(format!("{field}: invalid registry host {registry:?}: {image}"));
    }
    if image.matches('@').count() != 1 {
        return Err(format!(
            "{field}: image must carry exactly one @sha256 digest: {image}"
        ));
    }
    let (name_part, digest) = rest.split_once('@').expect("exactly one @ checked above");
    let hex = digest.strip_prefix("sha256:").ok_or_else(|| {
        format!("{field}: digest must start with sha256:: {image}")
    })?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{field}: digest must be exactly 64 hex digits with nothing trailing: {image}"
        ));
    }
    let (repo, tag) = match name_part.split_once(':') {
        Some((r, t)) => (r, Some(t)),
        None => (name_part, None),
    };
    if repo.is_empty() {
        return Err(format!("{field}: empty repository path: {image}"));
    }
    for comp in repo.split('/') {
        let ok = !comp.is_empty()
            && comp
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
            && comp.as_bytes()[0].is_ascii_alphanumeric()
            && comp.as_bytes()[comp.len() - 1].is_ascii_alphanumeric();
        if !ok {
            return Err(format!(
                "{field}: invalid repository path {repo:?}: {image}"
            ));
        }
    }
    if let Some(t) = tag {
        if t.is_empty()
            || !t
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(format!("{field}: invalid tag {t:?}: {image}"));
        }
    }
    Ok(())
}

fn is_dns1123_label(s: &str) -> bool {
    if s.is_empty() || s.len() > 63 {
        return false;
    }
    let b = s.as_bytes();
    (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn is_dns1123_subdomain(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(is_dns1123_label)
}

/// Kubernetes quantity: `<number><suffix>?` with a decimal SI or binary SI
/// suffix (e.g. `100m`, `2`, `128Mi`, `0.5`).
fn is_quantity(s: &str) -> bool {
    let idx = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let (num, suffix) = s.split_at(idx);
    if num.is_empty()
        || num.starts_with('.')
        || num.ends_with('.')
        || num.matches('.').count() > 1
        || !num.bytes().any(|b| b.is_ascii_digit())
        || !num.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return false;
    }
    matches!(
        suffix,
        "" | "n" | "u" | "m" | "k" | "M" | "G" | "T" | "P" | "E" | "Ki" | "Mi" | "Gi" | "Ti"
            | "Pi" | "Ei"
    )
}

/// Canonical absolute path (`/a/b`): no empty or `.` components, no `..`,
/// no trailing slash. Returns `None` for the root and for non-canonical input.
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

fn labels(component: &str) -> Value {
    json!({
        "app.kubernetes.io/name": "dtfs-csi",
        "app.kubernetes.io/component": component,
        "app.kubernetes.io/managed-by": "dtfs-csi-operator",
    })
}

fn resources(config: &Config) -> Value {
    let l = &config.limits;
    json!({
        "requests": {"cpu": l.cpu_request, "memory": l.memory_request},
        "limits": {"cpu": l.cpu_limit, "memory": l.memory_limit},
    })
}

fn operator_container(config: &Config, mode: &str) -> Value {
    json!({
        "name": "csi-operator",
        "image": config.csi_operator_image,
        "args": ["run", "--mode", mode, "--config", "/etc/dtfs/csi-operator.json"],
        "env": [
            {"name": "DTFS_NODE_ID", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}},
        ],
        "resources": resources(config),
        "volumeMounts": [
            {"name": "state", "mountPath": config.csi_state_dir},
            {"name": "config", "mountPath": "/etc/dtfs", "readOnly": true},
            {"name": "registration-dir", "mountPath": "/registration"},
            {"name": "plugin-dir", "mountPath": "/csi"},
        ],
    })
}

fn node_container(config: &Config) -> Value {
    // Kubelet dials the registered CSI endpoint and passes NodeStage targets
    // in the HOST namespace: targets arrive under
    // `<kubelet_root>/plugins/kubernetes.io/csi/...` and the advertised socket
    // is `<kubelet_root>/plugins/<driver>/csi.sock`. The legacy shape
    // therefore shares the whole plugins tree at the same absolute path with
    // Bidirectional propagation; `.csidata` keeps its narrower per-driver
    // plugin mount.
    let shared_plugins = format!("{}/plugins", kubelet_root(config));
    let plugin_mount = plugin_mount_path(config);
    let plugins_mount = if config.csidata.enabled {
        json!({"name": "plugin-dir", "mountPath": plugin_mount})
    } else {
        json!({"name": "kubelet-plugins", "mountPath": shared_plugins,
               "mountPropagation": "Bidirectional"})
    };
    let mut volume_mounts = vec![
        json!({"name": "state", "mountPath": config.csi_state_dir}),
        json!({"name": "config", "mountPath": "/etc/dtfs", "readOnly": true}),
        json!({"name": "registration-dir", "mountPath": "/registration"}),
        plugins_mount,
        json!({"name": "pods-mount", "mountPath": format!("{}/pods", kubelet_root(config)), "mountPropagation": "Bidirectional"}),
        json!({"name": "fuse", "mountPath": "/dev/fuse"}),
    ];
    if config.csidata.enabled {
        // Mount the reserved root itself, not the DTFS mount parent: a failed
        // DTFS mount leaves host_path as an empty directory, while
        // `<host_path>/.csidata` only exists after the DTFS mount succeeded.
        // That makes the hostPath (type Directory) fail closed. The operator
        // creates per-PV children below it; per-PV bind mounts must propagate
        // back to the host (Bidirectional, read-write).
        volume_mounts.push(json!({
            "name": "dtfs-base",
            "mountPath": format!("{}/.csidata", config.csidata.host_path),
            "mountPropagation": "Bidirectional",
        }));
        // The administrator-installed Spot guard; csi/README.md fixes the path.
        volume_mounts.push(json!({
            "name": "kernel-guard",
            "mountPath": "/opt/dtfs/kernel",
            "readOnly": true,
        }));
        // Inline provisioner API access: an explicit projected token, because
        // the pod may run with automountServiceAccountToken=false.
        volume_mounts.push(json!({
            "name": "kube-api-access",
            "mountPath": crate::k8s::SERVICE_ACCOUNT_DIR,
            "readOnly": true,
        }));
        // DTFS server admin token is only needed by the Rust HTTP control
        // plane; the kernel fs backend has no token/RPC endpoint.
        if config.csidata.server_mode == "rpc" {
            volume_mounts.push(json!({
                "name": "dtfs-rpc-token",
                "mountPath": config.token_file,
                "subPath": "token",
                "readOnly": true,
            }));
        }
    }
    json!({
        "name": "csi-operator",
        "image": config.csi_operator_image,
        "args": ["run", "--mode", "node", "--config", "/etc/dtfs/csi-operator.json"],
        "env": [
            {"name": "DTFS_NODE_ID", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}},
        ],
        "resources": resources(config),
        "securityContext": {"privileged": true},
        "volumeMounts": volume_mounts,
    })
}

/// Registry state must live on an independent durable local volume
/// (crates/csi invariant), never on an emptyDir or a DTFS PVC.
fn state_volume(config: &Config) -> Value {
    json!({"name": "state", "hostPath": {"path": config.csi_state_dir, "type": "DirectoryOrCreate"}})
}

fn workload_volumes(config: &Config) -> Value {
    json!([
        state_volume(config),
        {"name": "config", "configMap": {"name": "dtfs-csi-operator"}},
        {"name": "registration-dir", "hostPath": {"path": format!("{}/plugins_registry", kubelet_root(config)), "type": "DirectoryOrCreate"}},
        {"name": "plugin-dir", "hostPath": {"path": format!("{}/plugins/{}", kubelet_root(config), config.driver_name), "type": "DirectoryOrCreate"}},
    ])
}

/// Mount path of the plugin directory inside the node operator container.
/// Kubelet connects to the advertised endpoint in the host namespace, so the
/// node plugin always mounts the host plugin directory at the same absolute
/// path; `.csidata.plugin_host_path=false` keeps the historical `/plugin`
/// mount (never reachable by kubelet and reserved for fixtures).
fn plugin_mount_path(config: &Config) -> String {
    if config.csidata.enabled && config.csidata.plugin_host_path == Some(false) {
        "/plugin".into()
    } else {
        format!("{}/plugins/{}", kubelet_root(config), config.driver_name)
    }
}

fn plugin_socket_path(config: &Config) -> String {
    if config.csidata.enabled && config.csidata.plugin_host_path == Some(false) {
        "/plugin/csi.sock".into()
    } else {
        format!("{}/csi.sock", plugin_mount_path(config))
    }
}

fn set_arg(argv: &mut Vec<String>, flag: &str, value: &str) {
    if let Some(position) = argv.iter().position(|argument| argument == flag) {
        if position + 1 < argv.len() {
            argv[position + 1] = value.into();
        } else {
            argv.push(value.into());
        }
    } else {
        argv.push(flag.into());
        argv.push(value.into());
    }
}

/// Effective config embedded in the ConfigMap. In `.csidata` mode the node
/// process env is made consistent with the chosen stack: the fs backend drops
/// the HTTP endpoint/token and bind injects the host base. In every mode the
/// dtfs-csi node process receives the renderer-owned kubelet
/// registration/plugin socket arguments (identical absolute paths at the host
/// kubelet root) and the provisioner registry state path.
fn effective_config(config: &Config) -> Result<Config, String> {
    if config.csidata.enabled && !Path::new(&config.csi_state_dir).is_absolute() {
        return Err(format!(
            "csi_state_dir must be absolute when csidata is enabled: {}",
            config.csi_state_dir
        ));
    }
    // H8: the node registry file is the last in-use gate for PV deletion
    // (attachRequired=false removes the VolumeAttachment signal). Render it
    // explicitly so a container-local /run default can never silently
    // diverge from the directory the provisioner reads.
    let state_path = Path::new(&config.csi_state_dir)
        .join("registry.json")
        .to_string_lossy()
        .into_owned();
    let mut effective = config.clone();
    if config.csidata.enabled {
        let bind_base = format!("{}/.csidata", config.csidata.host_path);
        for process in &mut effective.node_processes {
            if config.csidata.server_mode == "fs" {
                process.env.remove("DTFS_ENDPOINT");
                process.env.remove("DTFS_TOKEN_FILE");
            }
            if config.csidata.driver == "bind" {
                process
                    .env
                    .insert("DTFS_CSI_HOST_BASE".into(), bind_base.clone());
            }
        }
    }
    for process in &mut effective.node_processes {
        let is_csi = process
            .argv
            .first()
            .and_then(|argv0| Path::new(argv0).file_name())
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.contains("dtfs-csi"));
        if !is_csi {
            continue;
        }
        match process.env.get("DTFS_CSI_STATE") {
            Some(configured) if configured != &state_path => {
                return Err(format!(
                    "{} DTFS_CSI_STATE={configured} does not match the provisioner registry {state_path}",
                    process.name
                ));
            }
            _ => {
                process.env.insert("DTFS_CSI_STATE".into(), state_path.clone());
            }
        }
        // Both socket arguments are renderer-owned: they must match the
        // registration/plugin mounts exactly, so replace any stale values.
        set_arg(
            &mut process.argv,
            "--registration-socket",
            &format!("/registration/{}-reg.sock", effective.driver_name),
        );
        let plugin_socket = plugin_socket_path(config);
        set_arg(&mut process.argv, "--plugin-socket", &plugin_socket);
        process
            .env
            .insert("DTFS_CSI_SOCKET".into(), plugin_socket);
    }
    Ok(effective)
}

/// Render the full CSI stack as (filename, JSON value) pairs.
pub fn render(config: &Config) -> Result<Vec<(String, Value)>, String> {
    validate_config(config)?;
    let sa = if config.service_account.is_empty() {
        "dtfs-csi-operator".to_string()
    } else {
        config.service_account.clone()
    };
    let node_selector: Map<String, Value> = config
        .node_selector
        .iter()
        .map(|(k, v)| (k.clone(), json!(v)))
        .collect();
    let effective = effective_config(config)?;
    let mut out = Vec::new();
    out.push((
        "configmap.json".into(),
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "dtfs-csi-operator", "namespace": config.namespace, "labels": labels("config")},
            "data": {
                "csi-operator.json": serde_json::to_string_pretty(&effective)
                    .map_err(|e| format!("serialize config: {e}"))?,
            },
        }),
    ));
    out.push((
        "csidriver.json".into(),
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "CSIDriver",
            "metadata": {"name": config.driver_name, "labels": labels("csidriver")},
            "spec": {
                "attachRequired": false,
                "podInfoOnMount": true,
                "fsGroupPolicy": "File",
                "requiresRepublish": false,
            },
        }),
    ));
    out.push((
        "serviceaccount.json".into(),
        json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": sa, "namespace": config.namespace, "labels": labels("rbac")},
        }),
    ));
    out.push((
        "rbac.json".into(),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "dtfs-csi-operator", "labels": labels("rbac")},
            "rules": [
                {"apiGroups": [""], "resources": ["persistentvolumes"], "verbs": ["get","list","create","patch","delete"]},
                {"apiGroups": [""], "resources": ["persistentvolumeclaims"], "verbs": ["get","list"]},
                {"apiGroups": ["storage.k8s.io"], "resources": ["storageclasses"], "verbs": ["get","list"]},
                {"apiGroups": ["storage.k8s.io"], "resources": ["volumeattachments"], "verbs": ["get","list"]},
                {"apiGroups": [""], "resources": ["events"], "verbs": ["create"]},
                {"apiGroups": ["snapshot.storage.k8s.io"], "resources": ["volumesnapshots","volumesnapshotcontents"], "verbs": ["get","list","patch"]},
            ],
        }),
    ));
    out.push((
        "rbac-binding.json".into(),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "dtfs-csi-operator", "labels": labels("rbac")},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "dtfs-csi-operator"},
            "subjects": [{"kind": "ServiceAccount", "name": sa, "namespace": config.namespace}],
        }),
    ));
    if !config.csidata.enabled {
        let mut controller_pod = json!({
            "serviceAccountName": sa,
            "containers": [operator_container(config, "controller")],
            "volumes": workload_volumes(config),
        });
        if !config.tolerations.is_empty() {
            controller_pod["tolerations"] =
                serde_json::to_value(&config.tolerations).map_err(|e| e.to_string())?;
        }
        out.push((
            "controller.json".into(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "dtfs-csi-controller", "namespace": config.namespace, "labels": labels("controller")},
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": {"app.kubernetes.io/component": "controller", "app.kubernetes.io/name": "dtfs-csi"}},
                    "template": {
                        "metadata": {"labels": labels("controller")},
                        "spec": controller_pod,
                    },
                },
            }),
        ));
    }
    let plugin_volume = if config.csidata.enabled {
        json!({"name": "plugin-dir", "hostPath": {"path": format!("{}/plugins/{}", kubelet_root(config), config.driver_name), "type": "DirectoryOrCreate"}})
    } else {
        // Legacy stacks share the whole kubelet plugins tree at the same
        // absolute path (the NodeStage global mounts live under
        // plugins/kubernetes.io/csi/...).
        json!({"name": "kubelet-plugins", "hostPath": {"path": format!("{}/plugins", kubelet_root(config)), "type": "DirectoryOrCreate"}})
    };
    let mut node_volumes = vec![
        state_volume(config),
        json!({"name": "config", "configMap": {"name": "dtfs-csi-operator"}}),
        json!({"name": "registration-dir", "hostPath": {"path": format!("{}/plugins_registry", kubelet_root(config)), "type": "DirectoryOrCreate"}}),
        plugin_volume,
        json!({"name": "pods-mount", "hostPath": {"path": format!("{}/pods", kubelet_root(config)), "type": "DirectoryOrCreate"}}),
        json!({"name": "fuse", "hostPath": {"path": "/dev/fuse", "type": "CharDevice"}}),
    ];
    if config.csidata.enabled {
        // `<host_path>/.csidata` exists only inside a mounted DTFS superblock,
        // so type Directory fails closed even when systemd left the mount
        // point as an empty local directory.
        node_volumes.push(json!({
            "name": "dtfs-base",
            "hostPath": {"path": format!("{}/.csidata", config.csidata.host_path), "type": "Directory"},
        }));
        node_volumes.push(json!({
            "name": "kernel-guard",
            "hostPath": {"path": "/opt/dtfs/kernel", "type": "Directory"},
        }));
        // Projected service-account token: the inline provisioner talks to the
        // API server with it. Explicit because automount is disabled below.
        node_volumes.push(json!({
            "name": "kube-api-access",
            "projected": {
                "defaultMode": 0o420,
                "sources": [
                    {"serviceAccountToken": {"expirationSeconds": 3600, "path": "token"}},
                    {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
                    {"downwardAPI": {"items": [{"fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.namespace"}, "path": "namespace"}]}},
                ],
            },
        }));
        if config.csidata.server_mode == "rpc" {
            node_volumes.push(json!({
                "name": "dtfs-rpc-token",
                "secret": {
                    "secretName": config.csidata.token_secret,
                    "defaultMode": 0o400,
                    "items": [{"key": config.csidata.token_key, "path": "token"}],
                },
            }));
        }
    }
    let mut node_pod = json!({
        "serviceAccountName": sa,
        "nodeSelector": node_selector,
        "containers": [node_container(config)],
        "volumes": node_volumes,
    });
    if config.csidata.enabled {
        // The provisioner must use the explicit projected token volume, never
        // ambient automount (which the pod template may have disabled already).
        node_pod["automountServiceAccountToken"] = json!(false);
    }
    if !config.tolerations.is_empty() {
        node_pod["tolerations"] =
            serde_json::to_value(&config.tolerations).map_err(|e| e.to_string())?;
    }
    out.push((
        "node.json".into(),
        json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "dtfs-csi-node", "namespace": config.namespace, "labels": labels("node")},
            "spec": {
                "selector": {"matchLabels": {"app.kubernetes.io/component": "node", "app.kubernetes.io/name": "dtfs-csi"}},
                "template": {
                    "metadata": {"labels": labels("node")},
                    "spec": node_pod,
                },
            },
        }),
    ));
    let storage_parameters = if config.csidata.enabled {
        let mut params = crate::csidata::default_storage_class_parameters();
        params.insert("driver".into(), config.csidata.driver.clone());
        params.insert("csidata".into(), "true".into());
        for (key, value) in &config.storage_class.parameters {
            params.insert(key.clone(), value.clone());
        }
        params
    } else {
        config.storage_class.parameters.clone()
    };
    // `.csidata` PVs are provisioned on first consumer and cannot be expanded
    // in v1; force both regardless of the legacy defaults.
    let volume_binding_mode = if config.csidata.enabled {
        "WaitForFirstConsumer"
    } else {
        config.storage_class.volume_binding_mode.as_str()
    };
    let allow_volume_expansion = if config.csidata.enabled {
        false
    } else {
        config.storage_class.allow_volume_expansion
    };
    out.push((
        "storageclass.json".into(),
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {"name": config.storage_class.name, "labels": labels("storageclass")},
            "provisioner": config.driver_name,
            "parameters": storage_parameters,
            "reclaimPolicy": config.storage_class.reclaim_policy,
            "volumeBindingMode": volume_binding_mode,
            "allowVolumeExpansion": allow_volume_expansion,
        }),
    ));
    out.push((
        "volumesnapshotclass.json".into(),
        json!({
            "apiVersion": "snapshot.storage.k8s.io/v1",
            "kind": "VolumeSnapshotClass",
            "metadata": {"name": config.snapshot_class.name, "labels": labels("snapshotclass")},
            "driver": config.driver_name,
            "deletionPolicy": config.snapshot_class.deletion_policy,
        }),
    ));
    Ok(out)
}

pub fn write_rendered(config: &Config, out_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let rendered = render(config)?;
    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("create {}: {e}", out_dir.display()))?;
    // A reused output directory must not keep files this mode no longer
    // renders: a stale controller.json would make `kubectl apply -f <dir>`
    // recreate the Deployment that `.csidata` mode forbids.
    const OWNED: &[&str] = &[
        "configmap.json",
        "csidriver.json",
        "serviceaccount.json",
        "rbac.json",
        "rbac-binding.json",
        "controller.json",
        "node.json",
        "storageclass.json",
        "volumesnapshotclass.json",
    ];
    for name in OWNED {
        if rendered.iter().any(|(produced, _)| produced == *name) {
            continue;
        }
        match std::fs::remove_file(out_dir.join(name)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("remove stale {name}: {e}")),
        }
    }
    let mut written = Vec::new();
    for (name, value) in rendered {
        let path = out_dir.join(&name);
        let text = serde_json::to_string_pretty(&value)
            .map_err(|e| format!("serialize {name}: {e}"))?;
        let tmp = out_dir.join(format!(".{name}.partial"));
        std::fs::write(&tmp, text + "\n")
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path)
            .map_err(|e| format!("rename {}: {e}", path.display()))?;
        written.push(path);
    }
    Ok(written)
}

/// Validate in-memory rendered manifests before anything is written to disk.
pub fn validate_render_values(rendered: &[(String, Value)]) -> Result<String, String> {
    let mut seen: BTreeMap<String, Value> = BTreeMap::new();
    for (name, value) in rendered {
        let kind = value
            .get("kind")
            .and_then(|k| k.as_str())
            .ok_or_else(|| format!("{name}: missing kind"))?;
        seen.insert(kind.to_string(), value.clone());
    }
    validate_seen(&seen)
}

/// Re-validate previously rendered manifests from a directory.
pub fn validate_rendered(dir: &Path) -> Result<String, String> {
    let mut seen: BTreeMap<String, Value> = BTreeMap::new();
    for entry in
        std::fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))?
    {
        let entry = entry.map_err(|e| format!("entry: {e}"))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        let value: Value =
            serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
        let kind = value
            .get("kind")
            .and_then(|k| k.as_str())
            .ok_or_else(|| format!("{}: missing kind", path.display()))?;
        seen.insert(kind.to_string(), value);
    }
    validate_seen(&seen)
}

fn validate_seen(seen: &BTreeMap<String, Value>) -> Result<String, String> {
    // The ConfigMap the Pods mount must carry the effective operator config;
    // it also tells this validator whether the stack is the DaemonSet-only
    // `.csidata` shape or the legacy controller+node shape.
    let configmap = seen
        .get("ConfigMap")
        .ok_or("missing rendered kind: ConfigMap")?;
    let embedded = configmap["data"]["csi-operator.json"]
        .as_str()
        .ok_or("ConfigMap must carry data key csi-operator.json")?;
    let embedded: Config =
        serde_json::from_str(embedded).map_err(|e| format!("ConfigMap csi-operator.json: {e}"))?;
    let mut required = vec![
        "CSIDriver",
        "ServiceAccount",
        "ClusterRole",
        "ClusterRoleBinding",
        "ConfigMap",
        "DaemonSet",
        "StorageClass",
        "VolumeSnapshotClass",
    ];
    if !embedded.csidata.enabled {
        required.push("Deployment");
    }
    for required in required {
        if !seen.contains_key(required) {
            return Err(format!("missing rendered kind: {required}"));
        }
    }
    if embedded.csidata.enabled && seen.contains_key("Deployment") {
        return Err("csidata mode must not render a controller Deployment".into());
    }
    let csidriver = &seen["CSIDriver"];
    if csidriver["metadata"]["name"] != DRIVER_NAME {
        return Err("CSIDriver name drifted".into());
    }
    if seen["StorageClass"]["provisioner"] != DRIVER_NAME {
        return Err("StorageClass provisioner drifted".into());
    }
    if seen["VolumeSnapshotClass"]["driver"] != DRIVER_NAME {
        return Err("VolumeSnapshotClass driver drifted".into());
    }
    if let Some(deployment) = seen.get("Deployment") {
        let image = deployment["spec"]["template"]["spec"]["containers"][0]["image"]
            .as_str()
            .unwrap_or_default();
        check_pinned_image("controller.image", image)?;
    }
    let node_image = seen["DaemonSet"]["spec"]["template"]["spec"]["containers"][0]["image"]
        .as_str()
        .unwrap_or_default();
    check_pinned_image("node.image", node_image)?;
    if embedded.csidata.enabled {
        // hostPath invariants: one rw base mount at the configured path,
        // Bidirectional propagation, and a kernel-only csidata StorageClass.
        let base_path = format!("{}/.csidata", embedded.csidata.host_path);
        let volumes = seen["DaemonSet"]["spec"]["template"]["spec"]["volumes"]
            .as_array()
            .ok_or("DaemonSet: missing volumes")?;
        let base = volumes
            .iter()
            .find(|v| v["name"] == "dtfs-base")
            .ok_or("DaemonSet: missing dtfs-base volume")?;
        if base["hostPath"]["path"].as_str() != Some(base_path.as_str()) {
            return Err(
                "DaemonSet: dtfs-base hostPath must be <csidata.host_path>/.csidata".into(),
            );
        }
        if base["hostPath"]["type"] != "Directory" {
            return Err("DaemonSet: dtfs-base hostPath type must be Directory".into());
        }
        let container = &seen["DaemonSet"]["spec"]["template"]["spec"]["containers"][0];
        let mounts = container["volumeMounts"]
            .as_array()
            .ok_or("DaemonSet: missing volumeMounts")?;
        let mount = mounts
            .iter()
            .find(|m| m["name"] == "dtfs-base")
            .ok_or("DaemonSet: missing dtfs-base volumeMount")?;
        if mount["mountPath"].as_str() != Some(base_path.as_str()) {
            return Err(
                "DaemonSet: dtfs-base mountPath must be <csidata.host_path>/.csidata".into(),
            );
        }
        if mount["mountPropagation"] != "Bidirectional" {
            return Err("DaemonSet: dtfs-base mount must use Bidirectional propagation".into());
        }
        if mount["readOnly"] == true {
            return Err("DaemonSet: dtfs-base mount must be read-write".into());
        }
        // The example kernel process points at the administrator-installed
        // Spot guard; the DaemonSet must make that host path visible.
        if !volumes
            .iter()
            .any(|v| v["name"] == "kernel-guard" && v["hostPath"]["path"] == "/opt/dtfs/kernel")
        {
            return Err("DaemonSet: missing /opt/dtfs/kernel hostPath volume".into());
        }
        let guard = mounts
            .iter()
            .find(|m| m["name"] == "kernel-guard")
            .ok_or("DaemonSet: missing kernel-guard volumeMount")?;
        if guard["mountPath"] != "/opt/dtfs/kernel" || guard["readOnly"] != true {
            return Err(
                "DaemonSet: kernel-guard must be a read-only /opt/dtfs/kernel mount".into(),
            );
        }
        // Inline provisioner API access: explicit projected token, and no
        // ambient automount that could diverge from it.
        if seen["DaemonSet"]["spec"]["template"]["spec"]["automountServiceAccountToken"] != false {
            return Err(
                "DaemonSet: csidata mode must set automountServiceAccountToken=false".into(),
            );
        }
        let token_volume = volumes
            .iter()
            .find(|v| v["name"] == "kube-api-access")
            .ok_or("DaemonSet: missing kube-api-access token volume")?;
        let sources = token_volume["projected"]["sources"]
            .as_array()
            .ok_or("DaemonSet: kube-api-access must be a projected volume")?;
        if !sources
            .iter()
            .any(|source| source["serviceAccountToken"]["path"] == "token")
        {
            return Err("DaemonSet: kube-api-access must project the SA token".into());
        }
        let token_mount = mounts
            .iter()
            .find(|m| m["name"] == "kube-api-access")
            .ok_or("DaemonSet: missing kube-api-access volumeMount")?;
        if token_mount["mountPath"] != crate::k8s::SERVICE_ACCOUNT_DIR
            || token_mount["readOnly"] != true
        {
            return Err(
                "DaemonSet: kube-api-access must be read-only at the serviceaccount dir".into(),
            );
        }
        // DTFS server admin token for the CSI node process and provisioner;
        // only the rpc backend uses it.
        if embedded.csidata.server_mode == "rpc" {
            let rpc_volume = volumes
                .iter()
                .find(|v| v["name"] == "dtfs-rpc-token")
                .ok_or("DaemonSet: missing dtfs-rpc-token volume")?;
            if rpc_volume["secret"]["secretName"].as_str()
                != Some(embedded.csidata.token_secret.as_str())
            {
                return Err("DaemonSet: dtfs-rpc-token secretName drifted".into());
            }
            if rpc_volume["secret"]["items"][0]["key"].as_str()
                != Some(embedded.csidata.token_key.as_str())
            {
                return Err("DaemonSet: dtfs-rpc-token key drifted".into());
            }
            let rpc_mount = mounts
                .iter()
                .find(|m| m["name"] == "dtfs-rpc-token")
                .ok_or("DaemonSet: missing dtfs-rpc-token volumeMount")?;
            if rpc_mount["mountPath"].as_str() != Some(embedded.token_file.as_str())
                || rpc_mount["subPath"] != "token"
                || rpc_mount["readOnly"] != true
            {
                return Err(
                    "DaemonSet: dtfs-rpc-token must be a read-only subPath mount at token_file"
                        .into(),
                );
            }
        } else if volumes.iter().any(|v| v["name"] == "dtfs-rpc-token") {
            return Err("DaemonSet: fs backend must not render the rpc token Secret".into());
        }
        // Kubelet plugin registration: the node plugin owns the registration
        // socket; no registrar sidecar exists.
        let host_plugin_path = embedded.csidata.plugin_host_path.unwrap_or(true);
        let plugin_mount = if host_plugin_path {
            format!(
                "{}/plugins/{}",
                kubelet_root(&embedded),
                embedded.driver_name
            )
        } else {
            "/plugin".to_string()
        };
        let plugin_socket = if host_plugin_path {
            format!("{plugin_mount}/csi.sock")
        } else {
            "/plugin/csi.sock".to_string()
        };
        let registration_socket = format!("/registration/{}-reg.sock", embedded.driver_name);
        for (name, expected) in [
            ("registration-dir", "/registration".to_string()),
            ("plugin-dir", plugin_mount.clone()),
        ] {
            if !mounts
                .iter()
                .any(|m| m["name"] == name && m["mountPath"] == expected)
            {
                return Err(format!(
                    "DaemonSet: {name} must be mounted at {expected}"
                ));
            }
        }
        let csi_process = embedded
            .node_processes
            .iter()
            .find(|process| {
                process
                    .argv
                    .first()
                    .and_then(|argv0| Path::new(argv0).file_name())
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.contains("dtfs-csi"))
            })
            .ok_or("ConfigMap: missing the dtfs-csi node process")?;
        for argument in [
            "--registration-socket",
            registration_socket.as_str(),
            "--plugin-socket",
            plugin_socket.as_str(),
        ] {
            if !csi_process.argv.iter().any(|value| value == argument) {
                return Err(format!(
                    "ConfigMap: dtfs-csi node process missing {argument}"
                ));
            }
        }
        if csi_process.env.get("DTFS_CSI_SOCKET").map(String::as_str)
            != Some(plugin_socket.as_str())
        {
            return Err(format!(
                "ConfigMap: dtfs-csi DTFS_CSI_SOCKET must be {plugin_socket}"
            ));
        }
        if embedded.csidata.server_mode == "fs" {
            for process in &embedded.node_processes {
                for key in ["DTFS_ENDPOINT", "DTFS_TOKEN_FILE"] {
                    if process.env.contains_key(key) {
                        return Err(format!(
                            "ConfigMap: fs backend node process must not set {key}"
                        ));
                    }
                }
            }
        }
        if embedded.csidata.driver == "bind"
            && csi_process.env.get("DTFS_CSI_HOST_BASE").map(String::as_str)
                != Some(base_path.as_str())
        {
            return Err(format!(
                "ConfigMap: bind driver requires DTFS_CSI_HOST_BASE={base_path}"
            ));
        }
        // RBAC must match the provisioner's actual calls: PV get/list/create/
        // patch, PVC get/list, SC get/list, VolumeAttachment get/list and
        // event creation. No Lease traffic exists, so no Lease rule is allowed.
        let rules = seen["ClusterRole"]["rules"]
            .as_array()
            .ok_or("ClusterRole: missing rules")?;
        for (group, resource, verb) in [
            ("", "persistentvolumes", "get"),
            ("", "persistentvolumes", "list"),
            ("", "persistentvolumes", "create"),
            ("", "persistentvolumes", "patch"),
            ("", "persistentvolumes", "delete"),
            ("", "persistentvolumeclaims", "get"),
            ("", "persistentvolumeclaims", "list"),
            ("storage.k8s.io", "storageclasses", "get"),
            ("storage.k8s.io", "storageclasses", "list"),
            ("storage.k8s.io", "volumeattachments", "get"),
            ("storage.k8s.io", "volumeattachments", "list"),
            ("", "events", "create"),
        ] {
            let allowed = rules.iter().any(|rule| {
                rule["apiGroups"]
                    .as_array()
                    .map(|groups| groups.iter().any(|value| value.as_str() == Some(group)))
                    .unwrap_or(false)
                    && rule["resources"]
                        .as_array()
                        .map(|resources| {
                            resources
                                .iter()
                                .any(|value| value.as_str() == Some(resource))
                        })
                        .unwrap_or(false)
                    && rule["verbs"]
                        .as_array()
                        .map(|verbs| verbs.iter().any(|value| value.as_str() == Some(verb)))
                        .unwrap_or(false)
            });
            if !allowed {
                return Err(format!("ClusterRole missing {group}/{resource} {verb}"));
            }
        }
        // A3-43: the operator only lists snapshot objects and patches their
        // annotations; any other verb (or VolumeSnapshotClass access) is an
        // over-grant on a privileged per-node DaemonSet identity.
        for rule in rules {
            let resources = rule["resources"].as_array().cloned().unwrap_or_default();
            let snapshot_rule = resources.iter().any(|value| {
                matches!(
                    value.as_str(),
                    Some(
                        "volumesnapshots"
                            | "volumesnapshotcontents"
                            | "volumesnapshotclasses"
                            | "volumesnapshots/status"
                            | "volumesnapshotcontents/status"
                    )
                )
            });
            if !snapshot_rule {
                continue;
            }
            if resources
                .iter()
                .any(|value| value.as_str() == Some("volumesnapshotclasses"))
            {
                return Err("ClusterRole must not grant unused VolumeSnapshotClass access".into());
            }
            let over = rule["verbs"]
                .as_array()
                .map(|verbs| {
                    verbs.iter().filter_map(Value::as_str).any(|verb| {
                        !matches!(verb, "get" | "list" | "patch")
                    })
                })
                .unwrap_or(false);
            if over {
                return Err(
                    "ClusterRole snapshot verbs must be limited to get/list/patch".into(),
                );
            }
        }
        let leases = rules.iter().any(|rule| {
            rule["apiGroups"]
                .as_array()
                .map(|groups| {
                    groups
                        .iter()
                        .any(|value| value.as_str() == Some("coordination.k8s.io"))
                })
                .unwrap_or(false)
                && rule["resources"]
                    .as_array()
                    .map(|resources| {
                        resources
                            .iter()
                            .any(|value| value.as_str() == Some("leases"))
                    })
                    .unwrap_or(false)
        });
        if leases {
            return Err("ClusterRole must not grant unused Lease access".into());
        }
        let storage_class = &seen["StorageClass"];
        let parameters = &storage_class["parameters"];
        if parameters["csidata"] != "true" {
            return Err("csidata StorageClass must set csidata=true".into());
        }
        if parameters["driver"].as_str() != Some(embedded.csidata.driver.as_str()) {
            return Err("csidata StorageClass driver drifted from csidata.driver".into());
        }
        if embedded.csidata.server_mode == "fs" || embedded.csidata.driver == "bind" {
            // Bind mounts require CAP_SYS_ADMIN; the node container must stay
            // privileged in the kernel stack.
            if container["securityContext"]["privileged"] != true {
                return Err(
                    "DaemonSet: bind/fs stack requires a privileged node container".into(),
                );
            }
        }
        if storage_class["volumeBindingMode"] != "WaitForFirstConsumer" {
            return Err("csidata StorageClass must use WaitForFirstConsumer".into());
        }
        if storage_class["allowVolumeExpansion"] != false {
            return Err("csidata StorageClass must disable volume expansion".into());
        }
    } else {
        // Legacy (controller Deployment) stacks carry the same kubelet
        // registration contract: the DaemonSet presents the plugin directory
        // and pods tree at the host kubelet root at the SAME absolute paths,
        // and the dtfs-csi node process advertises its socket there.
        let root = kubelet_root(&embedded).to_string();
        let plugin_dir = format!("{root}/plugins/{}", embedded.driver_name);
        let plugin_socket = format!("{plugin_dir}/csi.sock");
        let registration_socket = format!("/registration/{}-reg.sock", embedded.driver_name);
        let volumes = seen["DaemonSet"]["spec"]["template"]["spec"]["volumes"]
            .as_array()
            .ok_or("DaemonSet: missing volumes")?;
        for (name, path) in [
            ("registration-dir", format!("{root}/plugins_registry")),
            ("kubelet-plugins", format!("{root}/plugins")),
            ("pods-mount", format!("{root}/pods")),
        ] {
            if !volumes.iter().any(|v| {
                v["name"] == name && v["hostPath"]["path"].as_str() == Some(path.as_str())
            }) {
                return Err(format!("DaemonSet: {name} hostPath must be {path}"));
            }
        }
        let container = &seen["DaemonSet"]["spec"]["template"]["spec"]["containers"][0];
        let mounts = container["volumeMounts"]
            .as_array()
            .ok_or("DaemonSet: missing volumeMounts")?;
        let shared_plugins = format!("{root}/plugins");
        if !mounts.iter().any(|m| {
            m["name"] == "kubelet-plugins"
                && m["mountPath"].as_str() == Some(shared_plugins.as_str())
                && m["mountPropagation"] == "Bidirectional"
        }) {
            return Err(format!(
                "DaemonSet: kubelet-plugins must be a Bidirectional mount at {shared_plugins} (kubelet dials the host path)"
            ));
        }
        let pods_mount_path = format!("{root}/pods");
        if !mounts.iter().any(|m| {
            m["name"] == "pods-mount"
                && m["mountPath"].as_str() == Some(pods_mount_path.as_str())
                && m["mountPropagation"] == "Bidirectional"
        }) {
            return Err(format!(
                "DaemonSet: pods-mount must be a Bidirectional mount at {pods_mount_path}"
            ));
        }
        let csi_process = embedded
            .node_processes
            .iter()
            .find(|process| {
                process
                    .argv
                    .first()
                    .and_then(|argv0| Path::new(argv0).file_name())
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.contains("dtfs-csi"))
            })
            .ok_or("ConfigMap: missing the dtfs-csi node process")?;
        for argument in [
            "--registration-socket",
            registration_socket.as_str(),
            "--plugin-socket",
            plugin_socket.as_str(),
        ] {
            if !csi_process.argv.iter().any(|value| value == argument) {
                return Err(format!(
                    "ConfigMap: dtfs-csi node process missing {argument}"
                ));
            }
        }
        if csi_process.env.get("DTFS_CSI_SOCKET").map(String::as_str)
            != Some(plugin_socket.as_str())
        {
            return Err(format!(
                "ConfigMap: dtfs-csi DTFS_CSI_SOCKET must be {plugin_socket}"
            ));
        }
    }
    // Registry state must stay on a durable hostPath, never emptyDir.
    let mut workloads = vec!["DaemonSet"];
    if seen.contains_key("Deployment") {
        workloads.push("Deployment");
    }
    let expected_tolerations = if embedded.tolerations.is_empty() {
        None
    } else {
        Some(serde_json::to_value(&embedded.tolerations).map_err(|e| e.to_string())?)
    };
    for kind in &workloads {
        let spec = &seen[*kind]["spec"]["template"]["spec"];
        let actual = spec.get("tolerations");
        match (&expected_tolerations, actual) {
            (None, None) => {}
            (Some(expected), Some(actual)) if actual == expected => {}
            _ => {
                return Err(format!(
                    "{kind}: tolerations must match config.tolerations exactly"
                ))
            }
        }
    }
    for kind in workloads {
        let volumes = seen[kind]["spec"]["template"]["spec"]["volumes"]
            .as_array()
            .ok_or_else(|| format!("{kind}: missing volumes"))?;
        let state = volumes
            .iter()
            .find(|v| v["name"] == "state")
            .ok_or_else(|| format!("{kind}: missing state volume"))?;
        if state.get("hostPath").is_none() {
            return Err(format!(
                "{kind}: state volume must be a durable hostPath (registry invariant)"
            ));
        }
    }
    Ok(format!(
        "rendered stack valid: {} kinds",
        seen.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn fixture_image() -> String {
        format!(
            "registry.example.com/dtfs/dtfs-csi-operator@sha256:{}",
            "ab".repeat(32)
        )
    }

    pub fn fixture_config() -> Config {
        Config {
            namespace: "dtfs".into(),
            driver_name: DRIVER_NAME.into(),
            csi_operator_image: fixture_image(),
            service_account: String::new(),
            csi_socket: "/csi/csi.sock".into(),
            csi_state_dir: "/var/lib/dtfs/csi".into(),
            server_endpoint: "http://dtfs-server:7900".into(),
            token_file: "/var/run/dtfs/token".into(),
            kubelet_root: "/var/lib/kubelet".into(),
            node_selector: BTreeMap::from([("dtfs-node".into(), "true".into())]),
            tolerations: Vec::new(),
            storage_class: StorageClassConfig::default(),
            snapshot_class: SnapshotClassConfig::default(),
            csidata: CsidataConfig::default(),
            controller_processes: vec![ProcessConfig {
                name: "dtfs-csi".into(),
                argv: vec!["/opt/dtfs/bin/dtfs-csi".into()],
                env: BTreeMap::new(),
                restart_on_clean_exit: false,
            }],
            node_processes: vec![ProcessConfig {
                name: "dtfs-csi".into(),
                argv: vec!["/opt/dtfs/bin/dtfs-csi".into()],
                env: BTreeMap::from([
                    ("DTFS_CSI_SOCKET".into(), "/csi/csi.sock".into()),
                    ("DTFS_CSI_STATE".into(), "/var/lib/dtfs/csi/registry.json".into()),
                    ("DTFS_ENDPOINT".into(), "http://dtfs-server:7900".into()),
                    ("DTFS_TOKEN_FILE".into(), "/var/run/dtfs/token".into()),
                    ("DTFS_CLIENT_BINARY".into(), "/opt/dtfs/bin/dtfs".into()),
                    ("DTFS_KERNEL_SERVER".into(), "127.0.0.1:7901".into()),
                    (
                        "DTFS_KERNEL_GUARD_BINARY".into(),
                        "/opt/dtfs/kernel/preflight.py".into(),
                    ),
                    ("DTFS_CSI_HOST_BASE".into(), "/srv/dtfs/.csidata".into()),
                ]),
                restart_on_clean_exit: false,
            }],
            limits: LimitsConfig::default(),
        }
    }

    #[test]
    fn renders_all_kinds_and_roundtrips() {
        let rendered = render(&fixture_config()).unwrap();
        let names: Vec<_> = rendered.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"csidriver.json"));
        assert!(names.contains(&"controller.json"));
        assert!(names.contains(&"node.json"));
        assert!(names.contains(&"storageclass.json"));
        assert!(names.contains(&"volumesnapshotclass.json"));
        let dir = std::env::temp_dir().join(format!("dtfs-op-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        write_rendered(&fixture_config(), &dir).unwrap();
        let report = validate_rendered(&dir).unwrap();
        assert!(report.contains("valid"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_unpinned_or_unqualified_images() {
        let mut config = fixture_config();
        config.csi_operator_image = "registry.example.com/dtfs/dtfs-csi-operator:v1".into();
        assert!(parse_config_str(&serde_json::to_string(&config).unwrap()).is_err());
        config.csi_operator_image = "example/op@sha256:".to_string() + &"ab".repeat(32);
        assert!(parse_config_str(&serde_json::to_string(&config).unwrap()).is_err());
    }

    #[test]
    fn rejects_wrong_driver_name() {
        let mut config = fixture_config();
        config.driver_name = "other.csi".into();
        assert!(parse_config_str(&serde_json::to_string(&config).unwrap()).is_err());
    }

    #[test]
    fn rejects_relative_paths() {
        let mut config = fixture_config();
        config.csi_socket = "csi.sock".into();
        assert!(parse_config_str(&serde_json::to_string(&config).unwrap()).is_err());
        let mut config = fixture_config();
        config.token_file = "token".into();
        assert!(parse_config_str(&serde_json::to_string(&config).unwrap()).is_err());
    }

    #[test]
    fn rejects_incomplete_process_entries() {
        let mut config = fixture_config();
        config.controller_processes = vec![ProcessConfig {
            name: "x".into(),
            argv: vec!["relative/bin".into()],
            env: BTreeMap::new(),
            restart_on_clean_exit: false,
        }];
        assert!(parse_config_str(&serde_json::to_string(&config).unwrap()).is_err());
    }

    #[test]
    fn rejects_empty_process_lists() {
        let mut config = fixture_config();
        config.controller_processes = vec![];
        assert!(parse_config_str(&serde_json::to_string(&config).unwrap()).is_err());
        let mut config = fixture_config();
        config.node_processes = vec![];
        assert!(parse_config_str(&serde_json::to_string(&config).unwrap()).is_err());
    }

    #[test]
    fn rejects_malformed_image_references() {
        let hex64 = "ab".repeat(32);
        for bad in [
            // trailing junk after a valid digest
            format!("registry.example.com/dtfs/op@sha256:{hex64}@sha256:junk"),
            // empty repository path
            format!("registry.example.com/@sha256:{hex64}"),
            // uppercase and spaces in the repository path
            format!("registry.example.com/Dtfs/op@sha256:{hex64}"),
            format!("registry.example.com/dtfs/my op@sha256:{hex64}"),
            // wrong digest length / trailing junk
            format!("registry.example.com/dtfs/op@sha256:{}", "ab".repeat(31)),
            format!("registry.example.com/dtfs/op@sha256:{}zz", "ab".repeat(32)),
            // double tag, empty repo component
            format!("registry.example.com/dtfs//op@sha256:{hex64}"),
        ] {
            assert!(
                check_pinned_image("img", &bad).is_err(),
                "must reject {bad}"
            );
        }
        let hex64 = "ab".repeat(32);
        assert!(check_pinned_image(
            "img",
            &format!("registry.example.com/dtfs/op@sha256:{hex64}")
        )
        .is_ok());
        assert!(check_pinned_image(
            "img",
            &format!("registry.example.com/dtfs/op:v1.2_x@sha256:{hex64}")
        )
        .is_ok());
    }

    #[test]
    fn rejects_bad_config_values() {
        let cases: Vec<Box<dyn Fn(&mut Config)>> = vec![
            Box::new(|c| c.storage_class.reclaim_policy = "Recycle".into()),
            Box::new(|c| c.storage_class.volume_binding_mode = "Later".into()),
            Box::new(|c| c.snapshot_class.deletion_policy = "Keep".into()),
            Box::new(|c| c.limits.cpu_request = "100mm".into()),
            Box::new(|c| c.limits.memory_request = "128 Mi".into()),
            Box::new(|c| c.limits.cpu_limit = "two".into()),
            Box::new(|c| c.limits.memory_limit = "".into()),
            Box::new(|c| c.namespace = "Dtfs".into()),
            Box::new(|c| c.namespace = "-dtfs".into()),
            Box::new(|c| c.service_account = "svc name".into()),
            Box::new(|c| c.storage_class.name = "Dtfs".into()),
            Box::new(|c| c.snapshot_class.name = "snap/name".into()),
        ];
        for (i, mutate) in cases.iter().enumerate() {
            let mut config = fixture_config();
            mutate(&mut config);
            assert!(
                parse_config_str(&serde_json::to_string(&config).unwrap()).is_err(),
                "case {i} must be rejected"
            );
        }
    }

    #[test]
    fn accepts_and_renders_mount_contract_storage_class_parameters() {
        // KA01: kernel cache-first is expressed as fsync=memory plus the
        // exclusive claim; memory-first derives both.
        let mut config = fixture_config();
        config.csidata.enabled = true;
        config.storage_class.parameters = BTreeMap::from([
            ("fsync".into(), "memory".into()),
            ("exclusive".into(), "true".into()),
            ("cache_profile".into(), "memory-first".into()),
        ]);
        let rendered = render(&config).unwrap();
        let by_name: BTreeMap<_, _> = rendered.into_iter().collect();
        let params = &by_name["storageclass.json"]["parameters"];
        assert_eq!(params["fsync"], "memory");
        assert_eq!(params["exclusive"], "true");
        assert_eq!(params["cache_profile"], "memory-first");
        assert_eq!(params["driver"], "kernel");
        // FUSE profiles with the matched claim are legal on the default
        // driver too (legacy stacks default to driver=fuse).
        let mut config = fixture_config();
        config.storage_class.parameters = BTreeMap::from([
            ("cache_profile".into(), "isolated-writeback".into()),
            ("exclusive".into(), "true".into()),
        ]);
        assert!(parse_config_str(&serde_json::to_string(&config).unwrap()).is_ok());
    }

    #[test]
    fn mount_contract_parameters_fail_closed() {
        let cases: Vec<(BTreeMap<String, String>, &str)> = vec![
            (BTreeMap::from([("fsync".into(), "yes".into())]), "fsync="),
            (
                BTreeMap::from([("cache_profile".into(), "writeback".into())]),
                "cache_profile=",
            ),
            // Kernel cannot express the FUSE-only profiles.
            (
                BTreeMap::from([("cache_profile".into(), "isolated-writeback".into())]),
                "requires driver=fuse",
            ),
            // An explicit durable fsync contradicts memory-first.
            (
                BTreeMap::from([
                    ("cache_profile".into(), "memory-first".into()),
                    ("fsync".into(), "durable".into()),
                ]),
                "requires fsync=memory",
            ),
        ];
        for (parameters, needle) in cases {
            let mut config = fixture_config();
            config.csidata.enabled = true; // driver=kernel by default
            config.storage_class.parameters = parameters;
            let error = parse_config_str(&serde_json::to_string(&config).unwrap()).unwrap_err();
            assert!(error.contains(needle), "{error:?} must mention {needle:?}");
        }
        // driver=bind cannot express any contract field.
        let mut config = fixture_config();
        config.csidata.enabled = true;
        config.csidata.driver = "bind".into();
        config.storage_class.parameters = BTreeMap::from([("fsync".into(), "memory".into())]);
        let error = parse_config_str(&serde_json::to_string(&config).unwrap()).unwrap_err();
        assert!(error.contains("cannot express"), "{error}");
        // Two spellings of the same field are ambiguous, never silently one.
        let mut config = fixture_config();
        config.storage_class.parameters = BTreeMap::from([
            ("fsync".into(), "memory".into()),
            ("dtfs.io/fsync".into(), "memory".into()),
        ]);
        let error = parse_config_str(&serde_json::to_string(&config).unwrap()).unwrap_err();
        assert!(
            error.contains("duplicate mount-contract parameter"),
            "{error}"
        );
    }

    #[test]
    fn state_is_hostpath_and_configmap_is_rendered() {
        let config = fixture_config();
        let rendered = render(&config).unwrap();
        let by_name: BTreeMap<_, _> = rendered.into_iter().collect();
        assert!(by_name.contains_key("configmap.json"));
        let cm = &by_name["configmap.json"];
        assert_eq!(cm["metadata"]["name"], "dtfs-csi-operator");
        let embedded = cm["data"]["csi-operator.json"].as_str().unwrap();
        let reparsed: Config = serde_json::from_str(embedded).unwrap();
        // The ConfigMap carries the EFFECTIVE config: every node process gets
        // the renderer-owned kubelet registration/plugin socket arguments.
        let effective = effective_config(&config).unwrap();
        assert_eq!(reparsed, effective);
        for file in ["controller.json", "node.json"] {
            let volumes = by_name[file]["spec"]["template"]["spec"]["volumes"]
                .as_array()
                .unwrap();
            let state = volumes
                .iter()
                .find(|v| v["name"] == "state")
                .expect("state volume");
            assert!(
                state.get("hostPath").is_some(),
                "{file}: state must be hostPath, got {state}"
            );
        }
    }

    #[test]
    fn validate_requires_rbac_configmap_and_state() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-op-test-missing-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_rendered(&fixture_config(), &dir).unwrap();
        // missing RBAC
        std::fs::remove_file(dir.join("rbac.json")).unwrap();
        std::fs::remove_file(dir.join("rbac-binding.json")).unwrap();
        let err = validate_rendered(&dir).unwrap_err();
        assert!(err.contains("ClusterRole"), "{err}");
        write_rendered(&fixture_config(), &dir).unwrap();
        // missing ConfigMap
        std::fs::remove_file(dir.join("configmap.json")).unwrap();
        let err = validate_rendered(&dir).unwrap_err();
        assert!(err.contains("ConfigMap"), "{err}");
        // state volume drift (emptyDir) must be caught
        write_rendered(&fixture_config(), &dir).unwrap();
        let path = dir.join("controller.json");
        let value: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mut value = value;
        value["spec"]["template"]["spec"]["volumes"][0] =
            json!({"name": "state", "emptyDir": {}});
        std::fs::write(&path, serde_json::to_string(&value).unwrap()).unwrap();
        let err = validate_rendered(&dir).unwrap_err();
        assert!(err.contains("hostPath"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn rbac_allows(
        by_name: &BTreeMap<String, Value>,
        group: &str,
        resource: &str,
        verb: &str,
    ) -> bool {
        by_name["rbac.json"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| {
                rule["apiGroups"]
                    .as_array()
                    .map(|groups| groups.iter().any(|value| value.as_str() == Some(group)))
                    .unwrap_or(false)
                    && rule["resources"]
                        .as_array()
                        .map(|resources| {
                            resources
                                .iter()
                                .any(|value| value.as_str() == Some(resource))
                        })
                        .unwrap_or(false)
                    && rule["verbs"]
                        .as_array()
                        .map(|verbs| verbs.iter().any(|value| value.as_str() == Some(verb)))
                        .unwrap_or(false)
            })
    }

    fn fixture_csidata_config() -> Config {
        let mut config = fixture_config();
        config.csidata.enabled = true;
        config
    }
    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dtfs-op-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn default_mode_renders_the_kubelet_registration_contract() {
        let config = fixture_config();
        assert!(!config.csidata.enabled);
        let by_name: BTreeMap<_, _> = render(&config).unwrap().into_iter().collect();
        assert!(by_name.contains_key("controller.json"));
        let volumes = by_name["node.json"]["spec"]["template"]["spec"]["volumes"]
            .as_array()
            .unwrap();
        assert!(!volumes.iter().any(|v| v["name"] == "dtfs-base"));
        assert!(!volumes.iter().any(|v| v["name"] == "kube-api-access"));
        assert!(by_name["node.json"]["spec"]["template"]["spec"]
            .get("automountServiceAccountToken")
            .is_none());
        for (name, path) in [
            ("registration-dir", "/var/lib/kubelet/plugins_registry"),
            ("kubelet-plugins", "/var/lib/kubelet/plugins"),
            ("pods-mount", "/var/lib/kubelet/pods"),
        ] {
            assert!(
                volumes
                    .iter()
                    .any(|v| v["name"] == name && v["hostPath"]["path"] == path),
                "legacy DaemonSet {name} hostPath must be {path}"
            );
        }
        let mounts = by_name["node.json"]["spec"]["template"]["spec"]["containers"][0]
            ["volumeMounts"]
            .as_array()
            .unwrap();
        assert!(mounts.iter().any(|m| m["name"] == "kubelet-plugins"
            && m["mountPath"] == "/var/lib/kubelet/plugins"
            && m["mountPropagation"] == "Bidirectional"));
        assert!(mounts.iter().any(|m| m["name"] == "pods-mount"
            && m["mountPath"] == "/var/lib/kubelet/pods"
            && m["mountPropagation"] == "Bidirectional"));
        let embedded_config: Config = serde_json::from_str(
            by_name["configmap.json"]["data"]["csi-operator.json"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let csi_process = embedded_config
            .node_processes
            .iter()
            .find(|process| process.argv[0].contains("dtfs-csi"))
            .unwrap();
        for argument in [
            "--registration-socket",
            "/registration/csi.dtfs.io-reg.sock",
            "--plugin-socket",
            "/var/lib/kubelet/plugins/csi.dtfs.io/csi.sock",
        ] {
            assert!(
                csi_process.argv.iter().any(|value| value == argument),
                "missing {argument}"
            );
        }
        assert_eq!(by_name["storageclass.json"]["parameters"], json!({}));
        let embedded = by_name["configmap.json"]["data"]["csi-operator.json"]
            .as_str()
            .unwrap();
        assert!(
            !embedded.contains("\"csidata\""),
            "a disabled default csidata section must not drift the ConfigMap"
        );
        assert!(
            !embedded.contains("\"kubelet_root\""),
            "the default kubelet root must not drift the ConfigMap"
        );
        let reparsed: Config = serde_json::from_str(embedded).unwrap();
        assert_eq!(reparsed.csidata, CsidataConfig::default());
        assert_eq!(reparsed.kubelet_root, "/var/lib/kubelet");
        let dir = temp_dir("legacy-socket-contract");
        write_rendered(&config, &dir).unwrap();
        validate_rendered(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn custom_kubelet_root_moves_every_host_path() {
        let mut config = fixture_config();
        config.kubelet_root = "/data/kubelet".into();
        let by_name: BTreeMap<_, _> = render(&config).unwrap().into_iter().collect();
        let volumes = by_name["node.json"]["spec"]["template"]["spec"]["volumes"]
            .as_array()
            .unwrap();
        for (name, path) in [
            ("registration-dir", "/data/kubelet/plugins_registry"),
            ("kubelet-plugins", "/data/kubelet/plugins"),
            ("pods-mount", "/data/kubelet/pods"),
        ] {
            assert!(
                volumes
                    .iter()
                    .any(|v| v["name"] == name && v["hostPath"]["path"] == path),
                "DaemonSet {name} hostPath must be {path}"
            );
        }
        let mounts = by_name["node.json"]["spec"]["template"]["spec"]["containers"][0]
            ["volumeMounts"]
            .as_array()
            .unwrap();
        assert!(mounts.iter().any(|m| m["name"] == "kubelet-plugins"
            && m["mountPath"] == "/data/kubelet/plugins"
            && m["mountPropagation"] == "Bidirectional"));
        assert!(mounts.iter().any(|m| m["name"] == "pods-mount"
            && m["mountPath"] == "/data/kubelet/pods"));
        let embedded_config: Config = serde_json::from_str(
            by_name["configmap.json"]["data"]["csi-operator.json"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(embedded_config.kubelet_root, "/data/kubelet");
        let csi_process = embedded_config
            .node_processes
            .iter()
            .find(|process| process.argv[0].contains("dtfs-csi"))
            .unwrap();
        assert!(csi_process
            .argv
            .iter()
            .any(|value| value == "/data/kubelet/plugins/csi.dtfs.io/csi.sock"));
        assert_eq!(
            csi_process.env.get("DTFS_CSI_SOCKET").map(String::as_str),
            Some("/data/kubelet/plugins/csi.dtfs.io/csi.sock")
        );
        let dir = temp_dir("custom-kubelet-root");
        write_rendered(&config, &dir).unwrap();
        validate_rendered(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn csidata_mode_renders_daemonset_only_with_bidirectional_base_mount() {
        let config = fixture_csidata_config();
        let by_name: BTreeMap<_, _> = render(&config).unwrap().into_iter().collect();
        assert!(
            !by_name.contains_key("controller.json"),
            "csidata mode must not render a controller Deployment"
        );
        let node = &by_name["node.json"];
        let volumes = node["spec"]["template"]["spec"]["volumes"]
            .as_array()
            .unwrap();
        let base = volumes
            .iter()
            .find(|v| v["name"] == "dtfs-base")
            .expect("dtfs-base volume");
        // The base is the reserved root itself: it only exists inside a live
        // DTFS mount, which makes type Directory fail closed on a dead mount.
        assert_eq!(base["hostPath"]["path"], "/srv/dtfs/.csidata");
        assert_eq!(base["hostPath"]["type"], "Directory");
        let guard = volumes
            .iter()
            .find(|v| v["name"] == "kernel-guard")
            .expect("kernel-guard volume");
        assert_eq!(guard["hostPath"]["path"], "/opt/dtfs/kernel");
        assert_eq!(guard["hostPath"]["type"], "Directory");
        let mounts = node["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]
            .as_array()
            .unwrap();
        let mount = mounts
            .iter()
            .find(|m| m["name"] == "dtfs-base")
            .expect("dtfs-base mount");
        assert_eq!(mount["mountPath"], "/srv/dtfs/.csidata");
        assert_eq!(mount["mountPropagation"], "Bidirectional");
        assert!(
            mount.get("readOnly").is_none(),
            "the base mount must stay read-write for operator subdirectory creation"
        );
        let guard = mounts
            .iter()
            .find(|m| m["name"] == "kernel-guard")
            .expect("kernel-guard mount");
        assert_eq!(guard["mountPath"], "/opt/dtfs/kernel");
        assert_eq!(guard["readOnly"], true);
        assert_eq!(
            node["spec"]["template"]["spec"]["automountServiceAccountToken"],
            false
        );
        let token = volumes
            .iter()
            .find(|v| v["name"] == "kube-api-access")
            .expect("projected token volume");
        assert_eq!(
            token["projected"]["sources"][0]["serviceAccountToken"]["path"],
            "token"
        );
        let token_mount = mounts
            .iter()
            .find(|m| m["name"] == "kube-api-access")
            .expect("token mount");
        assert_eq!(
            token_mount["mountPath"],
            "/var/run/secrets/kubernetes.io/serviceaccount"
        );
        assert_eq!(token_mount["readOnly"], true);
        let rpc_token = volumes
            .iter()
            .find(|v| v["name"] == "dtfs-rpc-token")
            .expect("DTFS RPC token secret volume");
        assert_eq!(
            rpc_token["secret"]["secretName"],
            "dtfs-csi-rpc-token"
        );
        assert_eq!(rpc_token["secret"]["items"][0]["key"], "token");
        let rpc_mount = mounts
            .iter()
            .find(|m| m["name"] == "dtfs-rpc-token")
            .expect("DTFS RPC token mount");
        assert_eq!(rpc_mount["mountPath"], "/var/run/dtfs/token");
        assert_eq!(rpc_mount["subPath"], "token");
        assert_eq!(rpc_mount["readOnly"], true);
        for (group, resource, verb) in [
            ("", "persistentvolumes", "get"),
            ("", "persistentvolumes", "list"),
            ("", "persistentvolumes", "create"),
            ("", "persistentvolumes", "patch"),
            ("", "persistentvolumes", "delete"),
            ("", "persistentvolumeclaims", "get"),
            ("", "persistentvolumeclaims", "list"),
            ("storage.k8s.io", "storageclasses", "get"),
            ("storage.k8s.io", "storageclasses", "list"),
            ("storage.k8s.io", "volumeattachments", "get"),
            ("storage.k8s.io", "volumeattachments", "list"),
            ("", "events", "create"),
        ] {
            assert!(
                rbac_allows(&by_name, group, resource, verb),
                "ClusterRole must allow {group}/{resource} {verb}"
            );
        }
        assert!(
            !rbac_allows(&by_name, "coordination.k8s.io", "leases", "get"),
            "unused Lease access must not be rendered"
        );
        assert!(mounts
            .iter()
            .any(|m| m["name"] == "registration-dir" && m["mountPath"] == "/registration"));
        let host_plugin_dir = "/var/lib/kubelet/plugins/csi.dtfs.io";
        let host_plugin_socket = format!("{host_plugin_dir}/csi.sock");
        assert!(mounts
            .iter()
            .any(|m| m["name"] == "plugin-dir" && m["mountPath"] == host_plugin_dir));
        let embedded_config: Config = serde_json::from_str(
            by_name["configmap.json"]["data"]["csi-operator.json"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let csi_process = embedded_config
            .node_processes
            .iter()
            .find(|process| process.argv[0].contains("dtfs-csi"))
            .unwrap();
        for argument in [
            "--registration-socket",
            "/registration/csi.dtfs.io-reg.sock",
            "--plugin-socket",
            host_plugin_socket.as_str(),
        ] {
            assert!(
                csi_process.argv.iter().any(|value| value == argument),
                "missing {argument}"
            );
        }
        assert_eq!(
            csi_process.env.get("DTFS_CSI_SOCKET").map(String::as_str),
            Some(host_plugin_socket.as_str())
        );
        let sc = &by_name["storageclass.json"];
        assert_eq!(sc["volumeBindingMode"], "WaitForFirstConsumer");
        assert_eq!(sc["allowVolumeExpansion"], false);
        let params = &sc["parameters"];
        assert_eq!(params["csidata"], "true");
        assert_eq!(params["driver"], "kernel");
        assert_eq!(params["snap-from"], "");
        // The in-memory validator used by `render` accepts this stack.
        validate_render_values(&render(&config).unwrap()).unwrap();
    }

    #[test]
    fn csidata_mode_renders_validate_roundtrip_and_enforces_invariants() {
        let dir = temp_dir("csidata-validate");
        write_rendered(&fixture_csidata_config(), &dir).unwrap();
        validate_rendered(&dir).unwrap();
        // Removing the base mount must be caught.
        let node_path = dir.join("node.json");
        let mut node: Value =
            serde_json::from_str(&std::fs::read_to_string(&node_path).unwrap()).unwrap();
        node["spec"]["template"]["spec"]["containers"][0]["volumeMounts"] = json!([]);
        std::fs::write(&node_path, serde_json::to_string(&node).unwrap()).unwrap();
        let err = validate_rendered(&dir).unwrap_err();
        assert!(err.contains("dtfs-base"), "{err}");
        // hostPath type must be Directory: DirectoryOrCreate (or a missing
        // type) would silently create an empty local directory on a dead mount.
        for tampered in [Some("DirectoryOrCreate"), None] {
            write_rendered(&fixture_csidata_config(), &dir).unwrap();
            let mut node: Value =
                serde_json::from_str(&std::fs::read_to_string(&node_path).unwrap()).unwrap();
            let volumes = node["spec"]["template"]["spec"]["volumes"]
                .as_array_mut()
                .unwrap();
            let base = volumes
                .iter_mut()
                .find(|v| v["name"] == "dtfs-base")
                .unwrap();
            match tampered {
                Some(kind) => base["hostPath"]["type"] = json!(kind),
                None => {
                    base["hostPath"].as_object_mut().unwrap().remove("type");
                }
            }
            std::fs::write(&node_path, serde_json::to_string(&node).unwrap()).unwrap();
            let err = validate_rendered(&dir).unwrap_err();
            assert!(
                err.contains("type must be Directory"),
                "{tampered:?}: {err}"
            );
        }
        // The projected token volume/mount is required by the provisioner.
        write_rendered(&fixture_csidata_config(), &dir).unwrap();
        let mut node: Value =
            serde_json::from_str(&std::fs::read_to_string(&node_path).unwrap()).unwrap();
        node["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]
            .as_array_mut()
            .unwrap()
            .retain(|mount| mount["name"] != "kube-api-access");
        std::fs::write(&node_path, serde_json::to_string(&node).unwrap()).unwrap();
        let err = validate_rendered(&dir).unwrap_err();
        assert!(err.contains("kube-api-access"), "{err}");
        // The DTFS server token Secret mount is mandatory in csidata mode.
        write_rendered(&fixture_csidata_config(), &dir).unwrap();
        let mut node: Value =
            serde_json::from_str(&std::fs::read_to_string(&node_path).unwrap()).unwrap();
        node["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]
            .as_array_mut()
            .unwrap()
            .retain(|mount| mount["name"] != "dtfs-rpc-token");
        std::fs::write(&node_path, serde_json::to_string(&node).unwrap()).unwrap();
        let err = validate_rendered(&dir).unwrap_err();
        assert!(err.contains("dtfs-rpc-token"), "{err}");
        // A controller Deployment is forbidden in csidata mode.
        write_rendered(&fixture_csidata_config(), &dir).unwrap();
        let controller = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "dtfs-csi-controller"},
            "spec": {"template": {"spec": {"containers": [{"image": "x"}], "volumes": []}}},
        });
        std::fs::write(
            dir.join("controller.json"),
            serde_json::to_string(&controller).unwrap(),
        )
        .unwrap();
        let err = validate_rendered(&dir).unwrap_err();
        assert!(err.contains("controller Deployment"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn csidata_custom_host_path_and_snap_from_override_are_rendered() {
        let mut config = fixture_csidata_config();
        config.csidata.host_path = "/data/dtfs-base".into();
        config.storage_class.parameters = BTreeMap::from([("snap-from".into(), "snap-abc".into())]);
        let by_name: BTreeMap<_, _> = render(&config).unwrap().into_iter().collect();
        let volumes = by_name["node.json"]["spec"]["template"]["spec"]["volumes"]
            .as_array()
            .unwrap();
        let base = volumes.iter().find(|v| v["name"] == "dtfs-base").unwrap();
        assert_eq!(base["hostPath"]["path"], "/data/dtfs-base/.csidata");
        let mounts = by_name["node.json"]["spec"]["template"]["spec"]["containers"][0]
            ["volumeMounts"]
            .as_array()
            .unwrap();
        assert_eq!(
            mounts.iter().find(|m| m["name"] == "dtfs-base").unwrap()["mountPath"],
            "/data/dtfs-base/.csidata"
        );
        let params = &by_name["storageclass.json"]["parameters"];
        assert_eq!(params["csidata"], "true");
        assert_eq!(params["driver"], "kernel");
        assert_eq!(
            params["snap-from"], "snap-abc",
            "explicit snap-from must override the empty placeholder"
        );
    }

    #[test]
    fn csidata_rejects_invalid_host_paths_and_relaxes_controller_processes() {
        for host in [
            "",
            "srv/dtfs",
            "/",
            "/srv/../dtfs",
            "/srv/\0dtfs",
            "//",
            "/.",
            "/./",
            "//srv//dtfs",
            "/srv/./dtfs",
            "/srv/dtfs/",
        ] {
            let mut config = fixture_csidata_config();
            config.csidata.host_path = host.into();
            assert!(
                parse_config_str(&serde_json::to_string(&config).unwrap()).is_err(),
                "host path {host:?} must be rejected"
            );
        }
        for (secret, key) in [
            ("Bad_Secret", "token"),
            ("valid-secret", ""),
            ("valid-secret", "bad key"),
        ] {
            let mut config = fixture_csidata_config();
            config.csidata.token_secret = secret.into();
            config.csidata.token_key = key.into();
            assert!(
                parse_config_str(&serde_json::to_string(&config).unwrap()).is_err(),
                "token secret {secret:?}/{key:?} must be rejected"
            );
        }
        for (key, value) in [("csidata", "false"), ("driver", "fuse")] {
            let mut config = fixture_csidata_config();
            config
                .storage_class
                .parameters
                .insert(key.into(), value.into());
            assert!(
                parse_config_str(&serde_json::to_string(&config).unwrap()).is_err(),
                "csidata mode must refuse {key}={value}"
            );
        }
        let mut config = fixture_csidata_config();
        config.controller_processes = vec![];
        assert!(
            parse_config_str(&serde_json::to_string(&config).unwrap()).is_ok(),
            "DaemonSet-only mode has no controller process to require"
        );
    }

    #[test]
    fn csidata_fs_bind_kernel_stack_renders_without_rpc_token() {
        let mut config = fixture_csidata_config();
        config.csidata.server_mode = "fs".into();
        config.csidata.driver = "bind".into();
        let by_name: BTreeMap<_, _> = render(&config).unwrap().into_iter().collect();
        let volumes = by_name["node.json"]["spec"]["template"]["spec"]["volumes"]
            .as_array()
            .unwrap();
        assert!(
            !volumes.iter().any(|v| v["name"] == "dtfs-rpc-token"),
            "kernel fs backend has no HTTP token"
        );
        let mounts = by_name["node.json"]["spec"]["template"]["spec"]["containers"][0]
            ["volumeMounts"]
            .as_array()
            .unwrap();
        assert!(!mounts.iter().any(|m| m["name"] == "dtfs-rpc-token"));
        assert_eq!(by_name["storageclass.json"]["parameters"]["driver"], "bind");
        assert_eq!(by_name["storageclass.json"]["parameters"]["csidata"], "true");
        let embedded: Config = serde_json::from_str(
            by_name["configmap.json"]["data"]["csi-operator.json"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let process = embedded
            .node_processes
            .iter()
            .find(|process| process.argv[0].contains("dtfs-csi"))
            .unwrap();
        assert!(!process.env.contains_key("DTFS_ENDPOINT"));
        assert!(!process.env.contains_key("DTFS_TOKEN_FILE"));
        assert_eq!(
            process.env.get("DTFS_CSI_HOST_BASE").map(String::as_str),
            Some("/srv/dtfs/.csidata")
        );
        assert_eq!(
            by_name["node.json"]["spec"]["template"]["spec"]["containers"][0]
                ["securityContext"]["privileged"],
            true
        );
        let dir = temp_dir("csidata-fs-bind");
        write_rendered(&config, &dir).unwrap();
        validate_rendered(&dir).unwrap();
        // Losing privilege would make bind mounts impossible.
        let node_path = dir.join("node.json");
        let mut node: Value =
            serde_json::from_str(&std::fs::read_to_string(&node_path).unwrap()).unwrap();
        node["spec"]["template"]["spec"]["containers"][0]["securityContext"]["privileged"] =
            json!(false);
        std::fs::write(&node_path, serde_json::to_string(&node).unwrap()).unwrap();
        let err = validate_rendered(&dir).unwrap_err();
        assert!(err.contains("privileged"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn csidata_mode_rejects_invalid_backend_combinations() {
        for (server_mode, driver) in [
            ("fs", "kernel"),
            ("rpc", "fuse"),
            ("local", "bind"),
        ] {
            let mut config = fixture_csidata_config();
            config.csidata.server_mode = server_mode.into();
            config.csidata.driver = driver.into();
            assert!(
                parse_config_str(&serde_json::to_string(&config).unwrap()).is_err(),
                "{server_mode}/{driver} must be rejected"
            );
        }
        let mut config = fixture_csidata_config();
        config.csidata.server_mode = "fs".into();
        config.csidata.driver = "bind".into();
        config
            .storage_class
            .parameters
            .insert("driver".into(), "kernel".into());
        assert!(
            parse_config_str(&serde_json::to_string(&config).unwrap()).is_err(),
            "SC driver override must match csidata.driver"
        );
    }

    #[test]
    fn csidata_plugin_host_path_can_be_opted_out() {
        let mut config = fixture_csidata_config();
        config.csidata.plugin_host_path = Some(false);
        let by_name: BTreeMap<_, _> = render(&config).unwrap().into_iter().collect();
        let mounts = by_name["node.json"]["spec"]["template"]["spec"]["containers"][0]
            ["volumeMounts"]
            .as_array()
            .unwrap();
        assert!(mounts
            .iter()
            .any(|m| m["name"] == "plugin-dir" && m["mountPath"] == "/plugin"));
        let embedded: Config = serde_json::from_str(
            by_name["configmap.json"]["data"]["csi-operator.json"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let process = embedded
            .node_processes
            .iter()
            .find(|process| process.argv[0].contains("dtfs-csi"))
            .unwrap();
        assert_eq!(
            process.env.get("DTFS_CSI_SOCKET").map(String::as_str),
            Some("/plugin/csi.sock")
        );
        assert!(process
            .argv
            .iter()
            .any(|value| value == "/plugin/csi.sock"));
        let dir = temp_dir("csidata-plugin-optout");
        write_rendered(&config, &dir).unwrap();
        validate_rendered(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tolerations_render_verbatim_to_both_workloads() {
        let tolerations = vec![
            Toleration {
                key: Some("dedicated".into()),
                operator: Some("Equal".into()),
                value: Some("dtfs-node".into()),
                effect: Some("NoSchedule".into()),
                toleration_seconds: None,
            },
            Toleration {
                key: Some("node.kubernetes.io/not-ready".into()),
                operator: Some("Exists".into()),
                value: None,
                effect: Some("NoExecute".into()),
                toleration_seconds: Some(300),
            },
        ];
        let mut legacy = fixture_config();
        legacy.tolerations = tolerations.clone();
        let rendered: BTreeMap<_, _> = render(&legacy).unwrap().into_iter().collect();
        let expected = serde_json::to_value(&tolerations).unwrap();
        for file in ["controller.json", "node.json"] {
            assert_eq!(
                rendered[file]["spec"]["template"]["spec"]["tolerations"], expected,
                "{file} must carry the configured tolerations verbatim"
            );
        }
        let mut csidata = fixture_csidata_config();
        csidata.tolerations = tolerations.clone();
        let rendered: BTreeMap<_, _> = render(&csidata).unwrap().into_iter().collect();
        assert_eq!(
            rendered["node.json"]["spec"]["template"]["spec"]["tolerations"],
            expected
        );
        assert!(render(&fixture_config()).unwrap().iter().all(|(name, value)| {
            name == "configmap.json"
                || value["spec"]["template"]["spec"].get("tolerations").is_none()
        }));
        let dir = temp_dir("tolerations");
        write_rendered(&legacy, &dir).unwrap();
        validate_rendered(&dir).unwrap();
        let node_path = dir.join("node.json");
        let mut node: Value =
            serde_json::from_str(&std::fs::read_to_string(&node_path).unwrap()).unwrap();
        node["spec"]["template"]["spec"]["tolerations"][0]["value"] = json!("drifted");
        std::fs::write(&node_path, serde_json::to_string(&node).unwrap()).unwrap();
        let err = validate_rendered(&dir).unwrap_err();
        assert!(err.contains("tolerations"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_rbac_is_least_privilege() {
        let by_name: BTreeMap<_, _> = render(&fixture_config()).unwrap().into_iter().collect();
        let rules = by_name["rbac.json"]["rules"].as_array().unwrap();
        for rule in rules {
            let resources = rule["resources"].as_array().unwrap();
            assert!(
                !resources
                    .iter()
                    .any(|value| value.as_str() == Some("volumesnapshotclasses")),
                "unused VolumeSnapshotClass access must not be granted"
            );
            let snapshot_rule = resources.iter().any(|value| {
                matches!(
                    value.as_str(),
                    Some("volumesnapshots" | "volumesnapshotcontents")
                )
            });
            if snapshot_rule {
                let verbs: Vec<&str> = rule["verbs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                assert!(
                    verbs.iter().all(|verb| matches!(*verb, "get" | "list" | "patch")),
                    "snapshot verbs must be get/list/patch only: {verbs:?}"
                );
            }
        }
        let dir = temp_dir("rbac-least");
        std::fs::create_dir_all(&dir).unwrap();
        write_rendered(&fixture_config(), &dir).unwrap();
        validate_rendered(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn csidata_render_keeps_the_bind_layout_for_per_pv_df() {
        // Aligns with prd/csi-per-pv-df.md: the per-PV df feature relies on
        // the unchanged `.csidata/<id8>` bind layout (single superblock) and
        // adds no statfs-scope parameter to the rendered stack.
        let mut config = fixture_csidata_config();
        config.csidata.driver = "bind".into();
        let by_name: BTreeMap<_, _> = render(&config).unwrap().into_iter().collect();
        let parameters = by_name["storageclass.json"]["parameters"].as_object().unwrap();
        assert_eq!(
            parameters.get("csidata").and_then(Value::as_str),
            Some("true")
        );
        assert!(!parameters.contains_key("statfs_usage"));
        let configmap: Value = serde_json::from_str(
            by_name["configmap.json"]["data"]["csi-operator.json"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let expected = format!("{}/.csidata", config.csidata.host_path);
        let found = configmap["node_processes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|process| process["env"]["DTFS_CSI_HOST_BASE"].as_str())
            .collect::<Vec<_>>();
        assert!(
            found.iter().all(|base| *base == expected),
            "bind base must stay {}: {:?}",
            expected,
            found
        );
    }

    #[test]
    fn csidata_render_injects_the_registry_state_path() {
        let config = fixture_csidata_config();
        let expected = format!("{}/registry.json", config.csi_state_dir);
        let effective = effective_config(&config).unwrap();
        for process in &effective.node_processes {
            if process.name.contains("dtfs-csi") {
                assert_eq!(
                    process.env.get("DTFS_CSI_STATE").map(String::as_str),
                    Some(expected.as_str()),
                    "{} must receive the provisioner registry path",
                    process.name
                );
            }
        }
    }

    #[test]
    fn csidata_render_rejects_a_diverging_registry_state_path() {
        let mut config = fixture_csidata_config();
        config.node_processes[0]
            .env
            .insert("DTFS_CSI_STATE".into(), "/run/dtfs/registry.json".into());
        let error = render(&config).unwrap_err();
        assert!(error.contains("DTFS_CSI_STATE"), "{error}");
    }

    #[test]
    fn csidata_rerender_removes_stale_controller_json() {
        let dir = temp_dir("csidata-stale");
        write_rendered(&fixture_config(), &dir).unwrap();
        assert!(dir.join("controller.json").exists());
        write_rendered(&fixture_csidata_config(), &dir).unwrap();
        assert!(
            !dir.join("controller.json").exists(),
            "a reused output dir must not keep the forbidden controller Deployment"
        );
        validate_rendered(&dir).unwrap();
        // Switching back restores the legacy file.
        write_rendered(&fixture_config(), &dir).unwrap();
        assert!(dir.join("controller.json").exists());
        validate_rendered(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extra_storage_class_parameters_and_bind_profiles_validate_fail_closed() {
        // Kernel tuning parameters validate and render cleanly.
        let mut config = fixture_csidata_config();
        config.storage_class.parameters = BTreeMap::from([
            ("local_meta".into(), "true".into()),
            ("rpc_slots".into(), "32".into()),
            ("cache_bytes".into(), "268435456".into()),
        ]);
        assert!(parse_config_str(&serde_json::to_string(&config).unwrap()).is_ok());
        // Valid bind_profile on driver=bind + valid DTFS_CSI_BIND_PROFILES env.
        let mut bind_cfg = fixture_csidata_config();
        bind_cfg.csidata.server_mode = "fs".into();
        bind_cfg.csidata.driver = "bind".into();
        bind_cfg.storage_class.parameters =
            BTreeMap::from([("bind_profile".into(), "bos".into())]);
        bind_cfg.node_processes[0].env.insert(
            "DTFS_CSI_BIND_PROFILES".into(),
            "ephemeral=/srv/dtfs/.csidata,bos=/srv/dtfs-bos/.csidata".into(),
        );
        assert!(parse_config_str(&serde_json::to_string(&bind_cfg).unwrap()).is_ok());

        // Malformed DTFS_CSI_BIND_PROFILES fails config validation.
        let mut bad_env = bind_cfg.clone();
        bad_env.node_processes[0]
            .env
            .insert("DTFS_CSI_BIND_PROFILES".into(), "bos=/srv/../etc".into());
        assert!(parse_config_str(&serde_json::to_string(&bad_env).unwrap()).is_err());

        // Incompatible or unsupported StorageClass parameters fail closed.
        for (driver, params, needle) in [
            ("kernel", BTreeMap::from([("statfs_usage".into(), "path".into())]), "statfs_usage"),
            ("kernel", BTreeMap::from([("bind_profile".into(), "bos".into())]), "requires driver=bind"),
            ("kernel", BTreeMap::from([("local_meta".into(), "maybe".into())]), "local_meta"),
            ("kernel", BTreeMap::from([("rpc_slots".into(), "65".into())]), "rpc_slots"),
            ("kernel", BTreeMap::from([("cache_bytes".into(), "1".into())]), "4KiB..1TiB"),
            ("bind", BTreeMap::from([("local_meta".into(), "true".into())]), "native kernel"),
            ("bind", BTreeMap::from([("rpc_slots".into(), "8".into())]), "native kernel"),
            ("bind", BTreeMap::from([("cache_bytes".into(), "67108864".into())]), "driver=bind"),
            (
                "bind",
                BTreeMap::from([
                    ("bind_profile".into(), "bos".into()),
                    ("bind_base".into(), "/srv/dtfs-bos/.csidata".into()),
                ]),
                "mutually exclusive",
            ),
            (
                "bind",
                BTreeMap::from([("bind_profile".into(), "../bad".into())]),
                "invalid bind_profile",
            ),
        ] {
            let err = extra_volume_attributes(&params, driver).unwrap_err();
            assert!(err.contains(needle), "{driver} {params:?}: {err}");
        }
    }

    #[test]
    fn fuse_v2_bos_storageclass_parameters_validate_and_render_with_csidata() {
        let bos_fuse_params = BTreeMap::from([
            ("csidata".into(), "true".into()),
            ("driver".into(), "fuse".into()),
            ("fuse_engine".into(), "v2".into()),
            ("data_plane".into(), "embedded".into()),
            ("rpc_endpoint".into(), "192.0.2.10:7941".into()),
            ("cache_dir".into(), "/data/dtfs-fuse-v2-cache".into()),
            ("exclusive".into(), "true".into()),
            ("allow_other".into(), "true".into()),
            ("allow_weakened_fsync".into(), "true".into()),
            ("fuse_io_uring".into(), "on".into()),
            ("fuse_splice".into(), "on".into()),
            ("metrics_listen".into(), "127.0.0.1:0".into()),
            ("coherence_endpoint".into(), "http://192.0.2.10:7940".into()),
        ]);
        assert!(is_fuse_v2_params(&bos_fuse_params, "fuse"));

        // FUSE v2 allows exclusive=true without cache_profile=isolated-writeback.
        let contract =
            mount_contract_attributes(&bos_fuse_params, &BTreeMap::new(), "fuse").unwrap();
        assert_eq!(contract.get("exclusive").map(String::as_str), Some("true"));

        // Legacy FUSE (no FUSE v2 parameters) still requires cache_profile=isolated-writeback.
        let legacy_exclusive = BTreeMap::from([("exclusive".into(), "true".into())]);
        let err =
            mount_contract_attributes(&legacy_exclusive, &BTreeMap::new(), "fuse").unwrap_err();
        assert!(err.contains("isolated-writeback"), "{err}");

        // extra_volume_attributes propagates every FUSE v2 StorageClass parameter.
        let extra = extra_volume_attributes(&bos_fuse_params, "fuse").unwrap();
        for (k, v) in [
            ("fuse_engine", "v2"),
            ("data_plane", "embedded"),
            ("rpc_endpoint", "192.0.2.10:7941"),
            ("cache_dir", "/data/dtfs-fuse-v2-cache"),
            ("allow_other", "true"),
            ("allow_weakened_fsync", "true"),
            ("fuse_io_uring", "on"),
            ("fuse_splice", "on"),
            ("metrics_listen", "127.0.0.1:0"),
            ("coherence_endpoint", "http://192.0.2.10:7940"),
        ] {
            assert_eq!(extra.get(k).map(String::as_str), Some(v), "missing {k}");
        }

        // Full csidata rpc + driver=fuse config with FUSE v2 parameters renders and validates.
        let mut config = fixture_csidata_config();
        config.csidata.server_mode = "rpc".into();
        config.csidata.driver = "fuse".into();
        config.storage_class.parameters = bos_fuse_params.clone();
        assert!(parse_config_str(&serde_json::to_string(&config).unwrap()).is_ok());
        let dir = temp_dir("csidata-rpc-fuse-v2");
        write_rendered(&config, &dir).unwrap();
        validate_rendered(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        // Legacy fuse_engine/data_plane on csidata.driver=fuse is rejected.
        let mut legacy_cfg = fixture_csidata_config();
        legacy_cfg.csidata.server_mode = "rpc".into();
        legacy_cfg.csidata.driver = "fuse".into();
        legacy_cfg.storage_class.parameters =
            BTreeMap::from([("fuse_engine".into(), "legacy".into())]);
        assert!(parse_config_str(&serde_json::to_string(&legacy_cfg).unwrap()).is_err());

        // Pool & FUSE tuning parameters propagate cleanly on fuse and fail closed on invalid inputs.
        let tuning = BTreeMap::from([
            ("data_transport".into(), "raw-batch-http".into()),
            ("max_inflight".into(), "16".into()),
            ("rpc_connections".into(), "8".into()),
            ("fuse_workers".into(), "12".into()),
            ("max_conn_pool".into(), "64".into()),
            ("bos_max_concurrency".into(), "32".into()),
            ("bos_pool_idle_per_host".into(), "16".into()),
            ("fuse_passthrough".into(), "auto".into()),
        ]);
        let tuning_extra = extra_volume_attributes(&tuning, "fuse").unwrap();
        assert_eq!(tuning_extra.len(), tuning.len());

        // Invalid values, wrong drivers, and legacy conflicts fail closed.
        for (driver, params, needle) in [
            ("fuse", BTreeMap::from([("fuse_engine".into(), "v3".into())]), "fuse_engine"),
            ("fuse", BTreeMap::from([("data_plane".into(), "direct".into())]), "data_plane"),
            ("fuse", BTreeMap::from([("clientd_addr".into(), "not-addr".into())]), "clientd_addr"),
            ("fuse", BTreeMap::from([("rpc_endpoint".into(), "ftp://10.0.0.1:7941".into())]), "rpc_endpoint"),
            ("fuse", BTreeMap::from([("cache_dir".into(), "rel/path".into())]), "cache_dir"),
            ("fuse", BTreeMap::from([("allow_other".into(), "yes".into())]), "allow_other"),
            ("fuse", BTreeMap::from([("allow_weakened_fsync".into(), "1".into())]), "allow_weakened_fsync"),
            ("fuse", BTreeMap::from([("fuse_io_uring".into(), "true".into())]), "fuse_io_uring"),
            ("fuse", BTreeMap::from([("metrics_listen".into(), "bad".into())]), "metrics_listen"),
            ("fuse", BTreeMap::from([("coherence_endpoint".into(), "ftp://1.2.3.4:7940".into())]), "coherence_endpoint"),
            ("fuse", BTreeMap::from([("data_transport".into(), "json".into())]), "data_transport"),
            ("fuse", BTreeMap::from([("max_inflight".into(), "65".into())]), "max_inflight"),
            ("fuse", BTreeMap::from([("rpc_connections".into(), "0".into())]), "rpc_connections"),
            ("fuse", BTreeMap::from([("fuse_workers".into(), "33".into())]), "fuse_workers"),
            ("fuse", BTreeMap::from([("max_conn_pool".into(), "513".into())]), "max_conn_pool"),
            ("fuse", BTreeMap::from([("bos_max_concurrency".into(), "1025".into())]), "bos_max_concurrency"),
            ("bind", BTreeMap::from([("max_conn_pool".into(), "8".into())]), "driver=bind"),
            ("bind", BTreeMap::from([("bos_max_concurrency".into(), "8".into())]), "driver=bind"),
            ("kernel", BTreeMap::from([("fuse_engine".into(), "v2".into())]), "requires driver=fuse"),
            ("kernel", BTreeMap::from([("cache_dir".into(), "/data/cache".into())]), "requires driver=fuse"),
            ("kernel", BTreeMap::from([("fuse_workers".into(), "4".into())]), "requires driver=fuse"),
            (
                "fuse",
                BTreeMap::from([
                    ("fuse_engine".into(), "v2".into()),
                    ("data_plane".into(), "legacy".into()),
                ]),
                "conflicts",
            ),
            (
                "fuse",
                BTreeMap::from([
                    ("fuse_engine".into(), "legacy".into()),
                    ("data_plane".into(), "embedded".into()),
                ]),
                "conflicts",
            ),
            (
                "fuse",
                BTreeMap::from([
                    ("data_plane".into(), "embedded".into()),
                    ("clientd_addr".into(), "127.0.0.1:7945".into()),
                ]),
                "clientd_addr",
            ),
            (
                "fuse",
                BTreeMap::from([
                    ("fuse_engine".into(), "legacy".into()),
                    ("cache_dir".into(), "/data/cache".into()),
                ]),
                "conflict",
            ),
        ] {
            let err = extra_volume_attributes(&params, driver).unwrap_err();
            assert!(err.contains(needle), "{driver} {params:?}: {err}");
        }
    }
}
