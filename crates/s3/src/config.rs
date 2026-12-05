//! `dtfs-s3` gateway configuration, fail-closed credential & anonymous rule resolution,
//! and hand-rolled CLI flag parser.

use crate::addressing::{is_reserved_bucket, validate_bucket_name};
use dtfs_core::{model::Identity, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_LISTEN: &str = "0.0.0.0:19940";
pub const DEFAULT_META_ENDPOINT: &str = "http://127.0.0.1:19942";
pub const DEFAULT_REGION: &str = "us-east-1";
pub const DEFAULT_ROOT_PREFIX: &str = "/";
pub const DEFAULT_RAM_READ_CACHE_BYTES: usize = 128 * 1024 * 1024;
pub const DEFAULT_MAX_CONCURRENT_BOS_OPS: usize = 32;
pub const DEFAULT_MAX_UPLOADS: usize = 1024;
pub const DEFAULT_UPLOAD_TTL_SECS: u64 = 3600;
pub const DEFAULT_KNOWN_DURABLE_TTL_SECS: u64 = 120;
pub const MAX_KNOWN_DURABLE_TTL_SECS: u64 = 120;
pub const DEFAULT_MAX_PART_STREAM_BYTES: usize = 32 * 1024 * 1024;

fn default_listen() -> String {
    DEFAULT_LISTEN.to_owned()
}
fn default_meta_endpoint() -> String {
    DEFAULT_META_ENDPOINT.to_owned()
}
fn default_region() -> String {
    DEFAULT_REGION.to_owned()
}
fn default_root_prefix() -> String {
    DEFAULT_ROOT_PREFIX.to_owned()
}
fn default_ram_read_cache_bytes() -> usize {
    DEFAULT_RAM_READ_CACHE_BYTES
}
fn default_max_concurrent_bos_ops() -> usize {
    DEFAULT_MAX_CONCURRENT_BOS_OPS
}
fn default_max_uploads() -> usize {
    DEFAULT_MAX_UPLOADS
}
fn default_upload_ttl_secs() -> u64 {
    DEFAULT_UPLOAD_TTL_SECS
}
fn default_known_durable_ttl_secs() -> u64 {
    DEFAULT_KNOWN_DURABLE_TTL_SECS
}
fn default_max_part_stream_bytes() -> usize {
    DEFAULT_MAX_PART_STREAM_BYTES
}

/// Top-level JSON configuration for `dtfs-s3`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct S3GatewayConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default)]
    pub metrics_listen: Option<String>,
    #[serde(default = "default_meta_endpoint")]
    pub meta_endpoint: String,
    #[serde(default)]
    pub coherence_stream_endpoint: Option<String>,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default = "default_root_prefix")]
    pub root_prefix: String,
    #[serde(default)]
    pub virtual_host_domains: Vec<String>,
    #[serde(default)]
    pub bucket_aliases: BTreeMap<String, String>,
    #[serde(default)]
    pub credentials: Vec<S3CredentialConfig>,
    #[serde(default)]
    pub admin_bearer_token_env: Option<String>,
    #[serde(default)]
    pub admin_bearer_token: Option<String>,
    #[serde(default)]
    pub anonymous_rules: Vec<AnonymousRule>,
    #[serde(default)]
    pub bos_access_key_env: Option<String>,
    #[serde(default)]
    pub bos_secret_key_env: Option<String>,
    #[serde(default)]
    pub bos_access_key: Option<String>,
    #[serde(default)]
    pub bos_secret_key: Option<String>,
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    #[serde(default = "default_ram_read_cache_bytes")]
    pub ram_read_cache_bytes: usize,
    #[serde(default)]
    pub nvme_cas_bytes: u64,
    #[serde(default = "default_max_concurrent_bos_ops")]
    pub max_concurrent_bos_ops: usize,
    #[serde(default = "default_max_uploads")]
    pub max_uploads: usize,
    #[serde(default = "default_upload_ttl_secs")]
    pub upload_ttl_secs: u64,
    #[serde(default = "default_known_durable_ttl_secs")]
    pub known_durable_ttl_secs: u64,
    #[serde(default = "default_max_part_stream_bytes")]
    pub max_part_stream_bytes: usize,
}

impl Default for S3GatewayConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            metrics_listen: None,
            meta_endpoint: default_meta_endpoint(),
            coherence_stream_endpoint: None,
            region: default_region(),
            root_prefix: default_root_prefix(),
            virtual_host_domains: Vec::new(),
            bucket_aliases: BTreeMap::new(),
            credentials: Vec::new(),
            admin_bearer_token_env: None,
            admin_bearer_token: None,
            anonymous_rules: Vec::new(),
            bos_access_key_env: None,
            bos_secret_key_env: None,
            bos_access_key: None,
            bos_secret_key: None,
            cache_dir: None,
            ram_read_cache_bytes: default_ram_read_cache_bytes(),
            nvme_cas_bytes: 0,
            max_concurrent_bos_ops: default_max_concurrent_bos_ops(),
            max_uploads: default_max_uploads(),
            upload_ttl_secs: default_upload_ttl_secs(),
            known_durable_ttl_secs: default_known_durable_ttl_secs(),
            max_part_stream_bytes: default_max_part_stream_bytes(),
        }
    }
}

/// Configured S3 access key mapped onto a DTFS user identity and bearer token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3CredentialConfig {
    pub access_key: String,
    #[serde(default)]
    pub secret_key_env: Option<String>,
    #[serde(default)]
    pub secret_key: Option<String>,
    pub uid: u32,
    pub gid: u32,
    #[serde(default)]
    pub groups: Vec<u32>,
    #[serde(default)]
    pub dtfs_bearer_token_env: Option<String>,
    #[serde(default)]
    pub dtfs_bearer_token: Option<String>,
    #[serde(default)]
    pub is_admin: bool,
}

/// Read-only anonymous prefix grant bound to a non-root (`uid != 0`) DTFS identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnonymousRule {
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
    pub uid: u32,
    pub gid: u32,
    #[serde(default)]
    pub groups: Vec<u32>,
    #[serde(default)]
    pub dtfs_bearer_token_env: Option<String>,
    #[serde(default)]
    pub dtfs_bearer_token: Option<String>,
}

/// Runtime credential with all secrets resolved from environment or test config.
#[derive(Clone)]
pub struct ResolvedCredential {
    pub access_key: String,
    pub secret_key: String,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub bearer_token: String,
    pub use_act_as: bool,
    pub is_admin: bool,
}

impl ResolvedCredential {
    pub fn identity(&self) -> Identity {
        Identity {
            uid: self.uid,
            gid: self.gid,
            groups: self.groups.clone(),
        }
    }
}

impl fmt::Debug for ResolvedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedCredential")
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("groups", &self.groups)
            .field("bearer_token", &"<redacted>")
            .field("use_act_as", &self.use_act_as)
            .field("is_admin", &self.is_admin)
            .finish()
    }
}

/// Runtime anonymous rule with resolved DTFS bearer token.
#[derive(Clone)]
pub struct ResolvedAnonymousRule {
    pub rule: AnonymousRule,
    pub bearer_token: String,
    pub use_act_as: bool,
}

impl ResolvedAnonymousRule {
    pub fn identity(&self) -> Identity {
        Identity {
            uid: self.rule.uid,
            gid: self.rule.gid,
            groups: self.rule.groups.clone(),
        }
    }
}

impl fmt::Debug for ResolvedAnonymousRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedAnonymousRule")
            .field("rule", &self.rule)
            .field("bearer_token", &"<redacted>")
            .field("use_act_as", &self.use_act_as)
            .finish()
    }
}

/// Fully validated and secret-resolved runtime configuration for `dtfs-s3`.
#[derive(Clone)]
pub struct ResolvedConfig {
    pub config: S3GatewayConfig,
    pub credentials: BTreeMap<String, ResolvedCredential>,
    pub anonymous_rules: Vec<ResolvedAnonymousRule>,
    pub admin_bearer_token: Option<String>,
    pub bos_access_key: Option<String>,
    pub bos_secret_key: Option<String>,
}

impl fmt::Debug for ResolvedConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedConfig")
            .field("listen", &self.config.listen)
            .field("meta_endpoint", &self.config.meta_endpoint)
            .field("region", &self.config.region)
            .field("root_prefix", &self.config.root_prefix)
            .field("virtual_host_domains", &self.config.virtual_host_domains)
            .field("bucket_aliases", &self.config.bucket_aliases)
            .field("credential_count", &self.credentials.len())
            .field("anonymous_rule_count", &self.anonymous_rules.len())
            .field("has_admin_bearer_token", &self.admin_bearer_token.is_some())
            .field("has_bos_credentials", &(self.bos_access_key.is_some() && self.bos_secret_key.is_some()))
            .field("known_durable_ttl_secs", &self.config.known_durable_ttl_secs)
            .finish()
    }
}

impl ResolvedConfig {
    pub fn credential(&self, access_key: &str) -> Option<&ResolvedCredential> {
        self.credentials.get(access_key)
    }

    pub fn coherence_stream_endpoint(&self) -> &str {
        self.config
            .coherence_stream_endpoint
            .as_deref()
            .unwrap_or(self.config.meta_endpoint.as_str())
    }

    pub fn known_durable_ttl(&self) -> Duration {
        Duration::from_secs(self.config.known_durable_ttl_secs)
    }

    pub fn upload_ttl(&self) -> Duration {
        Duration::from_secs(self.config.upload_ttl_secs)
    }

    /// Finds the resolved anonymous rule entry matching an `AnonymousRule` returned by auth.
    pub fn resolved_anonymous_rule(&self, rule: &AnonymousRule) -> Option<&ResolvedAnonymousRule> {
        self.anonymous_rules.iter().find(|r| &r.rule == rule)
    }
}

fn resolve_optional_secret(
    env_var: Option<&str>,
    direct: Option<&str>,
    label: &str,
) -> Result<Option<String>> {
    if let Some(var) = env_var {
        let var = var.trim();
        if var.is_empty() {
            return Err(Error::new(
                libc::EINVAL,
                format!("{label} env variable name must not be empty"),
            ));
        }
        let val = std::env::var(var).map_err(|_| {
            Error::new(
                libc::EINVAL,
                format!("environment variable '{var}' for {label} is not set"),
            )
        })?;
        if val.is_empty() {
            return Err(Error::new(
                libc::EINVAL,
                format!("environment variable '{var}' for {label} is empty"),
            ));
        }
        return Ok(Some(val));
    }
    if let Some(val) = direct {
        if !val.is_empty() {
            return Ok(Some(val.to_owned()));
        }
    }
    Ok(None)
}

fn validate_posix_prefix(path: &str, label: &str) -> Result<String> {
    let trimmed = path.trim();
    if !trimmed.starts_with('/') || trimmed.as_bytes().contains(&0) {
        return Err(Error::new(
            libc::EINVAL,
            format!("{label} must be an absolute path without NUL bytes"),
        ));
    }
    if trimmed == "/" {
        return Ok("/".to_owned());
    }
    let normalized = trimmed.trim_end_matches('/');
    if normalized.is_empty() {
        return Ok("/".to_owned());
    }
    for seg in normalized[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Error::new(
                libc::EINVAL,
                format!("{label} contains invalid path segment '{seg}'"),
            ));
        }
    }
    Ok(normalized.to_owned())
}

impl S3GatewayConfig {
    /// Loads a JSON `S3GatewayConfig` file from disk.
    pub fn from_json_file(path: &Path) -> Result<Self> {
        let data = std::fs::read_to_string(path)?;
        let cfg: Self = serde_json::from_str(&data)?;
        Ok(cfg)
    }

    /// Validates all fields, clamps `known_durable_ttl_secs <= 120`, enforces
    /// fail-closed non-root anonymous rules (`uid != 0`), and resolves all
    /// secrets from environment variables (or inline test values).
    pub fn resolve_credentials(&self) -> Result<ResolvedConfig> {
        if self.listen.trim().is_empty() {
            return Err(Error::new(libc::EINVAL, "listen address must not be empty"));
        }
        if self.meta_endpoint.trim().is_empty() {
            return Err(Error::new(libc::EINVAL, "meta_endpoint must not be empty"));
        }
        if self.region.trim().is_empty() {
            return Err(Error::new(libc::EINVAL, "region must not be empty"));
        }
        if self.max_concurrent_bos_ops == 0 {
            return Err(Error::new(
                libc::EINVAL,
                "max_concurrent_bos_ops must be positive",
            ));
        }
        if self.max_uploads == 0 {
            return Err(Error::new(libc::EINVAL, "max_uploads must be positive"));
        }
        if self.max_part_stream_bytes == 0 {
            return Err(Error::new(
                libc::EINVAL,
                "max_part_stream_bytes must be positive",
            ));
        }

        let mut normalized = self.clone();
        normalized.listen = self.listen.trim().to_owned();
        normalized.meta_endpoint = self.meta_endpoint.trim().trim_end_matches('/').to_owned();
        normalized.coherence_stream_endpoint = self
            .coherence_stream_endpoint
            .as_deref()
            .map(|s| s.trim().trim_end_matches('/').to_owned())
            .filter(|s| !s.is_empty());
        normalized.region = self.region.trim().to_owned();
        normalized.root_prefix = validate_posix_prefix(&self.root_prefix, "root_prefix")?;
        // GC-safety invariant: known_durable_ttl_secs MUST NEVER exceed 120s.
        normalized.known_durable_ttl_secs =
            self.known_durable_ttl_secs.min(MAX_KNOWN_DURABLE_TTL_SECS);
        normalized.virtual_host_domains = self
            .virtual_host_domains
            .iter()
            .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();

        let mut clean_aliases = BTreeMap::new();
        for (bucket, target) in &self.bucket_aliases {
            validate_bucket_name(bucket)
                .map_err(|e| Error::new(libc::EINVAL, format!("invalid bucket_alias '{bucket}': {}", e.message)))?;
            let norm_target = validate_posix_prefix(target, &format!("bucket_alias[{bucket}]"))?;
            clean_aliases.insert(bucket.clone(), norm_target);
        }
        normalized.bucket_aliases = clean_aliases;

        let admin_bearer_token = resolve_optional_secret(
            self.admin_bearer_token_env.as_deref(),
            self.admin_bearer_token.as_deref(),
            "admin_bearer_token",
        )?;

        let bos_access_key = resolve_optional_secret(
            self.bos_access_key_env.as_deref(),
            self.bos_access_key.as_deref(),
            "bos_access_key",
        )?;
        let bos_secret_key = resolve_optional_secret(
            self.bos_secret_key_env.as_deref(),
            self.bos_secret_key.as_deref(),
            "bos_secret_key",
        )?;
        if bos_access_key.is_some() != bos_secret_key.is_some() {
            return Err(Error::new(
                libc::EINVAL,
                "bos_access_key and bos_secret_key must either both be set or both be omitted",
            ));
        }

        let mut credentials = BTreeMap::new();
        for cred in &self.credentials {
            let ak = cred.access_key.trim();
            if ak.is_empty() {
                return Err(Error::new(
                    libc::EINVAL,
                    "credential access_key must not be empty",
                ));
            }
            if credentials.contains_key(ak) {
                return Err(Error::new(
                    libc::EINVAL,
                    format!("duplicate credential access_key '{ak}'"),
                ));
            }
            let secret_key = resolve_optional_secret(
                cred.secret_key_env.as_deref(),
                cred.secret_key.as_deref(),
                &format!("credential[{ak}].secret_key"),
            )?
            .ok_or_else(|| {
                Error::new(
                    libc::EINVAL,
                    format!("credential '{ak}' must specify secret_key_env or secret_key"),
                )
            })?;

            let user_bearer = resolve_optional_secret(
                cred.dtfs_bearer_token_env.as_deref(),
                cred.dtfs_bearer_token.as_deref(),
                &format!("credential[{ak}].dtfs_bearer_token"),
            )?;

            let (bearer_token, use_act_as) = match user_bearer {
                Some(tok) => (tok, false),
                None => match &admin_bearer_token {
                    Some(admin_tok) => (admin_tok.clone(), true),
                    None => {
                        return Err(Error::new(
                            libc::EINVAL,
                            format!(
                                "credential '{ak}' requires dtfs_bearer_token(_env) or gateway admin_bearer_token(_env)"
                            ),
                        ))
                    }
                },
            };

            credentials.insert(
                ak.to_owned(),
                ResolvedCredential {
                    access_key: ak.to_owned(),
                    secret_key,
                    uid: cred.uid,
                    gid: cred.gid,
                    groups: cred.groups.clone(),
                    bearer_token,
                    use_act_as,
                    is_admin: cred.is_admin,
                },
            );
        }

        let mut anonymous_rules = Vec::with_capacity(self.anonymous_rules.len());
        for (idx, rule) in self.anonymous_rules.iter().enumerate() {
            // Hard P0-4 security invariant: anonymous rules MUST NEVER run as uid=0.
            if rule.uid == 0 {
                return Err(Error::new(
                    libc::EINVAL,
                    format!("anonymous_rules[{idx}] must have non-root uid (uid != 0)"),
                ));
            }
            if is_reserved_bucket(&rule.bucket) {
                return Err(Error::new(
                    libc::EINVAL,
                    format!(
                        "anonymous_rules[{idx}] cannot grant access to reserved bucket '{}'",
                        rule.bucket
                    ),
                ));
            }
            validate_bucket_name(&rule.bucket).map_err(|e| {
                Error::new(
                    libc::EINVAL,
                    format!("anonymous_rules[{idx}] invalid bucket: {}", e.message),
                )
            })?;
            if rule.prefix.starts_with('/')
                || rule.prefix.as_bytes().contains(&0)
                || rule
                    .prefix
                    .split('/')
                    .any(|seg| seg == "." || seg == "..")
            {
                return Err(Error::new(
                    libc::EINVAL,
                    format!(
                        "anonymous_rules[{idx}] prefix '{}' is unsafe",
                        rule.prefix
                    ),
                ));
            }

            let rule_bearer = resolve_optional_secret(
                rule.dtfs_bearer_token_env.as_deref(),
                rule.dtfs_bearer_token.as_deref(),
                &format!("anonymous_rules[{idx}].dtfs_bearer_token"),
            )?;
            let (bearer_token, use_act_as) = match rule_bearer {
                Some(tok) => (tok, false),
                None => match &admin_bearer_token {
                    Some(admin_tok) => (admin_tok.clone(), true),
                    None => {
                        return Err(Error::new(
                            libc::EINVAL,
                            format!(
                                "anonymous_rules[{idx}] requires dtfs_bearer_token(_env) or gateway admin_bearer_token(_env)"
                            ),
                        ))
                    }
                },
            };

            anonymous_rules.push(ResolvedAnonymousRule {
                rule: rule.clone(),
                bearer_token,
                use_act_as,
            });
        }

        Ok(ResolvedConfig {
            config: normalized,
            credentials,
            anonymous_rules,
            admin_bearer_token,
            bos_access_key,
            bos_secret_key,
        })
    }
}

// ============================================================================
// Hand-Rolled CLI Argument Parser (zero external CLI crates)
// ============================================================================

/// Parsed CLI flags for `dtfs-s3`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliArgs {
    pub config_path: Option<PathBuf>,
    pub listen: Option<String>,
    pub metrics_listen: Option<String>,
    pub meta_endpoint: Option<String>,
    pub coherence_stream_endpoint: Option<String>,
    pub region: Option<String>,
    pub root_prefix: Option<String>,
    pub virtual_host_domains: Vec<String>,
    pub bucket_aliases: BTreeMap<String, String>,
    pub cache_dir: Option<PathBuf>,
    pub show_help: bool,
}

impl CliArgs {
    /// Applies CLI flag overrides on top of a loaded (or default) `S3GatewayConfig`.
    pub fn apply_to(&self, cfg: &mut S3GatewayConfig) {
        if let Some(ref v) = self.listen {
            cfg.listen = v.clone();
        }
        if let Some(ref v) = self.metrics_listen {
            cfg.metrics_listen = Some(v.clone());
        }
        if let Some(ref v) = self.meta_endpoint {
            cfg.meta_endpoint = v.clone();
        }
        if let Some(ref v) = self.coherence_stream_endpoint {
            cfg.coherence_stream_endpoint = Some(v.clone());
        }
        if let Some(ref v) = self.region {
            cfg.region = v.clone();
        }
        if let Some(ref v) = self.root_prefix {
            cfg.root_prefix = v.clone();
        }
        for d in &self.virtual_host_domains {
            if !cfg.virtual_host_domains.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                cfg.virtual_host_domains.push(d.clone());
            }
        }
        for (k, v) in &self.bucket_aliases {
            cfg.bucket_aliases.insert(k.clone(), v.clone());
        }
        if let Some(ref v) = self.cache_dir {
            cfg.cache_dir = Some(v.clone());
        }
    }
}

/// Returns human-readable CLI usage text for `dtfs-s3`.
pub fn cli_usage() -> &'static str {
    "Usage: dtfs-s3 [OPTIONS]\n\
     \n\
     Options:\n\
       -c, --config <FILE>                  JSON gateway config file\n\
       --listen <ADDR>                      S3 HTTP listen address (default: 0.0.0.0:19940)\n\
       --metrics-listen <ADDR>              Optional dedicated Prometheus metrics listen address\n\
       --meta-endpoint <URL>                dtfs-server metadata endpoint (default: http://127.0.0.1:19942)\n\
       --coherence-stream-endpoint <URL>    Optional NDJSON coherence stream endpoint\n\
       --region <REGION>                    S3 region name (default: us-east-1)\n\
       --root-prefix <PATH>                 DTFS root prefix for buckets (default: /)\n\
       --virtual-host-domain <DOMAIN>       Virtual-host S3 base domain (repeatable)\n\
       --bucket-alias <NAME=/PATH>          Map S3 bucket name to DTFS directory (repeatable)\n\
       --cache-dir <DIR>                    Local NVMe CAS cache directory\n\
       -h, --help                           Print this help text\n"
}

/// Parses CLI flag tokens (excluding `argv[0]`, e.g. `std::env::args().skip(1)`).
pub fn parse_cli_args<I, S>(args: I) -> Result<CliArgs>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let tokens: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let mut out = CliArgs::default();
    let mut i = 0usize;

    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "-h" || tok == "--help" {
            out.show_help = true;
            i += 1;
            continue;
        }
        let (flag, inline_val) = match tok.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (tok.as_str(), None),
        };

        let mut take_val = |flag_name: &str| -> Result<String> {
            if let Some(v) = inline_val {
                i += 1;
                Ok(v.to_owned())
            } else {
                if i + 1 >= tokens.len() {
                    return Err(Error::new(
                        libc::EINVAL,
                        format!("missing value for CLI flag '{flag_name}'"),
                    ));
                }
                let v = tokens[i + 1].clone();
                i += 2;
                Ok(v)
            }
        };

        match flag {
            "-c" | "--config" => {
                out.config_path = Some(PathBuf::from(take_val(flag)?));
            }
            "--listen" => {
                out.listen = Some(take_val(flag)?);
            }
            "--metrics-listen" => {
                out.metrics_listen = Some(take_val(flag)?);
            }
            "--meta-endpoint" => {
                out.meta_endpoint = Some(take_val(flag)?);
            }
            "--coherence-stream-endpoint" => {
                out.coherence_stream_endpoint = Some(take_val(flag)?);
            }
            "--region" => {
                out.region = Some(take_val(flag)?);
            }
            "--root-prefix" => {
                out.root_prefix = Some(take_val(flag)?);
            }
            "--virtual-host-domain" => {
                let raw = take_val(flag)?;
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        out.virtual_host_domains.push(trimmed.to_owned());
                    }
                }
            }
            "--bucket-alias" => {
                let raw = take_val(flag)?;
                let (name, path) = raw.split_once('=').ok_or_else(|| {
                    Error::new(
                        libc::EINVAL,
                        format!("--bucket-alias must be formatted as name=/path, got '{raw}'"),
                    )
                })?;
                if name.trim().is_empty() || !path.starts_with('/') {
                    return Err(Error::new(
                        libc::EINVAL,
                        format!("--bucket-alias must be formatted as name=/path, got '{raw}'"),
                    ));
                }
                out.bucket_aliases
                    .insert(name.trim().to_owned(), path.trim().to_owned());
            }
            "--cache-dir" => {
                out.cache_dir = Some(PathBuf::from(take_val(flag)?));
            }
            _ => {
                return Err(Error::new(
                    libc::EINVAL,
                    format!("unknown CLI flag '{tok}'"),
                ));
            }
        }
    }

    Ok(out)
}

/// Loads `S3GatewayConfig` from `--config` (if passed) and applies CLI overrides.
pub fn load_config_from_cli<I, S>(args: I) -> Result<(CliArgs, S3GatewayConfig)>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let cli = parse_cli_args(args)?;
    let mut cfg = match cli.config_path {
        Some(ref path) => S3GatewayConfig::from_json_file(path)?,
        None => S3GatewayConfig::default(),
    };
    cli.apply_to(&mut cfg);
    Ok((cli, cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_and_known_durable_ttl_clamping() {
        let mut cfg = S3GatewayConfig::default();
        cfg.known_durable_ttl_secs = 999;
        cfg.admin_bearer_token = Some("adm-tok".into());
        cfg.credentials.push(S3CredentialConfig {
            access_key: "AKTEST".into(),
            secret_key_env: None,
            secret_key: Some("SKTEST".into()),
            uid: 1000,
            gid: 1000,
            groups: vec![1001],
            dtfs_bearer_token_env: None,
            dtfs_bearer_token: None,
            is_admin: false,
        });

        let resolved = cfg.resolve_credentials().unwrap();
        assert_eq!(resolved.config.known_durable_ttl_secs, 120);
        assert_eq!(resolved.known_durable_ttl(), Duration::from_secs(120));
        let cred = resolved.credential("AKTEST").unwrap();
        assert_eq!(cred.bearer_token, "adm-tok");
        assert!(cred.use_act_as);
        // Debug redacts secrets
        let dbg = format!("{cred:?}");
        assert!(!dbg.contains("SKTEST"));
        assert!(!dbg.contains("adm-tok"));
    }

    #[test]
    fn rejects_uid_zero_anonymous_rule_fail_closed() {
        let mut cfg = S3GatewayConfig::default();
        cfg.admin_bearer_token = Some("adm".into());
        cfg.anonymous_rules.push(AnonymousRule {
            bucket: "public-bkt".into(),
            prefix: "pub/".into(),
            uid: 0,
            gid: 0,
            groups: vec![],
            dtfs_bearer_token_env: None,
            dtfs_bearer_token: None,
        });
        assert!(cfg.resolve_credentials().is_err());

        // Non-zero uid succeeds
        cfg.anonymous_rules[0].uid = 65534;
        cfg.anonymous_rules[0].gid = 65534;
        let resolved = cfg.resolve_credentials().unwrap();
        assert_eq!(resolved.anonymous_rules.len(), 1);
        assert!(resolved.anonymous_rules[0].use_act_as);
    }

    #[test]
    fn rejects_missing_bearer_and_duplicate_access_key() {
        let mut cfg = S3GatewayConfig::default();
        cfg.credentials.push(S3CredentialConfig {
            access_key: "AK1".into(),
            secret_key_env: None,
            secret_key: Some("SK1".into()),
            uid: 1000,
            gid: 1000,
            groups: vec![],
            dtfs_bearer_token_env: None,
            dtfs_bearer_token: None,
            is_admin: false,
        });
        // No per-user token and no admin token -> fail-closed
        assert!(cfg.resolve_credentials().is_err());

        cfg.credentials[0].dtfs_bearer_token = Some("u1-tok".into());
        cfg.credentials.push(cfg.credentials[0].clone());
        // Duplicate access key -> error
        assert!(cfg.resolve_credentials().is_err());
    }

    #[test]
    fn parses_cli_flags_and_applies_overrides() {
        let cli = parse_cli_args([
            "--config",
            "/etc/dtfs-s3.json",
            "--listen=127.0.0.1:19945",
            "--meta-endpoint",
            "http://127.0.0.1:19942/",
            "--region",
            "cn-bj",
            "--virtual-host-domain",
            "s3.dtfs.local",
            "--virtual-host-domain=alt.local",
            "--bucket-alias",
            "workspace=/work",
            "--bucket-alias=rootbkt=/",
            "--metrics-listen",
            "127.0.0.1:19946",
            "--cache-dir",
            "/tmp/s3-cas",
        ])
        .unwrap();

        assert_eq!(cli.config_path, Some(PathBuf::from("/etc/dtfs-s3.json")));
        assert_eq!(cli.listen.as_deref(), Some("127.0.0.1:19945"));
        assert_eq!(cli.region.as_deref(), Some("cn-bj"));
        assert_eq!(cli.virtual_host_domains, vec!["s3.dtfs.local", "alt.local"]);
        assert_eq!(cli.bucket_aliases.get("workspace").map(String::as_str), Some("/work"));
        assert_eq!(cli.bucket_aliases.get("rootbkt").map(String::as_str), Some("/"));
        assert_eq!(cli.metrics_listen.as_deref(), Some("127.0.0.1:19946"));
        assert_eq!(cli.cache_dir, Some(PathBuf::from("/tmp/s3-cas")));

        let mut cfg = S3GatewayConfig::default();
        cli.apply_to(&mut cfg);
        assert_eq!(cfg.listen, "127.0.0.1:19945");
        assert_eq!(cfg.region, "cn-bj");
        assert_eq!(cfg.bucket_aliases.len(), 2);

        // Bad bucket alias & unknown flag fail cleanly
        assert!(parse_cli_args(["--bucket-alias", "badformat"]).is_err());
        assert!(parse_cli_args(["--unknown-flag"]).is_err());
        assert!(parse_cli_args(["--listen"]).is_err());
    }

    #[test]
    fn json_roundtrip_and_missing_env_var_fail_closed() {
        let json = r#"{
            "listen": "127.0.0.1:19940",
            "meta_endpoint": "http://127.0.0.1:19942",
            "region": "us-east-1",
            "virtual_host_domains": ["S3.DTFS.LOCAL"],
            "bucket_aliases": {"work": "/ci/work"},
            "admin_bearer_token": "adm",
            "credentials": [{
                "access_key": "AKENV",
                "secret_key_env": "DTFS_S3_NONEXISTENT_SECRET_ENV_99999",
                "uid": 1000,
                "gid": 1000
            }]
        }"#;
        let cfg: S3GatewayConfig = serde_json::from_str(json).unwrap();
        assert!(cfg.resolve_credentials().is_err());

        // Partial BOS credentials (only access_key without secret_key) fail closed
        let mut cfg2 = S3GatewayConfig::default();
        cfg2.bos_access_key = Some("bos-ak".into());
        assert!(cfg2.resolve_credentials().is_err());
    }
}
