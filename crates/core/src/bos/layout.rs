//! Physical S3 bucket layout bound to an isolated durable DTFS namespace.
use super::{
    route::{validate_prefix, BucketRole},
    BucketEntry, MultiBucketBackend,
};
use crate::{
    storage::{Backend, S3Backend, S3Config},
    Error, Result,
};
use serde::Deserialize;
use std::sync::Arc;

pub const LAYOUT_KEY: &str = "layout/identity-v1";
pub const READY_KEY: &str = "layout/initialized-v1";
/// Durable-format dialect tag written into the layout identity by the kernel
/// KEP exporter (`doc/design/srv-kernel-bos-export.md` §2.2/Q5). A prefix
/// initialized under this dialect is refused by the native Rust stack and
/// vice versa.
pub const KEP_DIALECT: &str = "kernel-kep-v1";
const IDENTITY_LIMIT: usize = 64 << 10;

/// Kernel KEP dialect parameters that are part of the durable format
/// identity: `tree_gran` fixes the extent-index interpretation and
/// `record_version` is the frozen KEP record version (D10/§1.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KepDialect {
    pub record_version: u16,
    pub tree_gran: u32,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum StorageConfig {
    Single(S3Config),
    Sharded(LayoutConfig),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayoutConfig {
    layout_epoch: u64,
    targets: Vec<Target>,
}

#[derive(Deserialize)]
struct Target {
    role: BucketRole,
    #[serde(flatten)]
    s3: S3Config,
}

impl LayoutConfig {
    pub fn layout_epoch(&self) -> u64 {
        self.layout_epoch
    }

    fn validate_structure(&mut self) -> Result<()> {
        if self.layout_epoch != 1 || !(2..=64).contains(&self.targets.len()) {
            return Err(Error::new(
                libc::EINVAL,
                "expected layout epoch 1 and 2..=64 targets",
            ));
        }
        self.targets
            .sort_by(|left, right| left.s3.bucket.cmp(&right.s3.bucket));
        let prefix = &self.targets[0].s3.prefix;
        validate_prefix(prefix)?;
        if prefix.ends_with('/')
            || prefix == "dtfs"
            || !prefix
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_/.".contains(&c))
        {
            return Err(Error::new(
                libc::EINVAL,
                "layout requires a dedicated DTFS subprefix",
            ));
        }
        if self
            .targets
            .windows(2)
            .any(|pair| pair[0].s3.bucket == pair[1].s3.bucket)
            || self
                .targets
                .iter()
                .filter(|target| target.role != BucketRole::Data)
                .count()
                != 1
        {
            return Err(Error::new(
                libc::EINVAL,
                "expected unique bucket names and exactly one metadata authority",
            ));
        }

        for target in &self.targets {
            let cfg = &target.s3;
            let endpoint = reqwest::Url::parse(&cfg.endpoint)
                .map_err(|_| Error::new(libc::EINVAL, "invalid S3 target endpoint"))?;
            if cfg.prefix != *prefix
                || cfg.bucket.is_empty()
                || cfg.region.is_empty()
                || !cfg
                    .bucket
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
                || matches!(cfg.bucket.as_str(), "." | "..")
                || !matches!(endpoint.scheme(), "http" | "https")
                || endpoint.host_str().is_none()
                || endpoint.query().is_some()
                || endpoint.fragment().is_some()
                || !endpoint.username().is_empty()
                || endpoint.password().is_some()
                || endpoint.path() != "/"
            {
                return Err(Error::new(
                    libc::EINVAL,
                    "invalid bucket, region, endpoint or inconsistent DTFS prefix",
                ));
            }
        }
        Ok(())
    }

    fn identity_bytes(&self, dialect: Option<&KepDialect>) -> Result<Vec<u8>> {
        let prefix = &self.targets[0].s3.prefix;
        let mut identities = Vec::new();
        for target in &self.targets {
            let cfg = &target.s3;
            let endpoint = reqwest::Url::parse(&cfg.endpoint)
                .map_err(|_| Error::new(libc::EINVAL, "invalid S3 target endpoint"))?;
            identities.push((
                target.role,
                &cfg.bucket,
                &cfg.region,
                endpoint.origin().ascii_serialization(),
            ));
        }
        let identity = match dialect {
            None => serde_json::to_vec(&(
                "dtfs-bos-layout/fnv1a32-v1",
                self.layout_epoch,
                prefix,
                identities,
            ))?,
            Some(dialect) => serde_json::to_vec(&(
                "dtfs-bos-layout/fnv1a32-v1",
                self.layout_epoch,
                prefix,
                identities,
                serde_json::json!({
                    "dialect": KEP_DIALECT,
                    "record_version": dialect.record_version,
                    "tree_gran": dialect.tree_gran,
                }),
            ))?,
        };
        if identity.len() > IDENTITY_LIMIT {
            return Err(Error::new(libc::EINVAL, "layout identity too large"));
        }
        Ok(identity)
    }

    fn validate_with(&mut self, dialect: Option<&KepDialect>) -> Result<Vec<u8>> {
        self.validate_structure()?;
        self.identity_bytes(dialect)
    }

    fn open_internal(
        mut self,
        initialize: bool,
        dialect: Option<KepDialect>,
    ) -> Result<MultiBucketBackend> {
        let identity = self.validate_with(dialect.as_ref())?;
        let mut entries = Vec::new();
        let mut missing = Vec::new();
        for target in self.targets {
            let bucket = target.s3.bucket.clone();
            let prefix = target.s3.prefix.clone();
            let mut s3 = S3Backend::new(target.s3)?;
            s3.initializing_layout = initialize;
            s3.sharded = true;
            let store = Arc::new(s3);
            match store.get(LAYOUT_KEY, IDENTITY_LIMIT) {
                Ok(actual) if actual == identity => {}
                Ok(_) => {
                    return Err(Error::new(
                        libc::EINVAL,
                        format!("BOS layout identity differs in {bucket}"),
                    ))
                }
                Err(err) if initialize && err.code == libc::ENOENT => {
                    if !store.prefix_empty()? {
                        return Err(Error::new(
                            libc::ENOTEMPTY,
                            format!("unmarked prefix is occupied in {bucket}"),
                        ));
                    }
                    missing.push(store.clone());
                }
                Err(err) => {
                    return Err(Error::new(
                        err.code,
                        format!("cannot read BOS layout identity in {bucket}: {err}"),
                    ))
                }
            }
            entries.push(BucketEntry {
                role: target.role,
                prefix,
                backend: store,
            });
        }
        for store in missing {
            // A concurrent initializer must establish precisely the same layout.
            if let Err(err) = store.put(LAYOUT_KEY, &identity) {
                if err.code != libc::EEXIST {
                    return Err(err);
                }
            }
            if store.get(LAYOUT_KEY, IDENTITY_LIMIT)? != identity {
                return Err(Error::new(libc::EINVAL, "concurrent BOS layout mismatch"));
            }
        }
        MultiBucketBackend::with_layout(entries, true)
    }

    /// Normal startup performs GET only. Initialization may resume after partial
    /// marker creation. A conflicting or preoccupied target is never claimed.
    pub fn open(self, initialize: bool) -> Result<MultiBucketBackend> {
        self.open_internal(initialize, None)
    }

    /// Open the same five-bucket layout under the kernel KEP dialect.
    /// `tree_gran` is required to initialize; on an already-initialized
    /// prefix it is adopted from the stored identity unless the caller pins
    /// it, in which case a mismatch fails closed.
    pub fn open_kep(
        mut self,
        initialize: bool,
        tree_gran: Option<u32>,
    ) -> Result<(MultiBucketBackend, KepDialect, u64)> {
        self.validate_structure()?;
        let layout_epoch = self.layout_epoch;
        let gran = match tree_gran {
            Some(gran) => gran,
            None => {
                if initialize {
                    return Err(Error::new(
                        libc::EINVAL,
                        "kernel KEP layout initialization requires tree_gran",
                    ));
                }
                let mut probe = S3Backend::new(self.targets[0].s3.clone())?;
                probe.sharded = true;
                let stored = probe.get(LAYOUT_KEY, IDENTITY_LIMIT).map_err(|error| {
                    Error::new(
                        error.code,
                        format!(
                            "kernel KEP layout is not initialized in {}: {error}",
                            self.targets[0].s3.bucket
                        ),
                    )
                })?;
                parse_kep_tree_gran(&stored)?
            }
        };
        if gran == 0 {
            return Err(Error::new(libc::EINVAL, "tree_gran must be nonzero"));
        }
        let dialect = KepDialect {
            record_version: 1,
            tree_gran: gran,
        };
        let backend = self.open_internal(initialize, Some(dialect))?;
        Ok((backend, dialect, layout_epoch))
    }
}

/// Read the pinned `tree_gran` out of a stored layout identity. A native
/// (4-tuple) identity, an unknown dialect, an unsupported record version or a
/// malformed identity all fail closed.
fn parse_kep_tree_gran(identity: &[u8]) -> Result<u32> {
    let value: serde_json::Value = serde_json::from_slice(identity)
        .map_err(|_| Error::new(libc::EINVAL, "malformed BOS layout identity"))?;
    let parts = value
        .as_array()
        .ok_or_else(|| Error::new(libc::EINVAL, "malformed BOS layout identity"))?;
    if parts.len() == 4 {
        return Err(Error::new(
            libc::EINVAL,
            "BOS prefix carries a native layout identity; the kernel KEP \
             exporter requires a kernel-kep-v1 prefix",
        ));
    }
    if parts.len() != 5 {
        return Err(Error::new(libc::EINVAL, "malformed BOS layout identity"));
    }
    let dialect = parts[4]
        .as_object()
        .ok_or_else(|| Error::new(libc::EINVAL, "malformed BOS layout dialect"))?;
    if dialect.get("dialect").and_then(|v| v.as_str()) != Some(KEP_DIALECT) {
        return Err(Error::new(
            libc::EINVAL,
            "BOS prefix carries an unknown checkpoint dialect",
        ));
    }
    if dialect.get("record_version").and_then(|v| v.as_u64()) != Some(1) {
        return Err(Error::new(
            libc::EOPNOTSUPP,
            "BOS layout pins an unsupported KEP record version",
        ));
    }
    dialect
        .get("tree_gran")
        .and_then(|v| v.as_u64())
        .and_then(|gran| u32::try_from(gran).ok())
        .filter(|gran| *gran != 0)
        .ok_or_else(|| Error::new(libc::EINVAL, "BOS layout identity lacks tree_gran"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn layout() -> Value {
        let targets: Vec<_> = (0..5)
            .map(|i| {
                json!({
                    "role": if i == 1 { "metadata-data" } else { "data" },
                    "prefix": "dtfs/live",
                    "bucket": format!("dtfs-bucket-{i}"),
                    "endpoint": "https://s3.example.invalid",
                    "region": "us-east-1",
                    "access_key_env": "AK",
                    "secret_key_env": "SK",
                })
            })
            .collect();
        json!({"layout_epoch": 1, "targets": targets})
    }

    fn identity(value: Value) -> Result<Vec<u8>> {
        serde_json::from_value::<LayoutConfig>(value)?.validate_with(None)
    }

    #[test]
    fn the_kep_dialect_is_part_of_the_layout_identity() {
        let data = layout();
        let native = identity(data.clone()).unwrap();
        let mut config: LayoutConfig = serde_json::from_value(data).unwrap();
        let kep = config
            .identity_bytes(Some(&KepDialect {
                record_version: 1,
                tree_gran: 1 << 20,
            }))
            .unwrap();
        assert_ne!(native, kep);
        let text = String::from_utf8(kep.clone()).unwrap();
        assert!(text.contains("kernel-kep-v1"));
        assert!(text.contains("\"tree_gran\":1048576"));
        // Roundtrip the pinned gran and fail closed on every mismatch.
        assert_eq!(parse_kep_tree_gran(&kep).unwrap(), 1 << 20);
        assert_eq!(
            parse_kep_tree_gran(&native).unwrap_err().code,
            libc::EINVAL
        );
        let mut wrong_dialect: serde_json::Value = serde_json::from_slice(&kep).unwrap();
        wrong_dialect[4]["dialect"] = json!("someone-else");
        assert_eq!(
            parse_kep_tree_gran(&serde_json::to_vec(&wrong_dialect).unwrap())
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        let mut wrong_version: serde_json::Value = serde_json::from_slice(&kep).unwrap();
        wrong_version[4]["record_version"] = json!(2);
        assert_eq!(
            parse_kep_tree_gran(&serde_json::to_vec(&wrong_version).unwrap())
                .unwrap_err()
                .code,
            libc::EOPNOTSUPP
        );
        let mut zero_gran: serde_json::Value = serde_json::from_slice(&kep).unwrap();
        zero_gran[4]["tree_gran"] = json!(0);
        assert!(parse_kep_tree_gran(&serde_json::to_vec(&zero_gran).unwrap()).is_err());
        // Initialization cannot proceed without a gran; no S3 call happens.
        let mut config: LayoutConfig = serde_json::from_value(layout()).unwrap();
        let error = match config.open_kep(true, None) {
            Ok(_) => panic!("initialization without a gran must be refused"),
            Err(error) => error,
        };
        assert_eq!(error.code, libc::EINVAL);
    }

    #[test]
    fn reordering_and_credential_rotation_preserve_shards() {
        let mut data = layout();
        let expected = identity(data.clone()).unwrap();
        data["targets"].as_array_mut().unwrap().reverse();
        data["targets"][1]["access_key_env"] = json!("ROTATED_AK");
        assert_eq!(identity(data).unwrap(), expected);
    }

    #[test]
    fn conflicting_layouts_and_ambiguous_names_fail_closed() {
        let mut data = layout();
        let expected = identity(data.clone()).unwrap();
        data["targets"][4]["bucket"] = json!("other-unique-bucket");
        assert_ne!(identity(data).unwrap(), expected);
        for (field, value) in [
            ("prefix", "dtfs/../other"),
            ("prefix", "dtfs"),
            ("prefix", "other/"),
            ("prefix", "dtfs/other"),
            ("role", "metadata-data"),
            ("bucket", "dtfs-bucket-0"),
            ("endpoint", "https://example.invalid/other"),
        ] {
            let mut data = layout();
            data["targets"][3][field] = json!(value);
            assert!(identity(data).is_err(), "{field}={value}");
        }
    }
}
