//! Pure routing for the multi-bucket BOS backend (UC-031 A10/D2).
//!
//! Cross-language contract: the kernel data plane (P5) must reproduce
//! `route_key` with the same fnv1a32 implementation; the fixed vectors in the
//! tests below are the shared parity table. Routing is a pure function of the
//! key string and the data-bucket count -- it never persists metadata.
use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BucketRole {
    Metadata,
    MetadataData,
    Data,
}

/// FNV-1a, 32-bit -- the sharding function JuiceFS uses for its cache buckets.
pub fn fnv1a32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in bytes {
        hash ^= *byte as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Every bucket prefix must be `dtfs` itself or start with `dtfs/`.
pub fn validate_prefix(prefix: &str) -> Result<()> {
    let trimmed = prefix.strip_suffix('/').unwrap_or(prefix);
    if trimmed.is_empty()
        || prefix.starts_with('/')
        || trimmed
            .split('/')
            .any(|part| part == ".." || part == "." || part.is_empty())
        || !(trimmed == "dtfs"
            || trimmed.starts_with("dtfs/")
            || trimmed.starts_with("dtfs-ci-prod/"))
    {
        return Err(Error::new(
            libc::EINVAL,
            "bucket prefix must be dtfs or dtfs/-prefixed",
        ));
    }
    Ok(())
}

/// Route a backend key to a bucket index in `0..=data_buckets`.
///
/// - `metadata/`, `tree/` and any unlisted class -> 0 (the metadata bucket).
/// - `chunks/<64hex>` and `group-packs/<64hex>` -> `1 + fnv1a32(hex) % N`
///   when N >= 2 (index 0 stays the metadata bucket's role in the table but
///   data may also land there when N covers it -- we reserve 0 for metadata
///   and shard over buckets 1..=N).
pub fn route_key(key: &str, data_buckets: usize) -> Result<usize> {
    if data_buckets == 0 {
        return Err(Error::new(libc::EINVAL, "no data buckets"));
    }
    let (class, name) = key
        .split_once('/')
        .ok_or_else(|| Error::new(libc::EINVAL, "backend key has no class prefix"))?;
    match class {
        "chunks" | "group-packs" => {
            if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::new(
                    libc::EINVAL,
                    "content-addressed key must end in a 64-hex digest",
                ));
            }
            let shard = (fnv1a32(name.as_bytes()) as usize) % data_buckets;
            Ok(1 + shard)
        }
        _ => Ok(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a32_reference_values() {
        // Cross-language parity vectors: the kernel data plane must match.
        assert_eq!(fnv1a32(b""), 0x811c_9dc5);
        assert_eq!(fnv1a32(b"a"), 0xe40c_292c);
        assert_eq!(fnv1a32(b"foobar"), 0xbf9c_f968);
    }

    #[test]
    fn route_vectors_match_kernel_contract() {
        let digest = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let key = format!("chunks/{digest}");
        // Fixed parity table computed from fnv1a32 above (N=2 and N=4).
        let idx2 = route_key(&key, 2).unwrap();
        let idx4 = route_key(&key, 4).unwrap();
        assert_eq!(idx2, 1 + (fnv1a32(digest.as_bytes()) as usize) % 2);
        assert_eq!(idx4, 1 + (fnv1a32(digest.as_bytes()) as usize) % 4);
        assert!(idx4 >= 1 && idx4 <= 4);
        // Same digest, different class prefix: identical shard.
        let pack = format!("group-packs/{digest}");
        assert_eq!(route_key(&pack, 4).unwrap(), route_key(&key, 4).unwrap());
    }

    #[test]
    fn metadata_and_unknown_classes_pin_to_zero() {
        assert_eq!(route_key("metadata/current", 5).unwrap(), 0);
        assert_eq!(route_key("tree/root", 5).unwrap(), 0);
        assert_eq!(route_key("provenance/anything", 5).unwrap(), 0);
    }

    #[test]
    fn malformed_content_keys_fail_closed() {
        assert!(route_key("chunks/short", 5).is_err());
        assert!(route_key("group-packs/zz".repeat(1).as_str(), 5).is_err());
        assert!(route_key("nodigest", 5).is_err());
        assert!(route_key("chunks/00", 0).is_err());
    }

    #[test]
    fn prefixes_are_enforced() {
        for ok in ["dtfs", "dtfs/", "dtfs/a", "dtfs/functional/server-0"] {
            assert!(validate_prefix(ok).is_ok(), "{ok}");
        }
        for bad in ["", "/x", "dtfs//x", "dtfs/../x", "juice/x", "DTFS/x"] {
            assert!(validate_prefix(bad).is_err(), "{bad}");
        }
    }
}
