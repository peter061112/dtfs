//! Pure helpers for the `.csidata` PV layout (prd/csidata-pv-design.md).
//!
//! The inline provisioner that watches PVCs and creates PV objects inside the
//! DaemonSet is the next batch; this module fixes its naming/mapping contract
//! and is unit tested independently of any cluster API.
#![allow(dead_code)] // entry points land here before the inline provisioner wires them.

use std::collections::BTreeMap;
use std::path::PathBuf;

pub const ID8_LEN: usize = 8;
pub const ID8_ALPHABET: &[u8; 62] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
/// Bounded re-draw count when an id8 (or its directory) is already taken.
pub const ID8_ATTEMPTS: usize = 32;
pub const CSIDATA_ROOT: &str = "/.csidata";
pub const CSIDATA_PREFIX: &str = "csidata:";
pub const PV_NAME_MAX: usize = 63;
pub const PV_BASE_MAX: usize = 24;

/// `id8` is exactly eight ASCII letters/digits (62^8 space).
pub fn is_id8(s: &str) -> bool {
    s.len() == ID8_LEN && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Kubernetes DNS-1123 label: lowercase alphanumerics and `-`, alphanumeric
/// at both ends, at most 63 characters.
pub fn is_dns1123_label(s: &str) -> bool {
    if s.is_empty() || s.len() > 63 {
        return false;
    }
    let b = s.as_bytes();
    (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Kubernetes DNS-1123 subdomain (PVC `metadata.name`): dot-separated
/// DNS-1123 labels, total length at most 253. PVC names are subdomains, not
/// single labels, so dotted names are legal.
pub fn is_dns1123_subdomain(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(is_dns1123_label)
}

/// Backend directory for an id8: `/.csidata/<id8>`.
pub fn volume_dir(id8: &str) -> Option<String> {
    is_id8(id8).then(|| format!("{CSIDATA_ROOT}/{id8}"))
}

/// CSI volume handle for an id8: `csidata:<id8>`.
pub fn volume_id(id8: &str) -> Option<String> {
    is_id8(id8).then(|| format!("{CSIDATA_PREFIX}{id8}"))
}

/// Build an id8 from an injected byte source (`rng`).
pub fn id8_from_bytes(mut next: impl FnMut() -> u8) -> String {
    (0..ID8_LEN)
        .map(|_| ID8_ALPHABET[(next() as usize) % ID8_ALPHABET.len()] as char)
        .collect()
}

/// Draw an id8 that `exists` reports free, re-drawing on conflicts. The
/// caller supplies both the random byte source and the existence probe
/// (registry plus backend directory), so this stays deterministic in tests.
pub fn allocate_id8(
    mut exists: impl FnMut(&str) -> bool,
    mut next: impl FnMut() -> u8,
) -> Result<String, String> {
    for _ in 0..ID8_ATTEMPTS {
        let id8 = id8_from_bytes(&mut next);
        if !exists(&id8) {
            return Ok(id8);
        }
    }
    Err(format!(
        "could not allocate an unused id8 within {ID8_ATTEMPTS} attempts"
    ))
}

/// PV name: `dtfs` + `<base>` + `<id8lower>`, where `<base>` is the PVC name
/// stripped of non-alphanumerics and truncated to 24 characters. The result
/// is lowercase `[a-z0-9]` only (DNS-1123) and never exceeds 63 characters.
pub fn pv_name(pvc_name: &str, id8: &str) -> Result<String, String> {
    if !is_dns1123_subdomain(pvc_name) {
        return Err(format!("invalid PVC name: {pvc_name:?}"));
    }
    if !is_id8(id8) {
        return Err(format!("invalid id8: {id8:?}"));
    }
    // DNS-1123 subdomains always contain an alphanumeric, so base is
    // non-empty; dots and hyphens are dropped by the filter.
    let base: String = pvc_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .take(PV_BASE_MAX)
        .collect();
    let name = format!("dtfs{base}{}", id8.to_ascii_lowercase());
    if name.len() > PV_NAME_MAX
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(format!("invalid PV name: {name:?}"));
    }
    Ok(name)
}

/// StorageClass parameters for `.csidata` mode. Explicit user parameters
/// override these defaults when rendered.
pub fn default_storage_class_parameters() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("csidata".into(), "true".into()),
        ("driver".into(), "kernel".into()),
        ("snap-from".into(), String::new()),
    ])
}

/// Bind profile names are `[A-Za-z0-9_-]{1,64}` (no path separators or whitespace).
pub fn is_valid_bind_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Canonical absolute non-root path: no empty or `.` segments, no `..`, no
/// trailing slash, no NUL bytes.
pub fn canonical_absolute_path(path: &str) -> Option<String> {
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

/// Parse administrator-owned `DTFS_CSI_BIND_PROFILES` (`name=/abs/path/.csidata,...`).
/// Rejects malformed entries, invalid names, non-canonical/traversal paths and duplicates.
pub fn parse_bind_profiles(raw: &str) -> Result<BTreeMap<String, PathBuf>, String> {
    let mut profiles = BTreeMap::new();
    if raw.trim().is_empty() {
        return Ok(profiles);
    }
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err("DTFS_CSI_BIND_PROFILES contains an empty entry".into());
        }
        let (name, path) = entry
            .split_once('=')
            .ok_or_else(|| "DTFS_CSI_BIND_PROFILES entries must be name=/abs/path".to_string())?;
        let name = name.trim();
        let path = path.trim();
        if !is_valid_bind_profile_name(name) {
            return Err(format!(
                "invalid bind profile name {name:?}; expected [A-Za-z0-9_-]{{1,64}}"
            ));
        }
        if canonical_absolute_path(path).as_deref() != Some(path) {
            return Err(format!(
                "bind profile {name:?} path must be a canonical absolute non-root path: {path:?}"
            ));
        }
        if profiles
            .insert(name.to_owned(), PathBuf::from(path))
            .is_some()
        {
            return Err(format!(
                "duplicate bind profile name {name:?} in DTFS_CSI_BIND_PROFILES"
            ));
        }
    }
    Ok(profiles)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_profiles_parse_valid_and_reject_malformed() {
        let parsed =
            parse_bind_profiles("ephemeral=/srv/dtfs/.csidata, bos=/srv/dtfs-bos/.csidata")
                .unwrap();
        assert_eq!(
            parsed.get("ephemeral"),
            Some(&PathBuf::from("/srv/dtfs/.csidata"))
        );
        assert_eq!(
            parsed.get("bos"),
            Some(&PathBuf::from("/srv/dtfs-bos/.csidata"))
        );
        assert!(parse_bind_profiles("").unwrap().is_empty());
        assert!(parse_bind_profiles("   ").unwrap().is_empty());
        for bad in [
            "bos",
            "bos=",
            "=path",
            "bad/name=/srv/dtfs/.csidata",
            "bad.name=/srv/dtfs/.csidata",
            "bos=relative/path",
            "bos=/",
            "bos=/srv/../etc",
            "bos=/srv/dtfs/.csidata/",
            "bos=/srv/dtfs/.csidata,",
            "bos=/srv/dtfs/.csidata,bos=/srv/dtfs-bos/.csidata",
        ] {
            assert!(parse_bind_profiles(bad).is_err(), "{bad:?}");
        }
    }

    fn bytes_from(values: &[u8]) -> impl FnMut() -> u8 + '_ {
        let mut i = 0;
        move || {
            let v = values[i % values.len()];
            i += 1;
            v
        }
    }

    #[test]
    fn id8_is_eight_alnum_and_covers_the_full_alphabet() {
        let all: Vec<u8> = (0..62).collect();
        let id8 = id8_from_bytes(bytes_from(&all[..ID8_LEN]));
        assert_eq!(id8, "ABCDEFGH");
        assert!(is_id8(&id8));
        // Uppercase, lowercase and digits are all reachable.
        let mixed = id8_from_bytes(bytes_from(&[0, 26, 52, 61, 25, 51, 9, 60]));
        assert_eq!(mixed, "Aa09ZzJ8");
        assert!(is_id8(&mixed));
        for bad in [
            "",
            "abcdefg",
            "abcdefghi",
            "abcd-efg",
            "abcd efg",
            "abcdéfg",
        ] {
            assert!(!is_id8(bad), "{bad:?} must not be an id8");
        }
    }

    #[test]
    fn volume_dir_and_handle_map_both_ways() {
        assert_eq!(
            volume_dir("Kf7QaZ2m").as_deref(),
            Some("/.csidata/Kf7QaZ2m")
        );
        assert_eq!(volume_id("Kf7QaZ2m").as_deref(), Some("csidata:Kf7QaZ2m"));
        assert_eq!(volume_dir("bad-id8"), None);
        assert_eq!(volume_id("short"), None);
    }

    #[test]
    fn allocator_redraws_on_conflicts_and_bounds_attempts() {
        let mut draws = bytes_from(&[9, 9, 9, 9, 9, 9, 9, 9, 10, 10, 10, 10, 10, 10, 10, 10]);
        let first = id8_from_bytes(bytes_from(&[9; 8]));
        let second = id8_from_bytes(bytes_from(&[10; 8]));
        assert_ne!(first, second);
        let mut seen = 0;
        let id8 = allocate_id8(
            |candidate| {
                seen += 1;
                candidate != second
            },
            &mut draws,
        )
        .unwrap();
        assert_eq!(id8, second);
        assert_eq!(seen, 2, "one conflict must force exactly one re-draw");
        let mut attempts = 0;
        let err = allocate_id8(
            |_| {
                attempts += 1;
                true
            },
            bytes_from(&[1]),
        )
        .unwrap_err();
        assert!(err.contains("32"), "{err}");
        assert_eq!(attempts, ID8_ATTEMPTS);
    }

    #[test]
    fn pv_name_is_lowercase_alnum_bounded_and_ends_with_id8lower() {
        assert_eq!(
            pv_name("build-cache", "Kf7QaZ2m").unwrap(),
            "dtfsbuildcachekf7qaz2m"
        );
        assert_eq!(pv_name("a-b-c", "ABCDEF12").unwrap(), "dtfsabcabcdef12");
        // PVC names are DNS-1123 subdomains: dots are legal and stripped
        // from the PV base.
        assert_eq!(pv_name("a.b", "AbCdEf12").unwrap(), "dtfsababcdef12");
        assert_eq!(
            pv_name("data.cache", "AbCdEf12").unwrap(),
            "dtfsdatacacheabcdef12"
        );
        // >63 characters overall is legal when each label is a valid label.
        let dotted = format!("{}.{}", "a".repeat(32), "b".repeat(32));
        assert_eq!(dotted.len(), 65);
        let name = pv_name(&dotted, "AbCdEf12").unwrap();
        assert_eq!(name.len(), 4 + PV_BASE_MAX + ID8_LEN);
        assert!(name.len() <= PV_NAME_MAX);
        assert!(name.ends_with("abcdef12"));
        assert!(name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
        let long = "a".repeat(63);
        assert_eq!(
            pv_name(&long, "AbCdEf12").unwrap(),
            format!("dtfs{}{}", "a".repeat(PV_BASE_MAX), "abcdef12")
        );
    }

    #[test]
    fn pv_name_rejects_invalid_pvc_names_and_id8() {
        let overlong_label = "a".repeat(64);
        let overlong_name = format!("{}.{}", "a".repeat(127), "b".repeat(127));
        for pvc in [
            "",
            "-x",
            "x-",
            "UPPER",
            "a_b",
            "a b",
            "a..b",
            ".a",
            "a.",
            overlong_label.as_str(),
            overlong_name.as_str(),
        ] {
            assert!(pv_name(pvc, "AbCdEf12").is_err(), "PVC {pvc:?}");
        }
        for id8 in ["", "abcdefg", "abcdefghi", "abcd-efg", "abcd efg"] {
            assert!(pv_name("build-cache", id8).is_err(), "id8 {id8:?}");
        }
    }

    #[test]
    fn dns1123_subdomain_accepts_dotted_pvc_names() {
        for ok in ["a", "a-b", "a.b", "data.cache", "0.1", "a.b-c.d"] {
            assert!(is_dns1123_subdomain(ok), "{ok:?}");
        }
        for bad in ["", ".a", "a.", "a..b", "-a.b", "a.b-", "A.b", "a_b"] {
            assert!(!is_dns1123_subdomain(bad), "{bad:?}");
        }
    }

    #[test]
    fn dns1123_label_matches_kubernetes_rules() {
        for ok in ["a", "a-b", "0", "build-cache", &"a".repeat(63)] {
            assert!(is_dns1123_label(ok), "{ok:?}");
        }
        for bad in ["", "-a", "a-", "A", "a.b", "a_b", "a b", &"a".repeat(64)] {
            assert!(!is_dns1123_label(bad), "{bad:?}");
        }
    }

    #[test]
    fn storage_class_defaults_are_the_frozen_csidata_contract() {
        let params = default_storage_class_parameters();
        assert_eq!(params.get("csidata").map(String::as_str), Some("true"));
        assert_eq!(params.get("driver").map(String::as_str), Some("kernel"));
        assert_eq!(params.get("snap-from").map(String::as_str), Some(""));
    }
}
