//! S3 addressing (Path-Style & Virtual-Host-Style), POSIX-safe bucket/key
//! validation, directory-marker mapping, and RFC 3986 URI encoding helpers.

use crate::error::S3Error;
use http::{HeaderMap, Uri};
use std::collections::BTreeMap;

/// Extracts the effective `Host` / HTTP/2 `:authority` value for addressing and SigV4.
pub fn effective_host<'a>(headers: &'a HeaderMap, uri: &'a Uri) -> Option<&'a str> {
    if let Some(h) = headers.get(http::header::HOST).and_then(|v| v.to_str().ok()) {
        if !h.is_empty() {
            return Some(h);
        }
    }
    uri.authority().map(|a| a.as_str())
}

/// Maximum total byte length of an S3 object key (AWS S3 limit).
pub const MAX_KEY_BYTES: usize = 1024;
/// Maximum byte length of a single POSIX path component.
pub const MAX_SEGMENT_BYTES: usize = 255;

/// Resolved target of an incoming S3 HTTP request mapped onto the DTFS namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedTarget {
    /// Service-level endpoint (`GET /` for `ListBuckets`).
    Service,
    /// Bucket-level endpoint (`/<bucket>`, `/<bucket>/`, or `<bucket>.<domain>/`).
    Bucket { bucket: String, dtfs_root: String },
    /// Object-level endpoint (including explicit trailing-slash directory markers).
    Object {
        bucket: String,
        key: String,
        dtfs_path: String,
        is_dir_marker: bool,
    },
}

impl ResolvedTarget {
    pub fn bucket(&self) -> Option<&str> {
        match self {
            Self::Service => None,
            Self::Bucket { bucket, .. } | Self::Object { bucket, .. } => Some(bucket),
        }
    }

    pub fn key(&self) -> Option<&str> {
        match self {
            Self::Object { key, .. } => Some(key),
            _ => None,
        }
    }

    pub fn dtfs_path(&self) -> Option<&str> {
        match self {
            Self::Service => None,
            Self::Bucket { dtfs_root, .. } => Some(dtfs_root),
            Self::Object { dtfs_path, .. } => Some(dtfs_path),
        }
    }
}

/// Returns `true` for internal DTFS reserved root names that must never be
/// exposed as S3 buckets.
pub fn is_reserved_bucket(bucket: &str) -> bool {
    bucket == ".csidata" || bucket.starts_with(".dtfs")
}

/// Validates an S3 bucket name: 3..=63 chars, DNS-safe lowercase ASCII letters,
/// digits, `-`, and `.`, rejecting leading/trailing `-` or `.`, `..`, and
/// reserved names (`.csidata`, `.dtfs*`).
pub fn validate_bucket_name(bucket: &str) -> Result<(), S3Error> {
    if is_reserved_bucket(bucket) {
        return Err(S3Error::invalid_bucket_name(format!(
            "Bucket name '{bucket}' is reserved"
        )));
    }
    let bytes = bucket.as_bytes();
    if !(3..=63).contains(&bytes.len()) {
        return Err(S3Error::invalid_bucket_name(
            "Bucket name length must be between 3 and 63 characters",
        ));
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(S3Error::invalid_bucket_name(
            "Bucket name must start with a lowercase letter or digit",
        ));
    }
    let last = bytes[bytes.len() - 1];
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return Err(S3Error::invalid_bucket_name(
            "Bucket name must end with a lowercase letter or digit",
        ));
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.') {
            return Err(S3Error::invalid_bucket_name(
                "Bucket name may only contain lowercase letters, digits, '-', and '.'",
            ));
        }
    }
    if bucket.contains("..") {
        return Err(S3Error::invalid_bucket_name(
            "Bucket name must not contain adjacent periods '..'",
        ));
    }
    Ok(())
}

/// Validates an S3 object key for lossless POSIX path mapping.
///
/// Returns `Ok(true)` if the key is a valid trailing-slash directory marker
/// (e.g. `"a/b/"`), `Ok(false)` for a regular object key, or `Err(S3Error)`
/// if the key contains empty segments (`//`), `.`, `..`, `\0`, segments > 255 B,
/// or exceeds 1024 bytes.
pub fn validate_key(key: &str) -> Result<bool, S3Error> {
    if key.is_empty() {
        return Err(S3Error::invalid_argument("Object key must not be empty"));
    }
    if key.len() > MAX_KEY_BYTES {
        return Err(S3Error::key_too_long(format!(
            "Object key exceeds maximum length of {MAX_KEY_BYTES} bytes"
        )));
    }
    if key.as_bytes().contains(&0) {
        return Err(S3Error::invalid_argument(
            "Object key must not contain NUL bytes",
        ));
    }
    let (effective, is_dir_marker) = if let Some(stripped) = key.strip_suffix('/') {
        if stripped.is_empty() {
            return Err(S3Error::invalid_argument(
                "Object key must not be a bare slash",
            ));
        }
        (stripped, true)
    } else {
        (key, false)
    };
    for seg in effective.split('/') {
        if seg.is_empty() {
            return Err(S3Error::invalid_argument(
                "Object key must not contain empty path segments",
            ));
        }
        if seg == "." || seg == ".." {
            return Err(S3Error::invalid_argument(
                "Object key must not contain '.' or '..' segments",
            ));
        }
        if seg.len() > MAX_SEGMENT_BYTES {
            return Err(S3Error::key_too_long(format!(
                "Object key path segment exceeds {MAX_SEGMENT_BYTES} bytes"
            )));
        }
    }
    Ok(is_dir_marker)
}

/// Resolves an HTTP `Host` header and raw request URI path into a `ResolvedTarget`
/// using Virtual-Host-Style (`<bucket>.<domain>`) when matching `vhost_domains`,
/// otherwise falling back to Path-Style (`/<bucket>/<key>`).
pub fn resolve_address(
    host: Option<&str>,
    raw_path: &str,
    vhost_domains: &[String],
    root_prefix: &str,
    bucket_aliases: &BTreeMap<String, String>,
) -> Result<ResolvedTarget, S3Error> {
    let path_only = raw_path.split_once('?').map_or(raw_path, |(p, _)| p);
    if !path_only.starts_with('/') {
        return Err(S3Error::invalid_argument("Request path must start with '/'"));
    }
    let decoded_path = percent_decode_utf8(path_only)?;
    if decoded_path.as_bytes().contains(&0) {
        return Err(S3Error::invalid_argument(
            "Request path must not contain NUL bytes",
        ));
    }

    if let Some(vhost_bucket) = extract_vhost_bucket(host, vhost_domains) {
        validate_bucket_name(&vhost_bucket)?;
        let dtfs_root = resolve_bucket_root(&vhost_bucket, root_prefix, bucket_aliases);
        let key = &decoded_path[1..];
        if key.is_empty() {
            return Ok(ResolvedTarget::Bucket {
                bucket: vhost_bucket,
                dtfs_root,
            });
        }
        let is_dir_marker = validate_key(key)?;
        let dtfs_path = join_dtfs_path(&dtfs_root, key, is_dir_marker);
        return Ok(ResolvedTarget::Object {
            bucket: vhost_bucket,
            key: key.to_owned(),
            dtfs_path,
            is_dir_marker,
        });
    }

    // Path-style addressing: `/`, `/<bucket>`, `/<bucket>/`, `/<bucket>/<key>`.
    let trimmed = &decoded_path[1..];
    if trimmed.is_empty() {
        return Ok(ResolvedTarget::Service);
    }
    let (bucket, key) = trimmed.split_once('/').unwrap_or((trimmed, ""));
    validate_bucket_name(bucket)?;
    let dtfs_root = resolve_bucket_root(bucket, root_prefix, bucket_aliases);
    if key.is_empty() {
        return Ok(ResolvedTarget::Bucket {
            bucket: bucket.to_owned(),
            dtfs_root,
        });
    }
    let is_dir_marker = validate_key(key)?;
    let dtfs_path = join_dtfs_path(&dtfs_root, key, is_dir_marker);
    Ok(ResolvedTarget::Object {
        bucket: bucket.to_owned(),
        key: key.to_owned(),
        dtfs_path,
        is_dir_marker,
    })
}

/// Strips an optional `:port` suffix from a `Host` header value (returning `""` for IPv6 literals).
pub fn strip_host_port(host: &str) -> &str {
    let trimmed = host.trim();
    if trimmed.starts_with('[') {
        // IPv6 literal, never a virtual-host domain.
        return "";
    }
    match trimmed.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => trimmed,
    }
}

/// Extracts the virtual-host bucket prefix from `host` if it matches one of
/// `vhost_domains` (preferring the longest configured domain suffix).
pub fn extract_vhost_bucket(host: Option<&str>, vhost_domains: &[String]) -> Option<String> {
    let host_raw = host?;
    let hostname = strip_host_port(host_raw).to_ascii_lowercase();
    if hostname.is_empty() {
        return None;
    }
    // Prefer the longest matching configured domain suffix.
    let mut best: Option<(usize, String)> = None;
    for domain in vhost_domains {
        let d = domain.trim().trim_start_matches('.').to_ascii_lowercase();
        if d.is_empty() || hostname == d {
            continue;
        }
        if hostname.len() > d.len() + 1 && hostname.ends_with(&d) {
            let prefix_len = hostname.len() - d.len();
            if hostname.as_bytes()[prefix_len - 1] == b'.' {
                let candidate = &hostname[..prefix_len - 1];
                if !candidate.is_empty() {
                    let replace = best.as_ref().map_or(true, |(len, _)| d.len() > *len);
                    if replace {
                        best = Some((d.len(), candidate.to_owned()));
                    }
                }
            }
        }
    }
    best.map(|(_, b)| b)
}

fn normalize_root_prefix(root_prefix: &str) -> String {
    let trimmed = root_prefix.trim();
    if trimmed.is_empty() || trimmed == "/" {
        "/".to_owned()
    } else {
        let with_slash = if trimmed.starts_with('/') {
            trimmed.to_owned()
        } else {
            format!("/{trimmed}")
        };
        let stripped = with_slash.trim_end_matches('/');
        if stripped.is_empty() {
            "/".to_owned()
        } else {
            stripped.to_owned()
        }
    }
}

fn resolve_bucket_root(
    bucket: &str,
    root_prefix: &str,
    bucket_aliases: &BTreeMap<String, String>,
) -> String {
    if let Some(alias) = bucket_aliases.get(bucket) {
        return normalize_root_prefix(alias);
    }
    let root = normalize_root_prefix(root_prefix);
    if root == "/" {
        format!("/{bucket}")
    } else {
        format!("{root}/{bucket}")
    }
}

fn join_dtfs_path(dtfs_root: &str, key: &str, is_dir_marker: bool) -> String {
    let effective = if is_dir_marker {
        key.strip_suffix('/').unwrap_or(key)
    } else {
        key
    };
    if dtfs_root == "/" {
        format!("/{effective}")
    } else {
        format!("{dtfs_root}/{effective}")
    }
}

/// Parses an `x-amz-copy-source` / `x-oss-copy-source` / `x-cos-copy-source` /
/// `x-bce-copy-source` header value into `(source_bucket, source_key)`.
///
/// Rejects `?versionId=` with `501 NotImplemented`, supports standard
/// `/bucket/key`, `bucket/key`, Tencent COS `<bucket>.cos.<region>.myqcloud.com/<key>`,
/// and `http(s)://<host>/<bucket>/<key>` forms, URL-decodes the bucket and key,
/// and validates both bucket name and object key.
pub fn parse_copy_source(raw: &str) -> Result<(String, String), S3Error> {
    parse_copy_source_with_domains(raw, &[])
}

/// Virtual-host-aware variant of [`parse_copy_source`] that also recognizes
/// `<bucket>.<vhost_domain>/<key>` copy sources (e.g. Tencent COS `x-cos-copy-source`).
pub fn parse_copy_source_with_domains(
    raw: &str,
    vhost_domains: &[String],
) -> Result<(String, String), S3Error> {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let (path_part, query_part) = match without_scheme.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_scheme, None),
    };
    if let Some(q) = query_part {
        for pair in q.split('&') {
            let k = pair.split_once('=').map_or(pair, |(k, _)| k);
            if k == "versionId" {
                return Err(S3Error::not_implemented(
                    "Object versioning (versionId in copy-source) is not implemented",
                ));
            }
        }
    }

    let (bucket, key) = if let Some(stripped) = path_part.strip_prefix('/') {
        let (b_raw, k_raw) = stripped.split_once('/').ok_or_else(|| {
            S3Error::invalid_argument("copy-source must be formatted as /bucket/key")
        })?;
        (percent_decode_utf8(b_raw)?, percent_decode_utf8(k_raw)?)
    } else {
        let (first_raw, rest_raw) = path_part.split_once('/').ok_or_else(|| {
            S3Error::invalid_argument("copy-source must be formatted as /bucket/key")
        })?;
        if let Some(vhost_bucket) = extract_vhost_bucket(Some(first_raw), vhost_domains) {
            (vhost_bucket, percent_decode_utf8(rest_raw)?)
        } else if let Some((cos_bucket, _)) = first_raw.split_once(".cos.") {
            // Tencent COS SDK always formats x-cos-copy-source as
            // `<bucket>.cos.<region>.myqcloud.com/<key>`.
            (
                percent_decode_utf8(cos_bucket)?,
                percent_decode_utf8(rest_raw)?,
            )
        } else if first_raw.contains(':') {
            // Host:port authority (e.g. `127.0.0.1:19940/bucket/key` or
            // `mybucket.127.0.0.1:19940/key` when not in `vhost_domains`).
            if let Some((b_raw, k_raw)) = rest_raw.split_once('/') {
                (percent_decode_utf8(b_raw)?, percent_decode_utf8(k_raw)?)
            } else {
                return Err(S3Error::invalid_argument(
                    "copy-source must be formatted as /bucket/key",
                ));
            }
        } else {
            (
                percent_decode_utf8(first_raw)?,
                percent_decode_utf8(rest_raw)?,
            )
        }
    };

    validate_bucket_name(&bucket)?;
    validate_key(&key)?;
    Ok((bucket, key))
}

/// Percent-decodes `%XX` sequences into raw bytes (strict: rejects truncated or
/// non-hex `%` escapes; does NOT convert `+` to space).
pub fn percent_decode_bytes(s: &str) -> Result<Vec<u8>, S3Error> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(S3Error::invalid_argument("Invalid percent-encoding"));
            }
            let hi = hex_nibble(bytes[i + 1])
                .ok_or_else(|| S3Error::invalid_argument("Invalid percent-encoding"))?;
            let lo = hex_nibble(bytes[i + 2])
                .ok_or_else(|| S3Error::invalid_argument("Invalid percent-encoding"))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Percent-decodes `%XX` sequences and validates UTF-8.
pub fn percent_decode_utf8(s: &str) -> Result<String, S3Error> {
    let bytes = percent_decode_bytes(s)?;
    String::from_utf8(bytes).map_err(|_| S3Error::invalid_argument("Invalid UTF-8 in URI"))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// RFC 3986 percent-encoding of arbitrary bytes.
/// Unreserved bytes (`A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~`) are preserved;
/// `/` is preserved only when `encode_slash == false`.
pub fn uri_encode_bytes(bytes: &[u8], encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/')
        {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// RFC 3986 URI encoding (encodes `/` as `%2F`).
pub fn uri_encode(s: &str) -> String {
    uri_encode_bytes(s.as_bytes(), true)
}

/// RFC 3986 URI path encoding (preserves `/`).
pub fn uri_encode_path(s: &str) -> String {
    uri_encode_bytes(s.as_bytes(), false)
}

/// Decodes an `application/x-www-form-urlencoded` query component: converts
/// unescaped `+` to ASCII space (`' '`), strictly decodes `%XX` escapes (so
/// `%2B` decodes to literal `'+'`), and validates UTF-8.
pub fn decode_query_component(s: &str) -> Result<String, S3Error> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(S3Error::invalid_argument("Invalid percent-encoding"));
                }
                let hi = hex_nibble(bytes[i + 1])
                    .ok_or_else(|| S3Error::invalid_argument("Invalid percent-encoding"))?;
                let lo = hex_nibble(bytes[i + 2])
                    .ok_or_else(|| S3Error::invalid_argument("Invalid percent-encoding"))?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| S3Error::invalid_argument("Invalid UTF-8 in query"))
}

/// Parses a raw HTTP query string (without leading `?`) into decoded `(key, value)` pairs,
/// decoding both form-encoded `+` (as space) and `%XX` percent-escapes.
pub fn parse_raw_query(query: &str) -> Result<Vec<(String, String)>, S3Error> {
    if query.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.push((decode_query_component(k)?, decode_query_component(v)?));
    }
    Ok(out)
}

/// Constructs an AWS SigV4 canonical query string from decoded `(key, value)` pairs:
/// RFC 3986-encodes every key and value, sorts lexicographically by `(encoded_key, encoded_value)`,
/// and joins as `k=v` separated by `&`.
pub fn canonical_query_string(params: &[(String, String)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (uri_encode(k), uri_encode(v)))
        .collect();
    encoded.sort();
    let mut out = String::new();
    for (idx, (k, v)) in encoded.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_bucket_names() {
        for ok in ["abc", "my-bucket-123", "a.b.c", "000", "test-bucket.v1"] {
            assert!(validate_bucket_name(ok).is_ok(), "should allow {ok}");
        }
        for bad in [
            "",
            "ab",
            &"a".repeat(64),
            "MyBucket",
            "-abc",
            "abc-",
            ".abc",
            "abc.",
            "a..b",
            "a_b",
            ".csidata",
            ".dtfs",
            ".dtfs-s3-staging",
        ] {
            assert!(validate_bucket_name(bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn path_style_and_vhost_style_resolution() {
        let domains = vec!["s3.dtfs.local".to_owned()];
        let aliases = BTreeMap::from([("workspace".to_owned(), "/work".to_owned())]);

        // Service root
        assert_eq!(
            resolve_address(Some("s3.dtfs.local:19940"), "/", &domains, "/", &aliases).unwrap(),
            ResolvedTarget::Service
        );

        // Path-style bucket (with and without trailing slash)
        assert_eq!(
            resolve_address(Some("s3.dtfs.local:19940"), "/mybucket", &domains, "/", &aliases)
                .unwrap(),
            ResolvedTarget::Bucket {
                bucket: "mybucket".into(),
                dtfs_root: "/mybucket".into(),
            }
        );
        assert_eq!(
            resolve_address(Some("127.0.0.1:19940"), "/mybucket/", &domains, "/", &aliases)
                .unwrap(),
            ResolvedTarget::Bucket {
                bucket: "mybucket".into(),
                dtfs_root: "/mybucket".into(),
            }
        );

        // Path-style object & directory marker
        assert_eq!(
            resolve_address(
                Some("127.0.0.1:19940"),
                "/mybucket/dir/hello%20world.txt",
                &domains,
                "/",
                &aliases,
            )
            .unwrap(),
            ResolvedTarget::Object {
                bucket: "mybucket".into(),
                key: "dir/hello world.txt".into(),
                dtfs_path: "/mybucket/dir/hello world.txt".into(),
                is_dir_marker: false,
            }
        );
        assert_eq!(
            resolve_address(
                Some("127.0.0.1:19940"),
                "/mybucket/a/b/",
                &domains,
                "/",
                &aliases,
            )
            .unwrap(),
            ResolvedTarget::Object {
                bucket: "mybucket".into(),
                key: "a/b/".into(),
                dtfs_path: "/mybucket/a/b".into(),
                is_dir_marker: true,
            }
        );

        // Virtual-host-style (case-insensitive, port stripped, dotted bucket)
        assert_eq!(
            resolve_address(
                Some("My.Bucket.S3.DTFS.LOCAL:19940"),
                "/sub/file.bin",
                &domains,
                "/data",
                &aliases,
            )
            .unwrap(),
            ResolvedTarget::Object {
                bucket: "my.bucket".into(),
                key: "sub/file.bin".into(),
                dtfs_path: "/data/my.bucket/sub/file.bin".into(),
                is_dir_marker: false,
            }
        );
        assert_eq!(
            resolve_address(
                Some("workspace.s3.dtfs.local"),
                "/src/main.rs",
                &domains,
                "/",
                &aliases,
            )
            .unwrap(),
            ResolvedTarget::Object {
                bucket: "workspace".into(),
                key: "src/main.rs".into(),
                dtfs_path: "/work/src/main.rs".into(),
                is_dir_marker: false,
            }
        );

        // Alias mapped to "/" root
        let root_alias = BTreeMap::from([("rootbkt".to_owned(), "/".to_owned())]);
        assert_eq!(
            resolve_address(None, "/rootbkt/a/b.txt", &[], "/", &root_alias).unwrap(),
            ResolvedTarget::Object {
                bucket: "rootbkt".into(),
                key: "a/b.txt".into(),
                dtfs_path: "/a/b.txt".into(),
                is_dir_marker: false,
            }
        );
    }

    #[test]
    fn rejects_unsafe_keys_and_reserved_buckets() {
        let domains: Vec<String> = vec![];
        let aliases = BTreeMap::new();
        for bad in [
            "/.csidata/foo",
            "/.dtfs-s3-staging/foo",
            "/bucket/a//b",
            "/bucket/a/./b",
            "/bucket/a/../b",
            "/bucket/a/%2e%2e/b",
            "/bucket/a%00b",
            "/bucket//",
            "/bucket/a/b//",
            "/bucket/%FF",
            "/bucket/%2",
        ] {
            assert!(
                resolve_address(None, bad, &domains, "/", &aliases).is_err(),
                "must reject {bad}"
            );
        }

        // Segment > 255 bytes
        let long_seg = format!("/bucket/{}", "x".repeat(256));
        assert_eq!(
            resolve_address(None, &long_seg, &domains, "/", &aliases)
                .unwrap_err()
                .code,
            "KeyTooLongError"
        );

        // Key > 1024 bytes across valid segments
        let seg = "a".repeat(200);
        let long_key = format!("/bucket/{seg}/{seg}/{seg}/{seg}/{seg}/{seg}");
        assert_eq!(
            resolve_address(None, &long_key, &domains, "/", &aliases)
                .unwrap_err()
                .code,
            "KeyTooLongError"
        );
    }

    #[test]
    fn uri_encode_and_canonical_query() {
        assert_eq!(uri_encode("a b/c~d_e-f.g+h"), "a%20b%2Fc~d_e-f.g%2Bh");
        assert_eq!(uri_encode_path("a b/c+d"), "a%20b/c%2Bd");
        assert_eq!(
            percent_decode_utf8("hello%20%E4%B8%96%E7%95%8C").unwrap(),
            "hello 世界"
        );
        let q = vec![
            ("prefix".into(), "dir/a b".into()),
            ("list-type".into(), "2".into()),
            ("a".into(), "2".into()),
            ("a".into(), "1".into()),
        ];
        assert_eq!(
            canonical_query_string(&q),
            "a=1&a=2&list-type=2&prefix=dir%2Fa%20b"
        );
    }

    #[test]
    fn parses_copy_source_and_rejects_version_id() {
        assert_eq!(
            parse_copy_source("/src-bkt/dir/hello%20world.txt").unwrap(),
            ("src-bkt".into(), "dir/hello world.txt".into())
        );
        assert_eq!(
            parse_copy_source("src-bkt/a/b").unwrap(),
            ("src-bkt".into(), "a/b".into())
        );
        assert_eq!(
            parse_copy_source("/src-bkt/a/b?versionId=123").unwrap_err().status,
            501
        );
        // Tencent COS virtual-host copy-source formats
        assert_eq!(
            parse_copy_source("src-bkt.cos.ap-beijing.myqcloud.com/dir/a%20b.txt").unwrap(),
            ("src-bkt".into(), "dir/a b.txt".into())
        );
        assert_eq!(
            parse_copy_source_with_domains(
                "src-bkt.s3.dtfs.local:19940/dir/f.bin",
                &["s3.dtfs.local".to_owned()]
            )
            .unwrap(),
            ("src-bkt".into(), "dir/f.bin".into())
        );
        assert_eq!(
            parse_copy_source("http://127.0.0.1:19940/src-bkt/dir/f.bin").unwrap(),
            ("src-bkt".into(), "dir/f.bin".into())
        );
    }

    #[test]
    fn query_parsing_decodes_plus_as_space_and_preserves_percent_2b() {
        let parsed = parse_raw_query("prefix=hello+world%2B1&marker=a+b%20c&uploads").unwrap();
        assert_eq!(
            parsed,
            vec![
                ("prefix".into(), "hello world+1".into()),
                ("marker".into(), "a b c".into()),
                ("uploads".into(), "".into()),
            ]
        );
        assert_eq!(
            canonical_query_string(&parsed),
            "marker=a%20b%20c&prefix=hello%20world%2B1&uploads="
        );
    }
}
