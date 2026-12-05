//! Multi-cloud S3 request authenticator supporting:
//! - AWS Signature Version 4 (Header, Presigned URL Query, Streaming Chunked, Streaming Trailers)
//! - AWS Signature Version 2 (Header `AWS <ak>:<sig>` & Query `AWSAccessKeyId`)
//! - Alibaba Cloud OSS V1 (Header `OSS <ak>:<sig>` & Query `OSSAccessKeyId`)
//! - Alibaba Cloud OSS V4 (Header `OSS4-HMAC-SHA256` & Query `x-oss-signature-version=OSS4-HMAC-SHA256`)
//! - Tencent Cloud COS (`q-sign-algorithm=sha1|sha256` Header & Query)
//! - Baidu Cloud BOS (`bce-auth-v1` Header & Query)
//! - Anonymous Read-Only Prefix Rules
//!
//! Plus an O(1)-RAM incremental [`AwsChunkedDecoder`].

use crate::addressing::{
    canonical_query_string, extract_vhost_bucket, parse_raw_query, percent_decode_bytes,
    percent_decode_utf8, strip_host_port, uri_encode, uri_encode_bytes, uri_encode_path,
    ResolvedTarget,
};
use crate::checksum::{hmac_sha1, Sha1};
use crate::config::{AnonymousRule, ResolvedConfig, ResolvedCredential};
use crate::error::S3Error;
use crate::xml::parse_http_date;
use base64::{engine::general_purpose::STANDARD, Engine};
use dtfs_core::model::Identity;
use hmac::{Hmac, Mac};
use http::{HeaderMap, HeaderValue};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use time::{Duration, OffsetDateTime, PrimitiveDateTime};

/// SHA-256 hex digest of an empty byte slice `b""`.
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Maximum permitted SigV4 clock skew in seconds (15 minutes).
pub const MAX_CLOCK_SKEW_SECS: i64 = 900;

/// Maximum presigned URL validity duration in seconds (7 days).
pub const MAX_PRESIGN_EXPIRES_SECS: i64 = 604_800;

const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const MAX_TRAILER_BYTES: usize = 16 * 1024;

type HmacSha256 = Hmac<Sha256>;

/// Payload verification mode established by `authenticate_request`.
#[derive(Clone, PartialEq, Eq)]
pub enum PayloadMode {
    /// Payload hash is not verified (`UNSIGNED-PAYLOAD` or presigned URL).
    Unsigned,
    /// Single-chunk payload whose SHA-256 hex digest must match `expected_sha256`.
    SignedSingleChunk { expected_sha256: String },
    /// AWS S3 chunked streaming payload (signed or unsigned chunks, with or without trailers).
    AwsChunked {
        signed_chunks: bool,
        has_trailers: bool,
        seed_signature: String,
        signing_key: Vec<u8>,
        amz_date: String,
        scope: String,
        decoded_length: Option<u64>,
        expected_trailers: Vec<String>,
    },
}

impl fmt::Debug for PayloadMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsigned => write!(f, "PayloadMode::Unsigned"),
            Self::SignedSingleChunk { expected_sha256 } => f
                .debug_struct("PayloadMode::SignedSingleChunk")
                .field("expected_sha256", expected_sha256)
                .finish(),
            Self::AwsChunked {
                signed_chunks,
                has_trailers,
                seed_signature,
                amz_date,
                scope,
                decoded_length,
                expected_trailers,
                ..
            } => f
                .debug_struct("PayloadMode::AwsChunked")
                .field("signed_chunks", signed_chunks)
                .field("has_trailers", has_trailers)
                .field("seed_signature", seed_signature)
                .field("signing_key", &"<redacted>")
                .field("amz_date", amz_date)
                .field("scope", scope)
                .field("decoded_length", decoded_length)
                .field("expected_trailers", expected_trailers)
                .finish(),
        }
    }
}

/// Authentication scheme detected and verified for an incoming request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScheme {
    AwsSigV4,
    AwsSigV2,
    OssV1,
    OssV4,
    TencentCos,
    BceV1,
    Anonymous,
}

/// Successful authentication result for an incoming S3 request.
#[derive(Debug, Clone)]
pub enum AuthOutcome {
    Authenticated {
        credential: ResolvedCredential,
        payload_mode: PayloadMode,
        scheme: AuthScheme,
    },
    Anonymous {
        rule: AnonymousRule,
    },
}

impl AuthOutcome {
    pub fn scheme(&self) -> AuthScheme {
        match self {
            Self::Authenticated { scheme, .. } => *scheme,
            Self::Anonymous { .. } => AuthScheme::Anonymous,
        }
    }

    pub fn identity(&self) -> Identity {
        match self {
            Self::Authenticated { credential, .. } => credential.identity(),
            Self::Anonymous { rule } => Identity {
                uid: rule.uid,
                gid: rule.gid,
                groups: rule.groups.clone(),
            },
        }
    }

    pub fn is_admin(&self) -> bool {
        match self {
            Self::Authenticated { credential, .. } => credential.is_admin,
            Self::Anonymous { .. } => false,
        }
    }
}

// ============================================================================
// Core Cryptographic & Canonicalization Primitives
// ============================================================================

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts arbitrary key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn hmac_sha256_verify(key: &[u8], data: &[u8], expected_hex: &str) -> bool {
    if expected_hex.len() != 64 {
        return false;
    }
    let Ok(sig_bytes) = hex::decode(expected_hex) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return false;
    };
    mac.update(data);
    mac.verify_slice(&sig_bytes).is_ok()
}

fn hmac_sha1_verify_base64(key: &[u8], data: &[u8], expected_b64: &str) -> bool {
    let Ok(sig_bytes) = STANDARD.decode(expected_b64.trim()) else {
        return false;
    };
    if sig_bytes.len() != 20 {
        return false;
    }
    let computed = hmac_sha1(key, data);
    constant_time_eq(&computed, &sig_bytes)
}

fn hmac_sha1_verify_hex(key: &[u8], data: &[u8], expected_hex: &str) -> bool {
    if expected_hex.len() != 40 {
        return false;
    }
    let Ok(sig_bytes) = hex::decode(expected_hex) else {
        return false;
    };
    let computed = hmac_sha1(key, data);
    constant_time_eq(&computed, &sig_bytes)
}

/// Derives the SigV4 signing key for service `"s3"`.
pub fn derive_signing_key(secret_key: &str, date_stamp: &str, region: &str) -> Vec<u8> {
    let mut k_secret = Vec::with_capacity(4 + secret_key.len());
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret_key.as_bytes());
    let k_date = hmac_sha256(&k_secret, date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    hmac_sha256(&k_service, b"aws4_request")
}

/// Canonicalizes a raw request URI path for AWS S3 SigV4 while preserving
/// exact segment boundaries and `%2F` escapes inside segments.
fn canonical_uri_path(raw_uri: &str) -> Result<String, S3Error> {
    let path_only = raw_uri.split_once('?').map_or(raw_uri, |(p, _)| p);
    if path_only.is_empty() || path_only == "/" {
        return Ok("/".to_owned());
    }
    let mut out = String::with_capacity(path_only.len());
    for (idx, seg) in path_only.split('/').enumerate() {
        if idx > 0 {
            out.push('/');
        }
        let decoded = percent_decode_bytes(seg)?;
        out.push_str(&uri_encode_bytes(&decoded, true));
    }
    Ok(out)
}

/// AWS SigV4 `TrimAll`: strips leading/trailing ASCII whitespace and collapses
/// sequential internal spaces/tabs into a single space.
fn trim_all_header_value(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut in_ws = false;
    for ch in trimmed.chars() {
        if ch == ' ' || ch == '\t' {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    out
}

fn build_canonical_headers(
    headers: &HeaderMap,
    signed_headers: &[&str],
) -> Result<String, S3Error> {
    let mut out = String::new();
    for &name in signed_headers {
        let mut values = Vec::new();
        for val in headers.get_all(name) {
            let s = val.to_str().map_err(|_| {
                S3Error::authorization_header_malformed(format!(
                    "Header '{name}' contains non-ASCII characters"
                ))
            })?;
            values.push(trim_all_header_value(s));
        }
        if values.is_empty() {
            return Err(S3Error::signature_does_not_match(format!(
                "Signed header '{name}' is missing from request"
            )));
        }
        out.push_str(name);
        out.push(':');
        out.push_str(&values.join(","));
        out.push('\n');
    }
    Ok(out)
}

fn validate_signed_headers_list<'a>(
    signed_str: &'a str,
    require_date_header: bool,
    is_presigned: bool,
) -> Result<Vec<&'a str>, S3Error> {
    let make_err = |msg: &str| {
        if is_presigned {
            S3Error::authorization_query_parameters_error(msg)
        } else {
            S3Error::authorization_header_malformed(msg)
        }
    };
    if signed_str.is_empty() {
        return Err(make_err("SignedHeaders must not be empty"));
    }
    let names: Vec<&str> = signed_str.split(';').collect();
    for &n in &names {
        if n.is_empty() || n.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(make_err("SignedHeaders must be non-empty lowercase names"));
        }
    }
    if names.windows(2).any(|w| w[0] >= w[1]) {
        return Err(make_err("SignedHeaders must be strictly sorted without duplicates"));
    }
    if !names.contains(&"host") {
        return Err(make_err("SignedHeaders must include 'host'"));
    }
    if require_date_header && !names.contains(&"x-amz-date") && !names.contains(&"date") {
        return Err(make_err(
            "SignedHeaders must include 'x-amz-date' or 'date'",
        ));
    }
    Ok(names)
}

fn parse_amz_date(stamp: &str) -> Result<OffsetDateTime, S3Error> {
    let fmt = time::macros::format_description!("[year][month][day]T[hour][minute][second]Z");
    PrimitiveDateTime::parse(stamp, fmt)
        .map(|dt| dt.assume_utc())
        .map_err(|_| S3Error::authorization_header_malformed("Invalid x-amz-date timestamp format"))
}

fn format_amz_date(dt: OffsetDateTime) -> String {
    let utc = dt.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

fn extract_effective_query(
    raw_uri: &str,
    query: &[(String, String)],
) -> Result<Vec<(String, String)>, S3Error> {
    if let Some((_, raw_q)) = raw_uri.split_once('?') {
        parse_raw_query(raw_q)
    } else {
        Ok(query.to_vec())
    }
}

fn is_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_header_datetime(val: &str) -> Option<OffsetDateTime> {
    if let Ok(dt) = parse_amz_date(val) {
        return Some(dt);
    }
    let ns = parse_http_date(val)?;
    OffsetDateTime::from_unix_timestamp((ns / 1_000_000_000) as i64).ok()
}

fn get_unique_query_param<'a>(
    eff_query: &'a [(String, String)],
    name: &str,
) -> Result<&'a str, S3Error> {
    let mut found: Option<&'a str> = None;
    for (k, v) in eff_query {
        if k == name {
            if found.is_some() {
                return Err(S3Error::authorization_query_parameters_error(format!(
                    "Duplicate query parameter '{name}'"
                )));
            }
            found = Some(v.as_str());
        }
    }
    found.ok_or_else(|| {
        S3Error::authorization_query_parameters_error(format!(
            "Query-string authentication requires '{name}'"
        ))
    })
}

fn get_optional_unique_query_param<'a>(
    eff_query: &'a [(String, String)],
    name: &str,
) -> Result<Option<&'a str>, S3Error> {
    let mut found: Option<&'a str> = None;
    for (k, v) in eff_query {
        if k == name {
            if found.is_some() {
                return Err(S3Error::authorization_query_parameters_error(format!(
                    "Duplicate query parameter '{name}'"
                )));
            }
            found = Some(v.as_str());
        }
    }
    Ok(found)
}

// ============================================================================
// Request Authentication Entry Points
// ============================================================================

/// Authenticates an incoming S3 request using the current UTC wall clock.
pub fn authenticate_request(
    method: &str,
    raw_uri: &str,
    headers: &HeaderMap,
    query: &[(String, String)],
    resolved: &ResolvedConfig,
    target: &ResolvedTarget,
) -> Result<AuthOutcome, S3Error> {
    authenticate_request_at(
        method,
        raw_uri,
        headers,
        query,
        resolved,
        target,
        OffsetDateTime::now_utc(),
    )
}

/// Deterministic variant of [`authenticate_request`] taking an explicit `now`
/// timestamp for unit tests and official AWS SigV4 / multi-cloud vector validation.
pub fn authenticate_request_at(
    method: &str,
    raw_uri: &str,
    headers: &HeaderMap,
    query: &[(String, String)],
    resolved: &ResolvedConfig,
    target: &ResolvedTarget,
    now: OffsetDateTime,
) -> Result<AuthOutcome, S3Error> {
    let eff_query = extract_effective_query(raw_uri, query)?;

    let auth_header = match headers.get(http::header::AUTHORIZATION) {
        Some(v) => {
            let s = v.to_str().map_err(|_| {
                S3Error::authorization_header_malformed("Malformed Authorization header")
            })?;
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        None => None,
    };

    let has_sigv4_query = eff_query
        .iter()
        .any(|(k, _)| k == "X-Amz-Algorithm" || k == "X-Amz-Signature");
    let has_sigv2_query = eff_query.iter().any(|(k, _)| k == "AWSAccessKeyId");
    let has_oss_v4_query = eff_query
        .iter()
        .any(|(k, _)| k == "x-oss-signature-version" || k == "x-oss-signature");
    let has_oss_v1_query = eff_query.iter().any(|(k, _)| k == "OSSAccessKeyId");
    let has_cos_query = eff_query
        .iter()
        .any(|(k, _)| k == "q-sign-algorithm" || k == "q-signature");
    let bce_query_val = eff_query.iter().find_map(|(k, v)| {
        if k.eq_ignore_ascii_case("authorization") && v.starts_with("bce-auth-v1/") {
            Some(v.as_str())
        } else {
            None
        }
    });
    let has_bce_query = bce_query_val.is_some();

    let query_auth_count = usize::from(has_sigv4_query)
        + usize::from(has_sigv2_query)
        + usize::from(has_oss_v4_query)
        + usize::from(has_oss_v1_query)
        + usize::from(has_cos_query)
        + usize::from(has_bce_query);

    if (auth_header.is_some() && query_auth_count > 0) || query_auth_count > 1 {
        return Err(S3Error::invalid_argument(
            "Only one auth mechanism allowed; only the X-Amz-Algorithm query parameter, Signature query string parameter or the Authorization header should be specified",
        ));
    }

    if has_sigv4_query {
        return authenticate_presigned(method, raw_uri, headers, &eff_query, resolved, now);
    }
    if has_sigv2_query {
        return authenticate_sigv2_query(method, raw_uri, headers, &eff_query, resolved, now);
    }
    if has_oss_v4_query {
        return authenticate_oss_v4_query(method, headers, &eff_query, resolved, target, now);
    }
    if has_oss_v1_query {
        return authenticate_oss_v1_query(
            method, raw_uri, headers, &eff_query, resolved, target, now,
        );
    }
    if has_cos_query {
        return authenticate_tencent_cos_query(method, raw_uri, headers, &eff_query, resolved, now);
    }
    if let Some(bce_auth) = bce_query_val {
        return authenticate_bce_v1(method, raw_uri, headers, &eff_query, resolved, bce_auth, true, now);
    }

    if let Some(auth_val) = auth_header {
        if auth_val.starts_with("AWS4-HMAC-SHA256 ") {
            return authenticate_header(method, raw_uri, headers, &eff_query, resolved, now);
        }
        if auth_val.starts_with("AWS ") {
            return authenticate_sigv2_header(
                method, raw_uri, headers, &eff_query, resolved, auth_val, now,
            );
        }
        if auth_val.starts_with("OSS4-HMAC-SHA256 ") {
            return authenticate_oss_v4_header(
                method, headers, &eff_query, resolved, target, auth_val, now,
            );
        }
        if auth_val.starts_with("OSS ") {
            return authenticate_oss_v1_header(
                method, raw_uri, headers, &eff_query, resolved, target, auth_val, now,
            );
        }
        if auth_val.starts_with("bce-auth-v1/") {
            return authenticate_bce_v1(
                method, raw_uri, headers, &eff_query, resolved, auth_val, false, now,
            );
        }
        if auth_val.starts_with("q-sign-algorithm=") || auth_val.contains("&q-signature=") {
            return authenticate_tencent_cos_header(
                method, raw_uri, headers, &eff_query, resolved, auth_val, now,
            );
        }
        return Err(S3Error::authorization_header_malformed(
            "Unsupported Authorization scheme; expected AWS4-HMAC-SHA256, AWS, OSS, OSS4-HMAC-SHA256, q-sign-algorithm, or bce-auth-v1",
        ));
    }

    authenticate_anonymous(method, &eff_query, resolved, target)
}

fn authenticate_header(
    method: &str,
    raw_uri: &str,
    headers: &HeaderMap,
    eff_query: &[(String, String)],
    resolved: &ResolvedConfig,
    now: OffsetDateTime,
) -> Result<AuthOutcome, S3Error> {
    let auth_val = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            S3Error::authorization_header_malformed("Malformed Authorization header")
        })?;

    let fields_str = auth_val.strip_prefix("AWS4-HMAC-SHA256 ").ok_or_else(|| {
        S3Error::authorization_header_malformed(
            "Unsupported Authorization scheme; expected AWS4-HMAC-SHA256",
        )
    })?;

    let mut fields = BTreeMap::new();
    for part in fields_str.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (k, v) = trimmed.split_once('=').ok_or_else(|| {
            S3Error::authorization_header_malformed("Invalid Authorization parameter syntax")
        })?;
        let k = k.trim();
        let v = v.trim();
        if fields.insert(k, v).is_some() {
            return Err(S3Error::authorization_header_malformed(format!(
                "Duplicate Authorization parameter '{k}'"
            )));
        }
    }

    let credential_str = fields.get("Credential").copied().ok_or_else(|| {
        S3Error::authorization_header_malformed("Missing Credential in Authorization header")
    })?;
    let signed_headers_str = fields.get("SignedHeaders").copied().ok_or_else(|| {
        S3Error::authorization_header_malformed("Missing SignedHeaders in Authorization header")
    })?;
    let signature_str = fields.get("Signature").copied().ok_or_else(|| {
        S3Error::authorization_header_malformed("Missing Signature in Authorization header")
    })?;

    let cred_parts: Vec<&str> = credential_str.split('/').collect();
    if cred_parts.len() != 5 || cred_parts[3] != "s3" || cred_parts[4] != "aws4_request" {
        return Err(S3Error::authorization_header_malformed(
            "Credential scope must be <access-key>/<YYYYMMDD>/<region>/s3/aws4_request",
        ));
    }
    let access_key = cred_parts[0];
    let date_stamp = cred_parts[1];
    let region = cred_parts[2];

    if !resolved.config.region.is_empty() && region != resolved.config.region {
        return Err(S3Error::authorization_header_malformed(format!(
            "The authorization header is malformed; the region '{region}' is wrong; expecting '{}'",
            resolved.config.region
        ))
        .with_region(resolved.config.region.clone()));
    }

    // Timestamp: prefer `x-amz-date`, fall back to HTTP `Date`.
    let (amz_date, req_time) = if let Some(val) = headers.get("x-amz-date") {
        let s = val
            .to_str()
            .map_err(|_| S3Error::authorization_header_malformed("Invalid x-amz-date header"))?
            .trim();
        let dt = parse_amz_date(s)?;
        (s.to_owned(), dt)
    } else if let Some(val) = headers.get(http::header::DATE) {
        let s = val
            .to_str()
            .map_err(|_| S3Error::authorization_header_malformed("Invalid Date header"))?
            .trim();
        let ns = parse_http_date(s).ok_or_else(|| {
            S3Error::authorization_header_malformed("Unparseable Date header")
        })?;
        let secs = (ns / 1_000_000_000) as i64;
        let dt = OffsetDateTime::from_unix_timestamp(secs)
            .map_err(|_| S3Error::authorization_header_malformed("Date header out of range"))?;
        (format_amz_date(dt), dt)
    } else {
        return Err(S3Error::access_denied(
            "AWS authentication requires a valid Date or x-amz-date header",
        ));
    };

    if !amz_date.starts_with(date_stamp) {
        return Err(S3Error::authorization_header_malformed(
            "Date in Credential scope does not match request timestamp",
        ));
    }
    let skew = (now - req_time).whole_seconds().abs();
    if skew > MAX_CLOCK_SKEW_SECS {
        return Err(S3Error::request_time_too_skewed(
            "The difference between the request time and the current time is too large.",
        ));
    }

    let signed_headers = validate_signed_headers_list(signed_headers_str, true, false)?;

    // Payload hash header (`x-amz-content-sha256`) — all 5 standard S3 modes,
    // plus accepting uppercase 64-hex digests and defaulting absent header on
    // bodyless GET/HEAD/DELETE (e.g. `curl --aws-sigv4`) to `EMPTY_SHA256`.
    enum ParsedPayloadKind {
        Unsigned,
        SignedSingle(String),
        Chunked { signed_chunks: bool, has_trailers: bool },
    }

    let (payload_hash, payload_kind) = match headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        Some(h) => {
            let kind = match h {
                "UNSIGNED-PAYLOAD" => ParsedPayloadKind::Unsigned,
                "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" => ParsedPayloadKind::Chunked {
                    signed_chunks: true,
                    has_trailers: false,
                },
                "STREAMING-UNSIGNED-PAYLOAD-TRAILER" => ParsedPayloadKind::Chunked {
                    signed_chunks: false,
                    has_trailers: true,
                },
                "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER" => ParsedPayloadKind::Chunked {
                    signed_chunks: true,
                    has_trailers: true,
                },
                hex64 if is_hex_64(hex64) => {
                    ParsedPayloadKind::SignedSingle(hex64.to_ascii_lowercase())
                }
                other if other.starts_with("STREAMING-") => {
                    return Err(S3Error::not_implemented(format!(
                        "Unsupported streaming payload mode: {other}"
                    )));
                }
                _ => {
                    return Err(S3Error::invalid_argument(
                        "x-amz-content-sha256 must be UNSIGNED-PAYLOAD, a 64-char hex SHA-256, or a supported STREAMING-* mode",
                    ));
                }
            };
            (h, kind)
        }
        None if matches!(method, "GET" | "HEAD" | "DELETE") => {
            (EMPTY_SHA256, ParsedPayloadKind::Unsigned)
        }
        None => {
            return Err(S3Error::invalid_request(
                "Missing required header for this request: x-amz-content-sha256",
            ));
        }
    };

    let cred = resolved.credential(access_key).ok_or_else(|| {
        S3Error::invalid_access_key_id(
            "The AWS Access Key Id you provided does not exist in our records.",
        )
    })?;

    let canonical_uri = canonical_uri_path(raw_uri)?;
    let canonical_query = canonical_query_string(eff_query);
    let canonical_headers = build_canonical_headers(headers, &signed_headers)?;
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers_str}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");

    let signing_key = derive_signing_key(&cred.secret_key, date_stamp, region);
    if !hmac_sha256_verify(&signing_key, string_to_sign.as_bytes(), signature_str) {
        return Err(S3Error::signature_does_not_match(
            "The request signature we calculated does not match the signature you provided.",
        ));
    }

    let payload_mode = match payload_kind {
        ParsedPayloadKind::Unsigned => PayloadMode::Unsigned,
        ParsedPayloadKind::SignedSingle(expected_sha256) => {
            PayloadMode::SignedSingleChunk { expected_sha256 }
        }
        ParsedPayloadKind::Chunked {
            signed_chunks,
            has_trailers,
        } => {
            let decoded_length = match headers.get("x-amz-decoded-content-length") {
                Some(v) => {
                    let s = v.to_str().map_err(|_| {
                        S3Error::invalid_argument("Invalid x-amz-decoded-content-length header")
                    })?;
                    let parsed = s.trim().parse::<u64>().map_err(|_| {
                        S3Error::invalid_argument("Invalid x-amz-decoded-content-length value")
                    })?;
                    Some(parsed)
                }
                None => None,
            };
            let mut expected_trailers = Vec::new();
            for v in headers.get_all("x-amz-trailer") {
                let s = v.to_str().map_err(|_| {
                    S3Error::invalid_argument("Invalid x-amz-trailer header")
                })?;
                for part in s.split(',') {
                    let name = part.trim().to_ascii_lowercase();
                    if !name.is_empty() && !expected_trailers.contains(&name) {
                        expected_trailers.push(name);
                    }
                }
            }
            PayloadMode::AwsChunked {
                signed_chunks,
                has_trailers,
                seed_signature: signature_str.to_ascii_lowercase(),
                signing_key,
                amz_date,
                scope,
                decoded_length,
                expected_trailers,
            }
        }
    };

    Ok(AuthOutcome::Authenticated {
        credential: cred.clone(),
        payload_mode,
        scheme: AuthScheme::AwsSigV4,
    })
}

fn authenticate_presigned(
    method: &str,
    raw_uri: &str,
    headers: &HeaderMap,
    eff_query: &[(String, String)],
    resolved: &ResolvedConfig,
    now: OffsetDateTime,
) -> Result<AuthOutcome, S3Error> {
    let get_unique = |name: &str| -> Result<&str, S3Error> {
        let mut found: Option<&str> = None;
        for (k, v) in eff_query {
            if k == name {
                if found.is_some() {
                    return Err(S3Error::authorization_query_parameters_error(format!(
                        "Duplicate query parameter '{name}'"
                    )));
                }
                found = Some(v.as_str());
            }
        }
        found.ok_or_else(|| {
            S3Error::authorization_query_parameters_error(format!(
                "Query-string authentication requires '{name}'"
            ))
        })
    };

    let algorithm = get_unique("X-Amz-Algorithm")?;
    if algorithm != "AWS4-HMAC-SHA256" {
        return Err(S3Error::authorization_query_parameters_error(
            "X-Amz-Algorithm must be AWS4-HMAC-SHA256",
        ));
    }

    let credential_str = get_unique("X-Amz-Credential")?;
    let amz_date = get_unique("X-Amz-Date")?;
    let expires_str = get_unique("X-Amz-Expires")?;
    let signed_headers_str = get_unique("X-Amz-SignedHeaders")?;
    let signature_str = get_unique("X-Amz-Signature")?;

    let cred_parts: Vec<&str> = credential_str.split('/').collect();
    if cred_parts.len() != 5 || cred_parts[3] != "s3" || cred_parts[4] != "aws4_request" {
        return Err(S3Error::authorization_query_parameters_error(
            "X-Amz-Credential scope must be <access-key>/<YYYYMMDD>/<region>/s3/aws4_request",
        ));
    }
    let access_key = cred_parts[0];
    let date_stamp = cred_parts[1];
    let region = cred_parts[2];

    if !resolved.config.region.is_empty() && region != resolved.config.region {
        return Err(S3Error::authorization_query_parameters_error(format!(
            "The authorization query parameter region '{region}' is wrong; expecting '{}'",
            resolved.config.region
        ))
        .with_region(resolved.config.region.clone()));
    }

    let req_time = parse_amz_date(amz_date).map_err(|_| {
        S3Error::authorization_query_parameters_error("Invalid X-Amz-Date format")
    })?;
    if !amz_date.starts_with(date_stamp) {
        return Err(S3Error::authorization_query_parameters_error(
            "X-Amz-Date does not match X-Amz-Credential date stamp",
        ));
    }

    let expires_secs: i64 = expires_str.parse().map_err(|_| {
        S3Error::authorization_query_parameters_error("X-Amz-Expires must be an integer")
    })?;
    if !(1..=MAX_PRESIGN_EXPIRES_SECS).contains(&expires_secs) {
        return Err(S3Error::authorization_query_parameters_error(
            "X-Amz-Expires must be between 1 and 604800 seconds",
        ));
    }

    if req_time - now > Duration::seconds(MAX_CLOCK_SKEW_SECS) {
        return Err(S3Error::request_time_too_skewed(
            "The difference between the request time and the current time is too large.",
        ));
    }
    if now > req_time + Duration::seconds(expires_secs) {
        return Err(S3Error::access_denied("Request has expired"));
    }

    let signed_headers = validate_signed_headers_list(signed_headers_str, false, true)?;

    let cred = resolved.credential(access_key).ok_or_else(|| {
        S3Error::invalid_access_key_id(
            "The AWS Access Key Id you provided does not exist in our records.",
        )
    })?;

    // Canonical query string excludes `X-Amz-Signature`.
    let filtered_query: Vec<(String, String)> = eff_query
        .iter()
        .filter(|(k, _)| k != "X-Amz-Signature")
        .cloned()
        .collect();
    let canonical_uri = canonical_uri_path(raw_uri)?;
    let canonical_query = canonical_query_string(&filtered_query);
    let canonical_headers = build_canonical_headers(headers, &signed_headers)?;
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers_str}\nUNSIGNED-PAYLOAD"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");

    let signing_key = derive_signing_key(&cred.secret_key, date_stamp, region);
    if !hmac_sha256_verify(&signing_key, string_to_sign.as_bytes(), signature_str) {
        return Err(S3Error::signature_does_not_match(
            "The request signature we calculated does not match the signature you provided.",
        ));
    }

    Ok(AuthOutcome::Authenticated {
        credential: cred.clone(),
        payload_mode: PayloadMode::Unsigned,
        scheme: AuthScheme::AwsSigV4,
    })
}

// ============================================================================
// Multi-Cloud Native Verifiers: AWS SigV2, OSS V1, OSS V4, Tencent COS, BCE V1
// ============================================================================

const AWS_SIGV2_SUBRESOURCES: &[&str] = &[
    "acl",
    "cors",
    "delete",
    "lifecycle",
    "location",
    "logging",
    "notification",
    "partNumber",
    "policy",
    "requestPayment",
    "response-cache-control",
    "response-content-disposition",
    "response-content-encoding",
    "response-content-language",
    "response-content-type",
    "response-expires",
    "restore",
    "tagging",
    "torrent",
    "uploadId",
    "uploads",
    "versionId",
    "versioning",
    "versions",
    "website",
];

const OSS_V1_SUBRESOURCES: &[&str] = &[
    "accessPoint",
    "accessPointPolicy",
    "acl",
    "append",
    "asyncFetch",
    "bucketArchiveDirectRead",
    "bucketInfo",
    "callback",
    "callback-var",
    "cloudboxes",
    "cname",
    "comp",
    "continuation-token",
    "cors",
    "delete",
    "encryption",
    "endTime",
    "group",
    "httpsConfig",
    "img",
    "inventory",
    "inventoryId",
    "lifecycle",
    "link",
    "live",
    "location",
    "logging",
    "metaQuery",
    "objectInfo",
    "objectMeta",
    "partNumber",
    "policy",
    "position",
    "publicAccessBlock",
    "qos",
    "qosInfo",
    "qosRequester",
    "redundancyTransition",
    "referer",
    "regionList",
    "replication",
    "replicationLocation",
    "replicationProgress",
    "requestPayment",
    "requesterQosInfo",
    "resourceGroup",
    "resourcePool",
    "resourcePoolBuckets",
    "resourcePoolInfo",
    "response-cache-control",
    "response-content-disposition",
    "response-content-encoding",
    "response-content-language",
    "response-content-type",
    "response-expires",
    "restore",
    "security-token",
    "sequential",
    "startTime",
    "stat",
    "status",
    "style",
    "styleName",
    "symlink",
    "tagging",
    "transferAcceleration",
    "udf",
    "udfApplication",
    "udfId",
    "udfImage",
    "udfImageDesc",
    "udfName",
    "uploadId",
    "uploads",
    "versionId",
    "versioning",
    "versions",
    "vod",
    "website",
    "worm",
    "wormExtend",
    "wormId",
    "x-oss-ac-forward-allow",
    "x-oss-ac-source-ip",
    "x-oss-ac-subnet-mask",
    "x-oss-ac-vpc-id",
    "x-oss-access-point-name",
    "x-oss-async-process",
    "x-oss-process",
    "x-oss-request-payer",
    "x-oss-target-redundancy-type",
    "x-oss-traffic-limit",
    "x-oss-redundancy-transition-taskid",
    "x-oss-write-get-object-response",
];

fn canonical_prefixed_headers(headers: &HeaderMap, prefix: &str) -> Result<String, S3Error> {
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, val) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if lower.starts_with(prefix) {
            let s = val.to_str().map_err(|_| {
                S3Error::authorization_header_malformed(format!(
                    "Header '{lower}' contains non-ASCII characters"
                ))
            })?;
            grouped
                .entry(lower)
                .or_default()
                .push(trim_all_header_value(s));
        }
    }
    let mut out = String::new();
    for (k, vals) in grouped {
        out.push_str(&k);
        out.push(':');
        out.push_str(&vals.join(","));
        out.push('\n');
    }
    Ok(out)
}

fn format_subresource_suffix(eff_query: &[(String, String)], allowed: &[&str]) -> String {
    let mut pairs: Vec<(&str, &str)> = eff_query
        .iter()
        .filter(|(k, _)| allowed.contains(&k.as_str()))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    if pairs.is_empty() {
        return String::new();
    }
    pairs.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
    let mut out = String::from("?");
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        if !v.is_empty() {
            out.push('=');
            out.push_str(v);
        }
    }
    out
}

fn optional_sha256_payload_mode(headers: &HeaderMap, header_name: &str) -> PayloadMode {
    match headers
        .get(header_name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        Some(h) if is_hex_64(h) => PayloadMode::SignedSingleChunk {
            expected_sha256: h.to_ascii_lowercase(),
        },
        _ => PayloadMode::Unsigned,
    }
}

fn sigv2_canonical_resource(
    raw_uri: &str,
    headers: &HeaderMap,
    eff_query: &[(String, String)],
    resolved: &ResolvedConfig,
) -> String {
    let path_only = raw_uri.split_once('?').map_or(raw_uri, |(p, _)| p);
    let host = headers.get(http::header::HOST).and_then(|v| v.to_str().ok());
    let base = if let Some(vhost_bucket) =
        extract_vhost_bucket(host, &resolved.config.virtual_host_domains)
    {
        format!("/{vhost_bucket}{path_only}")
    } else {
        path_only.to_owned()
    };
    let sub = format_subresource_suffix(eff_query, AWS_SIGV2_SUBRESOURCES);
    format!("{base}{sub}")
}

fn authenticate_sigv2_header(
    method: &str,
    raw_uri: &str,
    headers: &HeaderMap,
    eff_query: &[(String, String)],
    resolved: &ResolvedConfig,
    auth_val: &str,
    now: OffsetDateTime,
) -> Result<AuthOutcome, S3Error> {
    let rest = auth_val.strip_prefix("AWS ").ok_or_else(|| {
        S3Error::authorization_header_malformed("Malformed AWS SigV2 Authorization header")
    })?;
    let (access_key, sig_b64) = rest.split_once(':').ok_or_else(|| {
        S3Error::authorization_header_malformed("AWS SigV2 header must be 'AWS <ak>:<signature>'")
    })?;
    let access_key = access_key.trim();
    let sig_b64 = sig_b64.trim();
    if access_key.is_empty() || sig_b64.is_empty() {
        return Err(S3Error::authorization_header_malformed(
            "Empty access key or signature in AWS SigV2 Authorization header",
        ));
    }

    let (date_for_sts, req_time) = if let Some(val) = headers.get("x-amz-date") {
        let s = val
            .to_str()
            .map_err(|_| S3Error::authorization_header_malformed("Invalid x-amz-date header"))?
            .trim();
        let dt = parse_header_datetime(s).ok_or_else(|| {
            S3Error::authorization_header_malformed("Unparseable x-amz-date header")
        })?;
        // Per AWS S3 SigV2 spec: when `x-amz-date` is present it is signed via
        // CanonicalizedAmzHeaders, so the Date line in StringToSign is empty.
        ("", dt)
    } else if let Some(val) = headers.get(http::header::DATE) {
        let s = val
            .to_str()
            .map_err(|_| S3Error::authorization_header_malformed("Invalid Date header"))?
            .trim();
        let dt = parse_header_datetime(s)
            .ok_or_else(|| S3Error::authorization_header_malformed("Unparseable Date header"))?;
        (s, dt)
    } else {
        return Err(S3Error::access_denied(
            "AWS authentication requires a valid Date or x-amz-date header",
        ));
    };

    if (now - req_time).whole_seconds().abs() > MAX_CLOCK_SKEW_SECS {
        return Err(S3Error::request_time_too_skewed(
            "The difference between the request time and the current time is too large.",
        ));
    }

    let cred = resolved.credential(access_key).ok_or_else(|| {
        S3Error::invalid_access_key_id(
            "The AWS Access Key Id you provided does not exist in our records.",
        )
    })?;

    let content_md5 = headers
        .get("content-md5")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let content_type = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let canon_headers = canonical_prefixed_headers(headers, "x-amz-")?;
    let canon_resource = sigv2_canonical_resource(raw_uri, headers, eff_query, resolved);
    let string_to_sign =
        format!("{method}\n{content_md5}\n{content_type}\n{date_for_sts}\n{canon_headers}{canon_resource}");

    if !hmac_sha1_verify_base64(cred.secret_key.as_bytes(), string_to_sign.as_bytes(), sig_b64) {
        return Err(S3Error::signature_does_not_match(
            "The request signature we calculated does not match the signature you provided.",
        ));
    }

    Ok(AuthOutcome::Authenticated {
        credential: cred.clone(),
        payload_mode: PayloadMode::Unsigned,
        scheme: AuthScheme::AwsSigV2,
    })
}

fn authenticate_sigv2_query(
    method: &str,
    raw_uri: &str,
    headers: &HeaderMap,
    eff_query: &[(String, String)],
    resolved: &ResolvedConfig,
    now: OffsetDateTime,
) -> Result<AuthOutcome, S3Error> {
    let access_key = get_unique_query_param(eff_query, "AWSAccessKeyId")?;
    let expires_str = get_unique_query_param(eff_query, "Expires")?;
    let sig_b64 = get_unique_query_param(eff_query, "Signature")?;

    let expires_ts: i64 = expires_str.parse().map_err(|_| {
        S3Error::authorization_query_parameters_error("Expires must be a unix timestamp")
    })?;
    if now.unix_timestamp() > expires_ts {
        return Err(S3Error::access_denied("Request has expired"));
    }

    let cred = resolved.credential(access_key).ok_or_else(|| {
        S3Error::invalid_access_key_id(
            "The AWS Access Key Id you provided does not exist in our records.",
        )
    })?;

    let content_md5 = headers
        .get("content-md5")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let content_type = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let canon_headers = canonical_prefixed_headers(headers, "x-amz-")?;
    let canon_resource = sigv2_canonical_resource(raw_uri, headers, eff_query, resolved);
    let string_to_sign =
        format!("{method}\n{content_md5}\n{content_type}\n{expires_str}\n{canon_headers}{canon_resource}");

    if !hmac_sha1_verify_base64(cred.secret_key.as_bytes(), string_to_sign.as_bytes(), sig_b64) {
        return Err(S3Error::signature_does_not_match(
            "The request signature we calculated does not match the signature you provided.",
        ));
    }

    Ok(AuthOutcome::Authenticated {
        credential: cred.clone(),
        payload_mode: PayloadMode::Unsigned,
        scheme: AuthScheme::AwsSigV2,
    })
}

fn oss_v1_canonical_resource(
    target: &ResolvedTarget,
    eff_query: &[(String, String)],
    trailing_slash_on_bucket: bool,
) -> String {
    let base = match target {
        ResolvedTarget::Service => "/".to_owned(),
        ResolvedTarget::Bucket { bucket, .. } => {
            if trailing_slash_on_bucket {
                format!("/{bucket}/")
            } else {
                format!("/{bucket}")
            }
        }
        ResolvedTarget::Object { bucket, key, .. } => format!("/{bucket}/{key}"),
    };
    let sub = format_subresource_suffix(eff_query, OSS_V1_SUBRESOURCES);
    format!("{base}{sub}")
}

fn verify_oss_v1_signature(
    method: &str,
    raw_uri: &str,
    headers: &HeaderMap,
    eff_query: &[(String, String)],
    target: &ResolvedTarget,
    date_line: &str,
    secret_key: &str,
    sig_b64: &str,
) -> Result<bool, S3Error> {
    let content_md5 = headers
        .get("content-md5")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let content_type = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let canon_headers = canonical_prefixed_headers(headers, "x-oss-")?;

    let primary_res = oss_v1_canonical_resource(target, eff_query, true);
    let primary_sts =
        format!("{method}\n{content_md5}\n{content_type}\n{date_line}\n{canon_headers}{primary_res}");
    if hmac_sha1_verify_base64(secret_key.as_bytes(), primary_sts.as_bytes(), sig_b64) {
        return Ok(true);
    }

    // Fallback for custom path-style bucket requests without a trailing slash (`GET /mybucket`).
    if matches!(target, ResolvedTarget::Bucket { .. }) {
        let path_only = raw_uri.split_once('?').map_or(raw_uri, |(p, _)| p);
        if !path_only.ends_with('/') {
            let alt_res = oss_v1_canonical_resource(target, eff_query, false);
            let alt_sts = format!(
                "{method}\n{content_md5}\n{content_type}\n{date_line}\n{canon_headers}{alt_res}"
            );
            if hmac_sha1_verify_base64(secret_key.as_bytes(), alt_sts.as_bytes(), sig_b64) {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

fn authenticate_oss_v1_header(
    method: &str,
    raw_uri: &str,
    headers: &HeaderMap,
    eff_query: &[(String, String)],
    resolved: &ResolvedConfig,
    target: &ResolvedTarget,
    auth_val: &str,
    now: OffsetDateTime,
) -> Result<AuthOutcome, S3Error> {
    let rest = auth_val.strip_prefix("OSS ").ok_or_else(|| {
        S3Error::authorization_header_malformed("Malformed OSS V1 Authorization header")
    })?;
    let (access_key, sig_b64) = rest.split_once(':').ok_or_else(|| {
        S3Error::authorization_header_malformed("OSS V1 header must be 'OSS <ak>:<signature>'")
    })?;
    let access_key = access_key.trim();
    let sig_b64 = sig_b64.trim();
    if access_key.is_empty() || sig_b64.is_empty() {
        return Err(S3Error::authorization_header_malformed(
            "Empty access key or signature in OSS V1 Authorization header",
        ));
    }

    // Per oss2 & alibabacloud_oss_v2: Date line uses `x-oss-date` if present, else `Date`.
    let (date_line, req_time) = if let Some(val) = headers.get("x-oss-date") {
        let s = val
            .to_str()
            .map_err(|_| S3Error::authorization_header_malformed("Invalid x-oss-date header"))?
            .trim();
        let dt = parse_header_datetime(s).ok_or_else(|| {
            S3Error::authorization_header_malformed("Unparseable x-oss-date header")
        })?;
        (s, dt)
    } else if let Some(val) = headers.get(http::header::DATE) {
        let s = val
            .to_str()
            .map_err(|_| S3Error::authorization_header_malformed("Invalid Date header"))?
            .trim();
        let dt = parse_header_datetime(s)
            .ok_or_else(|| S3Error::authorization_header_malformed("Unparseable Date header"))?;
        (s, dt)
    } else {
        return Err(S3Error::access_denied(
            "OSS authentication requires a valid Date or x-oss-date header",
        ));
    };

    if (now - req_time).whole_seconds().abs() > MAX_CLOCK_SKEW_SECS {
        return Err(S3Error::request_time_too_skewed(
            "The difference between the request time and the current time is too large.",
        ));
    }

    let cred = resolved.credential(access_key).ok_or_else(|| {
        S3Error::invalid_access_key_id(
            "The Access Key Id you provided does not exist in our records.",
        )
    })?;

    if !verify_oss_v1_signature(
        method,
        raw_uri,
        headers,
        eff_query,
        target,
        date_line,
        &cred.secret_key,
        sig_b64,
    )? {
        return Err(S3Error::signature_does_not_match(
            "The request signature we calculated does not match the signature you provided.",
        ));
    }

    Ok(AuthOutcome::Authenticated {
        credential: cred.clone(),
        payload_mode: optional_sha256_payload_mode(headers, "x-oss-content-sha256"),
        scheme: AuthScheme::OssV1,
    })
}

fn authenticate_oss_v1_query(
    method: &str,
    raw_uri: &str,
    headers: &HeaderMap,
    eff_query: &[(String, String)],
    resolved: &ResolvedConfig,
    target: &ResolvedTarget,
    now: OffsetDateTime,
) -> Result<AuthOutcome, S3Error> {
    let access_key = get_unique_query_param(eff_query, "OSSAccessKeyId")?;
    let expires_str = get_unique_query_param(eff_query, "Expires")?;
    let sig_b64 = get_unique_query_param(eff_query, "Signature")?;

    let expires_ts: i64 = expires_str.parse().map_err(|_| {
        S3Error::authorization_query_parameters_error("Expires must be a unix timestamp")
    })?;
    if now.unix_timestamp() > expires_ts {
        return Err(S3Error::access_denied("Request has expired"));
    }

    let cred = resolved.credential(access_key).ok_or_else(|| {
        S3Error::invalid_access_key_id(
            "The Access Key Id you provided does not exist in our records.",
        )
    })?;

    if !verify_oss_v1_signature(
        method,
        raw_uri,
        headers,
        eff_query,
        target,
        expires_str,
        &cred.secret_key,
        sig_b64,
    )? {
        return Err(S3Error::signature_does_not_match(
            "The request signature we calculated does not match the signature you provided.",
        ));
    }

    Ok(AuthOutcome::Authenticated {
        credential: cred.clone(),
        payload_mode: optional_sha256_payload_mode(headers, "x-oss-content-sha256"),
        scheme: AuthScheme::OssV1,
    })
}

/// Derives the Alibaba Cloud OSS V4 signing key (`"aliyun_v4" + secret_key`).
fn derive_oss_v4_signing_key(
    secret_key: &str,
    date_stamp: &str,
    region: &str,
    product: &str,
) -> Vec<u8> {
    let mut k_secret = Vec::with_capacity(9 + secret_key.len());
    k_secret.extend_from_slice(b"aliyun_v4");
    k_secret.extend_from_slice(secret_key.as_bytes());
    let k_date = hmac_sha256(&k_secret, date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_product = hmac_sha256(&k_region, product.as_bytes());
    hmac_sha256(&k_product, b"aliyun_v4_request")
}

fn oss_v4_canonical_uri(target: &ResolvedTarget) -> String {
    let raw = match target {
        ResolvedTarget::Service => "/".to_owned(),
        ResolvedTarget::Bucket { bucket, .. } => format!("/{bucket}/"),
        ResolvedTarget::Object { bucket, key, .. } => format!("/{bucket}/{key}"),
    };
    uri_encode_path(&raw)
}

/// Alibaba Cloud OSS V4 canonical query string: omits `=` when the parameter value is empty.
fn oss_v4_canonical_query(params: &[(String, String)]) -> String {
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
        if !v.is_empty() {
            out.push('=');
            out.push_str(v);
        }
    }
    out
}

fn parse_oss_additional_headers(raw: Option<&str>) -> Result<Vec<String>, S3Error> {
    let Some(s) = raw else {
        return Ok(Vec::new());
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut names = BTreeSet::new();
    for part in trimmed.split(';') {
        let lower = part.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return Err(S3Error::authorization_header_malformed(
                "AdditionalHeaders must not contain empty names",
            ));
        }
        names.insert(lower);
    }
    Ok(names.into_iter().collect())
}

fn build_oss_v4_canonical_headers(
    headers: &HeaderMap,
    additional_headers: &[String],
) -> Result<String, S3Error> {
    let additional_set: BTreeSet<&str> = additional_headers.iter().map(String::as_str).collect();
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, val) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        let include = lower.starts_with("x-oss-")
            || lower == "content-type"
            || lower == "content-md5"
            || additional_set.contains(lower.as_str());
        if include {
            let s = val.to_str().map_err(|_| {
                S3Error::authorization_header_malformed(format!(
                    "Header '{lower}' contains non-ASCII characters"
                ))
            })?;
            grouped
                .entry(lower)
                .or_default()
                .push(s.trim().to_owned());
        }
    }
    for &req_hdr in &additional_set {
        if !grouped.contains_key(req_hdr) {
            return Err(S3Error::signature_does_not_match(format!(
                "Additional signed header '{req_hdr}' is missing from request"
            )));
        }
    }
    let mut out = String::new();
    for (k, vals) in grouped {
        out.push_str(&k);
        out.push(':');
        out.push_str(&vals.join(","));
        out.push('\n');
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn verify_oss_v4(
    method: &str,
    headers: &HeaderMap,
    query_for_canon: &[(String, String)],
    resolved: &ResolvedConfig,
    target: &ResolvedTarget,
    credential_str: &str,
    oss_date: &str,
    additional_headers: &[String],
    signature_str: &str,
    is_presigned: bool,
) -> Result<AuthOutcome, S3Error> {
    let make_err = |msg: &str| {
        if is_presigned {
            S3Error::authorization_query_parameters_error(msg)
        } else {
            S3Error::authorization_header_malformed(msg)
        }
    };

    let cred_parts: Vec<&str> = credential_str.split('/').collect();
    if cred_parts.len() != 5 || cred_parts[3] != "oss" || cred_parts[4] != "aliyun_v4_request" {
        return Err(make_err(
            "OSS V4 Credential scope must be <access-key>/<YYYYMMDD>/<region>/oss/aliyun_v4_request",
        ));
    }
    let access_key = cred_parts[0];
    let date_stamp = cred_parts[1];
    let region = cred_parts[2];
    let product = cred_parts[3];
    if access_key.is_empty() || region.is_empty() {
        return Err(make_err("OSS V4 Credential access key and region must be non-empty"));
    }
    if !oss_date.starts_with(date_stamp) {
        return Err(make_err(
            "Date in OSS V4 Credential scope does not match request timestamp",
        ));
    }

    let cred = resolved.credential(access_key).ok_or_else(|| {
        S3Error::invalid_access_key_id(
            "The Access Key Id you provided does not exist in our records.",
        )
    })?;

    let payload_hash = headers
        .get("x-oss-content-sha256")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("UNSIGNED-PAYLOAD");

    let canonical_uri = oss_v4_canonical_uri(target);
    let canonical_query = oss_v4_canonical_query(query_for_canon);
    let canonical_headers = build_oss_v4_canonical_headers(headers, additional_headers)?;
    let additional_headers_str = additional_headers.join(";");
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{additional_headers_str}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/{product}/aliyun_v4_request");
    let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("OSS4-HMAC-SHA256\n{oss_date}\n{scope}\n{canonical_hash}");

    let signing_key = derive_oss_v4_signing_key(&cred.secret_key, date_stamp, region, product);
    if !hmac_sha256_verify(&signing_key, string_to_sign.as_bytes(), signature_str) {
        return Err(S3Error::signature_does_not_match(
            "The request signature we calculated does not match the signature you provided.",
        ));
    }

    let payload_mode = if is_hex_64(payload_hash) {
        PayloadMode::SignedSingleChunk {
            expected_sha256: payload_hash.to_ascii_lowercase(),
        }
    } else {
        PayloadMode::Unsigned
    };

    Ok(AuthOutcome::Authenticated {
        credential: cred.clone(),
        payload_mode,
        scheme: AuthScheme::OssV4,
    })
}

fn authenticate_oss_v4_header(
    method: &str,
    headers: &HeaderMap,
    eff_query: &[(String, String)],
    resolved: &ResolvedConfig,
    target: &ResolvedTarget,
    auth_val: &str,
    now: OffsetDateTime,
) -> Result<AuthOutcome, S3Error> {
    let fields_str = auth_val.strip_prefix("OSS4-HMAC-SHA256 ").ok_or_else(|| {
        S3Error::authorization_header_malformed("Malformed OSS4-HMAC-SHA256 Authorization header")
    })?;

    let mut fields = BTreeMap::new();
    for part in fields_str.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (k, v) = trimmed.split_once('=').ok_or_else(|| {
            S3Error::authorization_header_malformed("Invalid OSS4 Authorization parameter syntax")
        })?;
        let k = k.trim();
        let v = v.trim();
        if fields.insert(k, v).is_some() {
            return Err(S3Error::authorization_header_malformed(format!(
                "Duplicate OSS4 Authorization parameter '{k}'"
            )));
        }
    }

    let credential_str = fields.get("Credential").copied().ok_or_else(|| {
        S3Error::authorization_header_malformed("Missing Credential in OSS4 Authorization header")
    })?;
    let signature_str = fields.get("Signature").copied().ok_or_else(|| {
        S3Error::authorization_header_malformed("Missing Signature in OSS4 Authorization header")
    })?;
    let additional_headers =
        parse_oss_additional_headers(fields.get("AdditionalHeaders").copied())?;

    let (oss_date, req_time) = if let Some(val) = headers.get("x-oss-date") {
        let s = val
            .to_str()
            .map_err(|_| S3Error::authorization_header_malformed("Invalid x-oss-date header"))?
            .trim();
        let dt = parse_amz_date(s).map_err(|_| {
            S3Error::authorization_header_malformed("Invalid x-oss-date timestamp format")
        })?;
        (s.to_owned(), dt)
    } else if let Some(val) = headers.get(http::header::DATE) {
        let s = val
            .to_str()
            .map_err(|_| S3Error::authorization_header_malformed("Invalid Date header"))?
            .trim();
        let dt = parse_header_datetime(s)
            .ok_or_else(|| S3Error::authorization_header_malformed("Unparseable Date header"))?;
        (format_amz_date(dt), dt)
    } else {
        return Err(S3Error::access_denied(
            "OSS4 authentication requires a valid x-oss-date or Date header",
        ));
    };

    if (now - req_time).whole_seconds().abs() > MAX_CLOCK_SKEW_SECS {
        return Err(S3Error::request_time_too_skewed(
            "The difference between the request time and the current time is too large.",
        ));
    }

    verify_oss_v4(
        method,
        headers,
        eff_query,
        resolved,
        target,
        credential_str,
        &oss_date,
        &additional_headers,
        signature_str,
        false,
    )
}

fn authenticate_oss_v4_query(
    method: &str,
    headers: &HeaderMap,
    eff_query: &[(String, String)],
    resolved: &ResolvedConfig,
    target: &ResolvedTarget,
    now: OffsetDateTime,
) -> Result<AuthOutcome, S3Error> {
    let version = get_unique_query_param(eff_query, "x-oss-signature-version")?;
    if version != "OSS4-HMAC-SHA256" {
        return Err(S3Error::authorization_query_parameters_error(
            "x-oss-signature-version must be OSS4-HMAC-SHA256",
        ));
    }
    let credential_str = get_unique_query_param(eff_query, "x-oss-credential")?;
    let oss_date = get_unique_query_param(eff_query, "x-oss-date")?;
    let expires_str = get_unique_query_param(eff_query, "x-oss-expires")?;
    let signature_str = get_unique_query_param(eff_query, "x-oss-signature")?;
    let additional_raw = get_optional_unique_query_param(eff_query, "x-oss-additional-headers")?;
    let additional_headers = parse_oss_additional_headers(additional_raw).map_err(|e| {
        S3Error::authorization_query_parameters_error(e.message)
    })?;

    let req_time = parse_amz_date(oss_date).map_err(|_| {
        S3Error::authorization_query_parameters_error("Invalid x-oss-date format")
    })?;
    let expires_secs: i64 = expires_str.parse().map_err(|_| {
        S3Error::authorization_query_parameters_error("x-oss-expires must be an integer")
    })?;
    if !(1..=MAX_PRESIGN_EXPIRES_SECS).contains(&expires_secs) {
        return Err(S3Error::authorization_query_parameters_error(
            "x-oss-expires must be between 1 and 604800 seconds",
        ));
    }
    if req_time - now > Duration::seconds(MAX_CLOCK_SKEW_SECS) {
        return Err(S3Error::request_time_too_skewed(
            "The difference between the request time and the current time is too large.",
        ));
    }
    if now > req_time + Duration::seconds(expires_secs) {
        return Err(S3Error::access_denied("Request has expired"));
    }

    let filtered_query: Vec<(String, String)> = eff_query
        .iter()
        .filter(|(k, _)| k != "x-oss-signature")
        .cloned()
        .collect();

    verify_oss_v4(
        method,
        headers,
        &filtered_query,
        resolved,
        target,
        credential_str,
        oss_date,
        &additional_headers,
        signature_str,
        true,
    )
}

fn parse_cos_time_range(raw: &str, field: &str) -> Result<(i64, i64), S3Error> {
    let (start_s, end_s) = raw.split_once(';').ok_or_else(|| {
        S3Error::authorization_header_malformed(format!("Invalid Tencent COS {field} format"))
    })?;
    let start: i64 = start_s.trim().parse().map_err(|_| {
        S3Error::authorization_header_malformed(format!("Invalid Tencent COS {field} start"))
    })?;
    let end: i64 = end_s.trim().parse().map_err(|_| {
        S3Error::authorization_header_malformed(format!("Invalid Tencent COS {field} end"))
    })?;
    if start > end {
        return Err(S3Error::authorization_header_malformed(format!(
            "Tencent COS {field} start must be <= end"
        )));
    }
    Ok((start, end))
}

fn build_cos_http_parameters(
    eff_query: &[(String, String)],
    url_param_list: &str,
) -> Result<String, S3Error> {
    let trimmed = url_param_list.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let requested: BTreeSet<String> = trimmed
        .split(';')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in eff_query {
        let enc_k = uri_encode(k).to_ascii_lowercase();
        if requested.contains(&enc_k) {
            grouped.entry(enc_k).or_default().push(v.clone());
        }
    }
    for req_k in &requested {
        if !grouped.contains_key(req_k) {
            return Err(S3Error::signature_does_not_match(format!(
                "Signed COS query parameter '{req_k}' is missing from request"
            )));
        }
    }
    let mut pairs = Vec::new();
    for (k, mut vals) in grouped {
        vals.sort();
        for v in vals {
            pairs.push(format!("{k}={}", uri_encode(&v)));
        }
    }
    Ok(pairs.join("&"))
}

fn build_cos_http_headers(
    headers: &HeaderMap,
    header_list: &str,
    strip_port_on_host: bool,
) -> Result<String, S3Error> {
    let trimmed = header_list.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let requested: BTreeSet<String> = trimmed
        .split(';')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, val) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        let enc_k = uri_encode(&lower).to_ascii_lowercase();
        if requested.contains(&enc_k) {
            let s = val.to_str().map_err(|_| {
                S3Error::authorization_header_malformed(format!(
                    "Header '{lower}' contains non-ASCII characters"
                ))
            })?;
            let effective = if lower == "host" && strip_port_on_host {
                let stripped = strip_host_port(s);
                if stripped.is_empty() {
                    s.trim()
                } else {
                    stripped
                }
            } else {
                s.trim()
            };
            grouped
                .entry(enc_k)
                .or_default()
                .push(effective.to_owned());
        }
    }
    for req_h in &requested {
        if !grouped.contains_key(req_h) {
            return Err(S3Error::signature_does_not_match(format!(
                "Signed COS header '{req_h}' is missing from request"
            )));
        }
    }
    let mut pairs = Vec::new();
    for (k, mut vals) in grouped {
        vals.sort();
        for v in vals {
            pairs.push(format!("{k}={}", uri_encode(&v)));
        }
    }
    Ok(pairs.join("&"))
}

#[allow(clippy::too_many_arguments)]
fn verify_tencent_cos(
    method: &str,
    raw_uri: &str,
    headers: &HeaderMap,
    eff_query: &[(String, String)],
    resolved: &ResolvedConfig,
    alg: &str,
    access_key: &str,
    sign_time: &str,
    key_time: &str,
    header_list: &str,
    url_param_list: &str,
    signature_hex: &str,
    now: OffsetDateTime,
) -> Result<AuthOutcome, S3Error> {
    if alg != "sha1" && alg != "sha256" {
        return Err(S3Error::authorization_header_malformed(format!(
            "Unsupported Tencent COS q-sign-algorithm '{alg}'; expected sha1 or sha256"
        )));
    }
    let (sign_start, sign_end) = parse_cos_time_range(sign_time, "q-sign-time")?;
    let (key_start, key_end) = parse_cos_time_range(key_time, "q-key-time")?;

    let now_ts = now.unix_timestamp();
    if sign_start.saturating_sub(now_ts) > MAX_CLOCK_SKEW_SECS
        || key_start.saturating_sub(now_ts) > MAX_CLOCK_SKEW_SECS
    {
        return Err(S3Error::request_time_too_skewed(
            "The difference between the request time and the current time is too large.",
        ));
    }
    if now_ts > sign_end || now_ts > key_end {
        return Err(S3Error::access_denied("Request has expired"));
    }

    let cred = resolved.credential(access_key).ok_or_else(|| {
        S3Error::invalid_access_key_id(
            "The Access Key Id you provided does not exist in our records.",
        )
    })?;

    let path_only = raw_uri.split_once('?').map_or(raw_uri, |(p, _)| p);
    let uri_pathname = percent_decode_utf8(path_only)?;
    let http_parameters = build_cos_http_parameters(eff_query, url_param_list)?;
    let method_lower = method.to_ascii_lowercase();

    let check_with_headers = |http_headers: &str| -> bool {
        let http_string = format!("{method_lower}\n{uri_pathname}\n{http_parameters}\n{http_headers}\n");
        if alg == "sha1" {
            let sign_key = hex::encode(hmac_sha1(cred.secret_key.as_bytes(), key_time.as_bytes()));
            let http_hash = hex::encode(Sha1::digest(http_string.as_bytes()));
            let sts = format!("sha1\n{sign_time}\n{http_hash}\n");
            hmac_sha1_verify_hex(sign_key.as_bytes(), sts.as_bytes(), signature_hex)
        } else {
            let sign_key =
                hex::encode(hmac_sha256(cred.secret_key.as_bytes(), key_time.as_bytes()));
            let http_hash = hex::encode(Sha256::digest(http_string.as_bytes()));
            let sts = format!("sha256\n{sign_time}\n{http_hash}\n");
            hmac_sha256_verify(sign_key.as_bytes(), sts.as_bytes(), signature_hex)
        }
    };

    let http_headers_exact = build_cos_http_headers(headers, header_list, false)?;
    let mut verified = check_with_headers(&http_headers_exact);

    // Python `qcloud_cos` (`cos_auth.py:119`) sets `headers["host"] = urlparse(r.url).hostname`
    // (stripping non-default `:port`), while the HTTP transport sends `Host: host:port`.
    if !verified && header_list.split(';').any(|h| h.eq_ignore_ascii_case("host")) {
        if let Some(host_val) = headers.get(http::header::HOST).and_then(|v| v.to_str().ok()) {
            if host_val.contains(':') {
                let http_headers_stripped = build_cos_http_headers(headers, header_list, true)?;
                verified = check_with_headers(&http_headers_stripped);
            }
        }
    }

    if !verified {
        return Err(S3Error::signature_does_not_match(
            "The request signature we calculated does not match the signature you provided.",
        ));
    }

    Ok(AuthOutcome::Authenticated {
        credential: cred.clone(),
        payload_mode: PayloadMode::Unsigned,
        scheme: AuthScheme::TencentCos,
    })
}

fn authenticate_tencent_cos_header(
    method: &str,
    raw_uri: &str,
    headers: &HeaderMap,
    eff_query: &[(String, String)],
    resolved: &ResolvedConfig,
    auth_val: &str,
    now: OffsetDateTime,
) -> Result<AuthOutcome, S3Error> {
    let mut fields = BTreeMap::new();
    for pair in auth_val.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').ok_or_else(|| {
            S3Error::authorization_header_malformed("Malformed Tencent COS Authorization header")
        })?;
        fields.insert(k.trim(), v.trim());
    }

    let alg = fields.get("q-sign-algorithm").copied().ok_or_else(|| {
        S3Error::authorization_header_malformed("Missing q-sign-algorithm in COS Authorization")
    })?;
    let ak = fields.get("q-ak").copied().ok_or_else(|| {
        S3Error::authorization_header_malformed("Missing q-ak in COS Authorization")
    })?;
    let sign_time = fields.get("q-sign-time").copied().ok_or_else(|| {
        S3Error::authorization_header_malformed("Missing q-sign-time in COS Authorization")
    })?;
    let key_time = fields.get("q-key-time").copied().ok_or_else(|| {
        S3Error::authorization_header_malformed("Missing q-key-time in COS Authorization")
    })?;
    let header_list = fields.get("q-header-list").copied().unwrap_or("");
    let url_param_list = fields.get("q-url-param-list").copied().unwrap_or("");
    let signature = fields.get("q-signature").copied().ok_or_else(|| {
        S3Error::authorization_header_malformed("Missing q-signature in COS Authorization")
    })?;

    verify_tencent_cos(
        method,
        raw_uri,
        headers,
        eff_query,
        resolved,
        alg,
        ak,
        sign_time,
        key_time,
        header_list,
        url_param_list,
        signature,
        now,
    )
}

fn authenticate_tencent_cos_query(
    method: &str,
    raw_uri: &str,
    headers: &HeaderMap,
    eff_query: &[(String, String)],
    resolved: &ResolvedConfig,
    now: OffsetDateTime,
) -> Result<AuthOutcome, S3Error> {
    let alg = get_unique_query_param(eff_query, "q-sign-algorithm")?;
    let ak = get_unique_query_param(eff_query, "q-ak")?;
    let sign_time = get_unique_query_param(eff_query, "q-sign-time")?;
    let key_time = get_unique_query_param(eff_query, "q-key-time")?;
    let header_list = get_optional_unique_query_param(eff_query, "q-header-list")?.unwrap_or("");
    let url_param_list =
        get_optional_unique_query_param(eff_query, "q-url-param-list")?.unwrap_or("");
    let signature = get_unique_query_param(eff_query, "q-signature")?;

    verify_tencent_cos(
        method,
        raw_uri,
        headers,
        eff_query,
        resolved,
        alg,
        ak,
        sign_time,
        key_time,
        header_list,
        url_param_list,
        signature,
        now,
    )
}

fn build_bce_canonical_headers(
    headers: &HeaderMap,
    explicit_set: &BTreeSet<String>,
    include_all_bce: bool,
) -> Result<String, S3Error> {
    let mut lines = Vec::new();
    for (name, val) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "authorization" {
            continue;
        }
        let include = explicit_set.contains(&lower)
            || (include_all_bce && lower.starts_with("x-bce-") && lower != "x-bce-request-id");
        if include {
            let s = val.to_str().map_err(|_| {
                S3Error::authorization_header_malformed(format!(
                    "Header '{lower}' contains non-ASCII characters"
                ))
            })?;
            let trimmed = s.trim();
            if trimmed.is_empty() {
                continue;
            }
            lines.push(format!("{}:{}", uri_encode(&lower), uri_encode(trimmed)));
        }
    }
    lines.sort();
    Ok(lines.join("\n"))
}

#[allow(clippy::too_many_arguments)]
fn authenticate_bce_v1(
    method: &str,
    raw_uri: &str,
    headers: &HeaderMap,
    eff_query: &[(String, String)],
    resolved: &ResolvedConfig,
    auth_val: &str,
    is_query: bool,
    now: OffsetDateTime,
) -> Result<AuthOutcome, S3Error> {
    let make_err = |msg: &str| {
        if is_query {
            S3Error::authorization_query_parameters_error(msg)
        } else {
            S3Error::authorization_header_malformed(msg)
        }
    };

    let parts: Vec<&str> = auth_val.split('/').collect();
    if parts.len() != 6 || parts[0] != "bce-auth-v1" {
        return Err(make_err(
            "BCE auth must be 'bce-auth-v1/<ak>/<timestamp>/<expiration>/<signedHeaders>/<signature>'",
        ));
    }
    let access_key = parts[1];
    let timestamp_str = parts[2];
    let expiration_str = parts[3];
    let signed_headers_str = parts[4];
    let signature_str = parts[5];

    if access_key.is_empty() || signature_str.is_empty() {
        return Err(make_err("Empty access key or signature in bce-auth-v1"));
    }

    let req_time = parse_header_datetime(timestamp_str)
        .ok_or_else(|| make_err("Invalid ISO-8601 timestamp in bce-auth-v1"))?;
    let expiration_secs: i64 = expiration_str
        .parse()
        .map_err(|_| make_err("Invalid expirationPeriodInSeconds in bce-auth-v1"))?;
    if expiration_secs < 1 {
        return Err(make_err("expirationPeriodInSeconds must be positive"));
    }
    let req_ts = req_time.unix_timestamp();
    let now_ts = now.unix_timestamp();
    if req_ts.saturating_sub(now_ts) > MAX_CLOCK_SKEW_SECS {
        return Err(S3Error::request_time_too_skewed(
            "The difference between the request time and the current time is too large.",
        ));
    }
    if now_ts.saturating_sub(req_ts) > expiration_secs {
        return Err(S3Error::access_denied("Request has expired"));
    }

    let cred = resolved.credential(access_key).ok_or_else(|| {
        S3Error::invalid_access_key_id(
            "The Access Key Id you provided does not exist in our records.",
        )
    })?;

    let auth_prefix = format!("bce-auth-v1/{access_key}/{timestamp_str}/{expiration_str}");
    let signing_key = hex::encode(hmac_sha256(
        cred.secret_key.as_bytes(),
        auth_prefix.as_bytes(),
    ));

    let canonical_uri = canonical_uri_path(raw_uri)?;
    let mut query_items: Vec<String> = eff_query
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("authorization"))
        .map(|(k, v)| format!("{}={}", uri_encode(k), uri_encode(v)))
        .collect();
    query_items.sort();
    let canonical_query = query_items.join("&");

    let verify_with = |explicit_set: &BTreeSet<String>, include_all_bce: bool| -> Result<bool, S3Error> {
        let canonical_headers =
            build_bce_canonical_headers(headers, explicit_set, include_all_bce)?;
        let canonical_request =
            format!("{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}");
        Ok(hmac_sha256_verify(
            signing_key.as_bytes(),
            canonical_request.as_bytes(),
            signature_str,
        ))
    };

    let verified = if signed_headers_str.is_empty() {
        let defaults: BTreeSet<String> = ["host", "content-length", "content-type", "content-md5"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        verify_with(&defaults, true)?
    } else {
        let mut explicit_set = BTreeSet::new();
        for part in signed_headers_str.split(';') {
            let lower = part.trim().to_ascii_lowercase();
            if lower.is_empty() {
                return Err(make_err("Empty header name in bce-auth-v1 signedHeaders"));
            }
            explicit_set.insert(lower);
        }
        // Python `baidubce` always includes all `x-bce-*` headers in CanonicalHeaders even when
        // `headers_to_sign` is explicit; Go `bce-sdk-go` lists every signed `x-bce-*` header inside
        // `signedHeaders`. Check with `include_all_bce = true` first, then strict `explicit_set`.
        verify_with(&explicit_set, true)? || verify_with(&explicit_set, false)?
    };

    if !verified {
        return Err(S3Error::signature_does_not_match(
            "The request signature we calculated does not match the signature you provided.",
        ));
    }

    Ok(AuthOutcome::Authenticated {
        credential: cred.clone(),
        payload_mode: optional_sha256_payload_mode(headers, "x-bce-content-sha256"),
        scheme: AuthScheme::BceV1,
    })
}

fn authenticate_anonymous(
    method: &str,
    eff_query: &[(String, String)],
    resolved: &ResolvedConfig,
    target: &ResolvedTarget,
) -> Result<AuthOutcome, S3Error> {
    if method != "GET" && method != "HEAD" {
        return Err(S3Error::access_denied(
            "Anonymous requests are strictly limited to read-only GET/HEAD operations",
        ));
    }

    match target {
        ResolvedTarget::Service => Err(S3Error::access_denied("Access Denied")),
        ResolvedTarget::Object { bucket, key, .. } => {
            if key.as_bytes().contains(&0)
                || key.split('/').any(|s| s == "." || s == "..")
            {
                return Err(S3Error::access_denied("Access Denied"));
            }
            for entry in &resolved.anonymous_rules {
                // Defensive P0-4 non-root check.
                if entry.rule.uid == 0 {
                    continue;
                }
                if entry.rule.bucket == *bucket && prefix_contains(&entry.rule.prefix, key) {
                    return Ok(AuthOutcome::Anonymous {
                        rule: entry.rule.clone(),
                    });
                }
            }
            Err(S3Error::access_denied("Access Denied"))
        }
        ResolvedTarget::Bucket { bucket, .. } => {
            let req_prefix = eff_query
                .iter()
                .find(|(k, _)| k == "prefix")
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            if req_prefix.as_bytes().contains(&0)
                || req_prefix.split('/').any(|s| s == "." || s == "..")
            {
                return Err(S3Error::access_denied("Access Denied"));
            }
            for entry in &resolved.anonymous_rules {
                if entry.rule.uid == 0 || entry.rule.bucket != *bucket {
                    continue;
                }
                if entry.rule.prefix.is_empty() {
                    return Ok(AuthOutcome::Anonymous {
                        rule: entry.rule.clone(),
                    });
                }
                if method == "GET" && prefix_contains(&entry.rule.prefix, req_prefix) {
                    return Ok(AuthOutcome::Anonymous {
                        rule: entry.rule.clone(),
                    });
                }
            }
            Err(S3Error::access_denied("Access Denied"))
        }
    }
}

fn prefix_contains(rule_prefix: &str, candidate: &str) -> bool {
    if rule_prefix.is_empty() {
        return true;
    }
    if rule_prefix.ends_with('/') {
        candidate.starts_with(rule_prefix)
    } else {
        candidate == rule_prefix
            || (candidate.starts_with(rule_prefix)
                && candidate.as_bytes().get(rule_prefix.len()) == Some(&b'/'))
    }
}

// ============================================================================
// Incremental O(1)-RAM AWS Chunked Streaming Decoder
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum DecoderState {
    ReadChunkHeader,
    ReadChunkBody {
        remaining: u64,
        expected_sig: Option<String>,
    },
    ReadChunkCrlf {
        saw_cr: bool,
    },
    ReadTrailers,
    Done,
}

/// Incremental streaming decoder for AWS S3 `aws-chunked` transfer encoding:
/// - `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`
/// - `STREAMING-UNSIGNED-PAYLOAD-TRAILER`
/// - `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`
///
/// Uses O(1) internal buffer memory (only the current chunk-header / trailer line
/// and a per-chunk SHA-256 state), verifying chained chunk signatures, optional
/// `x-amz-decoded-content-length`, and `AWS4-HMAC-SHA256-TRAILER` signatures.
pub struct AwsChunkedDecoder {
    signed_chunks: bool,
    has_trailers: bool,
    prev_signature: String,
    signing_key: Vec<u8>,
    amz_date: String,
    scope: String,
    decoded_length: Option<u64>,
    expected_trailers: Vec<String>,
    state: DecoderState,
    line_buf: Vec<u8>,
    chunk_hasher: Sha256,
    total_decoded: u64,
    trailer_bytes: usize,
    trailers: BTreeMap<String, Vec<String>>,
    trailer_signature: Option<String>,
}

impl AwsChunkedDecoder {
    /// Creates an `AwsChunkedDecoder` directly from a `PayloadMode::AwsChunked`.
    pub fn from_payload_mode(mode: &PayloadMode) -> Option<Self> {
        match mode {
            PayloadMode::AwsChunked {
                signed_chunks,
                has_trailers,
                seed_signature,
                signing_key,
                amz_date,
                scope,
                decoded_length,
                expected_trailers,
            } => Some(Self::new(
                *signed_chunks,
                *has_trailers,
                seed_signature.clone(),
                signing_key.clone(),
                amz_date.clone(),
                scope.clone(),
                *decoded_length,
                expected_trailers.clone(),
            )),
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        signed_chunks: bool,
        has_trailers: bool,
        seed_signature: String,
        signing_key: Vec<u8>,
        amz_date: String,
        scope: String,
        decoded_length: Option<u64>,
        expected_trailers: Vec<String>,
    ) -> Self {
        Self {
            signed_chunks,
            has_trailers,
            prev_signature: seed_signature,
            signing_key,
            amz_date,
            scope,
            decoded_length,
            expected_trailers,
            state: DecoderState::ReadChunkHeader,
            line_buf: Vec::with_capacity(128),
            chunk_hasher: Sha256::new(),
            total_decoded: 0,
            trailer_bytes: 0,
            trailers: BTreeMap::new(),
            trailer_signature: None,
        }
    }

    pub fn total_decoded(&self) -> u64 {
        self.total_decoded
    }

    /// Feeds raw encoded bytes into the decoder and appends decoded payload bytes to `out`.
    ///
    /// Returns `Ok(true)` once the terminating chunk and trailing CRLF (and optional
    /// trailers) have been completely received and verified, or `Ok(false)` when more
    /// input bytes are needed.
    pub fn feed(&mut self, mut input: &[u8], out: &mut Vec<u8>) -> Result<bool, S3Error> {
        while !input.is_empty() {
            match &mut self.state {
                DecoderState::Done => {
                    return Err(S3Error::invalid_request(
                        "Unexpected trailing bytes after end of aws-chunked stream",
                    ));
                }
                DecoderState::ReadChunkHeader => {
                    if let Some(consumed) = self.read_crlf_line(input, MAX_CHUNK_LINE_BYTES)? {
                        input = &input[consumed..];
                        let line = std::mem::take(&mut self.line_buf);
                        self.handle_chunk_header(&line)?;
                    } else {
                        break;
                    }
                }
                DecoderState::ReadChunkBody {
                    remaining,
                    expected_sig,
                } => {
                    let take = (*remaining).min(input.len() as u64) as usize;
                    let slice = &input[..take];
                    if self.signed_chunks {
                        self.chunk_hasher.update(slice);
                    }
                    out.extend_from_slice(slice);
                    self.total_decoded = self.total_decoded.saturating_add(take as u64);
                    if let Some(expected_len) = self.decoded_length {
                        if self.total_decoded > expected_len {
                            return Err(S3Error::incomplete_body(
                                "Decoded payload exceeded x-amz-decoded-content-length",
                            ));
                        }
                    }
                    *remaining -= take as u64;
                    input = &input[take..];

                    if *remaining == 0 {
                        let sig_opt = expected_sig.take();
                        if self.signed_chunks {
                            let expected = sig_opt.ok_or_else(|| {
                                S3Error::signature_does_not_match("Missing chunk-signature")
                            })?;
                            let chunk_hash =
                                hex::encode(std::mem::take(&mut self.chunk_hasher).finalize());
                            self.verify_and_advance_chunk_sig(&chunk_hash, &expected)?;
                        }
                        self.state = DecoderState::ReadChunkCrlf { saw_cr: false };
                    }
                }
                DecoderState::ReadChunkCrlf { saw_cr } => {
                    if !*saw_cr {
                        if input[0] != b'\r' {
                            return Err(S3Error::incomplete_body(
                                "Malformed aws-chunked framing: expected CR after chunk payload",
                            ));
                        }
                        *saw_cr = true;
                        input = &input[1..];
                        if input.is_empty() {
                            break;
                        }
                    }
                    if input[0] != b'\n' {
                        return Err(S3Error::incomplete_body(
                            "Malformed aws-chunked framing: expected LF after CR",
                        ));
                    }
                    input = &input[1..];
                    self.state = DecoderState::ReadChunkHeader;
                }
                DecoderState::ReadTrailers => {
                    if let Some(consumed) = self.read_crlf_line(input, MAX_CHUNK_LINE_BYTES)? {
                        input = &input[consumed..];
                        let line = std::mem::take(&mut self.line_buf);
                        if line.is_empty() {
                            self.finalize_trailers()?;
                            self.state = DecoderState::Done;
                        } else {
                            self.handle_trailer_line(&line)?;
                        }
                    } else {
                        break;
                    }
                }
            }
        }
        Ok(self.state == DecoderState::Done)
    }

    /// Consumes the decoder at EOF and returns the verified trailer header map
    /// (lowercased header names, excluding `x-amz-trailer-signature`).
    pub fn finish(self) -> Result<BTreeMap<String, String>, S3Error> {
        if self.state != DecoderState::Done {
            return Err(S3Error::incomplete_body(
                "Incomplete aws-chunked payload stream",
            ));
        }
        let mut flat = BTreeMap::new();
        for (k, vals) in self.trailers {
            flat.insert(k, vals.join(","));
        }
        Ok(flat)
    }

    /// Reads bytes from `input` into `self.line_buf` until `\r\n` is seen.
    /// Returns `Ok(Some(bytes_consumed))` when a full line (excluding `\r\n`) is in `self.line_buf`,
    /// or `Ok(None)` if all of `input` was buffered without completing the line.
    fn read_crlf_line(&mut self, input: &[u8], max_len: usize) -> Result<Option<usize>, S3Error> {
        for (idx, &b) in input.iter().enumerate() {
            if b == b'\n' {
                if self.line_buf.last() == Some(&b'\r') {
                    self.line_buf.pop();
                    return Ok(Some(idx + 1));
                }
                return Err(S3Error::incomplete_body(
                    "Malformed aws-chunked line ending (LF without CR)",
                ));
            }
            if self.line_buf.len() >= max_len {
                return Err(S3Error::invalid_request(
                    "aws-chunked header or trailer line exceeds maximum allowed length",
                ));
            }
            self.line_buf.push(b);
        }
        Ok(None)
    }

    fn handle_chunk_header(&mut self, line: &[u8]) -> Result<(), S3Error> {
        let s = std::str::from_utf8(line)
            .map_err(|_| S3Error::invalid_request("Non-UTF-8 aws-chunked header"))?;
        let (size_hex, ext_opt) = match s.split_once(';') {
            Some((sz, ext)) => (sz.trim(), Some(ext.trim())),
            None => (s.trim(), None),
        };
        if size_hex.is_empty() || size_hex.len() > 16 {
            return Err(S3Error::incomplete_body("Invalid aws-chunked chunk size"));
        }
        let chunk_size = u64::from_str_radix(size_hex, 16)
            .map_err(|_| S3Error::incomplete_body("Invalid hex chunk size in aws-chunked body"))?;

        let chunk_sig = match ext_opt {
            Some(ext) => {
                let sig = ext.strip_prefix("chunk-signature=").ok_or_else(|| {
                    S3Error::invalid_request("Unsupported chunk extension in aws-chunked body")
                })?;
                if !is_hex_64(sig) {
                    return Err(S3Error::signature_does_not_match(
                        "Malformed chunk-signature in aws-chunked body",
                    ));
                }
                Some(sig.to_ascii_lowercase())
            }
            None => None,
        };

        if self.signed_chunks && chunk_sig.is_none() {
            return Err(S3Error::signature_does_not_match(
                "Missing chunk-signature in signed aws-chunked stream",
            ));
        }

        if chunk_size == 0 {
            if let Some(expected_sig) = chunk_sig {
                if self.signed_chunks {
                    self.verify_and_advance_chunk_sig(EMPTY_SHA256, &expected_sig)?;
                }
            }
            self.state = DecoderState::ReadTrailers;
        } else {
            self.chunk_hasher = Sha256::new();
            self.state = DecoderState::ReadChunkBody {
                remaining: chunk_size,
                expected_sig: chunk_sig,
            };
        }
        Ok(())
    }

    fn verify_and_advance_chunk_sig(
        &mut self,
        chunk_payload_sha256: &str,
        expected_sig: &str,
    ) -> Result<(), S3Error> {
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{EMPTY_SHA256}\n{chunk_payload_sha256}",
            self.amz_date, self.scope, self.prev_signature
        );
        if !hmac_sha256_verify(&self.signing_key, string_to_sign.as_bytes(), expected_sig) {
            return Err(S3Error::signature_does_not_match(
                "The chunk signature we calculated does not match the chunk-signature provided.",
            ));
        }
        self.prev_signature = expected_sig.to_ascii_lowercase();
        Ok(())
    }

    fn handle_trailer_line(&mut self, line: &[u8]) -> Result<(), S3Error> {
        if !self.has_trailers {
            return Err(S3Error::invalid_request(
                "Unexpected trailer header in non-trailer streaming mode",
            ));
        }
        self.trailer_bytes = self.trailer_bytes.saturating_add(line.len() + 2);
        if self.trailer_bytes > MAX_TRAILER_BYTES {
            return Err(S3Error::invalid_request(
                "Trailer headers exceed maximum permitted size",
            ));
        }
        let s = std::str::from_utf8(line)
            .map_err(|_| S3Error::invalid_request("Non-UTF-8 trailer header"))?;
        let (raw_name, raw_val) = s
            .split_once(':')
            .ok_or_else(|| S3Error::invalid_request("Malformed trailer header line"))?;
        let name = raw_name.trim().to_ascii_lowercase();
        let val = trim_all_header_value(raw_val);
        if name.is_empty() {
            return Err(S3Error::invalid_request("Empty trailer header name"));
        }
        if name == "x-amz-trailer-signature" {
            if self.trailer_signature.is_some() {
                return Err(S3Error::invalid_request(
                    "Duplicate x-amz-trailer-signature trailer",
                ));
            }
            self.trailer_signature = Some(val.to_ascii_lowercase());
        } else {
            if self.expected_trailers.is_empty() {
                return Err(S3Error::invalid_request(format!(
                    "Undeclared trailer header '{name}'"
                )));
            }
            self.trailers.entry(name).or_default().push(val);
        }
        Ok(())
    }

    fn finalize_trailers(&self) -> Result<(), S3Error> {
        if let Some(expected_len) = self.decoded_length {
            if self.total_decoded != expected_len {
                return Err(S3Error::incomplete_body(format!(
                    "Decoded payload length {} did not match x-amz-decoded-content-length {}",
                    self.total_decoded, expected_len
                )));
            }
        }

        if self.has_trailers {
            let declared: BTreeSet<&str> =
                self.expected_trailers.iter().map(String::as_str).collect();
            for name in self.trailers.keys() {
                if !declared.contains(name.as_str()) {
                    return Err(S3Error::invalid_request(format!(
                        "Undeclared trailer header '{name}'"
                    )));
                }
            }
            for &name in &declared {
                if !self.trailers.contains_key(name) {
                    return Err(S3Error::invalid_request(format!(
                        "Missing declared trailer header '{name}'"
                    )));
                }
            }
        }

        if self.has_trailers && self.signed_chunks {
            let sig = self.trailer_signature.as_deref().ok_or_else(|| {
                S3Error::signature_does_not_match(
                    "Missing x-amz-trailer-signature in signed trailer stream",
                )
            })?;
            let mut canonical_trailers = String::new();
            for (k, vals) in &self.trailers {
                canonical_trailers.push_str(k);
                canonical_trailers.push(':');
                canonical_trailers.push_str(&vals.join(","));
                canonical_trailers.push('\n');
            }
            let trailer_hash = hex::encode(Sha256::digest(canonical_trailers.as_bytes()));
            let string_to_sign = format!(
                "AWS4-HMAC-SHA256-TRAILER\n{}\n{}\n{}\n{trailer_hash}",
                self.amz_date, self.scope, self.prev_signature
            );
            if !hmac_sha256_verify(&self.signing_key, string_to_sign.as_bytes(), sig) {
                return Err(S3Error::signature_does_not_match(
                    "The trailer signature we calculated does not match x-amz-trailer-signature.",
                ));
            }
        }

        Ok(())
    }
}

// ============================================================================
// Public SigV4 Signers & Chunked Encoder (handy for tests & client helpers)
// ============================================================================

/// Signs an HTTP request in-place with AWS SigV4 headers (`x-amz-date`,
/// `x-amz-content-sha256`, `authorization`), returning the lowercase hex signature.
///
/// `headers` MUST already contain a `Host` header.
#[allow(clippy::too_many_arguments)]
pub fn sign_sigv4_headers(
    method: &str,
    raw_uri: &str,
    headers: &mut HeaderMap,
    payload_hash: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
    now: OffsetDateTime,
) -> Result<String, S3Error> {
    let amz_date = format_amz_date(now);
    let date_stamp = &amz_date[..8];
    headers.insert(
        "x-amz-date",
        HeaderValue::from_str(&amz_date)
            .map_err(|_| S3Error::internal_error("invalid x-amz-date"))?,
    );
    headers.insert(
        "x-amz-content-sha256",
        HeaderValue::from_str(payload_hash)
            .map_err(|_| S3Error::invalid_argument("invalid x-amz-content-sha256"))?,
    );

    let mut header_names: BTreeSet<String> = BTreeSet::new();
    for name in headers.keys() {
        let lower = name.as_str().to_ascii_lowercase();
        if lower != "authorization" {
            header_names.insert(lower);
        }
    }
    let name_refs: Vec<&str> = header_names.iter().map(String::as_str).collect();
    let signed_headers_str = name_refs.join(";");

    let eff_query = extract_effective_query(raw_uri, &[])?;
    let canonical_uri = canonical_uri_path(raw_uri)?;
    let canonical_query = canonical_query_string(&eff_query);
    let canonical_headers = build_canonical_headers(headers, &name_refs)?;
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers_str}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");

    let signing_key = derive_signing_key(secret_key, date_stamp, region);
    let sig_hex = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers_str}, Signature={sig_hex}"
    );
    headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(&auth_header)
            .map_err(|_| S3Error::internal_error("invalid authorization header"))?,
    );
    Ok(sig_hex)
}

/// Generates an AWS SigV4 presigned request URI (`<raw_path>?<signed_query>`).
#[allow(clippy::too_many_arguments)]
pub fn presign_url(
    method: &str,
    host: &str,
    raw_path: &str,
    extra_query: &[(String, String)],
    access_key: &str,
    secret_key: &str,
    region: &str,
    now: OffsetDateTime,
    expires_secs: u64,
) -> Result<String, S3Error> {
    if expires_secs == 0 || expires_secs > MAX_PRESIGN_EXPIRES_SECS as u64 {
        return Err(S3Error::invalid_argument(
            "expires_secs must be between 1 and 604800",
        ));
    }
    let amz_date = format_amz_date(now);
    let date_stamp = &amz_date[..8];
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");

    let mut params = extra_query.to_vec();
    params.push(("X-Amz-Algorithm".into(), "AWS4-HMAC-SHA256".into()));
    params.push(("X-Amz-Credential".into(), format!("{access_key}/{scope}")));
    params.push(("X-Amz-Date".into(), amz_date.clone()));
    params.push(("X-Amz-Expires".into(), expires_secs.to_string()));
    params.push(("X-Amz-SignedHeaders".into(), "host".into()));

    let canonical_uri = canonical_uri_path(raw_path)?;
    let canonical_query = canonical_query_string(&params);
    let canonical_headers = format!("host:{}\n", trim_all_header_value(host));
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD"
    );
    let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");
    let signing_key = derive_signing_key(secret_key, date_stamp, region);
    let sig_hex = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

    let base_path = raw_path.split_once('?').map_or(raw_path, |(p, _)| p);
    Ok(format!(
        "{base_path}?{canonical_query}&X-Amz-Signature={}",
        uri_encode(&sig_hex)
    ))
}

/// Encodes payload chunks (and optional trailers) into AWS S3 `aws-chunked` format,
/// signing each chunk (and the trailer block when `signed_chunks && !trailers.is_empty()`).
pub fn encode_aws_chunked(
    chunks: &[&[u8]],
    signed_chunks: bool,
    trailers: &BTreeMap<String, String>,
    seed_signature: &str,
    secret_key: &str,
    amz_date: &str,
    region: &str,
) -> Vec<u8> {
    let date_stamp = &amz_date[..8];
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let signing_key = derive_signing_key(secret_key, date_stamp, region);
    let mut prev_sig = seed_signature.to_ascii_lowercase();
    let mut out = Vec::new();

    for &chunk in chunks {
        if chunk.is_empty() {
            continue;
        }
        if signed_chunks {
            let chunk_hash = hex::encode(Sha256::digest(chunk));
            let sts = format!(
                "AWS4-HMAC-SHA256-PAYLOAD\n{amz_date}\n{scope}\n{prev_sig}\n{EMPTY_SHA256}\n{chunk_hash}"
            );
            let sig = hex::encode(hmac_sha256(&signing_key, sts.as_bytes()));
            out.extend_from_slice(format!("{:x};chunk-signature={sig}\r\n", chunk.len()).as_bytes());
            prev_sig = sig;
        } else {
            out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        }
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }

    // Final 0-byte chunk
    if signed_chunks {
        let sts = format!(
            "AWS4-HMAC-SHA256-PAYLOAD\n{amz_date}\n{scope}\n{prev_sig}\n{EMPTY_SHA256}\n{EMPTY_SHA256}"
        );
        let sig = hex::encode(hmac_sha256(&signing_key, sts.as_bytes()));
        out.extend_from_slice(format!("0;chunk-signature={sig}\r\n").as_bytes());
        prev_sig = sig;
    } else {
        out.extend_from_slice(b"0\r\n");
    }

    if !trailers.is_empty() {
        let mut canonical_trailers = String::new();
        for (k, v) in trailers {
            let lk = k.trim().to_ascii_lowercase();
            let tv = trim_all_header_value(v);
            canonical_trailers.push_str(&lk);
            canonical_trailers.push(':');
            canonical_trailers.push_str(&tv);
            canonical_trailers.push('\n');
            out.extend_from_slice(format!("{lk}:{tv}\r\n").as_bytes());
        }
        if signed_chunks {
            let trailer_hash = hex::encode(Sha256::digest(canonical_trailers.as_bytes()));
            let sts = format!(
                "AWS4-HMAC-SHA256-TRAILER\n{amz_date}\n{scope}\n{prev_sig}\n{trailer_hash}"
            );
            let tsig = hex::encode(hmac_sha256(&signing_key, sts.as_bytes()));
            out.extend_from_slice(format!("x-amz-trailer-signature:{tsig}\r\n").as_bytes());
        }
    }

    out.extend_from_slice(b"\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addressing::resolve_address;
    use crate::checksum::{ChecksumAlgorithm, MultiHasher};
    use crate::config::{S3CredentialConfig, S3GatewayConfig};

    const TEST_ACCESS_KEY: &str = "DTFSTESTKEY000000001";
    const TEST_SECRET_KEY: &str = "dtfs-test-secret-key-for-sigv4-unit-tests-0001";

    fn synthetic_test_resolved() -> ResolvedConfig {
        let mut cfg = S3GatewayConfig::default();
        cfg.region = "us-east-1".into();
        cfg.virtual_host_domains = vec!["s3.amazonaws.com".into()];
        cfg.admin_bearer_token = Some("admin-tok".into());
        cfg.credentials.push(S3CredentialConfig {
            access_key: TEST_ACCESS_KEY.into(),
            secret_key_env: None,
            secret_key: Some(TEST_SECRET_KEY.into()),
            uid: 1000,
            gid: 1000,
            groups: vec![],
            dtfs_bearer_token_env: None,
            dtfs_bearer_token: Some("user-tok".into()),
            is_admin: false,
        });
        cfg.anonymous_rules.push(AnonymousRule {
            bucket: "public-bkt".into(),
            prefix: "releases/".into(),
            uid: 65534,
            gid: 65534,
            groups: vec![],
            dtfs_bearer_token_env: None,
            dtfs_bearer_token: Some("anon-tok".into()),
        });
        cfg.resolve_credentials().unwrap()
    }

    fn fixed_test_timestamp() -> OffsetDateTime {
        parse_amz_date("20130524T000000Z").unwrap()
    }

    #[test]
    fn streaming_signed_and_unsigned_trailers_with_crc64nvme() {
        let resolved = synthetic_test_resolved();
        let now = fixed_test_timestamp();
        let payload = b"hello boto3 1.44 streaming trailers with CRC64NVME!";
        let mut hasher = MultiHasher::with_algorithms([ChecksumAlgorithm::Crc64Nvme]);
        hasher.update(payload);
        let res = hasher.finalize();
        let crc64_b64 = res.base64(ChecksumAlgorithm::Crc64Nvme).unwrap();

        for (mode_str, signed_chunks) in [
            ("STREAMING-UNSIGNED-PAYLOAD-TRAILER", false),
            ("STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER", true),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("s3.amazonaws.com"));
            headers.insert("content-encoding", HeaderValue::from_static("aws-chunked"));
            headers.insert(
                "x-amz-decoded-content-length",
                HeaderValue::from_str(&payload.len().to_string()).unwrap(),
            );
            headers.insert(
                "x-amz-trailer",
                HeaderValue::from_static("x-amz-checksum-crc64nvme"),
            );

            let seed = sign_sigv4_headers(
                "PUT",
                "/mybucket/obj.bin",
                &mut headers,
                mode_str,
                TEST_ACCESS_KEY,
                TEST_SECRET_KEY,
                "us-east-1",
                now,
            )
            .unwrap();

            let target = resolve_address(
                Some("s3.amazonaws.com"),
                "/mybucket/obj.bin",
                &resolved.config.virtual_host_domains,
                "/",
                &resolved.config.bucket_aliases,
            )
            .unwrap();
            let outcome = authenticate_request_at(
                "PUT",
                "/mybucket/obj.bin",
                &headers,
                &[],
                &resolved,
                &target,
                now,
            )
            .unwrap();
            let mode = match outcome {
                AuthOutcome::Authenticated { payload_mode, .. } => payload_mode,
                _ => panic!("expected Authenticated"),
            };

            let trailers_in = BTreeMap::from([(
                "x-amz-checksum-crc64nvme".to_owned(),
                crc64_b64.clone(),
            )]);
            let wire = encode_aws_chunked(
                &[&payload[..19], &payload[19..]],
                signed_chunks,
                &trailers_in,
                &seed,
                TEST_SECRET_KEY,
                "20130524T000000Z",
                "us-east-1",
            );

            // Feed 1 byte at a time!
            let mut dec = AwsChunkedDecoder::from_payload_mode(&mode).unwrap();
            let mut out = Vec::new();
            let mut done = false;
            for b in wire.chunks(1) {
                done = dec.feed(b, &mut out).unwrap();
            }
            assert!(done);
            assert_eq!(out.as_slice(), payload);
            let parsed_trailers = dec.finish().unwrap();
            assert_eq!(
                parsed_trailers.get("x-amz-checksum-crc64nvme").map(String::as_str),
                Some(crc64_b64.as_str())
            );
            assert!(!parsed_trailers.contains_key("x-amz-trailer-signature"));

            // Corrupt trailer signature (for signed mode) -> SignatureDoesNotMatch
            if signed_chunks {
                let mut corrupted = wire.clone();
                let marker = b"x-amz-trailer-signature:";
                let pos = corrupted
                    .windows(marker.len())
                    .position(|w| w == marker)
                    .unwrap()
                    + marker.len();
                corrupted[pos] = if corrupted[pos] == b'0' { b'1' } else { b'0' };
                let mut dec2 = AwsChunkedDecoder::from_payload_mode(&mode).unwrap();
                let mut out2 = Vec::new();
                let err = dec2.feed(&corrupted, &mut out2).unwrap_err();
                assert_eq!(err.code, "SignatureDoesNotMatch");
            }

            // Truncated stream -> IncompleteBody
            let mut dec3 = AwsChunkedDecoder::from_payload_mode(&mode).unwrap();
            let mut out3 = Vec::new();
            let _ = dec3.feed(&wire[..wire.len() - 4], &mut out3);
            assert_eq!(dec3.finish().unwrap_err().code, "IncompleteBody");
        }
    }

    #[test]
    fn clock_skew_date_fallback_duplicate_headers_and_anonymous_rules() {
        let resolved = synthetic_test_resolved();
        let now = fixed_test_timestamp();

        // Duplicate headers comma-joined & HTTP Date fallback (no x-amz-date)
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("127.0.0.1:19940"));
        headers.insert(
            http::header::DATE,
            HeaderValue::from_static("Fri, 24 May 2013 00:00:00 GMT"),
        );
        headers.append("x-amz-meta-tag", HeaderValue::from_static("  alpha   one "));
        headers.append("x-amz-meta-tag", HeaderValue::from_static("beta"));
        headers.insert(
            "x-amz-content-sha256",
            HeaderValue::from_static("UNSIGNED-PAYLOAD"),
        );

        let canonical_req = format!(
            "GET\n/mybucket/file.txt\n\ndate:Fri, 24 May 2013 00:00:00 GMT\nhost:127.0.0.1:19940\nx-amz-content-sha256:UNSIGNED-PAYLOAD\nx-amz-meta-tag:alpha one,beta\n\ndate;host;x-amz-content-sha256;x-amz-meta-tag\nUNSIGNED-PAYLOAD"
        );
        let sts = format!(
            "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n{}",
            hex::encode(Sha256::digest(canonical_req.as_bytes()))
        );
        let sk = derive_signing_key(TEST_SECRET_KEY, "20130524", "us-east-1");
        let sig = hex::encode(hmac_sha256(&sk, sts.as_bytes()));
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "AWS4-HMAC-SHA256 Credential={TEST_ACCESS_KEY}/20130524/us-east-1/s3/aws4_request, SignedHeaders=date;host;x-amz-content-sha256;x-amz-meta-tag, Signature={sig}"
            ))
            .unwrap(),
        );
        let target = ResolvedTarget::Object {
            bucket: "mybucket".into(),
            key: "file.txt".into(),
            dtfs_path: "/mybucket/file.txt".into(),
            is_dir_marker: false,
        };
        assert!(
            authenticate_request_at("GET", "/mybucket/file.txt", &headers, &[], &resolved, &target, now)
                .is_ok()
        );

        // Clock skew > 900s -> RequestTimeTooSkewed
        let skewed = authenticate_request_at(
            "GET",
            "/mybucket/file.txt",
            &headers,
            &[],
            &resolved,
            &target,
            now + Duration::seconds(901),
        )
        .unwrap_err();
        assert_eq!(skewed.code, "RequestTimeTooSkewed");

        // Anonymous prefix rule: GET allowed inside prefix, denied outside, PUT denied
        let empty_headers = HeaderMap::new();
        let pub_obj = ResolvedTarget::Object {
            bucket: "public-bkt".into(),
            key: "releases/v1.tar.gz".into(),
            dtfs_path: "/public-bkt/releases/v1.tar.gz".into(),
            is_dir_marker: false,
        };
        let anon_ok = authenticate_request_at(
            "GET",
            "/public-bkt/releases/v1.tar.gz",
            &empty_headers,
            &[],
            &resolved,
            &pub_obj,
            now,
        )
        .unwrap();
        assert!(matches!(anon_ok, AuthOutcome::Anonymous { .. }));
        assert_eq!(anon_ok.identity().uid, 65534);

        // PUT anonymously -> AccessDenied
        assert_eq!(
            authenticate_request_at(
                "PUT",
                "/public-bkt/releases/v1.tar.gz",
                &empty_headers,
                &[],
                &resolved,
                &pub_obj,
                now,
            )
            .unwrap_err()
            .code,
            "AccessDenied"
        );

        // Outside prefix -> AccessDenied
        let priv_obj = ResolvedTarget::Object {
            bucket: "public-bkt".into(),
            key: "private/secret.txt".into(),
            dtfs_path: "/public-bkt/private/secret.txt".into(),
            is_dir_marker: false,
        };
        assert_eq!(
            authenticate_request_at(
                "GET",
                "/public-bkt/private/secret.txt",
                &empty_headers,
                &[],
                &resolved,
                &priv_obj,
                now,
            )
            .unwrap_err()
            .code,
            "AccessDenied"
        );
    }

    #[test]
    fn chunked_decoder_zero_byte_with_trailers_and_error_cases() {
        let resolved = synthetic_test_resolved();
        let now = fixed_test_timestamp();
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("s3.amazonaws.com"));
        headers.insert(
            "x-amz-decoded-content-length",
            HeaderValue::from_static("0"),
        );
        headers.insert(
            "x-amz-trailer",
            HeaderValue::from_static("x-amz-checksum-crc64nvme"),
        );
        let seed = sign_sigv4_headers(
            "PUT",
            "/mybucket/empty.bin",
            &mut headers,
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
            TEST_ACCESS_KEY,
            TEST_SECRET_KEY,
            "us-east-1",
            now,
        )
        .unwrap();
        let target = ResolvedTarget::Object {
            bucket: "mybucket".into(),
            key: "empty.bin".into(),
            dtfs_path: "/mybucket/empty.bin".into(),
            is_dir_marker: false,
        };
        let outcome = authenticate_request_at(
            "PUT",
            "/mybucket/empty.bin",
            &headers,
            &[],
            &resolved,
            &target,
            now,
        )
        .unwrap();
        let mode = match outcome {
            AuthOutcome::Authenticated { payload_mode, .. } => payload_mode,
            _ => panic!("expected Authenticated"),
        };

        let zero_crc = ChecksumAlgorithm::Crc64Nvme.hash_base64(b"");
        let wire = encode_aws_chunked(
            &[],
            true,
            &BTreeMap::from([("x-amz-checksum-crc64nvme".into(), zero_crc.clone())]),
            &seed,
            TEST_SECRET_KEY,
            "20130524T000000Z",
            "us-east-1",
        );

        let mut dec = AwsChunkedDecoder::from_payload_mode(&mode).unwrap();
        let mut out = Vec::new();
        assert!(dec.feed(&wire, &mut out).unwrap());
        assert!(out.is_empty());
        let trailers = dec.finish().unwrap();
        assert_eq!(
            trailers.get("x-amz-checksum-crc64nvme").map(String::as_str),
            Some(zero_crc.as_str())
        );

        // Wrong decoded length (claiming 10 bytes when 0 arrive) -> IncompleteBody
        let mut wrong_len_mode = mode.clone();
        if let PayloadMode::AwsChunked {
            ref mut decoded_length,
            ..
        } = wrong_len_mode
        {
            *decoded_length = Some(10);
        }
        let mut dec_bad = AwsChunkedDecoder::from_payload_mode(&wrong_len_mode).unwrap();
        let mut out_bad = Vec::new();
        assert_eq!(
            dec_bad.feed(&wire, &mut out_bad).unwrap_err().code,
            "IncompleteBody"
        );

        // Corrupted chunk body in signed streaming -> SignatureDoesNotMatch
        let wire_nonempty = encode_aws_chunked(
            &[b"hello world"],
            true,
            &BTreeMap::from([("x-amz-checksum-crc64nvme".into(), zero_crc)]),
            &seed,
            TEST_SECRET_KEY,
            "20130524T000000Z",
            "us-east-1",
        );
        let mut flipped = wire_nonempty.clone();
        let body_pos = flipped
            .windows(11)
            .position(|w| w == b"hello world")
            .unwrap();
        flipped[body_pos] = b'X';
        let mut non_empty_mode = mode;
        if let PayloadMode::AwsChunked {
            ref mut decoded_length,
            ..
        } = non_empty_mode
        {
            *decoded_length = Some(11);
        }
        let mut dec_flip = AwsChunkedDecoder::from_payload_mode(&non_empty_mode).unwrap();
        let mut out_flip = Vec::new();
        assert_eq!(
            dec_flip.feed(&flipped, &mut out_flip).unwrap_err().code,
            "SignatureDoesNotMatch"
        );
    }

    #[test]
    fn rejects_unknown_key_wrong_secret_wrong_region_and_dual_auth() {
        let resolved = synthetic_test_resolved();
        let now = fixed_test_timestamp();
        let target = ResolvedTarget::Object {
            bucket: "mybucket".into(),
            key: "k".into(),
            dtfs_path: "/mybucket/k".into(),
            is_dir_marker: false,
        };

        // Unknown access key -> InvalidAccessKeyId
        let mut h1 = HeaderMap::new();
        h1.insert("host", HeaderValue::from_static("s3.amazonaws.com"));
        sign_sigv4_headers("GET", "/mybucket/k", &mut h1, EMPTY_SHA256, "AKUNKNOWN", "secret", "us-east-1", now).unwrap();
        assert_eq!(
            authenticate_request_at("GET", "/mybucket/k", &h1, &[], &resolved, &target, now)
                .unwrap_err()
                .code,
            "InvalidAccessKeyId"
        );

        // Wrong secret -> SignatureDoesNotMatch
        let mut h2 = HeaderMap::new();
        h2.insert("host", HeaderValue::from_static("s3.amazonaws.com"));
        sign_sigv4_headers("GET", "/mybucket/k", &mut h2, EMPTY_SHA256, TEST_ACCESS_KEY, "WRONGSECRET", "us-east-1", now).unwrap();
        assert_eq!(
            authenticate_request_at("GET", "/mybucket/k", &h2, &[], &resolved, &target, now)
                .unwrap_err()
                .code,
            "SignatureDoesNotMatch"
        );

        // Wrong region -> AuthorizationHeaderMalformed with <Region> & x-amz-bucket-region
        let mut h3 = HeaderMap::new();
        h3.insert("host", HeaderValue::from_static("s3.amazonaws.com"));
        sign_sigv4_headers("GET", "/mybucket/k", &mut h3, EMPTY_SHA256, TEST_ACCESS_KEY, TEST_SECRET_KEY, "eu-west-1", now).unwrap();
        let region_err =
            authenticate_request_at("GET", "/mybucket/k", &h3, &[], &resolved, &target, now)
                .unwrap_err();
        assert_eq!(region_err.code, "AuthorizationHeaderMalformed");
        assert_eq!(region_err.region.as_deref(), Some("us-east-1"));
        assert_eq!(
            region_err.extra_headers.get("x-amz-bucket-region").map(String::as_str),
            Some("us-east-1")
        );

        // Both Authorization header and presigned query -> InvalidArgument
        let presigned = presign_url(
            "GET",
            "s3.amazonaws.com",
            "/mybucket/k",
            &[],
            TEST_ACCESS_KEY,
            TEST_SECRET_KEY,
            "us-east-1",
            now,
            60,
        )
        .unwrap();
        assert_eq!(
            authenticate_request_at("GET", &presigned, &h2, &[], &resolved, &target, now)
                .unwrap_err()
                .code,
            "InvalidArgument"
        );
    }

    #[test]
    fn sigv4_uppercase_sha256_bodyless_get_and_undeclared_trailer_400() {
        let resolved = synthetic_test_resolved();
        let now = fixed_test_timestamp();
        let target = ResolvedTarget::Object {
            bucket: "mybucket".into(),
            key: "k".into(),
            dtfs_path: "/mybucket/k".into(),
            is_dir_marker: false,
        };

        // 1. Uppercase 64-hex x-amz-content-sha256 accepted and normalized to lowercase in PayloadMode
        let upper_sha = EMPTY_SHA256.to_ascii_uppercase();
        let mut h_upper = HeaderMap::new();
        h_upper.insert("host", HeaderValue::from_static("s3.amazonaws.com"));
        sign_sigv4_headers(
            "PUT",
            "/mybucket/k",
            &mut h_upper,
            &upper_sha,
            TEST_ACCESS_KEY,
            TEST_SECRET_KEY,
            "us-east-1",
            now,
        )
        .unwrap();
        let out_upper = authenticate_request_at(
            "PUT",
            "/mybucket/k",
            &h_upper,
            &[],
            &resolved,
            &target,
            now,
        )
        .unwrap();
        assert_eq!(out_upper.scheme(), AuthScheme::AwsSigV4);
        match out_upper {
            AuthOutcome::Authenticated { payload_mode, .. } => {
                assert_eq!(
                    payload_mode,
                    PayloadMode::SignedSingleChunk {
                        expected_sha256: EMPTY_SHA256.to_owned()
                    }
                );
            }
            _ => panic!("expected Authenticated"),
        }

        // 2. Bodyless GET without x-amz-content-sha256 (curl --aws-sigv4 style)
        let mut h_curl = HeaderMap::new();
        h_curl.insert("host", HeaderValue::from_static("s3.amazonaws.com"));
        h_curl.insert("x-amz-date", HeaderValue::from_static("20130524T000000Z"));
        let canon_req = format!(
            "GET\n/mybucket/k\n\nhost:s3.amazonaws.com\nx-amz-date:20130524T000000Z\n\nhost;x-amz-date\n{EMPTY_SHA256}"
        );
        let sts = format!(
            "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n{}",
            hex::encode(Sha256::digest(canon_req.as_bytes()))
        );
        let sk = derive_signing_key(TEST_SECRET_KEY, "20130524", "us-east-1");
        let sig = hex::encode(hmac_sha256(&sk, sts.as_bytes()));
        h_curl.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "AWS4-HMAC-SHA256 Credential={TEST_ACCESS_KEY}/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature={sig}"
            ))
            .unwrap(),
        );
        let out_curl = authenticate_request_at(
            "GET",
            "/mybucket/k",
            &h_curl,
            &[],
            &resolved,
            &target,
            now,
        )
        .unwrap();
        assert_eq!(out_curl.scheme(), AuthScheme::AwsSigV4);
        assert!(matches!(
            out_curl,
            AuthOutcome::Authenticated {
                payload_mode: PayloadMode::Unsigned,
                ..
            }
        ));

        // 3. Undeclared trailer in STREAMING-UNSIGNED-PAYLOAD-TRAILER -> 400 InvalidRequest
        let mut dec = AwsChunkedDecoder::new(
            false,
            true,
            "0".repeat(64),
            vec![],
            "20130524T000000Z".into(),
            "20130524/us-east-1/s3/aws4_request".into(),
            Some(5),
            vec![], // x-amz-trailer NOT declared
        );
        let wire = b"5\r\nhello\r\n0\r\nx-amz-checksum-crc32:aaaaaa==\r\n\r\n";
        let mut buf = Vec::new();
        let err = dec.feed(wire, &mut buf).unwrap_err();
        assert_eq!(err.status, 400);
        assert_eq!(err.code, "InvalidRequest");
    }

    #[test]
    fn aws_sigv2_header_and_query_authentication() {
        let resolved = synthetic_test_resolved();
        let now = parse_amz_date("20261203T120000Z").unwrap();
        let target = ResolvedTarget::Object {
            bucket: "mybucket".into(),
            key: "dir/file.txt".into(),
            dtfs_path: "/mybucket/dir/file.txt".into(),
            is_dir_marker: false,
        };

        // Header SigV2 with Date, Content-Type, x-amz-meta-k, and ?uploads
        let sts = "POST\n\ntext/plain\nThu, 03 Dec 2026 12:00:00 GMT\nx-amz-meta-k:v1\n/mybucket/dir/file.txt?uploads";
        let sig_b64 = STANDARD.encode(hmac_sha1(TEST_SECRET_KEY.as_bytes(), sts.as_bytes()));
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("127.0.0.1:19940"));
        headers.insert(
            http::header::DATE,
            HeaderValue::from_static("Thu, 03 Dec 2026 12:00:00 GMT"),
        );
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain"),
        );
        headers.insert("x-amz-meta-k", HeaderValue::from_static("v1"));
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("AWS {TEST_ACCESS_KEY}:{sig_b64}")).unwrap(),
        );
        let out = authenticate_request_at(
            "POST",
            "/mybucket/dir/file.txt?uploads",
            &headers,
            &[],
            &resolved,
            &target,
            now,
        )
        .unwrap();
        assert_eq!(out.scheme(), AuthScheme::AwsSigV2);

        // Query SigV2 presigned URL
        let exp = now.unix_timestamp() + 300;
        let q_sts = format!("GET\n\n\n{exp}\n/mybucket/dir/file.txt");
        let q_sig = STANDARD.encode(hmac_sha1(TEST_SECRET_KEY.as_bytes(), q_sts.as_bytes()));
        let uri = format!(
            "/mybucket/dir/file.txt?AWSAccessKeyId={TEST_ACCESS_KEY}&Expires={exp}&Signature={}",
            uri_encode(&q_sig)
        );
        let q_hdrs = HeaderMap::new();
        let q_out =
            authenticate_request_at("GET", &uri, &q_hdrs, &[], &resolved, &target, now).unwrap();
        assert_eq!(q_out.scheme(), AuthScheme::AwsSigV2);

        // Expired SigV2 presigned URL -> 403 AccessDenied
        let expired = authenticate_request_at(
            "GET",
            &uri,
            &q_hdrs,
            &[],
            &resolved,
            &target,
            now + Duration::seconds(301),
        )
        .unwrap_err();
        assert_eq!(expired.code, "AccessDenied");
    }

    #[test]
    fn alibaba_oss_v1_and_v4_real_sdk_vectors() {
        let resolved = synthetic_test_resolved();
        let now = parse_amz_date("20261203T120000Z").unwrap();

        // 1. Real Python `oss2.Auth` V1 object PUT with subresources & x-oss-meta-*
        let obj_hello = ResolvedTarget::Object {
            bucket: "mybucket".into(),
            key: "dir/hello world.txt".into(),
            dtfs_path: "/mybucket/dir/hello world.txt".into(),
            is_dir_marker: false,
        };
        let mut h_oss2_v1 = HeaderMap::new();
        h_oss2_v1.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        h_oss2_v1.insert("x-oss-meta-foo", HeaderValue::from_static("bar"));
        h_oss2_v1.insert(
            http::header::DATE,
            HeaderValue::from_static("Thu, 03 Dec 2026 12:00:00 GMT"),
        );
        h_oss2_v1.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("OSS DTFSTESTKEY000000001:7SO7c4SayGElcO2vkYIV/Eow29o="),
        );
        let out_v1 = authenticate_request_at(
            "PUT",
            "/mybucket/dir/hello%20world.txt?partNumber=1&uploadId=uid-123",
            &h_oss2_v1,
            &[],
            &resolved,
            &obj_hello,
            now,
        )
        .unwrap();
        assert_eq!(out_v1.scheme(), AuthScheme::OssV1);

        // 2. Real Python `oss2.Auth` V1 bucket list GET
        let bkt_target = ResolvedTarget::Bucket {
            bucket: "mybucket".into(),
            dtfs_root: "/mybucket".into(),
        };
        let mut h_oss2_bkt = HeaderMap::new();
        h_oss2_bkt.insert(
            http::header::DATE,
            HeaderValue::from_static("Thu, 03 Dec 2026 12:00:00 GMT"),
        );
        h_oss2_bkt.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("OSS DTFSTESTKEY000000001:jLjHYAnvLwxKAZ9fLj7Le8VKcD4="),
        );
        let out_bkt = authenticate_request_at(
            "GET",
            "/mybucket/?prefix=dir%2F&max-keys=100",
            &h_oss2_bkt,
            &[],
            &resolved,
            &bkt_target,
            now,
        )
        .unwrap();
        assert_eq!(out_bkt.scheme(), AuthScheme::OssV1);

        // 3. Real Python `alibabacloud_oss_v2` SignerV1 header & query presigned URL
        let obj_ab = ResolvedTarget::Object {
            bucket: "mybucket".into(),
            key: "dir/a b.txt".into(),
            dtfs_path: "/mybucket/dir/a b.txt".into(),
            is_dir_marker: false,
        };
        let mut h_ossv2_v1 = HeaderMap::new();
        h_ossv2_v1.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        h_ossv2_v1.insert("x-oss-meta-k", HeaderValue::from_static("v1"));
        h_ossv2_v1.insert(
            http::header::DATE,
            HeaderValue::from_static("Thu, 03 Dec 2026 12:00:00 GMT"),
        );
        h_ossv2_v1.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("OSS DTFSTESTKEY000000001:/jKYGtchU9EwaVQ65a3wcHKjK3M="),
        );
        assert_eq!(
            authenticate_request_at(
                "PUT",
                "/mybucket/dir/a%20b.txt?uploadId=u1&partNumber=2",
                &h_ossv2_v1,
                &[],
                &resolved,
                &obj_ab,
                now,
            )
            .unwrap()
            .scheme(),
            AuthScheme::OssV1
        );

        let v1_query_uri = "/mybucket/dir/a%20b.txt?OSSAccessKeyId=DTFSTESTKEY000000001&Expires=1796300100&Signature=aQSWLrDnP2GEooQQh6pPNcOjJOE%3D";
        assert_eq!(
            authenticate_request_at(
                "GET",
                v1_query_uri,
                &HeaderMap::new(),
                &[],
                &resolved,
                &obj_ab,
                now,
            )
            .unwrap()
            .scheme(),
            AuthScheme::OssV1
        );

        // 4. Real Python `alibabacloud_oss_v2` SignerV4 header (with AdditionalHeaders=host & ?uploads&delimiter=%2F)
        let mut h_v4 = HeaderMap::new();
        h_v4.insert("host", HeaderValue::from_static("127.0.0.1:19940"));
        h_v4.insert("x-oss-meta-tag", HeaderValue::from_static("test"));
        h_v4.insert("x-oss-date", HeaderValue::from_static("20261203T120000Z"));
        h_v4.insert(
            "x-oss-content-sha256",
            HeaderValue::from_static("UNSIGNED-PAYLOAD"),
        );
        h_v4.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static(
                "OSS4-HMAC-SHA256 Credential=DTFSTESTKEY000000001/20261203/us-east-1/oss/aliyun_v4_request,AdditionalHeaders=host,Signature=561e16bbe6a5919824007c77e10b76c250cbb468c88c30387c8db13d9f6edaf8",
            ),
        );
        assert_eq!(
            authenticate_request_at(
                "GET",
                "/mybucket/dir/a%20b.txt?uploads&delimiter=%2F",
                &h_v4,
                &[],
                &resolved,
                &obj_ab,
                now,
            )
            .unwrap()
            .scheme(),
            AuthScheme::OssV4
        );

        // 5. Real Python `alibabacloud_oss_v2` SignerV4 query presigned URL
        let v4_query_uri = "/mybucket/dir/a%20b.txt?response-content-type=text%2Fplain&x-oss-signature-version=OSS4-HMAC-SHA256&x-oss-date=20261203T120000Z&x-oss-expires=900&x-oss-credential=DTFSTESTKEY000000001%2F20261203%2Fus-east-1%2Foss%2Faliyun_v4_request&x-oss-signature=d902872de8ca83941fb193580d50cf5defef3b1976c084886ad3ba049614cb6b";
        assert_eq!(
            authenticate_request_at(
                "GET",
                v4_query_uri,
                &HeaderMap::new(),
                &[],
                &resolved,
                &obj_ab,
                now,
            )
            .unwrap()
            .scheme(),
            AuthScheme::OssV4
        );
    }

    #[test]
    fn tencent_cos_real_sdk_vectors_header_stripped_port_and_presigned() {
        let resolved = synthetic_test_resolved();
        let now = parse_amz_date("20261203T120000Z").unwrap(); // unix 1796299200
        let obj_ab = ResolvedTarget::Object {
            bucket: "mybucket".into(),
            key: "dir/a b.txt".into(),
            dtfs_path: "/mybucket/dir/a b.txt".into(),
            is_dir_marker: false,
        };

        // 1. COS header with Host including :port (cos-go-sdk-v5 style)
        let mut h_port = HeaderMap::new();
        h_port.insert("host", HeaderValue::from_static("127.0.0.1:19940"));
        h_port.insert("x-cos-meta-k", HeaderValue::from_static("v 1"));
        h_port.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static(
                "q-sign-algorithm=sha1&q-ak=DTFSTESTKEY000000001&q-sign-time=1796299140;1796309200&q-key-time=1796299140;1796309200&q-header-list=host;x-cos-meta-k&q-url-param-list=list-type;prefix&q-signature=aa70feb9d7c9dad671c19f8b2da485212cb2e4b2",
            ),
        );
        assert_eq!(
            authenticate_request_at(
                "GET",
                "/mybucket/dir/a%20b.txt?prefix=a%2Fb&list-type=2",
                &h_port,
                &[],
                &resolved,
                &obj_ab,
                now,
            )
            .unwrap()
            .scheme(),
            AuthScheme::TencentCos
        );

        // 2. Real Python `qcloud_cos` header where SDK signed hostname without :port,
        // while HTTP wire Host header includes `:19940`
        let mut h_stripped = HeaderMap::new();
        h_stripped.insert("host", HeaderValue::from_static("127.0.0.1:19940"));
        h_stripped.insert("x-cos-meta-k", HeaderValue::from_static("v 1"));
        h_stripped.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static(
                "q-sign-algorithm=sha1&q-ak=DTFSTESTKEY000000001&q-sign-time=1796299140;1796309200&q-key-time=1796299140;1796309200&q-header-list=host;x-cos-meta-k&q-url-param-list=list-type;prefix&q-signature=3e9a3153f65b25bf581c19e44edc1bf90228cf8b",
            ),
        );
        assert_eq!(
            authenticate_request_at(
                "GET",
                "/mybucket/dir/a%20b.txt?prefix=a%2Fb&list-type=2",
                &h_stripped,
                &[],
                &resolved,
                &obj_ab,
                now,
            )
            .unwrap()
            .scheme(),
            AuthScheme::TencentCos
        );

        // 3. Real Python `qcloud_cos` presigned download URL
        let mut h_pre = HeaderMap::new();
        h_pre.insert("host", HeaderValue::from_static("mybucket.127.0.0.1:19940"));
        let cos_presign_uri = "/dir/a%20b.txt?q-sign-algorithm=sha1&q-ak=DTFSTESTKEY000000001&q-sign-time=1796299140%3B1796299800&q-key-time=1796299140%3B1796299800&q-header-list=host&q-url-param-list=&q-signature=b806509ba2b211e3fb447167ee86fc6ac5e8a95e";
        assert_eq!(
            authenticate_request_at("GET", cos_presign_uri, &h_pre, &[], &resolved, &obj_ab, now)
                .unwrap()
                .scheme(),
            AuthScheme::TencentCos
        );

        // Expired COS presigned URL -> AccessDenied
        assert_eq!(
            authenticate_request_at(
                "GET",
                cos_presign_uri,
                &h_pre,
                &[],
                &resolved,
                &obj_ab,
                now + Duration::seconds(601),
            )
            .unwrap_err()
            .code,
            "AccessDenied"
        );
    }

    #[test]
    fn baidu_bos_bce_v1_real_sdk_vectors_header_and_presigned() {
        let resolved = synthetic_test_resolved();
        let now = parse_amz_date("20261203T120000Z").unwrap();
        let obj_ab = ResolvedTarget::Object {
            bucket: "mybucket".into(),
            key: "dir/a b.txt".into(),
            dtfs_path: "/mybucket/dir/a b.txt".into(),
            is_dir_marker: false,
        };

        // 1. Real Python `baidubce` header with default (empty) signedHeaders
        let mut h_def = HeaderMap::new();
        h_def.insert("host", HeaderValue::from_static("127.0.0.1:19940"));
        h_def.insert("x-bce-date", HeaderValue::from_static("2026-12-03T12:00:00Z"));
        h_def.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static(
                "bce-auth-v1/DTFSTESTKEY000000001/2026-12-03T12:00:00Z/1800//d31f21997061efbb116af34fc2f7d29985c898898ebe0fbcd31c49b1c59b5780",
            ),
        );
        assert_eq!(
            authenticate_request_at(
                "GET",
                "/v1/mybucket/dir/a%20b.txt?prefix=a%2Fb&maxKeys=100",
                &h_def,
                &[],
                &resolved,
                &obj_ab,
                now,
            )
            .unwrap()
            .scheme(),
            AuthScheme::BceV1
        );

        // 2. Real Python `baidubce` header with explicit signedHeaders + x-bce-meta-k
        let mut h_exp = HeaderMap::new();
        h_exp.insert("host", HeaderValue::from_static("127.0.0.1:19940"));
        h_exp.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain"),
        );
        h_exp.insert("x-bce-meta-k", HeaderValue::from_static("v"));
        h_exp.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static(
                "bce-auth-v1/DTFSTESTKEY000000001/2026-12-03T12:00:00Z/1800/content-type;host/7ba430e9906e42781fc4d5e1184160fb06436a82244fead7c9e7c4156e15bd06",
            ),
        );
        assert_eq!(
            authenticate_request_at(
                "PUT",
                "/mybucket/dir/a%20b.txt?partNumber=1&uploadId=uid-1",
                &h_exp,
                &[],
                &resolved,
                &obj_ab,
                now,
            )
            .unwrap()
            .scheme(),
            AuthScheme::BceV1
        );

        // 3. Real Python `baidubce` presigned GET & PUT URLs
        let mut h_host = HeaderMap::new();
        h_host.insert("host", HeaderValue::from_static("127.0.0.1:19940"));
        let bos_get_uri = "/mybucket/dir/a%20b.txt?authorization=bce-auth-v1%2FDTFSTESTKEY000000001%2F2026-12-03T12%3A00%3A00Z%2F600%2F%2F800da79c14dc74395592a05d78a44a4f352813f88644e89526f6f2a3beb8fab5";
        assert_eq!(
            authenticate_request_at("GET", bos_get_uri, &h_host, &[], &resolved, &obj_ab, now)
                .unwrap()
                .scheme(),
            AuthScheme::BceV1
        );

        let bos_put_uri = "/mybucket/dir/a%20b.txt?authorization=bce-auth-v1%2FDTFSTESTKEY000000001%2F2026-12-03T12%3A00%3A00Z%2F600%2Fhost%2F71acdc32c5224195f5bf76dd5c6a17dc5a3750f80b7369ca476cf959a19da81e";
        assert_eq!(
            authenticate_request_at("PUT", bos_put_uri, &h_host, &[], &resolved, &obj_ab, now)
                .unwrap()
                .scheme(),
            AuthScheme::BceV1
        );

        // Expired BOS presigned URL -> AccessDenied
        assert_eq!(
            authenticate_request_at(
                "GET",
                bos_get_uri,
                &h_host,
                &[],
                &resolved,
                &obj_ab,
                now + Duration::seconds(601),
            )
            .unwrap_err()
            .code,
            "AccessDenied"
        );
    }

    #[test]
    fn extreme_bce_expiration_and_cos_timestamps_do_not_panic() {
        let resolved = synthetic_test_resolved();
        let now = parse_amz_date("20261203T120000Z").unwrap();
        let obj = ResolvedTarget::Object {
            bucket: "mybucket".into(),
            key: "k.txt".into(),
            dtfs_path: "/mybucket/k.txt".into(),
            is_dir_marker: false,
        };

        // Untrusted BCE expiration = i64::MAX must never panic on OffsetDateTime + Duration overflow.
        let mut bce_hdrs = HeaderMap::new();
        bce_hdrs.insert("host", HeaderValue::from_static("127.0.0.1:19940"));
        bce_hdrs.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static(
                "bce-auth-v1/UNKNOWNKEY/2026-12-03T12:00:00Z/9223372036854775807/host/deadbeef",
            ),
        );
        let bce_err = authenticate_request_at(
            "GET",
            "/mybucket/k.txt",
            &bce_hdrs,
            &[],
            &resolved,
            &obj,
            now,
        )
        .unwrap_err();
        assert_eq!(bce_err.code, "InvalidAccessKeyId");

        // Untrusted Tencent COS q-sign-time starting at i64::MIN must never underflow-panic.
        let mut cos_hdrs = HeaderMap::new();
        cos_hdrs.insert("host", HeaderValue::from_static("127.0.0.1:19940"));
        cos_hdrs.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static(
                "q-sign-algorithm=sha1&q-ak=UNKNOWNKEY&q-sign-time=-9223372036854775808;9223372036854775807&q-key-time=-9223372036854775808;9223372036854775807&q-header-list=host&q-url-param-list=&q-signature=0000000000000000000000000000000000000000",
            ),
        );
        let cos_err = authenticate_request_at(
            "GET",
            "/mybucket/k.txt",
            &cos_hdrs,
            &[],
            &resolved,
            &obj,
            now,
        )
        .unwrap_err();
        assert_eq!(cos_err.code, "InvalidAccessKeyId");
    }
}
