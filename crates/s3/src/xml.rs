//! XXE-safe S3 XML request parsers, complete S3 XML response builders,
//! URL encoding for `<EncodingType>url</EncodingType>`, and ISO-8601 / HTTP date codecs.

use crate::addressing::uri_encode_path;
use crate::checksum::ChecksumAlgorithm;
use crate::error::S3Error;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Standard S3 XML namespace.
pub const S3_XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

/// Maximum objects permitted in a single `DeleteObjects` batch request.
pub const MAX_DELETE_OBJECTS: usize = 1000;

// ============================================================================
// Escaping & Date Helpers
// ============================================================================

/// Escapes special XML characters (`&`, `<`, `>`, `"`, `'`, and `\r`).
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\r' => out.push_str("&#13;"),
            _ => out.push(ch),
        }
    }
    out
}

fn encode_if_url(s: &str, url_encode: bool) -> String {
    if url_encode {
        xml_escape(&uri_encode_path(s))
    } else {
        xml_escape(s)
    }
}

/// Formats UNIX epoch nanoseconds as S3 ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SS.000Z`).
pub fn iso_date(ns: u64) -> String {
    let secs = ns / 1_000_000_000;
    let (y, m, d, h, min, sec) = date_parts(secs);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{sec:02}.000Z")
}

/// Formats UNIX epoch nanoseconds as IMF-fixdate / RFC 7231 HTTP date
/// (`Thu, 01 Jan 1970 00:00:00 GMT`).
pub fn http_date(ns: u64) -> String {
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = ns / 1_000_000_000;
    let (y, m, d, h, min, sec) = date_parts(secs);
    let dow = (secs / 86_400 % 7) as usize;
    format!(
        "{}, {d:02} {} {y:04} {h:02}:{min:02}:{sec:02} GMT",
        WEEKDAYS[dow],
        MONTHS[(m - 1) as usize]
    )
}

/// Parses an HTTP date string (RFC 7231/1123 IMF-fixdate, RFC 850, ANSI C `asctime()`,
/// or ISO-8601 UTC) into UNIX epoch nanoseconds. Returns `None` on malformed input.
pub fn parse_http_date(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }

    // 1. Try RFC 1123 / IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT" (also +0000 / UTC)
    if let Some(secs) = parse_rfc1123(s) {
        return secs.checked_mul(1_000_000_000);
    }
    // 2. Try RFC 850: "Sunday, 06-Nov-94 08:49:37 GMT"
    if let Some(secs) = parse_rfc850(s) {
        return secs.checked_mul(1_000_000_000);
    }
    // 3. Try ANSI C asctime(): "Sun Nov  6 08:49:37 1994"
    if let Some(secs) = parse_asctime(s) {
        return secs.checked_mul(1_000_000_000);
    }
    // 4. Try ISO-8601 UTC: "2026-12-03T04:00:00Z" / "2026-12-03T04:00:00.000Z" / "20261203T040000Z"
    if let Some(secs) = parse_iso8601_utc(s) {
        return secs.checked_mul(1_000_000_000);
    }
    None
}

fn parse_month(m: &str) -> Option<i64> {
    match m {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn parse_hms(s: &str) -> Option<(u64, u64, u64)> {
    let mut parts = s.split(':');
    let h: u64 = parts.next()?.parse().ok()?;
    let m: u64 = parts.next()?.parse().ok()?;
    let sec: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || h > 23 || m > 59 || sec > 59 {
        return None;
    }
    Some((h, m, sec))
}

fn parse_rfc1123(s: &str) -> Option<u64> {
    let (_, rest) = s.split_once(',')?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() != 5 {
        return None;
    }
    if !matches!(tokens[4], "GMT" | "UTC" | "+0000" | "-0000") {
        return None;
    }
    let day: i64 = tokens[0].parse().ok()?;
    let month = parse_month(tokens[1])?;
    let year: i64 = tokens[2].parse().ok()?;
    let (h, m, sec) = parse_hms(tokens[3])?;
    ymd_hms_to_epoch(year, month, day, h, m, sec)
}

fn parse_rfc850(s: &str) -> Option<u64> {
    let (_, rest) = s.split_once(',')?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() != 3 || !matches!(tokens[2], "GMT" | "UTC") {
        return None;
    }
    let dparts: Vec<&str> = tokens[0].split('-').collect();
    if dparts.len() != 3 {
        return None;
    }
    let day: i64 = dparts[0].parse().ok()?;
    let month = parse_month(dparts[1])?;
    let yy: i64 = dparts[2].parse().ok()?;
    if !(0..=99).contains(&yy) {
        return None;
    }
    let year = if yy >= 70 { 1900 + yy } else { 2000 + yy };
    let (h, m, sec) = parse_hms(tokens[1])?;
    ymd_hms_to_epoch(year, month, day, h, m, sec)
}

fn parse_asctime(s: &str) -> Option<u64> {
    let tokens: Vec<&str> = s.split_whitespace().collect();
    if tokens.len() != 5 {
        return None;
    }
    let month = parse_month(tokens[1])?;
    let day: i64 = tokens[2].parse().ok()?;
    let (h, m, sec) = parse_hms(tokens[3])?;
    let year: i64 = tokens[4].parse().ok()?;
    ymd_hms_to_epoch(year, month, day, h, m, sec)
}

fn parse_iso8601_utc(s: &str) -> Option<u64> {
    let body = s.strip_suffix('Z')?;
    if body.len() == 15 && body.as_bytes()[8] == b'T' {
        let year: i64 = body[0..4].parse().ok()?;
        let month: i64 = body[4..6].parse().ok()?;
        let day: i64 = body[6..8].parse().ok()?;
        let h: u64 = body[9..11].parse().ok()?;
        let m: u64 = body[11..13].parse().ok()?;
        let sec: u64 = body[13..15].parse().ok()?;
        if h > 23 || m > 59 || sec > 59 {
            return None;
        }
        return ymd_hms_to_epoch(year, month, day, h, m, sec);
    }
    let (date_part, time_part) = body.split_once('T')?;
    let dparts: Vec<&str> = date_part.split('-').collect();
    if dparts.len() != 3 {
        return None;
    }
    let year: i64 = dparts[0].parse().ok()?;
    let month: i64 = dparts[1].parse().ok()?;
    let day: i64 = dparts[2].parse().ok()?;
    let hms_part = time_part.split_once('.').map_or(time_part, |(t, _)| t);
    let (h, m, sec) = parse_hms(hms_part)?;
    ymd_hms_to_epoch(year, month, day, h, m, sec)
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn ymd_hms_to_epoch(y: i64, m: i64, d: i64, h: u64, min: u64, sec: u64) -> Option<u64> {
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) {
        return None;
    }
    let max_d = days_in_month(y, m);
    if d < 1 || d > max_d {
        return None;
    }
    // Howard Hinnant's civil-from-days inverse algorithm.
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + h * 3_600 + min * 60 + sec)
}

fn date_parts(s: u64) -> (i64, i64, i64, u64, u64, u64) {
    let days = (s / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += if m <= 2 { 1 } else { 0 };
    (y, m, d, (s % 86_400) / 3600, (s % 3600) / 60, s % 60)
}

// ============================================================================
// XXE-Safe XML Request Parsers
// ============================================================================

fn parse_safe_xml_str(body: &[u8]) -> Result<&str, S3Error> {
    let s = std::str::from_utf8(body)
        .map_err(|_| S3Error::malformed_xml("The XML you provided was not valid UTF-8."))?;
    let upper = s.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        return Err(S3Error::malformed_xml(
            "XML DOCTYPE and ENTITY declarations are prohibited.",
        ));
    }
    Ok(s)
}

/// One completed part inside a `CompleteMultipartUpload` XML request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletePart {
    pub part_number: u32,
    pub etag: String,
    pub checksum_crc32: Option<String>,
    pub checksum_crc32c: Option<String>,
    pub checksum_crc64nvme: Option<String>,
    pub checksum_sha1: Option<String>,
    pub checksum_sha256: Option<String>,
}

/// Parsed `CompleteMultipartUpload` XML body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteMultipartUploadRequest {
    pub parts: Vec<CompletePart>,
}

#[derive(Deserialize)]
struct RawCompleteMultipartUpload {
    #[serde(rename = "Part", default)]
    parts: Vec<RawCompletePart>,
}

#[derive(Deserialize)]
struct RawCompletePart {
    #[serde(rename = "PartNumber")]
    part_number: u32,
    #[serde(rename = "ETag")]
    etag: String,
    #[serde(rename = "ChecksumCRC32", default)]
    checksum_crc32: Option<String>,
    #[serde(rename = "ChecksumCRC32C", default)]
    checksum_crc32c: Option<String>,
    #[serde(rename = "ChecksumCRC64NVME", default)]
    checksum_crc64nvme: Option<String>,
    #[serde(rename = "ChecksumSHA1", default)]
    checksum_sha1: Option<String>,
    #[serde(rename = "ChecksumSHA256", default)]
    checksum_sha256: Option<String>,
}

/// Parses an XXE-safe `CompleteMultipartUpload` XML payload.
pub fn parse_complete_multipart_upload(
    body: &[u8],
) -> Result<CompleteMultipartUploadRequest, S3Error> {
    let s = parse_safe_xml_str(body)?;
    let raw: RawCompleteMultipartUpload = quick_xml::de::from_str(s).map_err(|_| {
        S3Error::malformed_xml(
            "The XML you provided was not well-formed or did not validate against our published schema.",
        )
    })?;
    if raw.parts.is_empty() {
        return Err(S3Error::malformed_xml(
            "CompleteMultipartUpload requires at least one Part element.",
        ));
    }
    let parts = raw
        .parts
        .into_iter()
        .map(|p| CompletePart {
            part_number: p.part_number,
            etag: p.etag.trim().to_owned(),
            checksum_crc32: p.checksum_crc32.map(|v| v.trim().to_owned()),
            checksum_crc32c: p.checksum_crc32c.map(|v| v.trim().to_owned()),
            checksum_crc64nvme: p.checksum_crc64nvme.map(|v| v.trim().to_owned()),
            checksum_sha1: p.checksum_sha1.map(|v| v.trim().to_owned()),
            checksum_sha256: p.checksum_sha256.map(|v| v.trim().to_owned()),
        })
        .collect();
    Ok(CompleteMultipartUploadRequest { parts })
}

/// One object identifier inside a `DeleteObjects` (`POST /<bucket>?delete`) request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteObjectIdentifier {
    pub key: String,
    pub version_id: Option<String>,
}

/// Parsed `DeleteObjects` XML request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteObjectsRequest {
    pub objects: Vec<DeleteObjectIdentifier>,
    pub quiet: bool,
}

#[derive(Deserialize)]
struct RawDeleteObjects {
    #[serde(rename = "Object", default)]
    objects: Vec<RawDeleteObject>,
    #[serde(rename = "Quiet", default)]
    quiet: bool,
}

#[derive(Deserialize)]
struct RawDeleteObject {
    #[serde(rename = "Key")]
    key: String,
    #[serde(rename = "VersionId", default)]
    version_id: Option<String>,
}

/// Parses an XXE-safe `DeleteObjects` XML payload (enforcing `1..=1000` objects).
pub fn parse_delete_objects(body: &[u8]) -> Result<DeleteObjectsRequest, S3Error> {
    let s = parse_safe_xml_str(body)?;
    let raw: RawDeleteObjects = quick_xml::de::from_str(s).map_err(|_| {
        S3Error::malformed_xml(
            "The XML you provided was not well-formed or did not validate against our published schema.",
        )
    })?;
    if raw.objects.is_empty() || raw.objects.len() > MAX_DELETE_OBJECTS {
        return Err(S3Error::malformed_xml(format!(
            "DeleteObjects request must contain between 1 and {MAX_DELETE_OBJECTS} objects."
        )));
    }
    let objects = raw
        .objects
        .into_iter()
        .map(|o| DeleteObjectIdentifier {
            key: o.key,
            version_id: o.version_id,
        })
        .collect();
    Ok(DeleteObjectsRequest {
        objects,
        quiet: raw.quiet,
    })
}

/// Parsed optional `CreateBucketConfiguration` XML body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateBucketConfiguration {
    pub location_constraint: Option<String>,
}

#[derive(Deserialize)]
struct RawCreateBucketConfiguration {
    #[serde(rename = "LocationConstraint", default)]
    location_constraint: Option<String>,
}

/// Validates and parses an optional `CreateBucketConfiguration` XML body.
/// Empty bodies return `Ok(None)`; valid XML bodies return `Ok(Some(...))`;
/// XXE or malformed XML returns `Err(S3Error::malformed_xml(..))`.
pub fn parse_create_bucket_configuration(
    body: &[u8],
) -> Result<Option<CreateBucketConfiguration>, S3Error> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }
    let s = parse_safe_xml_str(body)?;
    let raw: RawCreateBucketConfiguration = quick_xml::de::from_str(s).map_err(|_| {
        S3Error::malformed_xml(
            "The XML you provided was not well-formed or did not validate against our published schema.",
        )
    })?;
    Ok(Some(CreateBucketConfiguration {
        location_constraint: raw.location_constraint.map(|v| v.trim().to_owned()),
    }))
}

// ============================================================================
// XML Response Builders
// ============================================================================

/// Bucket summary entry for `ListBuckets`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketEntry {
    pub name: String,
    pub creation_date_ns: u64,
}

/// Builds `ListAllMyBucketsResult` XML (`GET /`).
pub fn list_all_my_buckets(
    owner_id: &str,
    owner_display_name: &str,
    buckets: &[BucketEntry],
) -> String {
    let mut xml = String::with_capacity(256 + buckets.len() * 96);
    let _ = write!(
        xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <ListAllMyBucketsResult xmlns=\"{S3_XMLNS}\">\
         <Owner><ID>{}</ID><DisplayName>{}</DisplayName></Owner><Buckets>",
        xml_escape(owner_id),
        xml_escape(owner_display_name)
    );
    for b in buckets {
        let _ = write!(
            xml,
            "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>",
            xml_escape(&b.name),
            iso_date(b.creation_date_ns)
        );
    }
    xml.push_str("</Buckets></ListAllMyBucketsResult>");
    xml
}

/// Builds `LocationConstraint` XML (`GET /<bucket>?location`).
pub fn bucket_location(region: &str) -> String {
    if region.is_empty() {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <LocationConstraint xmlns=\"{S3_XMLNS}\"/>"
        )
    } else {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <LocationConstraint xmlns=\"{S3_XMLNS}\">{}</LocationConstraint>",
            xml_escape(region)
        )
    }
}

/// Object entry for `ListObjectsV1` and `ListObjectsV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectSummary {
    pub key: String,
    pub last_modified_ns: u64,
    pub etag: String,
    pub size: u64,
    pub storage_class: String,
    pub owner_id: Option<String>,
    pub owner_display_name: Option<String>,
    pub checksum_algorithms: Vec<String>,
}

/// Input parameters for `ListObjectsV1` (`GET /<bucket>`).
#[derive(Debug, Clone)]
pub struct ListObjectsV1Input<'a> {
    pub name: &'a str,
    pub prefix: &'a str,
    pub marker: &'a str,
    pub next_marker: Option<&'a str>,
    pub delimiter: Option<&'a str>,
    pub max_keys: usize,
    pub is_truncated: bool,
    pub encoding_type_url: bool,
    pub contents: &'a [ObjectSummary],
    pub common_prefixes: &'a [String],
}

fn write_object_contents(xml: &mut String, contents: &[ObjectSummary], encoding_type_url: bool) {
    for obj in contents {
        let _ = write!(
            xml,
            "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>{}</StorageClass>",
            encode_if_url(&obj.key, encoding_type_url),
            iso_date(obj.last_modified_ns),
            xml_escape(&obj.etag),
            obj.size,
            xml_escape(if obj.storage_class.is_empty() { "STANDARD" } else { &obj.storage_class }),
        );
        for alg in &obj.checksum_algorithms {
            let _ = write!(
                xml,
                "<ChecksumAlgorithm>{}</ChecksumAlgorithm>",
                xml_escape(alg)
            );
        }
        if let Some(ref oid) = obj.owner_id {
            let dname = obj.owner_display_name.as_deref().unwrap_or(oid.as_str());
            let _ = write!(
                xml,
                "<Owner><ID>{}</ID><DisplayName>{}</DisplayName></Owner>",
                xml_escape(oid),
                xml_escape(dname)
            );
        }
        xml.push_str("</Contents>");
    }
}

fn write_common_prefixes(xml: &mut String, common_prefixes: &[String], encoding_type_url: bool) {
    for cp in common_prefixes {
        let _ = write!(
            xml,
            "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
            encode_if_url(cp, encoding_type_url)
        );
    }
}

/// Builds `ListBucketResult` XML for `ListObjectsV1`.
pub fn list_objects_v1(input: &ListObjectsV1Input<'_>) -> String {
    let mut xml =
        String::with_capacity(384 + input.contents.len() * 192 + input.common_prefixes.len() * 64);
    let _ = write!(
        xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <ListBucketResult xmlns=\"{S3_XMLNS}\">\
         <Name>{}</Name><Prefix>{}</Prefix><Marker>{}</Marker>",
        xml_escape(input.name),
        encode_if_url(input.prefix, input.encoding_type_url),
        encode_if_url(input.marker, input.encoding_type_url),
    );
    if let Some(next_marker) = input.next_marker {
        let _ = write!(
            xml,
            "<NextMarker>{}</NextMarker>",
            encode_if_url(next_marker, input.encoding_type_url)
        );
    }
    let _ = write!(
        xml,
        "<MaxKeys>{}</MaxKeys><IsTruncated>{}</IsTruncated>",
        input.max_keys, input.is_truncated
    );
    if let Some(delim) = input.delimiter {
        if !delim.is_empty() {
            let _ = write!(
                xml,
                "<Delimiter>{}</Delimiter>",
                encode_if_url(delim, input.encoding_type_url)
            );
        }
    }
    if input.encoding_type_url {
        xml.push_str("<EncodingType>url</EncodingType>");
    }
    write_object_contents(&mut xml, input.contents, input.encoding_type_url);
    write_common_prefixes(&mut xml, input.common_prefixes, input.encoding_type_url);
    xml.push_str("</ListBucketResult>");
    xml
}

/// Input parameters for `ListObjectsV2` (`GET /<bucket>?list-type=2`).
#[derive(Debug, Clone)]
pub struct ListObjectsV2Input<'a> {
    pub name: &'a str,
    pub prefix: &'a str,
    pub start_after: Option<&'a str>,
    pub continuation_token: Option<&'a str>,
    pub next_continuation_token: Option<&'a str>,
    pub delimiter: Option<&'a str>,
    pub max_keys: usize,
    pub key_count: usize,
    pub is_truncated: bool,
    pub encoding_type_url: bool,
    pub contents: &'a [ObjectSummary],
    pub common_prefixes: &'a [String],
}

/// Builds `ListBucketResult` XML for `ListObjectsV2`.
pub fn list_objects_v2(input: &ListObjectsV2Input<'_>) -> String {
    let mut xml =
        String::with_capacity(384 + input.contents.len() * 192 + input.common_prefixes.len() * 64);
    let _ = write!(
        xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <ListBucketResult xmlns=\"{S3_XMLNS}\">\
         <Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>{}</MaxKeys><IsTruncated>{}</IsTruncated>",
        xml_escape(input.name),
        encode_if_url(input.prefix, input.encoding_type_url),
        input.key_count,
        input.max_keys,
        input.is_truncated,
    );
    if let Some(delim) = input.delimiter {
        if !delim.is_empty() {
            let _ = write!(
                xml,
                "<Delimiter>{}</Delimiter>",
                encode_if_url(delim, input.encoding_type_url)
            );
        }
    }
    if let Some(start_after) = input.start_after {
        let _ = write!(
            xml,
            "<StartAfter>{}</StartAfter>",
            encode_if_url(start_after, input.encoding_type_url)
        );
    }
    if let Some(token) = input.continuation_token {
        let _ = write!(
            xml,
            "<ContinuationToken>{}</ContinuationToken>",
            xml_escape(token)
        );
    }
    if let Some(next_token) = input.next_continuation_token {
        let _ = write!(
            xml,
            "<NextContinuationToken>{}</NextContinuationToken>",
            xml_escape(next_token)
        );
    }
    if input.encoding_type_url {
        xml.push_str("<EncodingType>url</EncodingType>");
    }
    write_object_contents(&mut xml, input.contents, input.encoding_type_url);
    write_common_prefixes(&mut xml, input.common_prefixes, input.encoding_type_url);
    xml.push_str("</ListBucketResult>");
    xml
}

fn write_checksum_elements(xml: &mut String, checksums: &BTreeMap<ChecksumAlgorithm, String>) {
    for (&alg, val) in checksums {
        let tag = alg.xml_element_name();
        let _ = write!(xml, "<{tag}>{}</{tag}>", xml_escape(val));
    }
}

/// Builds `CopyObjectResult` XML (`PUT /<bucket>/<key>` with `x-amz-copy-source`).
pub fn copy_object_result(
    etag: &str,
    last_modified_ns: u64,
    checksums: &BTreeMap<ChecksumAlgorithm, String>,
) -> String {
    let mut xml = String::with_capacity(256);
    let _ = write!(
        xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <CopyObjectResult xmlns=\"{S3_XMLNS}\">\
         <ETag>{}</ETag><LastModified>{}</LastModified>",
        xml_escape(etag),
        iso_date(last_modified_ns),
    );
    write_checksum_elements(&mut xml, checksums);
    xml.push_str("</CopyObjectResult>");
    xml
}

/// Successfully deleted entry for `DeleteResult`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedObjectEntry {
    pub key: String,
}

/// Per-key error entry for `DeleteResult`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteErrorEntry {
    pub key: String,
    pub code: String,
    pub message: String,
}

/// Builds `DeleteResult` XML (`POST /<bucket>?delete`).
pub fn delete_objects_result(
    deleted: &[DeletedObjectEntry],
    errors: &[DeleteErrorEntry],
    quiet: bool,
) -> String {
    let mut xml = String::with_capacity(192 + deleted.len() * 48 + errors.len() * 128);
    let _ = write!(
        xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <DeleteResult xmlns=\"{S3_XMLNS}\">"
    );
    if !quiet {
        for d in deleted {
            let _ = write!(xml, "<Deleted><Key>{}</Key></Deleted>", xml_escape(&d.key));
        }
    }
    for e in errors {
        let _ = write!(
            xml,
            "<Error><Key>{}</Key><Code>{}</Code><Message>{}</Message></Error>",
            xml_escape(&e.key),
            xml_escape(&e.code),
            xml_escape(&e.message),
        );
    }
    xml.push_str("</DeleteResult>");
    xml
}

/// Builds `InitiateMultipartUploadResult` XML (`POST /<bucket>/<key>?uploads`).
pub fn initiate_multipart_upload_result(bucket: &str, key: &str, upload_id: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <InitiateMultipartUploadResult xmlns=\"{S3_XMLNS}\">\
         <Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId>\
         </InitiateMultipartUploadResult>",
        xml_escape(bucket),
        xml_escape(key),
        xml_escape(upload_id)
    )
}

/// Active multipart upload summary for `ListMultipartUploads`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartUploadEntry {
    pub key: String,
    pub upload_id: String,
    pub initiator_id: String,
    pub initiator_display_name: String,
    pub owner_id: String,
    pub owner_display_name: String,
    pub storage_class: String,
    pub initiated_ns: u64,
    pub checksum_algorithm: Option<String>,
}

/// Input parameters for `ListMultipartUploads` (`GET /<bucket>?uploads`).
#[derive(Debug, Clone)]
pub struct ListMultipartUploadsInput<'a> {
    pub bucket: &'a str,
    pub prefix: &'a str,
    pub delimiter: Option<&'a str>,
    pub key_marker: &'a str,
    pub upload_id_marker: &'a str,
    pub next_key_marker: Option<&'a str>,
    pub next_upload_id_marker: Option<&'a str>,
    pub max_uploads: usize,
    pub is_truncated: bool,
    pub encoding_type_url: bool,
    pub uploads: &'a [MultipartUploadEntry],
    pub common_prefixes: &'a [String],
}

/// Builds `ListMultipartUploadsResult` XML.
pub fn list_multipart_uploads_result(input: &ListMultipartUploadsInput<'_>) -> String {
    let mut xml = String::with_capacity(384 + input.uploads.len() * 256);
    let _ = write!(
        xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <ListMultipartUploadsResult xmlns=\"{S3_XMLNS}\">\
         <Bucket>{}</Bucket><KeyMarker>{}</KeyMarker><UploadIdMarker>{}</UploadIdMarker>",
        xml_escape(input.bucket),
        encode_if_url(input.key_marker, input.encoding_type_url),
        xml_escape(input.upload_id_marker),
    );
    if let Some(nkm) = input.next_key_marker {
        let _ = write!(
            xml,
            "<NextKeyMarker>{}</NextKeyMarker>",
            encode_if_url(nkm, input.encoding_type_url)
        );
    }
    if let Some(nuim) = input.next_upload_id_marker {
        let _ = write!(
            xml,
            "<NextUploadIdMarker>{}</NextUploadIdMarker>",
            xml_escape(nuim)
        );
    }
    if !input.prefix.is_empty() {
        let _ = write!(
            xml,
            "<Prefix>{}</Prefix>",
            encode_if_url(input.prefix, input.encoding_type_url)
        );
    }
    if let Some(delim) = input.delimiter {
        if !delim.is_empty() {
            let _ = write!(
                xml,
                "<Delimiter>{}</Delimiter>",
                encode_if_url(delim, input.encoding_type_url)
            );
        }
    }
    let _ = write!(
        xml,
        "<MaxUploads>{}</MaxUploads><IsTruncated>{}</IsTruncated>",
        input.max_uploads, input.is_truncated
    );
    if input.encoding_type_url {
        xml.push_str("<EncodingType>url</EncodingType>");
    }
    for u in input.uploads {
        let _ = write!(
            xml,
            "<Upload><Key>{}</Key><UploadId>{}</UploadId>\
             <Initiator><ID>{}</ID><DisplayName>{}</DisplayName></Initiator>\
             <Owner><ID>{}</ID><DisplayName>{}</DisplayName></Owner>\
             <StorageClass>{}</StorageClass><Initiated>{}</Initiated>",
            encode_if_url(&u.key, input.encoding_type_url),
            xml_escape(&u.upload_id),
            xml_escape(&u.initiator_id),
            xml_escape(&u.initiator_display_name),
            xml_escape(&u.owner_id),
            xml_escape(&u.owner_display_name),
            xml_escape(if u.storage_class.is_empty() { "STANDARD" } else { &u.storage_class }),
            iso_date(u.initiated_ns),
        );
        if let Some(ref alg) = u.checksum_algorithm {
            let _ = write!(
                xml,
                "<ChecksumAlgorithm>{}</ChecksumAlgorithm>",
                xml_escape(alg)
            );
        }
        xml.push_str("</Upload>");
    }
    write_common_prefixes(&mut xml, input.common_prefixes, input.encoding_type_url);
    xml.push_str("</ListMultipartUploadsResult>");
    xml
}

/// One part summary for `ListParts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartSummary {
    pub part_number: u32,
    pub last_modified_ns: u64,
    pub etag: String,
    pub size: u64,
    pub checksums: BTreeMap<ChecksumAlgorithm, String>,
}

/// Input parameters for `ListParts` (`GET /<bucket>/<key>?uploadId=ID`).
#[derive(Debug, Clone)]
pub struct ListPartsInput<'a> {
    pub bucket: &'a str,
    pub key: &'a str,
    pub upload_id: &'a str,
    pub initiator_id: &'a str,
    pub initiator_display_name: &'a str,
    pub owner_id: &'a str,
    pub owner_display_name: &'a str,
    pub storage_class: &'a str,
    pub part_number_marker: u32,
    pub next_part_number_marker: u32,
    pub max_parts: usize,
    pub is_truncated: bool,
    pub encoding_type_url: bool,
    pub checksum_algorithm: Option<&'a str>,
    pub parts: &'a [PartSummary],
}

/// Builds `ListPartsResult` XML.
pub fn list_parts_result(input: &ListPartsInput<'_>) -> String {
    let mut xml = String::with_capacity(384 + input.parts.len() * 160);
    let _ = write!(
        xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <ListPartsResult xmlns=\"{S3_XMLNS}\">\
         <Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId>\
         <Initiator><ID>{}</ID><DisplayName>{}</DisplayName></Initiator>\
         <Owner><ID>{}</ID><DisplayName>{}</DisplayName></Owner>\
         <StorageClass>{}</StorageClass>\
         <PartNumberMarker>{}</PartNumberMarker>\
         <NextPartNumberMarker>{}</NextPartNumberMarker>\
         <MaxParts>{}</MaxParts><IsTruncated>{}</IsTruncated>",
        xml_escape(input.bucket),
        encode_if_url(input.key, input.encoding_type_url),
        xml_escape(input.upload_id),
        xml_escape(input.initiator_id),
        xml_escape(input.initiator_display_name),
        xml_escape(input.owner_id),
        xml_escape(input.owner_display_name),
        xml_escape(if input.storage_class.is_empty() {
            "STANDARD"
        } else {
            input.storage_class
        }),
        input.part_number_marker,
        input.next_part_number_marker,
        input.max_parts,
        input.is_truncated,
    );
    if input.encoding_type_url {
        xml.push_str("<EncodingType>url</EncodingType>");
    }
    if let Some(alg) = input.checksum_algorithm {
        let _ = write!(
            xml,
            "<ChecksumAlgorithm>{}</ChecksumAlgorithm>",
            xml_escape(alg)
        );
    }
    for p in input.parts {
        let _ = write!(
            xml,
            "<Part><PartNumber>{}</PartNumber><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size>",
            p.part_number,
            iso_date(p.last_modified_ns),
            xml_escape(&p.etag),
            p.size,
        );
        write_checksum_elements(&mut xml, &p.checksums);
        xml.push_str("</Part>");
    }
    xml.push_str("</ListPartsResult>");
    xml
}

/// Builds `CopyPartResult` XML (`PUT /<bucket>/<key>?partNumber=N&uploadId=ID` + `x-amz-copy-source`).
pub fn copy_part_result(
    etag: &str,
    last_modified_ns: u64,
    checksums: &BTreeMap<ChecksumAlgorithm, String>,
) -> String {
    let mut xml = String::with_capacity(256);
    let _ = write!(
        xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <CopyPartResult xmlns=\"{S3_XMLNS}\">\
         <ETag>{}</ETag><LastModified>{}</LastModified>",
        xml_escape(etag),
        iso_date(last_modified_ns),
    );
    write_checksum_elements(&mut xml, checksums);
    xml.push_str("</CopyPartResult>");
    xml
}

/// Builds `CompleteMultipartUploadResult` XML (`POST /<bucket>/<key>?uploadId=ID`).
pub fn complete_multipart_upload_result(
    location: &str,
    bucket: &str,
    key: &str,
    etag: &str,
    checksums: &BTreeMap<ChecksumAlgorithm, String>,
    checksum_type: Option<&str>,
) -> String {
    let mut xml = String::with_capacity(320);
    let _ = write!(
        xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <CompleteMultipartUploadResult xmlns=\"{S3_XMLNS}\">\
         <Location>{}</Location><Bucket>{}</Bucket><Key>{}</Key><ETag>{}</ETag>",
        xml_escape(location),
        xml_escape(bucket),
        xml_escape(key),
        xml_escape(etag),
    );
    write_checksum_elements(&mut xml, checksums);
    if let Some(ct) = checksum_type {
        let _ = write!(xml, "<ChecksumType>{}</ChecksumType>", xml_escape(ct));
    }
    xml.push_str("</CompleteMultipartUploadResult>");
    xml
}

/// One part attribute item inside `GetObjectAttributesResult`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectPartAttribute {
    pub part_number: u32,
    pub size: u64,
    pub checksums: BTreeMap<ChecksumAlgorithm, String>,
}

/// Input parameters for `GetObjectAttributes` (`GET /<bucket>/<key>?attributes`).
#[derive(Debug, Clone)]
pub struct ObjectAttributesInput<'a> {
    pub etag: Option<&'a str>,
    pub object_size: Option<u64>,
    pub storage_class: Option<&'a str>,
    pub checksums: Option<&'a BTreeMap<ChecksumAlgorithm, String>>,
    pub checksum_type: Option<&'a str>,
    pub total_parts_count: Option<usize>,
    pub part_number_marker: Option<u32>,
    pub next_part_number_marker: Option<u32>,
    pub max_parts: Option<usize>,
    pub is_truncated: bool,
    pub parts: &'a [ObjectPartAttribute],
}

/// Builds `GetObjectAttributesOutput` XML (`GET /<bucket>/<key>?attributes`).
pub fn get_object_attributes_result(input: &ObjectAttributesInput<'_>) -> String {
    let mut xml = String::with_capacity(320 + input.parts.len() * 128);
    let _ = write!(
        xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <GetObjectAttributesOutput xmlns=\"{S3_XMLNS}\">"
    );
    if let Some(etag) = input.etag {
        // GetObjectAttributes returns ETag without surrounding quotes per AWS S3 spec.
        let unquoted = etag.trim_matches('"');
        let _ = write!(xml, "<ETag>{}</ETag>", xml_escape(unquoted));
    }
    if let Some(checksums) = input.checksums {
        if !checksums.is_empty() {
            xml.push_str("<Checksum>");
            write_checksum_elements(&mut xml, checksums);
            if let Some(ct) = input.checksum_type {
                let _ = write!(xml, "<ChecksumType>{}</ChecksumType>", xml_escape(ct));
            }
            xml.push_str("</Checksum>");
        }
    }
    if let Some(total) = input.total_parts_count {
        let _ = write!(
            xml,
            "<ObjectParts><TotalPartsCount>{total}</TotalPartsCount>"
        );
        if let Some(marker) = input.part_number_marker {
            let _ = write!(xml, "<PartNumberMarker>{marker}</PartNumberMarker>");
        }
        if let Some(next_marker) = input.next_part_number_marker {
            let _ = write!(
                xml,
                "<NextPartNumberMarker>{next_marker}</NextPartNumberMarker>"
            );
        }
        if let Some(max_parts) = input.max_parts {
            let _ = write!(xml, "<MaxParts>{max_parts}</MaxParts>");
        }
        let _ = write!(xml, "<IsTruncated>{}</IsTruncated>", input.is_truncated);
        for p in input.parts {
            let _ = write!(
                xml,
                "<Part><PartNumber>{}</PartNumber><Size>{}</Size>",
                p.part_number, p.size
            );
            write_checksum_elements(&mut xml, &p.checksums);
            xml.push_str("</Part>");
        }
        xml.push_str("</ObjectParts>");
    }
    if let Some(sc) = input.storage_class {
        let _ = write!(xml, "<StorageClass>{}</StorageClass>", xml_escape(sc));
    }
    if let Some(size) = input.object_size {
        let _ = write!(xml, "<ObjectSize>{size}</ObjectSize>");
    }
    xml.push_str("</GetObjectAttributesOutput>");
    xml
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_roundtrip_and_formats() {
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(iso_date(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso_date(951_782_400_000_000_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(
            http_date(784_111_777_000_000_000),
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );

        // RFC 1123, RFC 850, asctime, ISO-8601 all parse to the same timestamp
        let expected = Some(784_111_777_000_000_000u64);
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"), expected);
        assert_eq!(parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"), expected);
        assert_eq!(parse_http_date("Sun Nov  6 08:49:37 1994"), expected);
        assert_eq!(parse_http_date("1994-11-06T08:49:37Z"), expected);
        assert_eq!(parse_http_date("1994-11-06T08:49:37.000Z"), expected);
        assert_eq!(parse_http_date("19941106T084937Z"), expected);

        // Reject invalid calendar dates
        assert_eq!(parse_http_date("Tue, 29 Feb 1999 00:00:00 GMT"), None);
        assert_eq!(parse_http_date("not-a-date"), None);
    }

    #[test]
    fn xxe_payloads_are_rejected() {
        let doctype = br#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Delete><Object><Key>&xxe;</Key></Object></Delete>"#;
        assert_eq!(parse_delete_objects(doctype).unwrap_err().code, "MalformedXML");

        let lowercase_doctype = br#"<!doctype foo><CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>a</ETag></Part></CompleteMultipartUpload>"#;
        assert_eq!(
            parse_complete_multipart_upload(lowercase_doctype)
                .unwrap_err()
                .code,
            "MalformedXML"
        );

        let entity_bucket = br#"<!ENTITY x "y"><CreateBucketConfiguration/>"#;
        assert_eq!(
            parse_create_bucket_configuration(entity_bucket)
                .unwrap_err()
                .code,
            "MalformedXML"
        );
    }

    #[test]
    fn parses_complete_delete_and_create_bucket_xml() {
        let complete_xml = br#"
            <CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
                <Part>
                    <PartNumber>1</PartNumber>
                    <ETag>&quot;deadbeef&quot;</ETag>
                    <ChecksumCRC64NVME>rkskhg==</ChecksumCRC64NVME>
                </Part>
                <Part>
                    <PartNumber>2</PartNumber>
                    <ETag>"cafebabe"</ETag>
                </Part>
            </CompleteMultipartUpload>"#;
        let parsed = parse_complete_multipart_upload(complete_xml).unwrap();
        assert_eq!(parsed.parts.len(), 2);
        assert_eq!(parsed.parts[0].part_number, 1);
        assert_eq!(parsed.parts[0].etag, "\"deadbeef\"");
        assert_eq!(parsed.parts[0].checksum_crc64nvme.as_deref(), Some("rkskhg=="));
        assert_eq!(parsed.parts[1].part_number, 2);

        let delete_xml = br#"<Delete><Quiet>true</Quiet><Object><Key>a/b&amp;c</Key></Object></Delete>"#;
        let del = parse_delete_objects(delete_xml).unwrap();
        assert!(del.quiet);
        assert_eq!(del.objects.len(), 1);
        assert_eq!(del.objects[0].key, "a/b&c");

        assert!(parse_create_bucket_configuration(b"").unwrap().is_none());
        let cfg = parse_create_bucket_configuration(
            br#"<CreateBucketConfiguration><LocationConstraint>cn-bj</LocationConstraint></CreateBucketConfiguration>"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.location_constraint.as_deref(), Some("cn-bj"));
    }

    #[test]
    fn list_objects_url_encoding_and_builders() {
        let summaries = vec![ObjectSummary {
            key: "dir/hello world+1&2.txt".into(),
            last_modified_ns: 0,
            etag: "\"1-1-10\"".into(),
            size: 16,
            storage_class: "STANDARD".into(),
            owner_id: Some("1000".into()),
            owner_display_name: Some("dev".into()),
            checksum_algorithms: vec!["CRC64NVME".into()],
        }];
        let cps = vec!["dir/sub folder/".to_owned()];

        let v2 = list_objects_v2(&ListObjectsV2Input {
            name: "mybucket",
            prefix: "dir/a b",
            start_after: Some("dir/0 1"),
            continuation_token: Some("tok+1="),
            next_continuation_token: Some("tok+2="),
            delimiter: Some("/"),
            max_keys: 100,
            key_count: 2,
            is_truncated: true,
            encoding_type_url: true,
            contents: &summaries,
            common_prefixes: &cps,
        });
        assert!(v2.contains("<EncodingType>url</EncodingType>"));
        assert!(v2.contains("<Prefix>dir/a%20b</Prefix>"));
        assert!(v2.contains("<Key>dir/hello%20world%2B1%262.txt</Key>"));
        assert!(v2.contains("<Prefix>dir/sub%20folder/</Prefix>"));
        // Opaque continuation tokens are XML-escaped, not URL-encoded
        assert!(v2.contains("<ContinuationToken>tok+1=</ContinuationToken>"));
        assert!(v2.contains("<ChecksumAlgorithm>CRC64NVME</ChecksumAlgorithm>"));

        let v1 = list_objects_v1(&ListObjectsV1Input {
            name: "mybucket",
            prefix: "dir/",
            marker: "dir/a b",
            next_marker: Some("dir/z z"),
            delimiter: Some("/"),
            max_keys: 50,
            is_truncated: true,
            encoding_type_url: true,
            contents: &summaries,
            common_prefixes: &cps,
        });
        assert!(v1.contains("<Marker>dir/a%20b</Marker>"));
        assert!(v1.contains("<NextMarker>dir/z%20z</NextMarker>"));

        let buckets_xml = list_all_my_buckets(
            "0",
            "root",
            &[BucketEntry {
                name: "b1".into(),
                creation_date_ns: 0,
            }],
        );
        assert!(buckets_xml.contains("<Name>b1</Name>"));
        assert!(bucket_location("us-east-1").contains(">us-east-1</LocationConstraint>"));

        let cks = BTreeMap::from([(ChecksumAlgorithm::Crc64Nvme, "AAAA".to_owned())]);
        assert!(copy_object_result("\"etag\"", 0, &cks).contains("<ChecksumCRC64NVME>AAAA</ChecksumCRC64NVME>"));
        assert!(copy_part_result("\"p1\"", 0, &cks).contains("<CopyPartResult"));
        assert!(
            complete_multipart_upload_result("http://host/b/k", "b", "k", "\"e\"", &cks, Some("FULL_OBJECT"))
                .contains("<ChecksumType>FULL_OBJECT</ChecksumType>")
        );

        let attrs = get_object_attributes_result(&ObjectAttributesInput {
            etag: Some("\"1-2-3\""),
            object_size: Some(3),
            storage_class: Some("STANDARD"),
            checksums: Some(&cks),
            checksum_type: Some("FULL_OBJECT"),
            total_parts_count: Some(1),
            part_number_marker: Some(0),
            next_part_number_marker: Some(1),
            max_parts: Some(1000),
            is_truncated: false,
            parts: &[ObjectPartAttribute {
                part_number: 1,
                size: 3,
                checksums: cks.clone(),
            }],
        });
        assert!(attrs.contains("<ETag>1-2-3</ETag>"));
        assert!(attrs.contains("<TotalPartsCount>1</TotalPartsCount>"));
        assert!(attrs.contains("<ObjectSize>3</ObjectSize>"));

        let parts_url = list_parts_result(&ListPartsInput {
            bucket: "mybucket",
            key: "dir/hello world+1.bin",
            upload_id: "uid-1",
            initiator_id: "1000",
            initiator_display_name: "dev",
            owner_id: "1000",
            owner_display_name: "dev",
            storage_class: "STANDARD",
            part_number_marker: 0,
            next_part_number_marker: 1,
            max_parts: 1000,
            is_truncated: false,
            encoding_type_url: true,
            checksum_algorithm: None,
            parts: &[PartSummary {
                part_number: 1,
                last_modified_ns: 0,
                etag: "\"abcd\"".into(),
                size: 5,
                checksums: BTreeMap::new(),
            }],
        });
        assert!(parts_url.contains("<EncodingType>url</EncodingType>"));
        assert!(parts_url.contains("<Key>dir/hello%20world%2B1.bin</Key>"));

        let parts_plain = list_parts_result(&ListPartsInput {
            bucket: "mybucket",
            key: "dir/hello world+1.bin",
            upload_id: "uid-1",
            initiator_id: "1000",
            initiator_display_name: "dev",
            owner_id: "1000",
            owner_display_name: "dev",
            storage_class: "STANDARD",
            part_number_marker: 0,
            next_part_number_marker: 1,
            max_parts: 1000,
            is_truncated: false,
            encoding_type_url: false,
            checksum_algorithm: None,
            parts: &[],
        });
        assert!(!parts_plain.contains("<EncodingType>"));
        assert!(parts_plain.contains("<Key>dir/hello world+1.bin</Key>"));
    }
}
