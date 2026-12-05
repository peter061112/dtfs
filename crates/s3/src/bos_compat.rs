//! Isolated Baidu Cloud BOS (`bce-auth-v1`) JSON compatibility codec & error formatter.
//!
//! Activated strictly when a request authenticates via `AuthScheme::BceV1`;
//! standard AWS S3 / OSS / COS XML paths remain completely untouched.
//!
//! Exact JSON field names and casing match both the official Python SDK
//! (`baidubce/services/bos/bos_client.py`, `baidubce/http/handler.py`) and
//! Go SDK (`github.com/baidubce/bce-sdk-go/services/bos/api/model.go`).

use crate::error::S3Error;
use crate::xml::{
    iso_date, BucketEntry, CompleteMultipartUploadRequest, CompletePart, DeleteErrorEntry,
    DeleteObjectIdentifier, DeleteObjectsRequest, ListMultipartUploadsInput, ListObjectsV1Input,
    ListObjectsV2Input, ListPartsInput, ObjectSummary, MAX_DELETE_OBJECTS,
};
use serde::{Deserialize, Serialize};

fn bos_iso_date(ns: u64) -> String {
    let s = iso_date(ns);
    s.strip_suffix(".000Z")
        .map(|p| format!("{p}Z"))
        .unwrap_or(s)
}

fn unquote_etag(etag: &str) -> &str {
    etag.trim().trim_matches('"')
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosOwner<'a> {
    id: &'a str,
    display_name: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosBucketSummary<'a> {
    name: &'a str,
    location: &'a str,
    creation_date: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosListBuckets<'a> {
    owner: BosOwner<'a>,
    buckets: Vec<BosBucketSummary<'a>>,
}

/// Builds Baidu BOS JSON response for `ListBuckets` (`GET /`).
pub fn build_list_buckets_json(
    owner_id: &str,
    owner_display_name: &str,
    region: &str,
    buckets: &[BucketEntry],
) -> String {
    let payload = BosListBuckets {
        owner: BosOwner {
            id: owner_id,
            display_name: owner_display_name,
        },
        buckets: buckets
            .iter()
            .map(|b| BosBucketSummary {
                name: &b.name,
                location: region,
                creation_date: bos_iso_date(b.creation_date_ns),
            })
            .collect(),
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosBucketLocation<'a> {
    location_constraint: &'a str,
}

/// Builds Baidu BOS JSON response for `GetBucketLocation` (`GET /<bucket>?location`).
pub fn build_bucket_location_json(region: &str) -> String {
    serde_json::to_string(&BosBucketLocation {
        location_constraint: region,
    })
    .unwrap_or_else(|_| "{}".to_owned())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosObjectSummary<'a> {
    key: &'a str,
    last_modified: String,
    e_tag: &'a str,
    size: u64,
    storage_class: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<BosOwner<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosCommonPrefix<'a> {
    prefix: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosListObjects<'a> {
    name: &'a str,
    prefix: &'a str,
    delimiter: &'a str,
    marker: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_marker: Option<&'a str>,
    max_keys: usize,
    is_truncated: bool,
    contents: Vec<BosObjectSummary<'a>>,
    common_prefixes: Vec<BosCommonPrefix<'a>>,
}

fn map_bos_contents(contents: &[ObjectSummary]) -> Vec<BosObjectSummary<'_>> {
    contents
        .iter()
        .map(|obj| BosObjectSummary {
            key: &obj.key,
            last_modified: bos_iso_date(obj.last_modified_ns),
            e_tag: unquote_etag(&obj.etag),
            size: obj.size,
            storage_class: if obj.storage_class.is_empty() {
                "STANDARD"
            } else {
                &obj.storage_class
            },
            owner: obj.owner_id.as_deref().map(|oid| BosOwner {
                id: oid,
                display_name: obj.owner_display_name.as_deref().unwrap_or(oid),
            }),
        })
        .collect()
}

fn map_bos_common_prefixes(common_prefixes: &[String]) -> Vec<BosCommonPrefix<'_>> {
    common_prefixes
        .iter()
        .map(|p| BosCommonPrefix { prefix: p.as_str() })
        .collect()
}

/// Builds Baidu BOS JSON response for `ListObjects` (V1).
pub fn build_list_objects_json(input: &ListObjectsV1Input<'_>) -> String {
    let payload = BosListObjects {
        name: input.name,
        prefix: input.prefix,
        delimiter: input.delimiter.unwrap_or(""),
        marker: input.marker,
        next_marker: input.next_marker,
        max_keys: input.max_keys,
        is_truncated: input.is_truncated,
        contents: map_bos_contents(input.contents),
        common_prefixes: map_bos_common_prefixes(input.common_prefixes),
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned())
}

/// Builds Baidu BOS JSON response for `ListObjectsV2` (emits standard BOS
/// `contents` / `commonPrefixes` / `marker` / `nextMarker` fields so BOS SDKs
/// can consume either V1 or V2 queries cleanly).
pub fn build_list_objects_v2_json(input: &ListObjectsV2Input<'_>) -> String {
    let marker = input
        .continuation_token
        .or(input.start_after)
        .unwrap_or("");
    let payload = BosListObjects {
        name: input.name,
        prefix: input.prefix,
        delimiter: input.delimiter.unwrap_or(""),
        marker,
        next_marker: input.next_continuation_token,
        max_keys: input.max_keys,
        is_truncated: input.is_truncated,
        contents: map_bos_contents(input.contents),
        common_prefixes: map_bos_common_prefixes(input.common_prefixes),
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosInitMultipart<'a> {
    bucket: &'a str,
    key: &'a str,
    upload_id: &'a str,
}

/// Builds Baidu BOS JSON response for `InitiateMultipartUpload` (`POST /<bucket>/<key>?uploads`).
pub fn build_init_multipart_json(bucket: &str, key: &str, upload_id: &str) -> String {
    serde_json::to_string(&BosInitMultipart {
        bucket,
        key,
        upload_id,
    })
    .unwrap_or_else(|_| "{}".to_owned())
}

#[derive(Deserialize)]
struct RawBosCompleteMultipart {
    #[serde(default)]
    parts: Vec<RawBosCompletePart>,
}

#[derive(Deserialize)]
struct RawBosCompletePart {
    #[serde(rename = "partNumber", alias = "PartNumber")]
    part_number: u32,
    #[serde(rename = "eTag", alias = "ETag", alias = "etag")]
    etag: String,
}

/// Parses a Baidu BOS `CompleteMultipartUpload` JSON body (`{"parts":[{"partNumber":1,"eTag":"..."}]}`).
pub fn parse_complete_multipart_json(body: &[u8]) -> Result<CompleteMultipartUploadRequest, S3Error> {
    let raw: RawBosCompleteMultipart = serde_json::from_slice(body).map_err(|_| {
        S3Error::new(
            400,
            "MalformedJSON",
            "The JSON you provided was not well-formed or did not match the expected schema.",
        )
    })?;
    if raw.parts.is_empty() {
        return Err(S3Error::new(
            400,
            "MalformedJSON",
            "CompleteMultipartUpload requires at least one part.",
        ));
    }
    let parts = raw
        .parts
        .into_iter()
        .map(|p| CompletePart {
            part_number: p.part_number,
            etag: p.etag.trim().to_owned(),
            checksum_crc32: None,
            checksum_crc32c: None,
            checksum_crc64nvme: None,
            checksum_sha1: None,
            checksum_sha256: None,
        })
        .collect();
    Ok(CompleteMultipartUploadRequest { parts })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosCompleteMultipartResult<'a> {
    location: &'a str,
    bucket: &'a str,
    key: &'a str,
    e_tag: &'a str,
}

/// Builds Baidu BOS JSON response for `CompleteMultipartUpload` (`POST /<bucket>/<key>?uploadId=ID`).
pub fn build_complete_multipart_json(
    location: &str,
    bucket: &str,
    key: &str,
    etag: &str,
) -> String {
    serde_json::to_string(&BosCompleteMultipartResult {
        location,
        bucket,
        key,
        e_tag: unquote_etag(etag),
    })
    .unwrap_or_else(|_| "{}".to_owned())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosListPart<'a> {
    part_number: u32,
    last_modified: String,
    e_tag: &'a str,
    size: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosListParts<'a> {
    bucket: &'a str,
    key: &'a str,
    upload_id: &'a str,
    initiated: String,
    owner: BosOwner<'a>,
    storage_class: &'a str,
    part_number_marker: u32,
    next_part_number_marker: u32,
    max_parts: usize,
    is_truncated: bool,
    parts: Vec<BosListPart<'a>>,
}

/// Builds Baidu BOS JSON response for `ListParts` (`GET /<bucket>/<key>?uploadId=ID`).
pub fn build_list_parts_json(input: &ListPartsInput<'_>) -> String {
    let initiated_ns = input
        .parts
        .first()
        .map(|p| p.last_modified_ns)
        .unwrap_or(0);
    let payload = BosListParts {
        bucket: input.bucket,
        key: input.key,
        upload_id: input.upload_id,
        initiated: bos_iso_date(initiated_ns),
        owner: BosOwner {
            id: input.owner_id,
            display_name: input.owner_display_name,
        },
        storage_class: if input.storage_class.is_empty() {
            "STANDARD"
        } else {
            input.storage_class
        },
        part_number_marker: input.part_number_marker,
        next_part_number_marker: input.next_part_number_marker,
        max_parts: input.max_parts,
        is_truncated: input.is_truncated,
        parts: input
            .parts
            .iter()
            .map(|p| BosListPart {
                part_number: p.part_number,
                last_modified: bos_iso_date(p.last_modified_ns),
                e_tag: unquote_etag(&p.etag),
                size: p.size,
            })
            .collect(),
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosUploadEntry<'a> {
    key: &'a str,
    upload_id: &'a str,
    owner: BosOwner<'a>,
    initiated: String,
    storage_class: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosListUploads<'a> {
    bucket: &'a str,
    prefix: &'a str,
    delimiter: &'a str,
    key_marker: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_key_marker: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_upload_marker: Option<&'a str>,
    max_uploads: usize,
    is_truncated: bool,
    uploads: Vec<BosUploadEntry<'a>>,
    common_prefixes: Vec<BosCommonPrefix<'a>>,
}

/// Builds Baidu BOS JSON response for `ListMultipartUploads` (`GET /<bucket>?uploads`).
pub fn build_list_uploads_json(input: &ListMultipartUploadsInput<'_>) -> String {
    let payload = BosListUploads {
        bucket: input.bucket,
        prefix: input.prefix,
        delimiter: input.delimiter.unwrap_or(""),
        key_marker: input.key_marker,
        next_key_marker: input.next_key_marker,
        next_upload_marker: input.next_upload_id_marker,
        max_uploads: input.max_uploads,
        is_truncated: input.is_truncated,
        uploads: input
            .uploads
            .iter()
            .map(|u| BosUploadEntry {
                key: &u.key,
                upload_id: &u.upload_id,
                owner: BosOwner {
                    id: &u.owner_id,
                    display_name: &u.owner_display_name,
                },
                initiated: bos_iso_date(u.initiated_ns),
                storage_class: if u.storage_class.is_empty() {
                    "STANDARD"
                } else {
                    &u.storage_class
                },
            })
            .collect(),
        common_prefixes: map_bos_common_prefixes(input.common_prefixes),
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosCopyObjectResult<'a> {
    last_modified: String,
    e_tag: &'a str,
}

/// Builds Baidu BOS JSON response for `CopyObject` and `UploadPartCopy`.
pub fn build_copy_object_json(etag: &str, last_modified_ns: u64) -> String {
    serde_json::to_string(&BosCopyObjectResult {
        last_modified: bos_iso_date(last_modified_ns),
        e_tag: unquote_etag(etag),
    })
    .unwrap_or_else(|_| "{}".to_owned())
}

#[derive(Deserialize)]
struct RawBosDeleteMultiple {
    #[serde(default)]
    objects: Vec<RawBosDeleteObject>,
}

#[derive(Deserialize)]
struct RawBosDeleteObject {
    #[serde(rename = "key", alias = "Key")]
    key: String,
}

/// Parses a Baidu BOS `DeleteMultipleObjects` JSON body (`{"objects":[{"key":"a"}]}`).
pub fn parse_delete_multiple_json(body: &[u8]) -> Result<DeleteObjectsRequest, S3Error> {
    let raw: RawBosDeleteMultiple = serde_json::from_slice(body).map_err(|_| {
        S3Error::new(
            400,
            "MalformedJSON",
            "The JSON you provided was not well-formed or did not match the expected schema.",
        )
    })?;
    if raw.objects.is_empty() || raw.objects.len() > MAX_DELETE_OBJECTS {
        return Err(S3Error::new(
            400,
            "MalformedJSON",
            format!(
                "DeleteMultipleObjects request must contain between 1 and {MAX_DELETE_OBJECTS} objects."
            ),
        ));
    }
    let objects = raw
        .objects
        .into_iter()
        .map(|o| DeleteObjectIdentifier {
            key: o.key,
            version_id: None,
        })
        .collect();
    Ok(DeleteObjectsRequest {
        objects,
        quiet: false,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosDeleteError<'a> {
    key: &'a str,
    code: &'a str,
    message: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosDeleteMultipleResult<'a> {
    errors: Vec<BosDeleteError<'a>>,
}

/// Builds Baidu BOS JSON response for `DeleteMultipleObjects` (`POST /<bucket>?delete`).
pub fn build_delete_multiple_json(errors: &[DeleteErrorEntry]) -> String {
    let payload = BosDeleteMultipleResult {
        errors: errors
            .iter()
            .map(|e| BosDeleteError {
                key: &e.key,
                code: &e.code,
                message: &e.message,
            })
            .collect(),
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| "{\"errors\":[]}".to_owned())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BosErrorBody<'a> {
    code: &'a str,
    message: &'a str,
    request_id: &'a str,
}

/// Builds Baidu BOS JSON error body (`{"code":"...","message":"...","requestId":"..."}`).
pub fn build_error_json(code: &str, message: &str, request_id: &str) -> String {
    serde_json::to_string(&BosErrorBody {
        code,
        message,
        request_id,
    })
    .unwrap_or_else(|_| {
        "{\"code\":\"InternalError\",\"message\":\"Internal Error\",\"requestId\":\"\"}".to_owned()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::{MultipartUploadEntry, PartSummary};
    use serde_json::Value;
    use std::collections::BTreeMap;

    #[test]
    fn list_buckets_and_location_match_bos_schema() {
        let json = build_list_buckets_json(
            "1000",
            "BosUser",
            "bj",
            &[BucketEntry {
                name: "bucket1".into(),
                creation_date_ns: 1_459_851_635_000_000_000,
            }],
        );
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["owner"]["id"], "1000");
        assert_eq!(v["owner"]["displayName"], "BosUser");
        assert_eq!(v["buckets"][0]["name"], "bucket1");
        assert_eq!(v["buckets"][0]["location"], "bj");
        assert_eq!(v["buckets"][0]["creationDate"], "2016-04-05T10:20:35Z");

        let loc: Value = serde_json::from_str(&build_bucket_location_json("bj")).unwrap();
        assert_eq!(loc["locationConstraint"], "bj");
    }

    #[test]
    fn list_objects_v1_and_v2_match_bos_schema() {
        let objs = vec![ObjectSummary {
            key: "photos/a.jpg".into(),
            last_modified_ns: 0,
            etag: "\"fba9dede5f27731c9771645a39863328\"".into(),
            size: 4096,
            storage_class: "STANDARD".into(),
            owner_id: Some("1000".into()),
            owner_display_name: Some("dev".into()),
            checksum_algorithms: vec![],
        }];
        let cps = vec!["mtd/".to_owned()];

        let j1 = build_list_objects_json(&ListObjectsV1Input {
            name: "mybucket",
            prefix: "p/",
            marker: "m0",
            next_marker: Some("photos/a.jpg"),
            delimiter: Some("/"),
            max_keys: 100,
            is_truncated: true,
            encoding_type_url: false,
            contents: &objs,
            common_prefixes: &cps,
        });
        let v1: Value = serde_json::from_str(&j1).unwrap();
        assert_eq!(v1["name"], "mybucket");
        assert_eq!(v1["prefix"], "p/");
        assert_eq!(v1["delimiter"], "/");
        assert_eq!(v1["marker"], "m0");
        assert_eq!(v1["nextMarker"], "photos/a.jpg");
        assert_eq!(v1["maxKeys"], 100);
        assert_eq!(v1["isTruncated"], true);
        assert_eq!(v1["contents"][0]["key"], "photos/a.jpg");
        assert_eq!(v1["contents"][0]["eTag"], "fba9dede5f27731c9771645a39863328");
        assert_eq!(v1["contents"][0]["lastModified"], "1970-01-01T00:00:00Z");
        assert_eq!(v1["contents"][0]["size"], 4096);
        assert_eq!(v1["contents"][0]["owner"]["displayName"], "dev");
        assert_eq!(v1["commonPrefixes"][0]["prefix"], "mtd/");

        let j2 = build_list_objects_v2_json(&ListObjectsV2Input {
            name: "mybucket",
            prefix: "",
            start_after: Some("a"),
            continuation_token: None,
            next_continuation_token: Some("tok2"),
            delimiter: Some("/"),
            max_keys: 50,
            key_count: 1,
            is_truncated: true,
            encoding_type_url: false,
            contents: &objs,
            common_prefixes: &cps,
        });
        let v2: Value = serde_json::from_str(&j2).unwrap();
        assert_eq!(v2["marker"], "a");
        assert_eq!(v2["nextMarker"], "tok2");
        assert_eq!(v2["commonPrefixes"][0]["prefix"], "mtd/");
    }

    #[test]
    fn multipart_copy_delete_and_error_json_codecs() {
        let init: Value =
            serde_json::from_str(&build_init_multipart_json("bkt", "k", "u-123")).unwrap();
        assert_eq!(init["bucket"], "bkt");
        assert_eq!(init["key"], "k");
        assert_eq!(init["uploadId"], "u-123");

        let parsed_complete = parse_complete_multipart_json(
            br#"{"parts":[{"partNumber":1,"eTag":"aaa"},{"partNumber":2,"eTag":"bbb"}]}"#,
        )
        .unwrap();
        assert_eq!(parsed_complete.parts.len(), 2);
        assert_eq!(parsed_complete.parts[0].part_number, 1);
        assert_eq!(parsed_complete.parts[0].etag, "aaa");
        assert_eq!(parsed_complete.parts[1].part_number, 2);
        assert_eq!(parsed_complete.parts[1].etag, "bbb");
        assert_eq!(
            parse_complete_multipart_json(br#"{"parts":[]}"#)
                .unwrap_err()
                .code,
            "MalformedJSON"
        );

        let comp: Value = serde_json::from_str(&build_complete_multipart_json(
            "http://127.0.0.1:19940/bkt/k",
            "bkt",
            "k",
            "\"etag-final\"",
        ))
        .unwrap();
        assert_eq!(comp["location"], "http://127.0.0.1:19940/bkt/k");
        assert_eq!(comp["bucket"], "bkt");
        assert_eq!(comp["key"], "k");
        assert_eq!(comp["eTag"], "etag-final");

        let lp: Value = serde_json::from_str(&build_list_parts_json(&ListPartsInput {
            bucket: "bkt",
            key: "k",
            upload_id: "u-123",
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
            parts: &[PartSummary {
                part_number: 1,
                last_modified_ns: 0,
                etag: "\"p1\"".into(),
                size: 1024,
                checksums: BTreeMap::new(),
            }],
        }))
        .unwrap();
        assert_eq!(lp["uploadId"], "u-123");
        assert_eq!(lp["parts"][0]["partNumber"], 1);
        assert_eq!(lp["parts"][0]["eTag"], "p1");
        assert_eq!(lp["parts"][0]["size"], 1024);

        let lu: Value = serde_json::from_str(&build_list_uploads_json(&ListMultipartUploadsInput {
            bucket: "bkt",
            prefix: "",
            delimiter: None,
            key_marker: "",
            upload_id_marker: "",
            next_key_marker: Some("k1"),
            next_upload_id_marker: Some("u1"),
            max_uploads: 100,
            is_truncated: true,
            encoding_type_url: false,
            uploads: &[MultipartUploadEntry {
                key: "k1".into(),
                upload_id: "u1".into(),
                initiator_id: "1000".into(),
                initiator_display_name: "dev".into(),
                owner_id: "1000".into(),
                owner_display_name: "dev".into(),
                storage_class: "STANDARD".into(),
                initiated_ns: 0,
                checksum_algorithm: None,
            }],
            common_prefixes: &[],
        }))
        .unwrap();
        assert_eq!(lu["bucket"], "bkt");
        assert_eq!(lu["nextKeyMarker"], "k1");
        assert_eq!(lu["uploads"][0]["uploadId"], "u1");

        let cp: Value = serde_json::from_str(&build_copy_object_json("\"ce1\"", 0)).unwrap();
        assert_eq!(cp["lastModified"], "1970-01-01T00:00:00Z");
        assert_eq!(cp["eTag"], "ce1");

        let del_req =
            parse_delete_multiple_json(br#"{"objects":[{"key":"a.txt"},{"key":"b.txt"}]}"#)
                .unwrap();
        assert_eq!(del_req.objects.len(), 2);
        assert_eq!(del_req.objects[0].key, "a.txt");
        assert_eq!(del_req.objects[1].key, "b.txt");
        assert_eq!(
            parse_delete_multiple_json(br#"{"objects":[]}"#)
                .unwrap_err()
                .code,
            "MalformedJSON"
        );

        let del_resp: Value = serde_json::from_str(&build_delete_multiple_json(&[
            DeleteErrorEntry {
                key: "b.txt".into(),
                code: "AccessDenied".into(),
                message: "denied".into(),
            },
        ]))
        .unwrap();
        assert_eq!(del_resp["errors"][0]["key"], "b.txt");
        assert_eq!(del_resp["errors"][0]["code"], "AccessDenied");
        assert_eq!(del_resp["errors"][0]["message"], "denied");

        let err_json: Value =
            serde_json::from_str(&build_error_json("NoSuchKey", "not found", "REQ-1")).unwrap();
        assert_eq!(err_json["code"], "NoSuchKey");
        assert_eq!(err_json["message"], "not found");
        assert_eq!(err_json["requestId"], "REQ-1");
    }
}
