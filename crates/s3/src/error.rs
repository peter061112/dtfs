//! Standard AWS S3 error representation, `dtfs_core::Error` mapping, and XML
//! / HTTP response rendering.

use crate::xml::xml_escape;
use http::{header::HeaderName, HeaderValue, Response, StatusCode};
use hyper::Body;
use rand::RngCore;
use std::collections::BTreeMap;
use std::fmt;

/// Default `x-amz-id-2` / `<HostId>` value used when no custom host ID is supplied.
pub const DEFAULT_HOST_ID: &str = "ZHRmcy1zMy1nYXRld2F5LXYwLjM=";

/// Standard S3 error response payload and HTTP status metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Error {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub resource: Option<String>,
    pub region: Option<String>,
    pub extra_headers: BTreeMap<String, String>,
}

impl S3Error {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            resource: None,
            region: None,
            extra_headers: BTreeMap::new(),
        }
    }

    pub fn with_resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }

    /// Attaches the expected bucket/gateway region to both the `<Region>` XML
    /// element and the `x-amz-bucket-region` HTTP response header so AWS SDKs
    /// (e.g. `aws-sdk-go-v2`, `boto3`, JuiceFS) can auto-discover the region.
    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        let r = region.into();
        if !r.is_empty() {
            self.extra_headers
                .insert("x-amz-bucket-region".to_owned(), r.clone());
            self.region = Some(r);
        }
        self
    }

    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers
            .insert(key.into().to_ascii_lowercase(), value.into());
        self
    }

    // ---- Authentication / Authorization ----

    pub fn access_denied(message: impl Into<String>) -> Self {
        Self::new(403, "AccessDenied", message)
    }

    pub fn invalid_access_key_id(message: impl Into<String>) -> Self {
        Self::new(403, "InvalidAccessKeyId", message)
    }

    pub fn signature_does_not_match(message: impl Into<String>) -> Self {
        Self::new(403, "SignatureDoesNotMatch", message)
    }

    pub fn request_time_too_skewed(message: impl Into<String>) -> Self {
        Self::new(403, "RequestTimeTooSkewed", message)
    }

    pub fn expired_token(message: impl Into<String>) -> Self {
        Self::new(400, "ExpiredToken", message)
    }

    pub fn authorization_header_malformed(message: impl Into<String>) -> Self {
        Self::new(400, "AuthorizationHeaderMalformed", message)
    }

    pub fn authorization_query_parameters_error(message: impl Into<String>) -> Self {
        Self::new(400, "AuthorizationQueryParametersError", message)
    }

    // ---- Resource Lookup / Bucket & Object Lifecycle ----

    pub fn no_such_bucket(message: impl Into<String>) -> Self {
        Self::new(404, "NoSuchBucket", message)
    }

    pub fn no_such_key(message: impl Into<String>) -> Self {
        Self::new(404, "NoSuchKey", message)
    }

    pub fn no_such_upload(message: impl Into<String>) -> Self {
        Self::new(404, "NoSuchUpload", message)
    }

    pub fn bucket_already_owned_by_you(message: impl Into<String>) -> Self {
        Self::new(409, "BucketAlreadyOwnedByYou", message)
    }

    pub fn bucket_already_exists(message: impl Into<String>) -> Self {
        Self::new(409, "BucketAlreadyExists", message)
    }

    pub fn bucket_not_empty(message: impl Into<String>) -> Self {
        Self::new(409, "BucketNotEmpty", message)
    }

    pub fn invalid_bucket_name(message: impl Into<String>) -> Self {
        Self::new(400, "InvalidBucketName", message)
    }

    // ---- Request Validation / Multipart / Digests ----

    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(400, "InvalidArgument", message)
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(400, "InvalidRequest", message)
    }

    pub fn invalid_part(message: impl Into<String>) -> Self {
        Self::new(400, "InvalidPart", message)
    }

    pub fn invalid_part_order(message: impl Into<String>) -> Self {
        Self::new(400, "InvalidPartOrder", message)
    }

    pub fn entity_too_small(message: impl Into<String>) -> Self {
        Self::new(400, "EntityTooSmall", message)
    }

    pub fn entity_too_large(message: impl Into<String>) -> Self {
        Self::new(400, "EntityTooLarge", message)
    }

    pub fn bad_digest(message: impl Into<String>) -> Self {
        Self::new(400, "BadDigest", message)
    }

    pub fn invalid_digest(message: impl Into<String>) -> Self {
        Self::new(400, "InvalidDigest", message)
    }

    pub fn x_amz_content_sha256_mismatch(message: impl Into<String>) -> Self {
        Self::new(400, "XAmzContentSHA256Mismatch", message)
    }

    pub fn incomplete_body(message: impl Into<String>) -> Self {
        Self::new(400, "IncompleteBody", message)
    }

    pub fn malformed_xml(message: impl Into<String>) -> Self {
        Self::new(400, "MalformedXML", message)
    }

    pub fn key_too_long(message: impl Into<String>) -> Self {
        Self::new(400, "KeyTooLongError", message)
    }

    pub fn missing_content_length(message: impl Into<String>) -> Self {
        Self::new(411, "MissingContentLength", message)
    }

    // ---- Conditionals / Ranges / HTTP Semantics ----

    pub fn invalid_range(message: impl Into<String>) -> Self {
        Self::new(416, "InvalidRange", message)
    }

    pub fn precondition_failed(message: impl Into<String>) -> Self {
        Self::new(412, "PreconditionFailed", message)
    }

    pub fn not_modified() -> Self {
        Self::new(304, "NotModified", "Not Modified")
    }

    pub fn conditional_request_conflict(message: impl Into<String>) -> Self {
        Self::new(409, "ConditionalRequestConflict", message)
    }

    pub fn method_not_allowed(message: impl Into<String>) -> Self {
        Self::new(405, "MethodNotAllowed", message)
    }

    pub fn not_implemented(message: impl Into<String>) -> Self {
        Self::new(501, "NotImplemented", message)
    }

    // ---- Availability / Internal ----

    pub fn slow_down(message: impl Into<String>) -> Self {
        Self::new(503, "SlowDown", message)
    }

    pub fn service_unavailable(message: impl Into<String>) -> Self {
        Self::new(503, "ServiceUnavailable", message)
    }

    pub fn internal_error(message: impl Into<String>) -> Self {
        Self::new(500, "InternalError", message)
    }

    /// Maps a `dtfs_core::Error` (POSIX errno) into an appropriate S3 error.
    pub fn from_dtfs_error(err: &dtfs_core::Error) -> Self {
        match err.code {
            libc::ENOENT => Self::no_such_key(&err.message),
            libc::EACCES | libc::EPERM => Self::access_denied(&err.message),
            libc::EEXIST => Self::new(409, "Conflict", &err.message),
            libc::ENOTEMPTY => Self::bucket_not_empty(&err.message),
            libc::EISDIR => Self::invalid_request(&err.message),
            libc::ENOTDIR => Self::invalid_argument(&err.message),
            libc::ESTALE => Self::conditional_request_conflict(&err.message),
            libc::EBADMSG => Self::bad_digest(&err.message),
            libc::ENAMETOOLONG => Self::key_too_long(&err.message),
            libc::EINVAL | libc::EILSEQ => Self::invalid_argument(&err.message),
            libc::EFBIG => Self::entity_too_large(&err.message),
            libc::EOVERFLOW => Self::new(409, "DirectoryListingDisabled", &err.message),
            libc::ENOSYS | libc::EOPNOTSUPP => Self::not_implemented(&err.message),
            libc::ENOMEM | libc::EAGAIN | libc::EBUSY | libc::ENOSPC | libc::EDQUOT => {
                Self::slow_down(&err.message)
            }
            libc::EIO | libc::EHOSTUNREACH | libc::ETIMEDOUT => {
                Self::service_unavailable(&err.message)
            }
            _ => Self::internal_error(&err.message),
        }
    }

    /// Generates a random 16-character uppercase hex S3 request ID.
    pub fn generate_request_id() -> String {
        let mut bytes = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut bytes);
        hex::encode_upper(bytes)
    }

    /// Renders standard S3 error XML including `<RequestId>` and `<HostId>`.
    pub fn to_xml(&self, request_id: &str, host_id: &str) -> String {
        let mut xml = String::with_capacity(256 + self.message.len());
        xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>");
        xml.push_str(&xml_escape(self.code));
        xml.push_str("</Code><Message>");
        xml.push_str(&xml_escape(&self.message));
        xml.push_str("</Message>");
        if let Some(ref res) = self.resource {
            xml.push_str("<Resource>");
            xml.push_str(&xml_escape(res));
            xml.push_str("</Resource>");
        }
        if let Some(ref reg) = self.region {
            if !reg.is_empty() {
                xml.push_str("<Region>");
                xml.push_str(&xml_escape(reg));
                xml.push_str("</Region>");
            }
        }
        xml.push_str("<RequestId>");
        xml.push_str(&xml_escape(request_id));
        xml.push_str("</RequestId><HostId>");
        xml.push_str(&xml_escape(host_id));
        xml.push_str("</HostId></Error>");
        xml
    }

    /// Renders this error into an HTTP response with `x-amz-request-id`,
    /// `x-amz-id-2`, `content-type: application/xml`, and any `extra_headers`.
    ///
    /// For HTTP `304 Not Modified` or `HEAD` requests, the body is omitted.
    pub fn to_http_response(
        &self,
        request_id: &str,
        host_id: &str,
        is_head: bool,
    ) -> Response<Body> {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut builder = Response::builder().status(status);
        if let Ok(v) = HeaderValue::from_str(request_id) {
            builder = builder.header("x-amz-request-id", v);
        }
        if let Ok(v) = HeaderValue::from_str(host_id) {
            builder = builder.header("x-amz-id-2", v);
        }
        if let Some(ref reg) = self.region {
            if !reg.is_empty() && !self.extra_headers.contains_key("x-amz-bucket-region") {
                if let Ok(val) = HeaderValue::from_str(reg) {
                    builder = builder.header("x-amz-bucket-region", val);
                }
            }
        }
        for (k, v) in &self.extra_headers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                builder = builder.header(name, val);
            }
        }
        if self.status == 304 {
            return builder
                .body(Body::empty())
                .unwrap_or_else(|_| Response::new(Body::empty()));
        }
        builder = builder.header("content-type", "application/xml");
        if is_head {
            builder
                .body(Body::empty())
                .unwrap_or_else(|_| Response::new(Body::empty()))
        } else {
            let xml = self.to_xml(request_id, host_id);
            builder = builder.header("content-length", xml.len().to_string());
            builder
                .body(Body::from(xml))
                .unwrap_or_else(|_| Response::new(Body::empty()))
        }
    }

    /// Renders this error into a Baidu BOS JSON HTTP response (`application/json`)
    /// using an explicit `request_id` (sets `x-bce-request-id` and `x-amz-request-id`).
    pub fn to_bos_json_response(&self, request_id: &str, is_head: bool) -> Response<Body> {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut builder = Response::builder().status(status);
        if let Ok(v) = HeaderValue::from_str(request_id) {
            builder = builder.header("x-bce-request-id", v.clone());
            builder = builder.header("x-amz-request-id", v);
        }
        if let Some(ref reg) = self.region {
            if !reg.is_empty() && !self.extra_headers.contains_key("x-amz-bucket-region") {
                if let Ok(val) = HeaderValue::from_str(reg) {
                    builder = builder.header("x-amz-bucket-region", val);
                }
            }
        }
        for (k, v) in &self.extra_headers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                builder = builder.header(name, val);
            }
        }
        if self.status == 304 {
            return builder
                .body(Body::empty())
                .unwrap_or_else(|_| Response::new(Body::empty()));
        }
        builder = builder.header("content-type", "application/json");
        if is_head {
            builder
                .body(Body::empty())
                .unwrap_or_else(|_| Response::new(Body::empty()))
        } else {
            let json = crate::bos_compat::build_error_json(self.code, &self.message, request_id);
            builder = builder.header("content-length", json.len().to_string());
            builder
                .body(Body::from(json))
                .unwrap_or_else(|_| Response::new(Body::empty()))
        }
    }

    /// Consumes this error and renders a Baidu BOS JSON HTTP response with a
    /// freshly generated request ID.
    pub fn into_bos_json_response(self, is_head: bool) -> Response<Body> {
        let req_id = Self::generate_request_id();
        self.to_bos_json_response(&req_id, is_head)
    }
}

impl fmt::Display for S3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "S3Error({} {}): {}", self.status, self.code, self.message)
    }
}

impl std::error::Error for S3Error {}

impl From<dtfs_core::Error> for S3Error {
    fn from(err: dtfs_core::Error) -> Self {
        Self::from_dtfs_error(&err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_rendering_escapes_and_includes_ids() {
        let err = S3Error::no_such_key("Key <a&b> \"not\" found")
            .with_resource("/bucket/a&b")
            .with_header("x-amz-bucket-region", "us-east-1");
        let xml = err.to_xml("REQ12345", DEFAULT_HOST_ID);
        assert!(xml.contains("<Code>NoSuchKey</Code>"));
        assert!(xml.contains("<Message>Key &lt;a&amp;b&gt; &quot;not&quot; found</Message>"));
        assert!(xml.contains("<Resource>/bucket/a&amp;b</Resource>"));
        assert!(xml.contains("<RequestId>REQ12345</RequestId>"));
        assert!(xml.contains(&format!("<HostId>{DEFAULT_HOST_ID}</HostId>")));

        let resp = err.to_http_response("REQ12345", DEFAULT_HOST_ID, false);
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(resp.headers()["x-amz-request-id"], "REQ12345");
        assert_eq!(resp.headers()["x-amz-id-2"], DEFAULT_HOST_ID);
        assert_eq!(resp.headers()["content-type"], "application/xml");
        assert_eq!(resp.headers()["x-amz-bucket-region"], "us-east-1");
    }

    #[test]
    fn not_modified_and_head_omit_body() {
        let nm = S3Error::not_modified().to_http_response("R1", DEFAULT_HOST_ID, false);
        assert_eq!(nm.status(), StatusCode::NOT_MODIFIED);
        assert!(nm.headers().get("content-type").is_none());

        let head_err =
            S3Error::access_denied("denied").to_http_response("R2", DEFAULT_HOST_ID, true);
        assert_eq!(head_err.status(), StatusCode::FORBIDDEN);
        assert_eq!(head_err.headers()["content-type"], "application/xml");
        assert!(head_err.headers().get("content-length").is_none());
    }

    #[test]
    fn maps_dtfs_core_errno() {
        assert_eq!(
            S3Error::from_dtfs_error(&dtfs_core::Error::new(libc::ENOENT, "missing")).code,
            "NoSuchKey"
        );
        assert_eq!(
            S3Error::from_dtfs_error(&dtfs_core::Error::new(libc::EACCES, "denied")).status,
            403
        );
        assert_eq!(
            S3Error::from_dtfs_error(&dtfs_core::Error::new(libc::ENOTEMPTY, "not empty")).code,
            "BucketNotEmpty"
        );
        assert_eq!(
            S3Error::from_dtfs_error(&dtfs_core::Error::new(libc::EBADMSG, "bad digest")).code,
            "BadDigest"
        );
        assert_eq!(
            S3Error::from_dtfs_error(&dtfs_core::Error::new(libc::ENAMETOOLONG, "too long")).code,
            "KeyTooLongError"
        );
        assert_eq!(
            S3Error::from_dtfs_error(&dtfs_core::Error::new(libc::EOPNOTSUPP, "unsupported")).status,
            501
        );
        assert_eq!(
            S3Error::from_dtfs_error(&dtfs_core::Error::new(libc::ENOSPC, "full")).code,
            "SlowDown"
        );
        let busy = S3Error::from_dtfs_error(&dtfs_core::Error::new(libc::EBUSY, "busy"));
        assert_eq!(busy.status, 503);
        assert_eq!(busy.code, "SlowDown");
        assert_eq!(
            S3Error::from_dtfs_error(&dtfs_core::Error::new(libc::EIO, "io")).code,
            "ServiceUnavailable"
        );
    }

    #[test]
    fn region_mismatch_xml_header_and_bos_json_error() {
        let err = S3Error::authorization_header_malformed("wrong region").with_region("cn-bj-1");
        let xml = err.to_xml("REQ99", DEFAULT_HOST_ID);
        assert!(xml.contains("<Region>cn-bj-1</Region>"));
        let resp = err.to_http_response("REQ99", DEFAULT_HOST_ID, false);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(resp.headers()["x-amz-bucket-region"], "cn-bj-1");

        let bos_resp = S3Error::no_such_key("missing obj").to_bos_json_response("BOSREQ1", false);
        assert_eq!(bos_resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(bos_resp.headers()["content-type"], "application/json");
        assert_eq!(bos_resp.headers()["x-bce-request-id"], "BOSREQ1");
        assert!(bos_resp.headers().get("content-length").is_some());

        let bos_head = S3Error::access_denied("nope").into_bos_json_response(true);
        assert_eq!(bos_head.status(), StatusCode::FORBIDDEN);
        assert_eq!(bos_head.headers()["content-type"], "application/json");
        assert!(bos_head.headers().get("content-length").is_none());
    }
}
