//! Complete Standard S3 HTTP/1.1 + HTTP/2 Request Dispatcher (`hyper 0.14`).
//!
//! Routes all S3 Service, Bucket, Object, and Multipart operations directly to
//! `MetaClient` (pure metadata) and `DataPlane` / `MultipartManager` (direct BOS
//! streaming, 0 payload bytes through `dtfs-server`), enforcing SigV4 auth,
//! unsupported subresource/header `501 NotImplemented`, RFC 9110 conditionals,
//! `Range` / `?partNumber=N`, `response-*` overrides, and standard S3 headers.

use crate::addressing::{
    effective_host, extract_vhost_bucket, parse_copy_source_with_domains, parse_raw_query,
    resolve_address, uri_encode_path, ResolvedTarget,
};
use crate::auth::{authenticate_request, AuthOutcome, AuthScheme, AwsChunkedDecoder, PayloadMode};
use crate::bos_compat;
use crate::checksum::{ChecksumAlgorithm, ChecksumResults, MultiHasher};
use crate::config::ResolvedConfig;
use crate::data_plane::{DataPlane, DirectStreamUploader, UploadedObjectChunks};
use crate::error::{S3Error, DEFAULT_HOST_ID};
use crate::meta_client::{CallerAuth, MetaClient};
use crate::metrics::S3Metrics;
use crate::multipart::{decode_part_sizes_xattr, parse_etag_generation, MultipartManager};
use crate::xml::{
    self, BucketEntry, DeleteErrorEntry, DeletedObjectEntry, ListMultipartUploadsInput,
    ListObjectsV1Input, ListObjectsV2Input, ListPartsInput, ObjectAttributesInput,
    ObjectPartAttribute, ObjectSummary,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use dtfs_core::{
    direct::{
        DirectS3Conditions, DirectS3CopyObjectRequest, DirectS3ListObjectsRequest,
        DirectS3MakeDirRequest,
    },
    model::Kind,
    now_ns,
};
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use hyper::body::HttpBody as _;
use hyper::Body;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const SERVER_HEADER_VALUE: &str = "dtfs-s3";
const MAX_CONTROL_XML_BYTES: usize = 8 * 1024 * 1024;
const MAX_CREATE_BUCKET_XML_BYTES: usize = 64 * 1024;
const MAX_USER_META_BYTES: usize = 8 * 1024;

/// Shared state passed to every HTTP request handler.
pub struct HandlerContext {
    pub config: Arc<ResolvedConfig>,
    pub meta: Arc<MetaClient>,
    pub data_plane: Arc<DataPlane>,
    pub multipart: Arc<MultipartManager>,
    pub metrics: Arc<S3Metrics>,
}

/// Handles observability requests (`/healthz`, `/metrics`) on the dedicated
/// `metrics_listen` port (or unauthenticated probes on the main listener).
pub fn handle_metrics_request(metrics: &S3Metrics, method: &Method, path: &str) -> Response<Body> {
    if *method != Method::GET {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(header::SERVER, SERVER_HEADER_VALUE)
            .body(Body::from("method not allowed\n"))
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }
    match path {
        "/healthz" => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::SERVER, SERVER_HEADER_VALUE)
            .body(Body::from("{\"ok\":true,\"service\":\"dtfs-s3\"}\n"))
            .unwrap_or_else(|_| Response::new(Body::empty())),
        "/metrics" => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::SERVER, SERVER_HEADER_VALUE)
            .body(Body::from(metrics.render_prometheus()))
            .unwrap_or_else(|_| Response::new(Body::empty())),
        _ => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(header::SERVER, SERVER_HEADER_VALUE)
            .body(Body::from("not found\n"))
            .unwrap_or_else(|_| Response::new(Body::empty())),
    }
}

/// Primary HTTP/1.1 + HTTP/2 entry point for all incoming S3 requests.
pub async fn handle_s3_request(ctx: Arc<HandlerContext>, req: Request<Body>) -> Response<Body> {
    let request_id = S3Error::generate_request_id();
    let is_head = *req.method() == Method::HEAD;
    let raw_query_str = req.uri().query().unwrap_or("");

    // Lightweight unauthenticated observability endpoints (`/healthz`, `/metrics`)
    // when the caller is NOT sending S3/OSS/COS/BOS auth, not virtual-hosted, has no query
    // parameters, and no anonymous rule claims that bucket.
    let is_vhost_request = crate::addressing::extract_vhost_bucket(
        req.headers().get(header::HOST).and_then(|v| v.to_str().ok()),
        &ctx.config.config.virtual_host_domains,
    )
    .is_some();
    if *req.method() == Method::GET
        && matches!(req.uri().path(), "/healthz" | "/metrics")
        && raw_query_str.is_empty()
        && !is_vhost_request
        && !req.headers().contains_key(header::AUTHORIZATION)
        && !has_auth_query_params(raw_query_str)
    {
        let bucket_name = &req.uri().path()[1..];
        let has_anon_rule = ctx
            .config
            .anonymous_rules
            .iter()
            .any(|r| r.rule.bucket == bucket_name);
        if !has_anon_rule {
            let mut resp = handle_metrics_request(&ctx.metrics, req.method(), req.uri().path());
            attach_common_headers(resp.headers_mut(), &request_id, AuthScheme::Anonymous);
            return resp;
        }
    }

    let mut effective_scheme =
        detect_hint_scheme(req.headers(), raw_query_str).unwrap_or(AuthScheme::AwsSigV4);
    let result = dispatch_s3_inner(&ctx, req, &request_id, &mut effective_scheme).await;
    let mut resp = match result {
        Ok(r) => r,
        Err(err) => {
            if effective_scheme == AuthScheme::BceV1 {
                err.to_bos_json_response(&request_id, is_head)
            } else {
                err.to_http_response(&request_id, DEFAULT_HOST_ID, is_head)
            }
        }
    };
    attach_common_headers(resp.headers_mut(), &request_id, effective_scheme);
    ctx.metrics.record_http_status(resp.status().as_u16());
    resp
}

fn has_auth_query_params(raw_query: &str) -> bool {
    if raw_query.is_empty() {
        return false;
    }
    raw_query.split('&').any(|pair| {
        let k = pair.split_once('=').map_or(pair, |(k, _)| k);
        let kl = k.to_ascii_lowercase();
        kl.starts_with("x-amz-")
            || kl.starts_with("x-oss-")
            || k == "OSSAccessKeyId"
            || k == "AWSAccessKeyId"
            || kl == "q-sign-algorithm"
            || kl == "authorization"
    })
}

fn detect_hint_scheme(headers: &HeaderMap, raw_query: &str) -> Option<AuthScheme> {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth.trim_start();
        if trimmed.starts_with("bce-auth-v1/") {
            return Some(AuthScheme::BceV1);
        }
        if trimmed.starts_with("AWS4-HMAC-SHA256") {
            return Some(AuthScheme::AwsSigV4);
        }
        if trimmed.starts_with("OSS4-HMAC-SHA256") {
            return Some(AuthScheme::OssV4);
        }
        if trimmed.starts_with("OSS ") {
            return Some(AuthScheme::OssV1);
        }
        if trimmed.starts_with("q-sign-algorithm=") {
            return Some(AuthScheme::TencentCos);
        }
        if trimmed.starts_with("AWS ") {
            return Some(AuthScheme::AwsSigV2);
        }
    }
    for pair in raw_query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("authorization")
                && (v.starts_with("bce-auth-v1/")
                    || v.starts_with("bce-auth-v1%2F")
                    || v.starts_with("bce-auth-v1%2f"))
            {
                return Some(AuthScheme::BceV1);
            }
            if k.eq_ignore_ascii_case("x-amz-algorithm") {
                return Some(AuthScheme::AwsSigV4);
            }
        }
        let k = pair.split_once('=').map_or(pair, |(k, _)| k);
        if k.eq_ignore_ascii_case("x-oss-signature-version") {
            return Some(AuthScheme::OssV4);
        }
        if k == "OSSAccessKeyId" {
            return Some(AuthScheme::OssV1);
        }
        if k.eq_ignore_ascii_case("q-sign-algorithm") {
            return Some(AuthScheme::TencentCos);
        }
        if k == "AWSAccessKeyId" {
            return Some(AuthScheme::AwsSigV2);
        }
    }
    if headers.contains_key("x-bce-date") {
        return Some(AuthScheme::BceV1);
    }
    None
}

fn is_oss_scheme(scheme: AuthScheme) -> bool {
    matches!(scheme, AuthScheme::OssV1 | AuthScheme::OssV4)
}

fn strip_bos_v1_prefix(raw_uri: &str, is_bos: bool) -> &str {
    if !is_bos {
        return raw_uri;
    }
    if raw_uri == "/v1" {
        return "/";
    }
    if let Some(rest) = raw_uri.strip_prefix("/v1/") {
        // Slice directly from `raw_uri` starting at the `/` after `/v1` (`&raw_uri[3..]`).
        let _ = rest;
        return &raw_uri[3..];
    }
    if let Some(rest) = raw_uri.strip_prefix("/v1?") {
        let _ = rest;
        return "/";
    }
    raw_uri
}

fn attach_common_headers(headers: &mut HeaderMap, request_id: &str, scheme: AuthScheme) {
    if !headers.contains_key("x-amz-request-id") {
        if let Ok(v) = HeaderValue::from_str(request_id) {
            headers.insert(HeaderName::from_static("x-amz-request-id"), v);
        }
    }
    if !headers.contains_key("x-amz-id-2") {
        if let Ok(v) = HeaderValue::from_str(DEFAULT_HOST_ID) {
            headers.insert(HeaderName::from_static("x-amz-id-2"), v);
        }
    }
    let vendor_req_id: Option<&'static str> = match scheme {
        AuthScheme::OssV1 | AuthScheme::OssV4 => Some("x-oss-request-id"),
        AuthScheme::TencentCos => Some("x-cos-request-id"),
        AuthScheme::BceV1 => Some("x-bce-request-id"),
        _ => None,
    };
    if let Some(hdr) = vendor_req_id {
        if !headers.contains_key(hdr) {
            if let Ok(v) = HeaderValue::from_str(request_id) {
                headers.insert(HeaderName::from_static(hdr), v);
            }
        }
    }
    if !headers.contains_key(header::DATE) {
        if let Ok(v) = HeaderValue::from_str(&xml::http_date(now_ns())) {
            headers.insert(header::DATE, v);
        }
    }
    if !headers.contains_key(header::SERVER) {
        headers.insert(
            header::SERVER,
            HeaderValue::from_static(SERVER_HEADER_VALUE),
        );
    }
}

fn attach_crc64_header(headers: &mut HeaderMap, scheme: AuthScheme, crc64: Option<u64>) {
    let Some(crc) = crc64 else {
        return;
    };
    let hdr_name: Option<&'static str> = match scheme {
        AuthScheme::OssV1 | AuthScheme::OssV4 => Some("x-oss-hash-crc64ecma"),
        AuthScheme::TencentCos => Some("x-cos-hash-crc64ecma"),
        AuthScheme::BceV1 => Some("x-bce-content-crc64ecma"),
        _ => None,
    };
    if let Some(name) = hdr_name {
        if let Ok(v) = HeaderValue::from_str(&crc.to_string()) {
            headers.insert(HeaderName::from_static(name), v);
        }
    }
}

async fn dispatch_s3_inner(
    ctx: &Arc<HandlerContext>,
    req: Request<Body>,
    _request_id: &str,
    scheme_out: &mut AuthScheme,
) -> Result<Response<Body>, S3Error> {
    let (parts, body) = req.into_parts();
    let method = parts.method.clone();
    let method_str = method.as_str();
    let raw_uri = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let raw_query = parts.uri.query().unwrap_or("");
    let query = parse_raw_query(raw_query)?;
    let host = effective_host(&parts.headers, &parts.uri).map(str::to_owned);
    let virtual_hosted =
        extract_vhost_bucket(host.as_deref(), &ctx.config.config.virtual_host_domains).is_some();

    let resolve_uri = strip_bos_v1_prefix(raw_uri, *scheme_out == AuthScheme::BceV1);
    let target = resolve_address(
        host.as_deref(),
        resolve_uri,
        &ctx.config.config.virtual_host_domains,
        &ctx.config.config.root_prefix,
        &ctx.config.config.bucket_aliases,
    )?;

    // HTTP/2 carries `:authority` in `uri.authority()` rather than `headers["host"]`.
    // Ensure `host` is present in the HeaderMap passed to SigV4 verification.
    let auth_headers = if !parts.headers.contains_key(header::HOST) {
        let mut cloned = parts.headers.clone();
        if let Some(ref h) = host {
            if let Ok(hv) = HeaderValue::from_str(h) {
                cloned.insert(header::HOST, hv);
            }
        }
        cloned
    } else {
        parts.headers.clone()
    };

    let outcome = authenticate_request(
        method_str,
        raw_uri,
        &auth_headers,
        &query,
        &ctx.config,
        &target,
    )?;
    let scheme = outcome.scheme();
    *scheme_out = scheme;

    // Reject unsupported subresources & headers with explicit `501 NotImplemented` (`UC-021 A5`).
    check_unsupported_subresources_and_headers(&query, &parts.headers)?;

    let caller_auth = CallerAuth::from_auth_outcome(&outcome, &ctx.config)?;
    let caller_id = outcome.identity();
    let is_admin = outcome.is_admin();
    let is_anonymous = matches!(outcome, AuthOutcome::Anonymous { .. });
    let payload_mode = match &outcome {
        AuthOutcome::Authenticated { payload_mode, .. } => payload_mode.clone(),
        AuthOutcome::Anonymous { .. } => PayloadMode::Unsigned,
    };
    let owner_display = match &outcome {
        AuthOutcome::Authenticated { credential, .. } => credential.access_key.clone(),
        AuthOutcome::Anonymous { .. } => format!("uid-{}", caller_id.uid),
    };

    match target {
        ResolvedTarget::Service => match method {
            Method::GET => {
                handle_list_buckets(
                    ctx,
                    &caller_auth,
                    caller_id.uid,
                    &owner_display,
                    host.as_deref(),
                    scheme,
                )
                .await
            }
            _ => Err(S3Error::method_not_allowed(
                "The specified method is not allowed against the service resource.",
            )),
        },
        ResolvedTarget::Bucket { bucket, dtfs_root } => match method {
            Method::PUT => {
                handle_create_bucket(
                    ctx,
                    &caller_auth,
                    &bucket,
                    &dtfs_root,
                    &parts.headers,
                    body,
                    payload_mode,
                    scheme,
                )
                .await
            }
            Method::HEAD => handle_head_bucket(ctx, &caller_auth, &dtfs_root).await,
            Method::DELETE => handle_delete_bucket(ctx, &caller_auth, &bucket, &dtfs_root).await,
            Method::POST => {
                if has_query_key(&query, "delete") {
                    handle_delete_objects(
                        ctx,
                        &caller_auth,
                        &dtfs_root,
                        &parts.headers,
                        body,
                        payload_mode,
                        scheme,
                    )
                    .await
                } else {
                    Err(S3Error::method_not_allowed(
                        "Unsupported POST operation on bucket resource.",
                    ))
                }
            }
            Method::GET => {
                if has_query_key(&query, "location") {
                    handle_get_bucket_location(ctx, &caller_auth, &dtfs_root, scheme).await
                } else if has_query_key(&query, "uploads") {
                    handle_list_multipart_uploads(
                        ctx,
                        &caller_auth,
                        &bucket,
                        &dtfs_root,
                        caller_id.uid,
                        is_admin,
                        &query,
                        scheme,
                    )
                    .await
                } else if query_value(&query, "list-type") == Some("2") {
                    handle_list_objects_v2(ctx, &caller_auth, &bucket, &dtfs_root, &query, scheme)
                        .await
                } else {
                    handle_list_objects_v1(ctx, &caller_auth, &bucket, &dtfs_root, &query, scheme)
                        .await
                }
            }
            _ => Err(S3Error::method_not_allowed(
                "The specified method is not allowed against a bucket resource.",
            )),
        },
        ResolvedTarget::Object {
            bucket,
            key,
            dtfs_path,
            is_dir_marker,
        } => {
            let bucket_root = bucket_dtfs_root(ctx, &bucket);
            match method {
                Method::GET | Method::HEAD => {
                    if method == Method::GET {
                        if let Some(upload_id) = query_value(&query, "uploadId") {
                            return handle_list_parts(
                                ctx,
                                upload_id,
                                caller_id.uid,
                                is_admin,
                                &bucket,
                                &key,
                                &dtfs_path,
                                &query,
                                scheme,
                            );
                        }
                        if has_query_key(&query, "attributes") {
                            return handle_get_object_attributes(
                                ctx,
                                &caller_auth,
                                &bucket_root,
                                &dtfs_path,
                                is_dir_marker,
                                &parts.headers,
                                scheme,
                            )
                            .await;
                        }
                    }
                    handle_get_or_head_object(
                        ctx,
                        &caller_auth,
                        &bucket_root,
                        &dtfs_path,
                        is_dir_marker,
                        method == Method::HEAD,
                        is_anonymous,
                        &parts.headers,
                        &query,
                        scheme,
                    )
                    .await
                }
                Method::PUT => {
                    if let Some(upload_id) = query_value(&query, "uploadId") {
                        let part_num_str = query_value(&query, "partNumber").ok_or_else(|| {
                            S3Error::invalid_argument(
                                "Missing required query parameter: partNumber",
                            )
                        })?;
                        let part_number: u32 = part_num_str.parse().map_err(|_| {
                            S3Error::invalid_argument("Invalid partNumber query parameter")
                        })?;
                        if has_copy_source_header(&parts.headers) {
                            handle_upload_part_copy(
                                ctx,
                                &caller_auth,
                                upload_id,
                                part_number,
                                caller_id.uid,
                                is_admin,
                                &bucket,
                                &key,
                                &dtfs_path,
                                &parts.headers,
                                scheme,
                            )
                            .await
                        } else {
                            handle_upload_part(
                                ctx,
                                &caller_auth,
                                upload_id,
                                part_number,
                                caller_id.uid,
                                is_admin,
                                &bucket,
                                &key,
                                &dtfs_path,
                                &parts.headers,
                                body,
                                payload_mode,
                                scheme,
                            )
                            .await
                        }
                    } else if has_copy_source_header(&parts.headers) {
                        handle_copy_object(
                            ctx,
                            &caller_auth,
                            &bucket,
                            &key,
                            &bucket_root,
                            &dtfs_path,
                            &parts.headers,
                            scheme,
                        )
                        .await
                    } else if is_dir_marker {
                        handle_put_dir_marker(
                            ctx,
                            &caller_auth,
                            &bucket_root,
                            &dtfs_path,
                            &parts.headers,
                            body,
                            payload_mode,
                            scheme,
                        )
                        .await
                    } else {
                        handle_put_object(
                            ctx,
                            &caller_auth,
                            &bucket_root,
                            &dtfs_path,
                            &parts.headers,
                            body,
                            payload_mode,
                            scheme,
                        )
                        .await
                    }
                }
                Method::POST => {
                    if has_query_key(&query, "uploads") {
                        handle_create_multipart_upload(
                            ctx,
                            &caller_auth,
                            caller_id.uid,
                            owner_display,
                            &bucket,
                            &bucket_root,
                            &key,
                            &dtfs_path,
                            &parts.headers,
                            scheme,
                        )
                        .await
                    } else if let Some(upload_id) = query_value(&query, "uploadId") {
                        handle_complete_multipart_upload(
                            ctx,
                            &caller_auth,
                            upload_id,
                            caller_id.uid,
                            is_admin,
                            &bucket,
                            &key,
                            &dtfs_path,
                            host.as_deref(),
                            virtual_hosted,
                            &parts.headers,
                            body,
                            payload_mode,
                            scheme,
                        )
                        .await
                    } else {
                        Err(S3Error::method_not_allowed(
                            "Unsupported POST operation on object resource.",
                        ))
                    }
                }
                Method::DELETE => {
                    if let Some(upload_id) = query_value(&query, "uploadId") {
                        ctx.multipart
                            .abort_upload(
                                upload_id,
                                caller_id.uid,
                                is_admin,
                                &bucket,
                                &key,
                                &dtfs_path,
                            )
                            .await?;
                        Ok(empty_response(StatusCode::NO_CONTENT))
                    } else {
                        handle_delete_object(
                            ctx,
                            &caller_auth,
                            &bucket_root,
                            &dtfs_path,
                            is_dir_marker,
                        )
                        .await
                    }
                }
                _ => Err(S3Error::method_not_allowed(
                    "The specified method is not allowed against an object resource.",
                )),
            }
        }
    }
}

// ============================================================================
// Unsupported Subresource & Header Gate (`501 NotImplemented`)
// ============================================================================

fn check_unsupported_subresources_and_headers(
    query: &[(String, String)],
    headers: &HeaderMap,
) -> Result<(), S3Error> {
    const UNSUPPORTED_QUERY: &[&str] = &[
        "acl",
        "policy",
        "versioning",
        "versions",
        "versionId",
        "object-lock",
        "legal-hold",
        "retention",
        "tagging",
        "torrent",
        "restore",
        "cors",
        "lifecycle",
        "website",
        "logging",
        "notification",
        "encryption",
        "accelerate",
        "analytics",
        "inventory",
        "metrics",
        "replication",
        "requestPayment",
        "ownershipControls",
        "publicAccessBlock",
        "policyStatus",
        "intelligent-tiering",
    ];
    for (k, _) in query {
        if UNSUPPORTED_QUERY.contains(&k.as_str()) {
            return Err(S3Error::not_implemented(format!(
                "S3 subresource/parameter '{k}' is not implemented"
            )));
        }
    }

    for (name, val) in headers {
        let lower = name.as_str();
        if lower == "x-amz-acl" {
            let v = val.to_str().unwrap_or("").trim();
            if v.eq_ignore_ascii_case("private")
                || v.eq_ignore_ascii_case("bucket-owner-full-control")
            {
                continue;
            }
            return Err(S3Error::not_implemented(format!(
                "Header '{lower}' value '{v}' is not implemented"
            )));
        }
        if matches!(
            lower,
            "x-oss-object-acl" | "x-oss-acl" | "x-cos-acl" | "x-bce-acl"
        ) {
            let v = val.to_str().unwrap_or("").trim();
            if v.eq_ignore_ascii_case("private")
                || v.eq_ignore_ascii_case("default")
                || v.eq_ignore_ascii_case("bucket-owner-full-control")
            {
                continue;
            }
            return Err(S3Error::not_implemented(format!(
                "Header '{lower}' value '{v}' is not implemented"
            )));
        }
        if lower == "x-amz-server-side-encryption"
            || lower.starts_with("x-amz-server-side-encryption-")
            || lower.starts_with("x-amz-grant-")
            || lower == "x-amz-tagging"
            || lower == "x-amz-object-lock-mode"
            || lower == "x-amz-object-lock-retain-until-date"
            || lower == "x-amz-object-lock-legal-hold"
        {
            return Err(S3Error::not_implemented(format!(
                "Header '{lower}' is not implemented"
            )));
        }
    }
    Ok(())
}

// ============================================================================
// Service & Bucket Handlers
// ============================================================================

async fn handle_list_buckets(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    uid: u32,
    owner_display: &str,
    host: Option<&str>,
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    let reply = ctx
        .meta
        .list_buckets(auth, Some(ctx.config.config.root_prefix.clone()))
        .await
        .map_err(|e| S3Error::from_dtfs_error(&e))?;

    let mut by_name: BTreeMap<String, BucketEntry> = BTreeMap::new();
    for b in reply.buckets {
        by_name.insert(
            b.name.clone(),
            BucketEntry {
                name: b.name,
                creation_date_ns: b.ctime_ns,
            },
        );
    }

    // Merge configured `bucket_aliases` (deduplicated & sorted by BTreeMap).
    for (alias_name, dtfs_root) in &ctx.config.config.bucket_aliases {
        if by_name.contains_key(alias_name) {
            continue;
        }
        if let Ok(st) = ctx.meta.stat_path(auth, dtfs_root.clone(), false).await {
            if st.exists {
                let ctime = st.stat.map(|s| s.ctime_ns).unwrap_or(0);
                by_name.insert(
                    alias_name.clone(),
                    BucketEntry {
                        name: alias_name.clone(),
                        creation_date_ns: ctime,
                    },
                );
            }
        }
    }

    let entries: Vec<BucketEntry> = by_name.into_values().collect();
    if scheme == AuthScheme::BceV1 {
        let body = bos_compat::build_list_buckets_json(
            &uid.to_string(),
            owner_display,
            &ctx.config.config.region,
            &entries,
        );
        return Ok(json_response(StatusCode::OK, body));
    }
    if is_oss_scheme(scheme) {
        let endpoint = host.unwrap_or("localhost");
        let body = oss_list_all_my_buckets(
            &uid.to_string(),
            owner_display,
            &ctx.config.config.region,
            endpoint,
            &entries,
        );
        return Ok(xml_response(StatusCode::OK, body));
    }
    let body = xml::list_all_my_buckets(&uid.to_string(), owner_display, &entries);
    Ok(xml_response(StatusCode::OK, body))
}

#[allow(clippy::too_many_arguments)]
async fn handle_create_bucket(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    bucket: &str,
    dtfs_root: &str,
    headers: &HeaderMap,
    body: Body,
    payload_mode: PayloadMode,
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    if ctx.config.config.bucket_aliases.contains_key(bucket) {
        return Err(S3Error::bucket_already_owned_by_you(
            "Your previous request to create the named bucket succeeded and you already own it.",
        ));
    }
    let (raw, _checksums, _trailers) =
        read_bounded_decoded_body(body, payload_mode, headers, MAX_CREATE_BUCKET_XML_BYTES).await?;
    if scheme != AuthScheme::BceV1 {
        let _cfg = xml::parse_create_bucket_configuration(&raw)?;
    }

    ctx.meta
        .create_bucket(auth, dtfs_root.to_owned())
        .await
        .map_err(|e| match e.code {
            libc::EEXIST => S3Error::bucket_already_owned_by_you(
                "Your previous request to create the named bucket succeeded and you already own it.",
            ),
            _ => S3Error::from_dtfs_error(&e),
        })?;

    let mut resp = empty_response(StatusCode::OK);
    if let Ok(loc) = HeaderValue::from_str(&format!("/{bucket}")) {
        resp.headers_mut().insert(header::LOCATION, loc);
    }
    Ok(resp)
}

async fn handle_head_bucket(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    dtfs_root: &str,
) -> Result<Response<Body>, S3Error> {
    let reply = ctx
        .meta
        .stat_path(auth, dtfs_root.to_owned(), false)
        .await
        .map_err(|e| S3Error::from_dtfs_error(&e))?;
    if !reply.exists || reply.stat.as_ref().is_none_or(|s| s.kind != Kind::Dir) {
        return Err(S3Error::no_such_bucket(
            "The specified bucket does not exist.",
        ));
    }
    let mut resp = empty_response(StatusCode::OK);
    if let Ok(v) = HeaderValue::from_str(&ctx.config.config.region) {
        resp.headers_mut()
            .insert(HeaderName::from_static("x-amz-bucket-region"), v);
    }
    Ok(resp)
}

async fn handle_delete_bucket(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    bucket: &str,
    dtfs_root: &str,
) -> Result<Response<Body>, S3Error> {
    if ctx.config.config.bucket_aliases.contains_key(bucket) {
        return Err(S3Error::access_denied(
            "Configured bucket aliases cannot be deleted via S3.",
        ));
    }
    ctx.meta
        .delete_bucket(auth, dtfs_root.to_owned())
        .await
        .map_err(|e| match e.code {
            libc::ENOENT | libc::ENOTDIR => {
                S3Error::no_such_bucket("The specified bucket does not exist.")
            }
            libc::ENOTEMPTY => {
                S3Error::bucket_not_empty("The bucket you tried to delete is not empty.")
            }
            _ => S3Error::from_dtfs_error(&e),
        })?;
    Ok(empty_response(StatusCode::NO_CONTENT))
}

async fn handle_get_bucket_location(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    dtfs_root: &str,
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    ensure_bucket_exists(ctx, auth, dtfs_root).await?;
    if scheme == AuthScheme::BceV1 {
        let body = bos_compat::build_bucket_location_json(&ctx.config.config.region);
        return Ok(json_response(StatusCode::OK, body));
    }
    let body = xml::bucket_location(&ctx.config.config.region);
    Ok(xml_response_for_scheme(scheme, StatusCode::OK, body))
}

#[allow(clippy::too_many_arguments)]
async fn handle_list_multipart_uploads(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    bucket: &str,
    dtfs_root: &str,
    caller_uid: u32,
    is_admin: bool,
    query: &[(String, String)],
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    ensure_bucket_exists(ctx, auth, dtfs_root).await?;
    let prefix = query_value(query, "prefix").unwrap_or("");
    let delimiter = query_value(query, "delimiter");
    let key_marker = query_value_any(query, &["key-marker", "keyMarker"]).unwrap_or("");
    let upload_id_marker =
        query_value_any(query, &["upload-id-marker", "uploadIdMarker"]).unwrap_or("");
    let max_uploads = parse_max_param(
        query_value_any(query, &["max-uploads", "maxUploads"]),
        1000,
        "max-uploads",
    )?;
    let encoding_type_url = parse_encoding_type(query_value(query, "encoding-type"))?;

    let page = ctx.multipart.list_uploads(
        bucket,
        caller_uid,
        is_admin,
        prefix,
        delimiter,
        key_marker,
        upload_id_marker,
        max_uploads,
    );
    let next_key_marker = if is_oss_scheme(scheme) {
        page.next_key_marker.as_deref().or(Some(""))
    } else {
        page.next_key_marker.as_deref()
    };
    let next_upload_id_marker = if is_oss_scheme(scheme) {
        page.next_upload_id_marker.as_deref().or(Some(""))
    } else {
        page.next_upload_id_marker.as_deref()
    };
    let input = ListMultipartUploadsInput {
        bucket,
        prefix,
        delimiter,
        key_marker,
        upload_id_marker,
        next_key_marker,
        next_upload_id_marker,
        max_uploads,
        is_truncated: page.is_truncated,
        encoding_type_url,
        uploads: &page.uploads,
        common_prefixes: &page.common_prefixes,
    };
    if scheme == AuthScheme::BceV1 {
        let body = bos_compat::build_list_uploads_json(&input);
        return Ok(json_response(StatusCode::OK, body));
    }
    let body = xml::list_multipart_uploads_result(&input);
    Ok(xml_response_for_scheme(scheme, StatusCode::OK, body))
}

#[allow(clippy::too_many_arguments)]
async fn handle_delete_objects(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    dtfs_root: &str,
    headers: &HeaderMap,
    body: Body,
    payload_mode: PayloadMode,
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    let (raw, checksums, trailers) =
        read_bounded_decoded_body(body, payload_mode, headers, MAX_CONTROL_XML_BYTES).await?;
    verify_request_digests(headers, &trailers, &checksums)?;

    let req = if scheme == AuthScheme::BceV1 {
        bos_compat::parse_delete_multiple_json(&raw)?
    } else {
        xml::parse_delete_objects(&raw)?
    };
    for obj in &req.objects {
        if obj.version_id.is_some() {
            return Err(S3Error::not_implemented(
                "Object versioning (VersionId in DeleteObjects) is not implemented",
            ));
        }
    }

    let keys: Vec<String> = req.objects.into_iter().map(|o| o.key).collect();
    let reply = ctx
        .meta
        .delete_objects(auth, dtfs_root.to_owned(), keys)
        .await
        .map_err(|e| match e.code {
            libc::ENOENT | libc::ENOTDIR => {
                S3Error::no_such_bucket("The specified bucket does not exist.")
            }
            _ => S3Error::from_dtfs_error(&e),
        })?;

    let mut deleted = Vec::new();
    let mut errors = Vec::new();
    for r in reply.results {
        if r.errno == 0 {
            deleted.push(DeletedObjectEntry { key: r.key });
        } else {
            let mapped = S3Error::from_dtfs_error(&dtfs_core::Error::new(r.errno, r.message));
            errors.push(DeleteErrorEntry {
                key: r.key,
                code: mapped.code.to_owned(),
                message: mapped.message,
            });
        }
    }
    ctx.metrics.inc_delete();
    if scheme == AuthScheme::BceV1 {
        let json_body = bos_compat::build_delete_multiple_json(&errors);
        return Ok(json_response(StatusCode::OK, json_body));
    }
    let xml_body = xml::delete_objects_result(&deleted, &errors, req.quiet);
    Ok(xml_response_for_scheme(scheme, StatusCode::OK, xml_body))
}

async fn handle_list_objects_v2(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    bucket: &str,
    dtfs_root: &str,
    query: &[(String, String)],
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    let prefix = query_value(query, "prefix").unwrap_or("");
    let delimiter = query_value(query, "delimiter");
    let max_keys = parse_max_param(
        query_value_any(query, &["max-keys", "maxKeys"]),
        1000,
        "max-keys",
    )?;
    let encoding_type_url = parse_encoding_type(query_value(query, "encoding-type"))?;
    let fetch_owner = query_value(query, "fetch-owner")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let start_after = query_value(query, "start-after");
    let continuation_token = query_value(query, "continuation-token");

    let after = if let Some(tok) = continuation_token {
        let decoded = STANDARD
            .decode(tok.trim())
            .map_err(|_| S3Error::invalid_argument("The continuation token provided is incorrect"))?;
        String::from_utf8(decoded)
            .map_err(|_| S3Error::invalid_argument("The continuation token provided is incorrect"))?
    } else {
        start_after.unwrap_or("").to_owned()
    };

    let reply = ctx
        .meta
        .list_objects(
            auth,
            DirectS3ListObjectsRequest {
                root_path: dtfs_root.to_owned(),
                prefix: prefix.to_owned(),
                delimiter: delimiter.unwrap_or("").to_owned(),
                after,
                max_keys,
                fetch_owner,
                mount_id: 0,
                act_as: None,
            },
        )
        .await
        .map_err(|e| match e.code {
            libc::ENOENT | libc::ENOTDIR => {
                S3Error::no_such_bucket("The specified bucket does not exist.")
            }
            _ => S3Error::from_dtfs_error(&e),
        })?;

    let (contents, common_prefixes) = split_list_items(reply.items, fetch_owner);
    let key_count = contents.len() + common_prefixes.len();
    let next_token = reply
        .next_after
        .as_deref()
        .map(|k| STANDARD.encode(k.as_bytes()));

    ctx.metrics.inc_list();
    let input = ListObjectsV2Input {
        name: bucket,
        prefix,
        start_after,
        continuation_token,
        next_continuation_token: next_token.as_deref(),
        delimiter,
        max_keys,
        key_count,
        is_truncated: reply.is_truncated,
        encoding_type_url,
        contents: &contents,
        common_prefixes: &common_prefixes,
    };
    if scheme == AuthScheme::BceV1 {
        let body = bos_compat::build_list_objects_v2_json(&input);
        return Ok(json_response(StatusCode::OK, body));
    }
    let mut body = xml::list_objects_v2(&input);
    if is_oss_scheme(scheme) {
        body = inject_oss_object_type_in_list_xml(body);
    }
    Ok(xml_response_for_scheme(scheme, StatusCode::OK, body))
}

async fn handle_list_objects_v1(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    bucket: &str,
    dtfs_root: &str,
    query: &[(String, String)],
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    let prefix = query_value(query, "prefix").unwrap_or("");
    let delimiter = query_value(query, "delimiter");
    let marker = query_value(query, "marker").unwrap_or("");
    let max_keys = parse_max_param(
        query_value_any(query, &["max-keys", "maxKeys"]),
        1000,
        "max-keys",
    )?;
    let encoding_type_url = parse_encoding_type(query_value(query, "encoding-type"))?;

    let reply = ctx
        .meta
        .list_objects(
            auth,
            DirectS3ListObjectsRequest {
                root_path: dtfs_root.to_owned(),
                prefix: prefix.to_owned(),
                delimiter: delimiter.unwrap_or("").to_owned(),
                after: marker.to_owned(),
                max_keys,
                fetch_owner: true,
                mount_id: 0,
                act_as: None,
            },
        )
        .await
        .map_err(|e| match e.code {
            libc::ENOENT | libc::ENOTDIR => {
                S3Error::no_such_bucket("The specified bucket does not exist.")
            }
            _ => S3Error::from_dtfs_error(&e),
        })?;

    let (contents, common_prefixes) = split_list_items(reply.items, true);
    let next_marker = if reply.is_truncated {
        reply.next_after.as_deref()
    } else {
        None
    };

    ctx.metrics.inc_list();
    let input = ListObjectsV1Input {
        name: bucket,
        prefix,
        marker,
        next_marker,
        delimiter,
        max_keys,
        is_truncated: reply.is_truncated,
        encoding_type_url,
        contents: &contents,
        common_prefixes: &common_prefixes,
    };
    if scheme == AuthScheme::BceV1 {
        let body = bos_compat::build_list_objects_json(&input);
        return Ok(json_response(StatusCode::OK, body));
    }
    let mut body = xml::list_objects_v1(&input);
    if is_oss_scheme(scheme) {
        body = inject_oss_object_type_in_list_xml(body);
    }
    Ok(xml_response_for_scheme(scheme, StatusCode::OK, body))
}

fn split_list_items(
    items: Vec<dtfs_core::direct::DirectS3ListItem>,
    include_owner: bool,
) -> (Vec<ObjectSummary>, Vec<String>) {
    let mut contents = Vec::new();
    let mut common_prefixes = Vec::new();
    for item in items {
        if item.is_prefix {
            common_prefixes.push(item.key);
        } else {
            let oid = if include_owner {
                Some(item.owner_uid.to_string())
            } else {
                None
            };
            contents.push(ObjectSummary {
                key: item.key,
                last_modified_ns: item.mtime_ns,
                etag: item.etag,
                size: item.size,
                storage_class: "STANDARD".to_owned(),
                owner_display_name: oid.clone(),
                owner_id: oid,
                checksum_algorithms: Vec::new(),
            });
        }
    }
    (contents, common_prefixes)
}

// ============================================================================
// Object Read Handlers (`HeadObject`, `GetObject`, `GetObjectAttributes`, `ListParts`)
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn handle_list_parts(
    ctx: &Arc<HandlerContext>,
    upload_id: &str,
    caller_uid: u32,
    is_admin: bool,
    bucket: &str,
    key: &str,
    dtfs_path: &str,
    query: &[(String, String)],
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    let part_number_marker: u32 =
        match query_value_any(query, &["part-number-marker", "partNumberMarker"]) {
            Some(v) if !v.is_empty() => v.parse().map_err(|_| {
                S3Error::invalid_argument("Invalid part-number-marker query parameter")
            })?,
            _ => 0,
        };
    let max_parts = parse_max_param(
        query_value_any(query, &["max-parts", "maxParts"]),
        1000,
        "max-parts",
    )?;
    let encoding_type_url = parse_encoding_type(query_value(query, "encoding-type"))?;

    let page = ctx.multipart.list_parts(
        upload_id,
        caller_uid,
        is_admin,
        bucket,
        key,
        dtfs_path,
        part_number_marker,
        max_parts,
    )?;

    let input = ListPartsInput {
        bucket: &page.bucket,
        key: &page.key,
        upload_id: &page.upload_id,
        initiator_id: &page.owner_id,
        initiator_display_name: &page.owner_display_name,
        owner_id: &page.owner_id,
        owner_display_name: &page.owner_display_name,
        storage_class: "STANDARD",
        part_number_marker: page.part_number_marker,
        next_part_number_marker: page.next_part_number_marker,
        max_parts: page.max_parts,
        is_truncated: page.is_truncated,
        encoding_type_url,
        checksum_algorithm: page.checksum_algorithm.as_deref(),
        parts: &page.parts,
    };
    if scheme == AuthScheme::BceV1 {
        let body = bos_compat::build_list_parts_json(&input);
        return Ok(json_response(StatusCode::OK, body));
    }
    let body = xml::list_parts_result(&input);
    Ok(xml_response_for_scheme(scheme, StatusCode::OK, body))
}

async fn handle_get_object_attributes(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    bucket_root: &str,
    dtfs_path: &str,
    is_dir_marker: bool,
    headers: &HeaderMap,
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    let attrs_hdr = headers
        .get("x-amz-object-attributes")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            S3Error::invalid_argument(
                "Missing required header for GetObjectAttributes: x-amz-object-attributes",
            )
        })?;
    let mut wanted: BTreeSet<&str> = BTreeSet::new();
    for raw in attrs_hdr.split(',') {
        let a = raw.trim();
        if a.is_empty() {
            continue;
        }
        if !matches!(
            a,
            "ETag" | "Checksum" | "ObjectParts" | "StorageClass" | "ObjectSize"
        ) {
            return Err(S3Error::invalid_argument(format!(
                "Invalid x-amz-object-attributes value '{a}'"
            )));
        }
        wanted.insert(a);
    }
    if wanted.is_empty() {
        return Err(S3Error::invalid_argument(
            "x-amz-object-attributes must specify at least one attribute",
        ));
    }

    let reply = ctx
        .meta
        .stat_path(auth, dtfs_path.to_owned(), true)
        .await
        .map_err(|e| S3Error::from_dtfs_error(&e))?;
    if !reply.exists {
        return Err(no_such_key_or_bucket(ctx, auth, bucket_root).await);
    }
    let stat = reply
        .stat
        .ok_or_else(|| S3Error::no_such_key("The specified key does not exist."))?;
    let effective_size = if is_dir_marker {
        if stat.kind != Kind::Dir || !reply.dir_marker {
            return Err(S3Error::no_such_key("The specified key does not exist."));
        }
        0u64
    } else {
        if stat.kind != Kind::File {
            return Err(S3Error::no_such_key("The specified key does not exist."));
        }
        stat.size
    };
    let etag = reply.etag.as_deref().unwrap_or("");
    let cond = parse_conditions(headers, false)?;
    evaluate_read_conditions(&cond, etag, stat.mtime_ns)?;

    let checksums = extract_stored_checksums(&reply.xattrs);
    let checksum_type = reply.xattrs.get("user.s3-checksum-type").map(String::as_str);
    let storage_class = reply
        .xattrs
        .get("user.s3-storage-class")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("STANDARD");

    let (total_parts, part_marker, next_part_marker, max_parts_opt, is_truncated, part_attrs) =
        if wanted.contains("ObjectParts") {
            let sizes = parse_part_sizes_xattr(&reply.xattrs);
            if sizes.is_empty() {
                (None, None, None, None, false, Vec::new())
            } else {
                let marker: u32 = headers
                    .get("x-amz-part-number-marker")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0);
                let max_p: usize = headers
                    .get("x-amz-max-parts")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(1000)
                    .min(1000);
                let filtered: Vec<ObjectPartAttribute> = sizes
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| (*idx as u32 + 1) > marker)
                    .map(|(idx, &sz)| ObjectPartAttribute {
                        part_number: idx as u32 + 1,
                        size: sz,
                        checksums: BTreeMap::new(),
                    })
                    .collect();
                let truncated = filtered.len() > max_p;
                let page: Vec<ObjectPartAttribute> = filtered.into_iter().take(max_p).collect();
                let next_m = page.last().map(|p| p.part_number).unwrap_or(marker);
                (
                    Some(sizes.len()),
                    Some(marker),
                    Some(next_m),
                    Some(max_p),
                    truncated,
                    page,
                )
            }
        } else {
            (None, None, None, None, false, Vec::new())
        };

    let body = xml::get_object_attributes_result(&ObjectAttributesInput {
        etag: wanted.contains("ETag").then_some(etag),
        object_size: wanted.contains("ObjectSize").then_some(effective_size),
        storage_class: wanted.contains("StorageClass").then_some(storage_class),
        checksums: wanted.contains("Checksum").then_some(&checksums),
        checksum_type,
        total_parts_count: total_parts,
        part_number_marker: part_marker,
        next_part_number_marker: next_part_marker,
        max_parts: max_parts_opt,
        is_truncated,
        parts: &part_attrs,
    });
    let mut resp = xml_response_for_scheme(scheme, StatusCode::OK, body);
    if let Ok(lm) = HeaderValue::from_str(&xml::http_date(stat.mtime_ns)) {
        resp.headers_mut().insert(header::LAST_MODIFIED, lm);
    }
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn handle_get_or_head_object(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    bucket_root: &str,
    dtfs_path: &str,
    is_dir_marker: bool,
    is_head: bool,
    is_anonymous: bool,
    headers: &HeaderMap,
    query: &[(String, String)],
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    // Validate `response-*` query overrides BEFORE any metadata/BOS prefetch work!
    let overrides = parse_and_validate_response_overrides(query, is_anonymous)?;

    let reply = ctx
        .meta
        .stat_path(auth, dtfs_path.to_owned(), true)
        .await
        .map_err(|e| S3Error::from_dtfs_error(&e))?;

    if !reply.exists {
        return Err(no_such_key_or_bucket(ctx, auth, bucket_root).await);
    }
    let stat = reply
        .stat
        .ok_or_else(|| S3Error::no_such_key("The specified key does not exist."))?;
    let total_size = if is_dir_marker {
        if stat.kind != Kind::Dir || !reply.dir_marker {
            return Err(S3Error::no_such_key("The specified key does not exist."));
        }
        0u64
    } else {
        if stat.kind != Kind::File {
            return Err(S3Error::no_such_key("The specified key does not exist."));
        }
        stat.size
    };

    let etag = reply.etag.as_deref().unwrap_or("");
    let generation = parse_etag_generation(etag);

    // RFC 9110 conditional precedence: If-Match -> If-Unmodified-Since -> If-None-Match -> If-Modified-Since.
    let cond = parse_conditions(headers, false)?;
    evaluate_read_conditions(&cond, etag, stat.mtime_ns)?;

    // Resolve optional `?partNumber=N` vs `Range` header.
    let part_number_q = query_value(query, "partNumber");
    let range_hdr = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    if part_number_q.is_some() && range_hdr.is_some() {
        return Err(S3Error::invalid_argument(
            "Cannot specify both partNumber and Range header.",
        ));
    }

    let part_sizes = parse_part_sizes_xattr(&reply.xattrs);
    let mp_parts_count: Option<usize> = (!part_sizes.is_empty()).then_some(part_sizes.len());

    let (status, range_offset, range_len, content_range_hdr) = if let Some(pn_str) = part_number_q {
        resolve_part_number_range(pn_str, &part_sizes, total_size)?
    } else if let Some(rh) = range_hdr {
        match parse_http_range(rh, total_size)? {
            Some((start, end_incl)) => (
                StatusCode::PARTIAL_CONTENT,
                start,
                end_incl - start + 1,
                Some(format!("bytes {start}-{end_incl}/{total_size}")),
            ),
            None => (StatusCode::OK, 0, total_size, None),
        }
    } else {
        (StatusCode::OK, 0, total_size, None)
    };

    // Resolve final response headers & validate HeaderValues BEFORE opening BOS streams.
    let default_ct = if is_dir_marker {
        "application/x-directory"
    } else {
        "application/octet-stream"
    };
    let content_type_hv = match overrides.content_type {
        Some(v) => v,
        None => HeaderValue::from_str(
            reply
                .xattrs
                .get("user.s3-content-type")
                .map(String::as_str)
                .unwrap_or(default_ct),
        )
        .unwrap_or_else(|_| HeaderValue::from_static(default_ct)),
    };
    let content_disp_hv = overrides.content_disposition.or_else(|| {
        reply
            .xattrs
            .get("user.s3-content-disposition")
            .and_then(|s| HeaderValue::from_str(s).ok())
    });
    let content_enc_hv = overrides.content_encoding.or_else(|| {
        reply
            .xattrs
            .get("user.s3-content-encoding")
            .and_then(|s| HeaderValue::from_str(s).ok())
    });
    let content_lang_hv = overrides.content_language.or_else(|| {
        reply
            .xattrs
            .get("user.s3-content-language")
            .and_then(|s| HeaderValue::from_str(s).ok())
    });
    let cache_ctrl_hv = overrides.cache_control.or_else(|| {
        reply
            .xattrs
            .get("user.s3-cache-control")
            .and_then(|s| HeaderValue::from_str(s).ok())
    });
    let expires_hv = overrides.expires.or_else(|| {
        reply
            .xattrs
            .get("user.s3-expires")
            .and_then(|s| HeaderValue::from_str(s).ok())
    });

    // Pre-validate data plane layout & initial read plan BEFORE committing 200/206 headers
    // so any backend/metadata error surfaces as a clean S3 XML/JSON error instead of a broken stream.
    let stream_rx = if !is_head && !is_dir_marker && range_len > 0 {
        ctx.data_plane
            .ensure_layout(Some(auth))
            .await
            .map_err(|e| S3Error::from_dtfs_error(&e))?;
        let first_window = range_len.min(8 * dtfs_core::model::CHUNK as u64) as usize;
        let _ = ctx
            .data_plane
            .get_read_plan(auth, stat.ino, range_offset, first_window, generation)
            .await
            .map_err(|e| S3Error::from_dtfs_error(&e))?;
        Some(ctx.data_plane.stream_object_range(
            auth.clone(),
            stat.ino,
            generation,
            range_offset,
            range_len,
        ))
    } else {
        None
    };

    let mut builder = Response::builder()
        .status(status)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, range_len.to_string())
        .header(header::LAST_MODIFIED, xml::http_date(stat.mtime_ns));
    if !etag.is_empty() {
        builder = builder.header(header::ETAG, etag);
    }
    if let Some(cr) = content_range_hdr {
        builder = builder.header(header::CONTENT_RANGE, cr);
    }
    if let Some(parts_cnt) = mp_parts_count {
        builder = builder.header("x-amz-mp-parts-count", parts_cnt.to_string());
    }
    if is_oss_scheme(scheme) {
        let obj_type = if mp_parts_count.is_some() {
            "Multipart"
        } else {
            "Normal"
        };
        builder = builder.header("x-oss-object-type", obj_type);
    }

    builder = builder.header(header::CONTENT_TYPE, content_type_hv);
    if let Some(v) = content_disp_hv {
        builder = builder.header(header::CONTENT_DISPOSITION, v);
    }
    if let Some(v) = content_enc_hv {
        builder = builder.header(header::CONTENT_ENCODING, v);
    }
    if let Some(v) = content_lang_hv {
        builder = builder.header(header::CONTENT_LANGUAGE, v);
    }
    if let Some(v) = cache_ctrl_hv {
        builder = builder.header(header::CACHE_CONTROL, v);
    }
    if let Some(v) = expires_hv {
        builder = builder.header(header::EXPIRES, v);
    }

    if let Some(sc) = reply
        .xattrs
        .get("user.s3-storage-class")
        .filter(|s| !s.is_empty())
    {
        if let Ok(hv) = HeaderValue::from_str(sc) {
            builder = builder.header("x-amz-storage-class", hv.clone());
            match scheme {
                AuthScheme::OssV1 | AuthScheme::OssV4 => {
                    builder = builder.header("x-oss-storage-class", hv);
                }
                AuthScheme::TencentCos => {
                    builder = builder.header("x-cos-storage-class", hv);
                }
                AuthScheme::BceV1 => {
                    builder = builder.header("x-bce-storage-class", hv);
                }
                _ => {}
            }
        }
    }

    let vendor_meta_prefix: Option<&'static str> = match scheme {
        AuthScheme::OssV1 | AuthScheme::OssV4 => Some("x-oss-meta-"),
        AuthScheme::TencentCos => Some("x-cos-meta-"),
        AuthScheme::BceV1 => Some("x-bce-meta-"),
        _ => None,
    };
    for (k, v) in &reply.xattrs {
        if let Some(meta_key) = k.strip_prefix("user.s3-meta.") {
            if let Ok(hv) = HeaderValue::from_str(v) {
                let amz_hdr = format!("x-amz-meta-{meta_key}");
                if let Ok(hn) = HeaderName::from_bytes(amz_hdr.as_bytes()) {
                    builder = builder.header(hn, hv.clone());
                }
                if let Some(vprefix) = vendor_meta_prefix {
                    let vendor_hdr = format!("{vprefix}{meta_key}");
                    if let Ok(hn) = HeaderName::from_bytes(vendor_hdr.as_bytes()) {
                        builder = builder.header(hn, hv);
                    }
                }
            }
        }
    }

    // Include stored object checksums & CRC64-ECMA strictly on full-object `200 OK`
    // (NEVER on `206 Partial Content`, including `HEAD` with `Range` / `?partNumber=N`).
    if status == StatusCode::OK {
        for (alg, val) in extract_stored_checksums(&reply.xattrs) {
            if let Ok(hv) = HeaderValue::from_str(&val) {
                builder = builder.header(alg.header_name(), hv);
            }
        }
        if let Some(ct) = reply.xattrs.get("user.s3-checksum-type") {
            if let Ok(hv) = HeaderValue::from_str(ct) {
                builder = builder.header("x-amz-checksum-type", hv);
            }
        }
        if let Some(crc64) = parse_stored_crc64(&reply.xattrs) {
            if let Some(hdr) = vendor_crc64_header_name(scheme) {
                if let Ok(hv) = HeaderValue::from_str(&crc64.to_string()) {
                    builder = builder.header(hdr, hv);
                }
            }
        }
    }

    if is_head {
        ctx.metrics.inc_head();
        return builder
            .body(Body::empty())
            .map_err(|e| S3Error::internal_error(format!("HEAD response build: {e}")));
    }

    ctx.metrics.inc_get();
    let Some(mut rx) = stream_rx else {
        return builder
            .body(Body::empty())
            .map_err(|e| S3Error::internal_error(format!("GET response build: {e}")));
    };

    let (mut sender, body) = Body::channel();
    let metrics = Arc::clone(&ctx.metrics);
    tokio::spawn(async move {
        while let Some(item) = rx.recv().await {
            match item {
                Ok(chunk) => {
                    let n = chunk.len() as u64;
                    if sender.send_data(chunk).await.is_err() {
                        break;
                    }
                    metrics.add_bytes_out(n);
                }
                Err(_) => {
                    sender.abort();
                    break;
                }
            }
        }
    });

    builder
        .body(body)
        .map_err(|e| S3Error::internal_error(format!("GET streaming response build: {e}")))
}

// ============================================================================
// Object Write / Copy / Delete Handlers
// ============================================================================

#[allow(clippy::too_many_arguments)]
async fn handle_put_dir_marker(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    bucket_root: &str,
    dtfs_path: &str,
    headers: &HeaderMap,
    body: Body,
    payload_mode: PayloadMode,
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    ensure_bucket_exists(ctx, auth, bucket_root).await?;
    let (raw, checksums, trailers) =
        read_bounded_decoded_body(body, payload_mode, headers, 1024).await?;
    if !raw.is_empty() {
        return Err(S3Error::invalid_argument(
            "Directory marker object (trailing '/') must have a zero-length body.",
        ));
    }
    verify_request_digests(headers, &trailers, &checksums)?;
    verify_client_crc64(headers, checksums.crc64_ecma)?;

    let mut xattrs = extract_s3_xattrs_from_headers(headers)?;
    xattrs
        .entry("user.s3-content-type".to_owned())
        .or_insert_with(|| "application/x-directory".to_owned());
    xattrs.insert(
        "user.s3-crc64ecma".to_owned(),
        checksums.crc64_ecma_decimal(),
    );

    let reply = ctx
        .meta
        .make_dir(
            auth,
            DirectS3MakeDirRequest {
                path: dtfs_path.to_owned(),
                dir_marker: true,
                xattrs,
                mount_id: 0,
                act_as: None,
            },
        )
        .await
        .map_err(|e| S3Error::from_dtfs_error(&e))?;

    ctx.metrics.inc_put();
    let mut resp = empty_response(StatusCode::OK);
    if let Ok(v) = HeaderValue::from_str(&reply.etag) {
        resp.headers_mut().insert(header::ETAG, v);
    }
    attach_crc64_header(resp.headers_mut(), scheme, Some(checksums.crc64_ecma));
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn handle_put_object(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    bucket_root: &str,
    dtfs_path: &str,
    headers: &HeaderMap,
    body: Body,
    payload_mode: PayloadMode,
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    ensure_bucket_exists(ctx, auth, bucket_root).await?;
    let mut xattrs = extract_s3_xattrs_from_headers(headers)?;
    let conditions = parse_conditions(headers, false)?;

    let extra_algs = collect_requested_checksum_algs(headers, None)?;
    let uploader = DirectStreamUploader::new(Arc::clone(&ctx.data_plane), auth.clone());
    let (uploaded, checksums, trailers) =
        stream_body_to_uploader(body, payload_mode, headers, uploader, &extra_algs, &ctx.metrics)
            .await?;

    if let Err(err) = verify_request_digests(headers, &trailers, &checksums)
        .and_then(|()| verify_client_crc64(headers, checksums.crc64_ecma))
    {
        ctx.data_plane
            .release_leases(auth, &uploaded.lease_ids)
            .await;
        return Err(err);
    }

    let verified_checksums = checksums.requested_base64_map();
    for (&alg, val) in &verified_checksums {
        xattrs.insert(alg.xattr_name().to_owned(), val.clone());
    }
    xattrs.insert(
        "user.s3-crc64ecma".to_owned(),
        checksums.crc64_ecma_decimal(),
    );

    let reply = ctx
        .data_plane
        .publish_with_estale_recovery(
            auth,
            dtfs_path.to_owned(),
            uploaded,
            xattrs,
            conditions,
            None,
        )
        .await
        .map_err(|e| S3Error::from_dtfs_error(&e))?;

    if reply.precondition_status != 0 {
        return Err(precondition_reply_to_error(
            reply.precondition_status,
            reply.precondition_code.as_deref(),
            reply.precondition_message.as_deref(),
        ));
    }

    let etag = reply
        .etag
        .ok_or_else(|| S3Error::internal_error("publish reply missing ETag"))?;
    ctx.metrics.inc_put();

    let mut resp = empty_response(StatusCode::OK);
    if let Ok(v) = HeaderValue::from_str(&etag) {
        resp.headers_mut().insert(header::ETAG, v);
    }
    for (alg, val) in verified_checksums {
        if let Ok(v) = HeaderValue::from_str(&val) {
            resp.headers_mut()
                .insert(HeaderName::from_static(alg.header_name()), v);
        }
    }
    attach_crc64_header(resp.headers_mut(), scheme, Some(checksums.crc64_ecma));
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn handle_copy_object(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    target_bucket: &str,
    target_key: &str,
    target_bucket_root: &str,
    target_dtfs_path: &str,
    headers: &HeaderMap,
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    let raw_src = first_vendor_header(headers, "copy-source")
        .ok_or_else(|| S3Error::invalid_argument("Invalid copy-source header"))?;
    let (src_bucket, src_key) =
        parse_copy_source_with_domains(raw_src, &ctx.config.config.virtual_host_domains)?;
    let src_bucket_root = bucket_dtfs_root(ctx, &src_bucket);
    let src_is_dir = src_key.ends_with('/');
    let src_dtfs_path = join_dtfs_path(&src_bucket_root, &src_key, src_is_dir);

    ensure_bucket_exists(ctx, auth, target_bucket_root).await?;

    let directive = first_vendor_header(headers, "metadata-directive")
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_else(|| "COPY".to_owned());
    if directive != "COPY" && directive != "REPLACE" {
        return Err(S3Error::invalid_argument(format!(
            "Invalid metadata-directive '{directive}'"
        )));
    }

    let storage_class = first_vendor_header(headers, "storage-class")
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Fetch current source xattrs so we can:
    // 1. Return stored checksums & CRC64-ECMA in CopyObjectResult / headers,
    // 2. Preserve internal xattrs (`user.s3-checksum-*`, `user.s3-part-sizes`, `user.s3-crc64ecma`, etc.) on REPLACE,
    // 3. Support self-copy with `COPY` + `storage-class` header (e.g. JuiceFS `objbench` / AWS SDKs).
    let (src_exists, src_xattrs) = match ctx
        .meta
        .stat_path(auth, src_dtfs_path.clone(), true)
        .await
    {
        Ok(st) if st.exists => (true, st.xattrs),
        _ => (false, BTreeMap::new()),
    };

    let (effective_directive, xattrs) = if directive == "REPLACE" {
        let mut merged = extract_s3_xattrs_from_headers(headers)?;
        preserve_internal_copy_xattrs(&src_xattrs, &mut merged);
        ("REPLACE".to_owned(), merged)
    } else if let Some(sc) = storage_class.filter(|_| src_exists) {
        // Self-copy (or cross-key COPY) with explicit `storage-class` header:
        // preserve all existing `user.s3-*` metadata from source and update `user.s3-storage-class`.
        let mut merged: BTreeMap<String, String> = src_xattrs
            .iter()
            .filter(|(k, _)| k.starts_with("user.s3-"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        merged.insert("user.s3-storage-class".to_owned(), sc.to_owned());
        ("REPLACE".to_owned(), merged)
    } else {
        ("COPY".to_owned(), BTreeMap::new())
    };
    let _ = (target_bucket, target_key);

    let source_conditions = parse_conditions(headers, true)?;
    let target_conditions = parse_conditions(headers, false)?;

    let reply = ctx
        .meta
        .copy_object(
            auth,
            DirectS3CopyObjectRequest {
                source_path: src_dtfs_path.clone(),
                target_path: target_dtfs_path.to_owned(),
                metadata_directive: effective_directive,
                xattrs,
                source_conditions,
                target_conditions,
                mount_id: 0,
                act_as: None,
            },
        )
        .await
        .map_err(|e| match e.code {
            libc::EINVAL if e.message.contains("copy an object to itself") => {
                S3Error::invalid_request(e.message)
            }
            _ => S3Error::from_dtfs_error(&e),
        });

    let reply = match reply {
        Ok(r) => r,
        Err(err) if err.status == 404 => {
            return Err(no_such_key_or_bucket(ctx, auth, &src_bucket_root).await);
        }
        Err(err) => return Err(err),
    };

    if reply.precondition_status != 0 {
        return Err(precondition_reply_to_error(
            reply.precondition_status,
            reply.precondition_code.as_deref(),
            reply.precondition_message.as_deref(),
        ));
    }

    let stat = reply
        .stat
        .ok_or_else(|| S3Error::internal_error("copy reply missing stat"))?;
    let etag = reply
        .etag
        .ok_or_else(|| S3Error::internal_error("copy reply missing ETag"))?;

    ctx.metrics.inc_copy();
    let stored_checksums = extract_stored_checksums(&src_xattrs);
    let stored_crc64 = parse_stored_crc64(&src_xattrs);

    let mut resp = if scheme == AuthScheme::BceV1 {
        let json_body = bos_compat::build_copy_object_json(&etag, stat.mtime_ns);
        json_response(StatusCode::OK, json_body)
    } else {
        let xml_body = xml::copy_object_result(&etag, stat.mtime_ns, &stored_checksums);
        xml_response_for_scheme(scheme, StatusCode::OK, xml_body)
    };
    if let Ok(v) = HeaderValue::from_str(&etag) {
        resp.headers_mut().insert(header::ETAG, v);
    }
    for (alg, val) in &stored_checksums {
        if let Ok(v) = HeaderValue::from_str(val) {
            resp.headers_mut()
                .insert(HeaderName::from_static(alg.header_name()), v);
        }
    }
    if let Some(ct) = src_xattrs.get("user.s3-checksum-type") {
        if let Ok(v) = HeaderValue::from_str(ct) {
            resp.headers_mut()
                .insert(HeaderName::from_static("x-amz-checksum-type"), v);
        }
    }
    attach_crc64_header(resp.headers_mut(), scheme, stored_crc64);
    Ok(resp)
}

async fn handle_delete_object(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    bucket_root: &str,
    dtfs_path: &str,
    is_dir_marker: bool,
) -> Result<Response<Body>, S3Error> {
    ensure_bucket_exists(ctx, auth, bucket_root).await?;
    ctx.meta
        .delete_object(auth, dtfs_path.to_owned(), is_dir_marker)
        .await
        .map_err(|e| S3Error::from_dtfs_error(&e))?;
    ctx.metrics.inc_delete();
    Ok(empty_response(StatusCode::NO_CONTENT))
}

// ============================================================================
// Multipart Upload Handlers
// ============================================================================

#[allow(clippy::too_many_arguments)]
async fn handle_create_multipart_upload(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    caller_uid: u32,
    owner_display: String,
    bucket: &str,
    bucket_root: &str,
    key: &str,
    dtfs_path: &str,
    headers: &HeaderMap,
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    ensure_bucket_exists(ctx, auth, bucket_root).await?;
    let xattrs = extract_s3_xattrs_from_headers(headers)?;

    let checksum_alg = parse_checksum_algorithm_header(headers)?;
    let upload_id = ctx.multipart.create_upload(
        caller_uid,
        owner_display,
        bucket.to_owned(),
        key.to_owned(),
        dtfs_path.to_owned(),
        xattrs,
        checksum_alg,
    )?;

    let mut resp = if scheme == AuthScheme::BceV1 {
        let body = bos_compat::build_init_multipart_json(bucket, key, &upload_id);
        json_response(StatusCode::OK, body)
    } else {
        let body = xml::initiate_multipart_upload_result(bucket, key, &upload_id);
        xml_response_for_scheme(scheme, StatusCode::OK, body)
    };
    if let Some(alg) = checksum_alg {
        if let Ok(v) = HeaderValue::from_str(alg.as_str()) {
            resp.headers_mut()
                .insert(HeaderName::from_static("x-amz-checksum-algorithm"), v);
        }
    }
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn handle_upload_part(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    upload_id: &str,
    part_number: u32,
    caller_uid: u32,
    is_admin: bool,
    bucket: &str,
    key: &str,
    dtfs_path: &str,
    headers: &HeaderMap,
    body: Body,
    payload_mode: PayloadMode,
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    // Fail fast on invalid upload_id / ownership / path BEFORE streaming payload to BOS.
    let session_alg = ctx.multipart.check_session_access(
        upload_id,
        caller_uid,
        is_admin,
        bucket,
        key,
        dtfs_path,
    )?;

    let extra_algs = collect_requested_checksum_algs(headers, session_alg)?;
    let uploader = DirectStreamUploader::new(Arc::clone(&ctx.data_plane), auth.clone());
    let (uploaded, checksums, trailers) =
        stream_body_to_uploader(body, payload_mode, headers, uploader, &extra_algs, &ctx.metrics)
            .await?;

    if let Err(err) = verify_request_digests(headers, &trailers, &checksums)
        .and_then(|()| verify_client_crc64(headers, checksums.crc64_ecma))
    {
        ctx.data_plane
            .release_leases(auth, &uploaded.lease_ids)
            .await;
        return Err(err);
    }

    let part_res = ctx
        .multipart
        .record_uploaded_part(
            upload_id,
            part_number,
            caller_uid,
            is_admin,
            bucket,
            key,
            dtfs_path,
            auth,
            uploaded,
            &checksums,
        )
        .await?;

    let mut resp = empty_response(StatusCode::OK);
    if let Ok(v) = HeaderValue::from_str(&part_res.etag) {
        resp.headers_mut().insert(header::ETAG, v);
    }
    for (alg, val) in part_res.checksums_b64 {
        if let Ok(v) = HeaderValue::from_str(&val) {
            resp.headers_mut()
                .insert(HeaderName::from_static(alg.header_name()), v);
        }
    }
    attach_crc64_header(resp.headers_mut(), scheme, part_res.crc64_ecma);
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn handle_upload_part_copy(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    upload_id: &str,
    part_number: u32,
    caller_uid: u32,
    is_admin: bool,
    bucket: &str,
    key: &str,
    dtfs_path: &str,
    headers: &HeaderMap,
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    let raw_src = first_vendor_header(headers, "copy-source")
        .ok_or_else(|| S3Error::invalid_argument("Invalid copy-source header"))?;
    let (src_bucket, src_key) =
        parse_copy_source_with_domains(raw_src, &ctx.config.config.virtual_host_domains)?;
    let src_bucket_root = bucket_dtfs_root(ctx, &src_bucket);
    let src_dtfs_path = join_dtfs_path(&src_bucket_root, &src_key, src_key.ends_with('/'));

    let source_range = match first_vendor_header(headers, "copy-source-range") {
        Some(raw_range) => Some(parse_copy_source_range(raw_range)?),
        None => None,
    };
    let source_conditions = parse_conditions(headers, true)?;
    let expected_crc64 = extract_client_crc64_header(headers)?;
    let want_crc64 = vendor_crc64_header_name(scheme).is_some() || expected_crc64.is_some();

    let res = ctx
        .multipart
        .upload_part_copy_with_opts(
            upload_id,
            part_number,
            caller_uid,
            is_admin,
            bucket,
            key,
            dtfs_path,
            auth,
            &src_dtfs_path,
            source_range,
            &source_conditions,
            want_crc64,
            expected_crc64,
        )
        .await?;

    let mut resp = if scheme == AuthScheme::BceV1 {
        let json_body = bos_compat::build_copy_object_json(&res.etag, res.modified_ns);
        json_response(StatusCode::OK, json_body)
    } else {
        let xml_body = xml::copy_part_result(&res.etag, res.modified_ns, &res.checksums_b64);
        xml_response_for_scheme(scheme, StatusCode::OK, xml_body)
    };
    if let Ok(v) = HeaderValue::from_str(&res.etag) {
        resp.headers_mut().insert(header::ETAG, v);
    }
    for (alg, val) in &res.checksums_b64 {
        if let Ok(v) = HeaderValue::from_str(val) {
            resp.headers_mut()
                .insert(HeaderName::from_static(alg.header_name()), v);
        }
    }
    attach_crc64_header(resp.headers_mut(), scheme, res.crc64_ecma);
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn handle_complete_multipart_upload(
    ctx: &Arc<HandlerContext>,
    auth: &CallerAuth,
    upload_id: &str,
    caller_uid: u32,
    is_admin: bool,
    bucket: &str,
    key: &str,
    dtfs_path: &str,
    host: Option<&str>,
    virtual_hosted: bool,
    headers: &HeaderMap,
    body: Body,
    payload_mode: PayloadMode,
    scheme: AuthScheme,
) -> Result<Response<Body>, S3Error> {
    let (raw, checksums, trailers) =
        read_bounded_decoded_body(body, payload_mode, headers, MAX_CONTROL_XML_BYTES).await?;
    verify_request_digests(headers, &trailers, &checksums)?;
    let req = if scheme == AuthScheme::BceV1 {
        bos_compat::parse_complete_multipart_json(&raw)?
    } else {
        xml::parse_complete_multipart_upload(&raw)?
    };
    let conditions = parse_conditions(headers, false)?;
    let expected_crc64 = extract_client_crc64_header(headers)?;

    let completed = ctx
        .multipart
        .complete_upload_with_crc64(
            upload_id,
            caller_uid,
            is_admin,
            bucket,
            key,
            dtfs_path,
            auth,
            &req.parts,
            conditions,
            expected_crc64,
        )
        .await?;

    let location = build_object_location(host, virtual_hosted, bucket, key);
    let mut resp = if scheme == AuthScheme::BceV1 {
        let json_body =
            bos_compat::build_complete_multipart_json(&location, bucket, key, &completed.etag);
        json_response(StatusCode::OK, json_body)
    } else {
        let xml_body = xml::complete_multipart_upload_result(
            &location,
            bucket,
            key,
            &completed.etag,
            &completed.checksums_b64,
            completed.checksum_type,
        );
        xml_response_for_scheme(scheme, StatusCode::OK, xml_body)
    };
    if let Ok(v) = HeaderValue::from_str(&completed.etag) {
        resp.headers_mut().insert(header::ETAG, v);
    }
    for (alg, val) in &completed.checksums_b64 {
        if let Ok(v) = HeaderValue::from_str(val) {
            resp.headers_mut()
                .insert(HeaderName::from_static(alg.header_name()), v);
        }
    }
    if let Some(ct) = completed.checksum_type {
        if let Ok(v) = HeaderValue::from_str(ct) {
            resp.headers_mut()
                .insert(HeaderName::from_static("x-amz-checksum-type"), v);
        }
    }
    attach_crc64_header(resp.headers_mut(), scheme, completed.crc64_ecma);
    Ok(resp)
}

// ============================================================================
// Streaming & Bounded Body Decoders + Digest Verification
// ============================================================================

async fn stream_body_to_uploader(
    mut body: Body,
    payload_mode: PayloadMode,
    headers: &HeaderMap,
    mut uploader: DirectStreamUploader,
    extra_algs: &[ChecksumAlgorithm],
    metrics: &S3Metrics,
) -> Result<(UploadedObjectChunks, ChecksumResults, BTreeMap<String, String>), S3Error> {
    let mut hasher = MultiHasher::with_algorithms(extra_algs.iter().copied());
    let mut decoder = AwsChunkedDecoder::from_payload_mode(&payload_mode);
    let mut decode_buf: Vec<u8> = Vec::new();
    let expected_raw_len: Option<u64> = if decoder.is_none() {
        match headers.get(header::CONTENT_LENGTH) {
            Some(v) => {
                let s = v
                    .to_str()
                    .map_err(|_| S3Error::invalid_argument("Invalid Content-Length header"))?;
                let parsed = s
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| S3Error::invalid_argument("Invalid Content-Length value"))?;
                Some(parsed)
            }
            None => None,
        }
    } else {
        None
    };

    let mut total_bytes = 0u64;
    while let Some(frame) = body.data().await {
        let bytes = match frame {
            Ok(b) => b,
            Err(e) => {
                uploader.abort().await;
                return Err(S3Error::incomplete_body(format!(
                    "Failed reading request body stream: {e}"
                )));
            }
        };
        if bytes.is_empty() {
            continue;
        }
        if let Some(ref mut dec) = decoder {
            decode_buf.clear();
            if let Err(err) = dec.feed(&bytes, &mut decode_buf) {
                uploader.abort().await;
                return Err(err);
            }
            if !decode_buf.is_empty() {
                total_bytes = total_bytes.saturating_add(decode_buf.len() as u64);
                metrics.add_bytes_in(decode_buf.len() as u64);
                hasher.update(&decode_buf);
                if let Err(err) = uploader.push(&decode_buf).await {
                    uploader.abort().await;
                    return Err(S3Error::from_dtfs_error(&err));
                }
            }
        } else {
            total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            if let Some(exp) = expected_raw_len {
                if total_bytes > exp {
                    uploader.abort().await;
                    return Err(S3Error::incomplete_body(
                        "Request body exceeded declared Content-Length",
                    ));
                }
            }
            metrics.add_bytes_in(bytes.len() as u64);
            hasher.update(&bytes);
            if let Err(err) = uploader.push(&bytes).await {
                uploader.abort().await;
                return Err(S3Error::from_dtfs_error(&err));
            }
        }
    }

    let trailers = match decoder {
        Some(dec) => match dec.finish() {
            Ok(t) => t,
            Err(err) => {
                uploader.abort().await;
                return Err(err);
            }
        },
        None => {
            if let Some(exp) = expected_raw_len {
                if total_bytes != exp {
                    uploader.abort().await;
                    return Err(S3Error::incomplete_body(format!(
                        "You did not provide the number of bytes specified by the Content-Length HTTP header (got {total_bytes}, expected {exp})"
                    )));
                }
            }
            BTreeMap::new()
        }
    };

    let checksums = hasher.finalize();
    if let PayloadMode::SignedSingleChunk {
        ref expected_sha256,
    } = payload_mode
    {
        if checksums.sha256_hex() != *expected_sha256 {
            uploader.abort().await;
            return Err(S3Error::x_amz_content_sha256_mismatch(
                "The provided 'x-amz-content-sha256' header does not match what was computed.",
            ));
        }
    }

    let uploaded = uploader
        .finish()
        .await
        .map_err(|e| S3Error::from_dtfs_error(&e))?;
    Ok((uploaded, checksums, trailers))
}

async fn read_bounded_decoded_body(
    mut body: Body,
    payload_mode: PayloadMode,
    headers: &HeaderMap,
    max_bytes: usize,
) -> Result<(Vec<u8>, ChecksumResults, BTreeMap<String, String>), S3Error> {
    let extra_algs = collect_requested_checksum_algs(headers, None)?;
    let mut hasher = MultiHasher::with_algorithms(extra_algs);
    let mut decoder = AwsChunkedDecoder::from_payload_mode(&payload_mode);
    let mut out = Vec::new();
    let mut decode_buf = Vec::new();

    while let Some(frame) = body.data().await {
        let bytes = frame.map_err(|e| {
            S3Error::incomplete_body(format!("Failed reading request body: {e}"))
        })?;
        if bytes.is_empty() {
            continue;
        }
        if let Some(ref mut dec) = decoder {
            decode_buf.clear();
            dec.feed(&bytes, &mut decode_buf)?;
            if out.len().saturating_add(decode_buf.len()) > max_bytes {
                return Err(S3Error::entity_too_large("Request body exceeds allowed size"));
            }
            hasher.update(&decode_buf);
            out.extend_from_slice(&decode_buf);
        } else {
            if out.len().saturating_add(bytes.len()) > max_bytes {
                return Err(S3Error::entity_too_large("Request body exceeds allowed size"));
            }
            hasher.update(&bytes);
            out.extend_from_slice(&bytes);
        }
    }

    let trailers = match decoder {
        Some(dec) => dec.finish()?,
        None => BTreeMap::new(),
    };
    let checksums = hasher.finalize();
    if let PayloadMode::SignedSingleChunk {
        ref expected_sha256,
    } = payload_mode
    {
        if checksums.sha256_hex() != *expected_sha256 {
            return Err(S3Error::x_amz_content_sha256_mismatch(
                "The provided 'x-amz-content-sha256' header does not match what was computed.",
            ));
        }
    }
    Ok((out, checksums, trailers))
}

fn parse_checksum_algorithm_header(
    headers: &HeaderMap,
) -> Result<Option<ChecksumAlgorithm>, S3Error> {
    for name in ["x-amz-checksum-algorithm", "x-amz-sdk-checksum-algorithm"] {
        if let Some(val) = headers.get(name) {
            let s = val
                .to_str()
                .map_err(|_| S3Error::invalid_argument(format!("Invalid {name} header")))?;
            let alg = ChecksumAlgorithm::from_algorithm_name(s).ok_or_else(|| {
                S3Error::invalid_argument(format!("Unsupported checksum algorithm '{s}'"))
            })?;
            return Ok(Some(alg));
        }
    }
    Ok(None)
}

fn collect_requested_checksum_algs(
    headers: &HeaderMap,
    session_alg: Option<ChecksumAlgorithm>,
) -> Result<Vec<ChecksumAlgorithm>, S3Error> {
    let mut set = BTreeSet::new();
    if let Some(alg) = session_alg {
        set.insert(alg);
    }
    if let Some(alg) = parse_checksum_algorithm_header(headers)? {
        set.insert(alg);
    }
    for (name, _) in headers {
        if let Some(alg) = ChecksumAlgorithm::from_header_name(name.as_str()) {
            set.insert(alg);
        }
    }
    for val in headers.get_all("x-amz-trailer") {
        if let Ok(s) = val.to_str() {
            for item in s.split(',') {
                if let Some(alg) = ChecksumAlgorithm::from_header_name(item.trim()) {
                    set.insert(alg);
                }
            }
        }
    }
    Ok(set.into_iter().collect())
}

fn verify_request_digests(
    headers: &HeaderMap,
    trailers: &BTreeMap<String, String>,
    checksums: &ChecksumResults,
) -> Result<(), S3Error> {
    if let Some(val) = headers.get("content-md5") {
        let s = val
            .to_str()
            .map_err(|_| S3Error::invalid_digest("The Content-MD5 you specified is not valid."))?;
        checksums.verify_content_md5(s)?;
    }
    for (name, val) in headers {
        if let Some(alg) = ChecksumAlgorithm::from_header_name(name.as_str()) {
            let s = val.to_str().map_err(|_| {
                S3Error::invalid_request(format!("Value for {} header is invalid.", alg.header_name()))
            })?;
            checksums.verify_base64(alg, s)?;
        }
    }
    for (name, val) in trailers {
        if let Some(alg) = ChecksumAlgorithm::from_header_name(name) {
            checksums.verify_base64(alg, val)?;
        }
    }
    Ok(())
}

// ============================================================================
// Metadata, Conditional, Range & Path Helpers
// ============================================================================

fn bucket_dtfs_root(ctx: &HandlerContext, bucket: &str) -> String {
    if let Some(alias) = ctx.config.config.bucket_aliases.get(bucket) {
        return alias.clone();
    }
    let root = ctx.config.config.root_prefix.as_str();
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

async fn ensure_bucket_exists(
    ctx: &HandlerContext,
    auth: &CallerAuth,
    dtfs_root: &str,
) -> Result<(), S3Error> {
    let reply = ctx
        .meta
        .stat_path(auth, dtfs_root.to_owned(), false)
        .await
        .map_err(|e| S3Error::from_dtfs_error(&e))?;
    if !reply.exists || reply.stat.as_ref().is_none_or(|s| s.kind != Kind::Dir) {
        return Err(S3Error::no_such_bucket(
            "The specified bucket does not exist.",
        ));
    }
    Ok(())
}

async fn no_such_key_or_bucket(
    ctx: &HandlerContext,
    auth: &CallerAuth,
    bucket_root: &str,
) -> S3Error {
    match ctx.meta.stat_path(auth, bucket_root.to_owned(), false).await {
        Ok(reply) if !reply.exists || reply.stat.as_ref().is_none_or(|s| s.kind != Kind::Dir) => {
            S3Error::no_such_bucket("The specified bucket does not exist.")
        }
        _ => S3Error::no_such_key("The specified key does not exist."),
    }
}

/// Strips AWS SigV4 streaming transport token `"aws-chunked"` (case-insensitive)
/// from a `Content-Encoding` header value before persisting as object metadata.
fn sanitize_content_encoding(raw: &str) -> Option<String> {
    let kept: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|tok| !tok.is_empty() && !tok.eq_ignore_ascii_case("aws-chunked"))
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(kept.join(", "))
    }
}

fn first_vendor_header<'a>(headers: &'a HeaderMap, suffix: &str) -> Option<&'a str> {
    for prefix in ["x-amz-", "x-oss-", "x-cos-", "x-bce-"] {
        let name = format!("{prefix}{suffix}");
        if let Some(v) = headers.get(name.as_str()).and_then(|hv| hv.to_str().ok()) {
            return Some(v);
        }
    }
    None
}

fn has_copy_source_header(headers: &HeaderMap) -> bool {
    headers.contains_key("x-amz-copy-source")
        || headers.contains_key("x-oss-copy-source")
        || headers.contains_key("x-cos-copy-source")
        || headers.contains_key("x-bce-copy-source")
}

fn vendor_crc64_header_name(scheme: AuthScheme) -> Option<&'static str> {
    match scheme {
        AuthScheme::OssV1 | AuthScheme::OssV4 => Some("x-oss-hash-crc64ecma"),
        AuthScheme::TencentCos => Some("x-cos-hash-crc64ecma"),
        AuthScheme::BceV1 => Some("x-bce-content-crc64ecma"),
        _ => None,
    }
}

fn extract_client_crc64_header(headers: &HeaderMap) -> Result<Option<u64>, S3Error> {
    for name in [
        "x-oss-hash-crc64ecma",
        "x-cos-hash-crc64ecma",
        "x-bce-content-crc64ecma",
    ] {
        if let Some(val) = headers.get(name) {
            let s = val.to_str().map_err(|_| {
                S3Error::invalid_digest(format!("Invalid {name} header value"))
            })?;
            let parsed = s.trim().parse::<u64>().map_err(|_| {
                S3Error::invalid_digest(format!("Invalid {name} CRC64-ECMA value"))
            })?;
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

fn verify_client_crc64(headers: &HeaderMap, computed: u64) -> Result<(), S3Error> {
    if let Some(expected) = extract_client_crc64_header(headers)? {
        if expected != computed {
            return Err(S3Error::bad_digest(format!(
                "The CRC64-ECMA you specified ({expected}) did not match what we received ({computed})."
            )));
        }
    }
    Ok(())
}

fn parse_stored_crc64(xattrs: &BTreeMap<String, String>) -> Option<u64> {
    xattrs
        .get("user.s3-crc64ecma")
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn preserve_internal_copy_xattrs(
    src_xattrs: &BTreeMap<String, String>,
    dst_xattrs: &mut BTreeMap<String, String>,
) {
    const PRESERVED_INTERNAL_XATTRS: &[&str] = &[
        "user.s3-checksum-crc32",
        "user.s3-checksum-crc32c",
        "user.s3-checksum-crc64nvme",
        "user.s3-checksum-sha1",
        "user.s3-checksum-sha256",
        "user.s3-checksum-type",
        "user.s3-part-sizes",
        "user.s3-crc64ecma",
        "user.s3-etag",
    ];
    for &k in PRESERVED_INTERNAL_XATTRS {
        if let Some(v) = src_xattrs.get(k) {
            dst_xattrs.entry(k.to_owned()).or_insert_with(|| v.clone());
        }
    }
}

fn build_object_location(host: Option<&str>, virtual_hosted: bool, bucket: &str, key: &str) -> String {
    let encoded_key = uri_encode_path(key);
    match host {
        Some(h) if !h.is_empty() => {
            if virtual_hosted {
                format!("http://{h}/{encoded_key}")
            } else {
                format!("http://{h}/{bucket}/{encoded_key}")
            }
        }
        _ => format!("/{bucket}/{encoded_key}"),
    }
}

struct ResponseHeaderOverrides {
    content_type: Option<HeaderValue>,
    content_disposition: Option<HeaderValue>,
    content_encoding: Option<HeaderValue>,
    content_language: Option<HeaderValue>,
    cache_control: Option<HeaderValue>,
    expires: Option<HeaderValue>,
}

fn parse_and_validate_response_overrides(
    query: &[(String, String)],
    is_anonymous: bool,
) -> Result<ResponseHeaderOverrides, S3Error> {
    let has_response_override = query.iter().any(|(k, _)| {
        k.starts_with("response-")
            || matches!(
                k.as_str(),
                "responseContentType"
                    | "responseContentDisposition"
                    | "responseContentEncoding"
                    | "responseContentLanguage"
                    | "responseCacheControl"
                    | "responseExpires"
            )
    });
    if has_response_override && is_anonymous {
        return Err(S3Error::invalid_request(
            "Request specific response headers cannot be used for anonymous GET requests.",
        ));
    }

    let parse_hv = |names: &[&str]| -> Result<Option<HeaderValue>, S3Error> {
        let Some(raw) = query_value_any(query, names) else {
            return Ok(None);
        };
        let hv = HeaderValue::from_str(raw).map_err(|_| {
            S3Error::invalid_argument(format!(
                "Invalid value for response header override '{}'",
                names[0]
            ))
        })?;
        Ok(Some(hv))
    };

    Ok(ResponseHeaderOverrides {
        content_type: parse_hv(&["response-content-type", "responseContentType"])?,
        content_disposition: parse_hv(&[
            "response-content-disposition",
            "responseContentDisposition",
        ])?,
        content_encoding: parse_hv(&["response-content-encoding", "responseContentEncoding"])?,
        content_language: parse_hv(&["response-content-language", "responseContentLanguage"])?,
        cache_control: parse_hv(&["response-cache-control", "responseCacheControl"])?,
        expires: parse_hv(&["response-expires", "responseExpires"])?,
    })
}

fn resolve_part_number_range(
    pn_str: &str,
    part_sizes: &[u64],
    total_size: u64,
) -> Result<(StatusCode, u64, u64, Option<String>), S3Error> {
    let pn: usize = pn_str
        .parse()
        .map_err(|_| S3Error::invalid_argument("Invalid partNumber query parameter"))?;
    if pn == 0 {
        return Err(S3Error::invalid_argument(
            "partNumber must be a positive integer",
        ));
    }
    let invalid_range = |msg: String| {
        S3Error::invalid_range(msg).with_header("content-range", format!("bytes */{total_size}"))
    };
    if !part_sizes.is_empty() {
        if pn > part_sizes.len() {
            return Err(invalid_range(format!(
                "The requested partNumber {pn} exceeds total parts {}",
                part_sizes.len()
            )));
        }
        let mut off = 0u64;
        for &sz in &part_sizes[..pn - 1] {
            off = off.checked_add(sz).ok_or_else(|| {
                invalid_range("The requested partNumber offset overflows object size.".to_owned())
            })?;
        }
        let len = part_sizes[pn - 1];
        if total_size == 0 || off >= total_size || len == 0 {
            return Err(invalid_range(
                "The requested partNumber range is not satisfiable.".to_owned(),
            ));
        }
        let end_excl = off.saturating_add(len).min(total_size);
        let end_incl = end_excl.saturating_sub(1);
        let eff_len = end_excl.saturating_sub(off);
        if eff_len == 0 {
            return Err(invalid_range(
                "The requested partNumber range is not satisfiable.".to_owned(),
            ));
        }
        Ok((
            StatusCode::PARTIAL_CONTENT,
            off,
            eff_len,
            Some(format!("bytes {off}-{end_incl}/{total_size}")),
        ))
    } else if pn == 1 {
        if total_size == 0 {
            Err(invalid_range(
                "The requested range is not satisfiable.".to_owned(),
            ))
        } else {
            Ok((
                StatusCode::PARTIAL_CONTENT,
                0,
                total_size,
                Some(format!("bytes 0-{}/{total_size}", total_size - 1)),
            ))
        }
    } else {
        Err(invalid_range(
            "The requested partNumber is not valid for a single-part object.".to_owned(),
        ))
    }
}

fn extract_s3_xattrs_from_headers(headers: &HeaderMap) -> Result<BTreeMap<String, String>, S3Error> {
    let mut xattrs = BTreeMap::new();
    let system_map = [
        ("content-type", "user.s3-content-type"),
        ("content-disposition", "user.s3-content-disposition"),
        ("content-language", "user.s3-content-language"),
        ("cache-control", "user.s3-cache-control"),
        ("expires", "user.s3-expires"),
    ];
    for (hdr, xk) in system_map {
        if let Some(val) = headers.get(hdr).and_then(|v| v.to_str().ok()) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                xattrs.insert(xk.to_owned(), trimmed.to_owned());
            }
        }
    }
    if let Some(val) = headers.get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()) {
        if let Some(cleaned) = sanitize_content_encoding(val) {
            xattrs.insert("user.s3-content-encoding".to_owned(), cleaned);
        }
    }
    if let Some(sc) = first_vendor_header(headers, "storage-class") {
        let trimmed = sc.trim();
        if !trimmed.is_empty() {
            xattrs.insert("user.s3-storage-class".to_owned(), trimmed.to_owned());
        }
    }

    let mut user_meta_bytes = 0usize;
    for (name, val) in headers {
        let lower = name.as_str();
        let meta_suffix = lower
            .strip_prefix("x-amz-meta-")
            .or_else(|| lower.strip_prefix("x-oss-meta-"))
            .or_else(|| lower.strip_prefix("x-cos-meta-"))
            .or_else(|| lower.strip_prefix("x-bce-meta-"));
        if let Some(meta_suffix) = meta_suffix {
            let s = val.to_str().map_err(|_| {
                S3Error::invalid_argument(format!("Invalid UTF-8 in header '{lower}'"))
            })?;
            let xk = format!("user.s3-meta.{}", meta_suffix.to_ascii_lowercase());
            user_meta_bytes = user_meta_bytes
                .saturating_add(meta_suffix.len())
                .saturating_add(s.len());
            if user_meta_bytes > MAX_USER_META_BYTES {
                return Err(S3Error::new(
                    400,
                    "MetadataTooLarge",
                    "Your metadata headers exceed the maximum allowed metadata size.",
                ));
            }
            xattrs.insert(xk, s.to_owned());
        }
    }
    Ok(xattrs)
}

fn extract_stored_checksums(xattrs: &BTreeMap<String, String>) -> BTreeMap<ChecksumAlgorithm, String> {
    let mut out = BTreeMap::new();
    for alg in ChecksumAlgorithm::ALL {
        if let Some(v) = xattrs.get(alg.xattr_name()) {
            if !v.is_empty() {
                out.insert(alg, v.clone());
            }
        }
    }
    out
}

fn parse_part_sizes_xattr(xattrs: &BTreeMap<String, String>) -> Vec<u64> {
    xattrs
        .get("user.s3-part-sizes")
        .and_then(|raw| decode_part_sizes_xattr(raw))
        .unwrap_or_default()
}

fn parse_conditions(headers: &HeaderMap, copy_source: bool) -> Result<DirectS3Conditions, S3Error> {
    let (if_match, if_none_match, if_modified_since_ns, if_unmodified_since_ns) = if copy_source {
        (
            first_vendor_header(headers, "copy-source-if-match")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            first_vendor_header(headers, "copy-source-if-none-match")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            first_vendor_header(headers, "copy-source-if-modified-since")
                .and_then(xml::parse_http_date),
            first_vendor_header(headers, "copy-source-if-unmodified-since")
                .and_then(xml::parse_http_date),
        )
    } else {
        (
            headers
                .get("if-match")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            headers
                .get("if-none-match")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            headers
                .get("if-modified-since")
                .and_then(|v| v.to_str().ok())
                .and_then(xml::parse_http_date),
            headers
                .get("if-unmodified-since")
                .and_then(|v| v.to_str().ok())
                .and_then(xml::parse_http_date),
        )
    };

    Ok(DirectS3Conditions {
        if_match,
        if_none_match,
        if_modified_since_ns,
        if_unmodified_since_ns,
    })
}

fn etag_matches(header: &str, actual: &str) -> bool {
    let trimmed = header.trim();
    if trimmed == "*" {
        return true;
    }
    let actual_unquoted = actual.trim().trim_matches('"');
    trimmed.split(',').any(|cand| {
        let mut c = cand.trim();
        if let Some(rest) = c.strip_prefix("W/") {
            c = rest.trim();
        }
        c.trim_matches('"') == actual_unquoted
    })
}

/// Evaluates RFC 9110 conditional headers on `GET`/`HEAD` with strict precedence:
/// 1. `If-Match` -> 412
/// 2. `If-Unmodified-Since` (only when `If-Match` absent) -> 412
/// 3. `If-None-Match` -> 304
/// 4. `If-Modified-Since` (only when `If-None-Match` absent) -> 304
fn evaluate_read_conditions(
    cond: &DirectS3Conditions,
    etag: &str,
    mtime_ns: u64,
) -> Result<(), S3Error> {
    if let Some(ref im) = cond.if_match {
        if !etag_matches(im, etag) {
            return Err(S3Error::precondition_failed(
                "At least one of the pre-conditions you specified did not hold",
            ));
        }
    } else if let Some(ius_ns) = cond.if_unmodified_since_ns {
        if mtime_ns / 1_000_000_000 > ius_ns / 1_000_000_000 {
            return Err(S3Error::precondition_failed(
                "At least one of the pre-conditions you specified did not hold",
            ));
        }
    }

    if let Some(ref inm) = cond.if_none_match {
        if etag_matches(inm, etag) {
            return Err(S3Error::not_modified()
                .with_header("etag", etag)
                .with_header("last-modified", xml::http_date(mtime_ns)));
        }
    } else if let Some(ims_ns) = cond.if_modified_since_ns {
        if mtime_ns / 1_000_000_000 <= ims_ns / 1_000_000_000 {
            return Err(S3Error::not_modified()
                .with_header("etag", etag)
                .with_header("last-modified", xml::http_date(mtime_ns)));
        }
    }

    Ok(())
}

fn precondition_reply_to_error(status: u16, code: Option<&str>, msg: Option<&str>) -> S3Error {
    if status == 304 || code == Some("NotModified") {
        return S3Error::not_modified();
    }
    S3Error::new(
        status,
        match code {
            Some("ConditionalRequestConflict") => "ConditionalRequestConflict",
            _ => "PreconditionFailed",
        },
        msg.unwrap_or("At least one of the pre-conditions you specified did not hold"),
    )
}

/// Parses a standard single HTTP `Range: bytes=...` header.
/// Returns:
/// - `Ok(Some((start, end_incl)))` for a satisfiable byte range (`206 Partial Content`),
/// - `Ok(None)` when the range header is multi-range or syntactically ignored (`200 OK`),
/// - `Err(416 InvalidRange)` with `Content-Range: bytes */{total_size}` when unsatisfiable.
fn parse_http_range(raw: &str, total_size: u64) -> Result<Option<(u64, u64)>, S3Error> {
    let trimmed = raw.trim();
    let Some(spec) = trimmed.strip_prefix("bytes=") else {
        return Ok(None);
    };
    if spec.contains(',') {
        // Per AWS S3 spec, multi-range requests return the full object (`200 OK`).
        return Ok(None);
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return Ok(None);
    };
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    let invalid_range = || {
        S3Error::invalid_range("The requested range is not satisfiable")
            .with_header("content-range", format!("bytes */{total_size}"))
    };

    if start_s.is_empty() {
        // Suffix range: `bytes=-N`
        let Ok(suffix) = end_s.parse::<u64>() else {
            return Ok(None);
        };
        if total_size == 0 || suffix == 0 {
            return Err(invalid_range());
        }
        let start = total_size.saturating_sub(suffix);
        return Ok(Some((start, total_size - 1)));
    }

    let Ok(start) = start_s.parse::<u64>() else {
        return Ok(None);
    };
    if end_s.is_empty() {
        // Open-ended range: `bytes=N-`
        if total_size == 0 || start >= total_size {
            return Err(invalid_range());
        }
        return Ok(Some((start, total_size - 1)));
    }

    let Ok(end_raw) = end_s.parse::<u64>() else {
        return Ok(None);
    };
    if total_size == 0 || start >= total_size || start > end_raw {
        return Err(invalid_range());
    }
    Ok(Some((start, end_raw.min(total_size - 1))))
}

/// Strictly parses `x-amz-copy-source-range: bytes=first-last` for `UploadPartCopy`.
fn parse_copy_source_range(raw: &str) -> Result<(u64, u64), S3Error> {
    let spec = raw.trim().strip_prefix("bytes=").ok_or_else(|| {
        S3Error::invalid_argument("x-amz-copy-source-range must be formatted as bytes=first-last")
    })?;
    let (a, b) = spec.split_once('-').ok_or_else(|| {
        S3Error::invalid_argument("x-amz-copy-source-range must be formatted as bytes=first-last")
    })?;
    let first: u64 = a
        .trim()
        .parse()
        .map_err(|_| S3Error::invalid_argument("Invalid start in x-amz-copy-source-range"))?;
    let last: u64 = b
        .trim()
        .parse()
        .map_err(|_| S3Error::invalid_argument("Invalid end in x-amz-copy-source-range"))?;
    if first > last {
        return Err(S3Error::invalid_argument(
            "Start byte exceeds end byte in x-amz-copy-source-range",
        ));
    }
    Ok((first, last))
}

fn query_value<'a>(query: &'a [(String, String)], key: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn query_value_any<'a>(query: &'a [(String, String)], keys: &[&str]) -> Option<&'a str> {
    for &key in keys {
        if let Some(v) = query_value(query, key) {
            return Some(v);
        }
    }
    None
}

fn has_query_key(query: &[(String, String)], key: &str) -> bool {
    query.iter().any(|(k, _)| k == key)
}

fn parse_max_param(raw: Option<&str>, default: usize, name: &str) -> Result<usize, S3Error> {
    let Some(s) = raw else {
        return Ok(default);
    };
    let parsed: i64 = s.trim().parse().map_err(|_| {
        S3Error::invalid_argument(format!("Argument {name} must be an integer"))
    })?;
    if parsed < 0 {
        return Err(S3Error::invalid_argument(format!(
            "Argument {name} must be non-negative"
        )));
    }
    Ok((parsed as usize).min(1000))
}

fn parse_encoding_type(raw: Option<&str>) -> Result<bool, S3Error> {
    match raw {
        None | Some("") => Ok(false),
        Some("url") => Ok(true),
        Some(other) => Err(S3Error::invalid_argument(format!(
            "Invalid Encoding Method specified in Request: {other}"
        ))),
    }
}

fn oss_list_all_my_buckets(
    owner_id: &str,
    owner_display_name: &str,
    region: &str,
    endpoint: &str,
    buckets: &[BucketEntry],
) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(256 + buckets.len() * 192);
    let _ = write!(
        out,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <ListAllMyBucketsResult>\
         <Owner><ID>{}</ID><DisplayName>{}</DisplayName></Owner><Buckets>",
        xml::xml_escape(owner_id),
        xml::xml_escape(owner_display_name),
    );
    let reg_esc = xml::xml_escape(region);
    let ep_esc = xml::xml_escape(endpoint);
    for b in buckets {
        let _ = write!(
            out,
            "<Bucket><Name>{}</Name><Location>{}</Location><CreationDate>{}</CreationDate>\
             <ExtranetEndpoint>{}</ExtranetEndpoint><IntranetEndpoint>{}</IntranetEndpoint>\
             <StorageClass>Standard</StorageClass></Bucket>",
            xml::xml_escape(&b.name),
            reg_esc,
            xml::iso_date(b.creation_date_ns),
            ep_esc,
            ep_esc,
        );
    }
    out.push_str("</Buckets></ListAllMyBucketsResult>");
    out
}

fn inject_oss_object_type_in_list_xml(xml_body: String) -> String {
    xml_body.replace("</ETag><Size>", "</ETag><Type>Normal</Type><Size>")
}

fn xml_response(status: StatusCode, xml: String) -> Response<Body> {
    let len = xml.len().to_string();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/xml")
        .header(header::CONTENT_LENGTH, len)
        .body(Body::from(xml))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn xml_response_for_scheme(scheme: AuthScheme, status: StatusCode, mut xml: String) -> Response<Body> {
    if is_oss_scheme(scheme) {
        let xmlns_attr = format!(" xmlns=\"{}\"", xml::S3_XMLNS);
        xml = xml.replacen(&xmlns_attr, "", 1);
    }
    xml_response(status, xml)
}

fn json_response(status: StatusCode, json: String) -> Response<Body> {
    let len = json.len().to_string();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, len)
        .body(Body::from(json))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn empty_response(status: StatusCode) -> Response<Body> {
    let mut builder = Response::builder().status(status);
    if status != StatusCode::NO_CONTENT && status != StatusCode::NOT_MODIFIED {
        builder = builder.header(header::CONTENT_LENGTH, "0");
    }
    builder
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_ranges_and_rejects_unsatisfiable() {
        assert_eq!(parse_http_range("bytes=0-9", 100).unwrap(), Some((0, 9)));
        assert_eq!(parse_http_range("bytes=50-999", 100).unwrap(), Some((50, 99)));
        assert_eq!(parse_http_range("bytes=90-", 100).unwrap(), Some((90, 99)));
        assert_eq!(parse_http_range("bytes=-10", 100).unwrap(), Some((90, 99)));
        assert_eq!(parse_http_range("bytes=-500", 100).unwrap(), Some((0, 99)));
        // Multi-range ignored -> None (returns full 200).
        assert_eq!(parse_http_range("bytes=0-1,2-3", 100).unwrap(), None);

        // Unsatisfiable -> 416 InvalidRange with Content-Range header.
        let err = parse_http_range("bytes=100-110", 100).unwrap_err();
        assert_eq!(err.status, 416);
        assert_eq!(err.code, "InvalidRange");
        assert_eq!(err.extra_headers["content-range"], "bytes */100");

        let empty_err = parse_http_range("bytes=0-0", 0).unwrap_err();
        assert_eq!(empty_err.status, 416);
        assert_eq!(empty_err.extra_headers["content-range"], "bytes */0");
    }

    #[test]
    fn rfc9110_conditional_precedence() {
        let etag = "\"10-2-64\"";
        let mtime = 1_700_000_000_000_000_000u64;

        // If-Match takes precedence over If-Unmodified-Since: matching If-Match ignores stale IUS.
        let cond = DirectS3Conditions {
            if_match: Some(etag.into()),
            if_none_match: None,
            if_modified_since_ns: None,
            if_unmodified_since_ns: Some(mtime - 10_000_000_000),
        };
        assert!(evaluate_read_conditions(&cond, etag, mtime).is_ok());

        // Failing If-Match -> 412 even if If-None-Match also matches.
        let cond_fail = DirectS3Conditions {
            if_match: Some("\"wrong\"".into()),
            if_none_match: Some(etag.into()),
            if_modified_since_ns: None,
            if_unmodified_since_ns: None,
        };
        assert_eq!(
            evaluate_read_conditions(&cond_fail, etag, mtime)
                .unwrap_err()
                .status,
            412
        );

        // If-None-Match match -> 304 NotModified.
        let cond_304 = DirectS3Conditions {
            if_match: None,
            if_none_match: Some(etag.into()),
            if_modified_since_ns: None,
            if_unmodified_since_ns: None,
        };
        assert_eq!(
            evaluate_read_conditions(&cond_304, etag, mtime)
                .unwrap_err()
                .status,
            304
        );
    }

    #[test]
    fn unsupported_subresources_and_headers_return_501() {
        for sub in [
            "acl",
            "policy",
            "versioning",
            "versions",
            "versionId",
            "object-lock",
            "tagging",
            "torrent",
            "restore",
            "cors",
            "lifecycle",
            "encryption",
        ] {
            let q = vec![(sub.to_owned(), String::new())];
            let err =
                check_unsupported_subresources_and_headers(&q, &HeaderMap::new()).unwrap_err();
            assert_eq!(err.status, 501, "subresource {sub}");
            assert_eq!(err.code, "NotImplemented");
        }

        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-amz-server-side-encryption", HeaderValue::from_static("AES256"));
        assert_eq!(
            check_unsupported_subresources_and_headers(&[], &hdrs)
                .unwrap_err()
                .status,
            501
        );

        let mut acl_hdrs = HeaderMap::new();
        acl_hdrs.insert("x-amz-acl", HeaderValue::from_static("public-read"));
        assert_eq!(
            check_unsupported_subresources_and_headers(&[], &acl_hdrs)
                .unwrap_err()
                .status,
            501
        );

        let mut private_acl_hdrs = HeaderMap::new();
        private_acl_hdrs.insert("x-amz-acl", HeaderValue::from_static("private"));
        assert!(check_unsupported_subresources_and_headers(&[], &private_acl_hdrs).is_ok());

        let mut bofc_acl = HeaderMap::new();
        bofc_acl.insert(
            "x-amz-acl",
            HeaderValue::from_static("bucket-owner-full-control"),
        );
        assert!(check_unsupported_subresources_and_headers(&[], &bofc_acl).is_ok());

        for (hdr, ok_val, bad_val) in [
            ("x-oss-object-acl", "default", "public-read"),
            ("x-oss-object-acl", "private", "public-read-write"),
            ("x-cos-acl", "default", "public-read"),
            ("x-cos-acl", "private", "public-read-write"),
            ("x-bce-acl", "private", "public-read"),
            ("x-bce-acl", "default", "public-read-write"),
        ] {
            let mut h_ok = HeaderMap::new();
            h_ok.insert(
                HeaderName::from_bytes(hdr.as_bytes()).unwrap(),
                HeaderValue::from_static(ok_val),
            );
            assert!(
                check_unsupported_subresources_and_headers(&[], &h_ok).is_ok(),
                "{hdr}: {ok_val} should be allowed"
            );

            let mut h_bad = HeaderMap::new();
            h_bad.insert(
                HeaderName::from_bytes(hdr.as_bytes()).unwrap(),
                HeaderValue::from_static(bad_val),
            );
            let err = check_unsupported_subresources_and_headers(&[], &h_bad).unwrap_err();
            assert_eq!(err.status, 501, "{hdr}: {bad_val} should return 501");
            assert_eq!(err.code, "NotImplemented");
        }
    }

    #[test]
    fn strips_aws_chunked_from_content_encoding_and_normalizes_vendor_headers() {
        assert_eq!(sanitize_content_encoding("aws-chunked"), None);
        assert_eq!(sanitize_content_encoding("AWS-CHUNKED"), None);
        assert_eq!(
            sanitize_content_encoding("aws-chunked, gzip"),
            Some("gzip".to_owned())
        );
        assert_eq!(
            sanitize_content_encoding("gzip, aws-chunked, br"),
            Some("gzip, br".to_owned())
        );
        assert_eq!(sanitize_content_encoding("gzip"), Some("gzip".to_owned()));

        // Bare `aws-chunked` must NOT be persisted into xattrs.
        let mut h_bare = HeaderMap::new();
        h_bare.insert(header::CONTENT_ENCODING, HeaderValue::from_static("aws-chunked"));
        let x_bare = extract_s3_xattrs_from_headers(&h_bare).unwrap();
        assert!(!x_bare.contains_key("user.s3-content-encoding"));

        // Combined `aws-chunked, gzip` persists only `gzip` + vendor user metadata & storage class.
        let mut h_combo = HeaderMap::new();
        h_combo.insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_static("aws-chunked, gzip"),
        );
        h_combo.insert("x-amz-meta-a", HeaderValue::from_static("1"));
        h_combo.insert("x-oss-meta-b", HeaderValue::from_static("2"));
        h_combo.insert("x-cos-meta-c", HeaderValue::from_static("3"));
        h_combo.insert("x-bce-meta-d", HeaderValue::from_static("4"));
        h_combo.insert("x-oss-storage-class", HeaderValue::from_static("IA"));
        let x_combo = extract_s3_xattrs_from_headers(&h_combo).unwrap();
        assert_eq!(
            x_combo.get("user.s3-content-encoding").map(String::as_str),
            Some("gzip")
        );
        assert_eq!(x_combo.get("user.s3-meta.a").map(String::as_str), Some("1"));
        assert_eq!(x_combo.get("user.s3-meta.b").map(String::as_str), Some("2"));
        assert_eq!(x_combo.get("user.s3-meta.c").map(String::as_str), Some("3"));
        assert_eq!(x_combo.get("user.s3-meta.d").map(String::as_str), Some("4"));
        assert_eq!(
            x_combo.get("user.s3-storage-class").map(String::as_str),
            Some("IA")
        );
    }

    #[test]
    fn part_number_range_guards_underflow_and_supports_rle_part_sizes() {
        // Empty single-part object -> 416 InvalidRange (no underflow).
        let err = resolve_part_number_range("1", &[], 0).unwrap_err();
        assert_eq!(err.status, 416);
        assert_eq!(err.code, "InvalidRange");

        // Empty multipart object -> 416 InvalidRange.
        let err = resolve_part_number_range("1", &[1024], 0).unwrap_err();
        assert_eq!(err.status, 416);
        assert_eq!(err.code, "InvalidRange");

        // Zero-length part -> 416 InvalidRange.
        let err = resolve_part_number_range("1", &[0, 1024], 1024).unwrap_err();
        assert_eq!(err.status, 416);

        // Stale part_sizes whose offset >= total_size -> 416 InvalidRange (no panic/underflow).
        let err = resolve_part_number_range("2", &[100, 100], 50).unwrap_err();
        assert_eq!(err.status, 416);
        assert_eq!(err.code, "InvalidRange");

        // Overflowing part sizes -> 416 InvalidRange (checked_add).
        let err = resolve_part_number_range("2", &[u64::MAX, 10], 1000).unwrap_err();
        assert_eq!(err.status, 416);

        // Valid multipart part range.
        let (st, off, len, cr) = resolve_part_number_range("2", &[100, 250, 50], 400).unwrap();
        assert_eq!(st, StatusCode::PARTIAL_CONTENT);
        assert_eq!(off, 100);
        assert_eq!(len, 250);
        assert_eq!(cr.as_deref(), Some("bytes 100-349/400"));

        // RLE and CSV xattr decoding via `parse_part_sizes_xattr`.
        let mut xattrs_rle = BTreeMap::new();
        xattrs_rle.insert(
            "user.s3-part-sizes".to_owned(),
            "rle:5242880x4095,1024".to_owned(),
        );
        let decoded = parse_part_sizes_xattr(&xattrs_rle);
        assert_eq!(decoded.len(), 4096);
        assert_eq!(decoded[0], 5_242_880);
        assert_eq!(decoded[4094], 5_242_880);
        assert_eq!(decoded[4095], 1024);

        let mut xattrs_csv = BTreeMap::new();
        xattrs_csv.insert("user.s3-part-sizes".to_owned(), "5242880,1024".to_owned());
        assert_eq!(parse_part_sizes_xattr(&xattrs_csv), vec![5_242_880, 1024]);
    }

    #[test]
    fn vhost_location_and_response_overrides_and_healthz_auth_bypass() {
        assert_eq!(
            build_object_location(Some("mybkt.s3.example.com"), true, "mybkt", "dir/a b.bin"),
            "http://mybkt.s3.example.com/dir/a%20b.bin"
        );
        assert_eq!(
            build_object_location(Some("127.0.0.1:19940"), false, "mybkt", "dir/a b.bin"),
            "http://127.0.0.1:19940/mybkt/dir/a%20b.bin"
        );

        let anon_err = parse_and_validate_response_overrides(
            &[("response-content-type".to_owned(), "text/plain".to_owned())],
            true,
        )
        .err()
        .expect("anonymous response override must fail");
        assert_eq!(anon_err.status, 400);
        assert_eq!(anon_err.code, "InvalidRequest");

        let bad_val = parse_and_validate_response_overrides(
            &[("response-content-type".to_owned(), "text/plain\r\nX-Inject: 1".to_owned())],
            false,
        )
        .err()
        .expect("invalid header value must fail");
        assert_eq!(bad_val.status, 400);
        assert_eq!(bad_val.code, "InvalidArgument");

        let bos_ov = parse_and_validate_response_overrides(
            &[("responseContentType".to_owned(), "application/json".to_owned())],
            false,
        )
        .unwrap();
        assert_eq!(
            bos_ov.content_type.unwrap().to_str().unwrap(),
            "application/json"
        );

        assert!(has_auth_query_params("X-Amz-Signature=abc"));
        assert!(has_auth_query_params("OSSAccessKeyId=k&Signature=s"));
        assert!(has_auth_query_params("AWSAccessKeyId=k&Signature=s"));
        assert!(has_auth_query_params("x-oss-signature-version=OSS4-HMAC-SHA256"));
        assert!(has_auth_query_params("q-sign-algorithm=sha1&q-signature=abc"));
        assert!(has_auth_query_params("authorization=bce-auth-v1%2Fk"));
        assert!(!has_auth_query_params("format=prometheus"));
    }

    // ========================================================================
    // Full In-Process Handler Tests (AWS SigV4, Alibaba OSS, Tencent COS, Baidu BOS)
    // ========================================================================

    mod handler_e2e_tests {
        use super::*;
        use crate::addressing::{canonical_query_string, uri_encode};
        use crate::auth::{sign_sigv4_headers, EMPTY_SHA256};
        use crate::checksum::{crc64_ecma, hmac_sha1, Sha1};
        use crate::config::{AnonymousRule, S3CredentialConfig, S3GatewayConfig};
        use dtfs_core::direct::{
            DirectCheckDigestsReply, DirectCheckDigestsRequest, DirectObjectLoc,
            DirectReadExtent, DirectReadPlan, DirectReadPlanBatchReply, DirectReadPlanBatchRequest,
            DirectS3BucketInfo, DirectS3CopyObjectRequest, DirectS3DeleteObjectReply,
            DirectS3DeleteObjectRequest, DirectS3DeleteObjectsReply, DirectS3DeleteObjectsRequest,
            DirectS3DeleteResult, DirectS3ListBucketsReply, DirectS3ListItem,
            DirectS3ListObjectsReply, DirectS3ListObjectsRequest, DirectS3PublishObjectReply,
            DirectS3PublishObjectRequest, DirectS3StatPathReply, DirectS3StatPathRequest,
            DirectStorageLayout, DirectUploadLeaseReply,
        };
        use dtfs_core::model::{Stat, CHUNK};
        use hmac::{Hmac, Mac};
        use hyper::server::conn::Http as ServerHttp;
        use hyper::service::service_fn;
        use serde_json::Value;
        use sha2::{Digest, Sha256};
        use std::convert::Infallible;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Mutex;
        use time::OffsetDateTime;
        use tokio::net::TcpListener;

        const TEST_AK: &str = "DTFS_HANDLER_TEST_AK01";
        const TEST_SK: &str = "dtfs-handler-test-secret-key-0123456789";

        #[derive(Clone)]
        struct MockObj {
            ino: u64,
            size: u64,
            mtime_ns: u64,
            etag: String,
            xattrs: BTreeMap<String, String>,
            chunks: Vec<dtfs_core::direct::DirectS3ChunkRef>,
        }

        struct MockState {
            next_ino: u64,
            next_lease: u64,
            buckets: BTreeMap<String, u64>,
            objects: BTreeMap<String, MockObj>,
            packs: BTreeMap<String, DirectObjectLoc>,
            layout: DirectStorageLayout,
            stat_calls: AtomicU64,
            read_plan_calls: AtomicU64,
        }

        struct MockTempDir(std::path::PathBuf);
        impl MockTempDir {
            fn new(tag: &str) -> Self {
                let p = std::env::temp_dir().join(format!(
                    "dtfs-s3-handler-ut-{tag}-{}-{}",
                    std::process::id(),
                    rand::random::<u32>()
                ));
                std::fs::create_dir_all(&p).unwrap();
                Self(p)
            }
        }
        impl Drop for MockTempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        async fn spawn_mock_meta_server(
            obj_dir: &std::path::Path,
        ) -> (String, Arc<Mutex<MockState>>, tokio::task::JoinHandle<()>) {
            let layout = DirectStorageLayout {
                layout_epoch: 1,
                chunk_bytes: CHUNK,
                max_pack_bytes: 8 * 1024 * 1024,
                gc_grace_seconds: 3600,
                metadata_only: true,
                targets: Vec::new(),
                local_backend: Some(obj_dir.to_string_lossy().into_owned()),
            };
            let mut buckets = BTreeMap::new();
            buckets.insert("mybkt".to_owned(), 1_700_000_000_000_000_000u64);
            let state = Arc::new(Mutex::new(MockState {
                next_ino: 100,
                next_lease: 1,
                buckets,
                objects: BTreeMap::new(),
                packs: BTreeMap::new(),
                layout,
                stat_calls: AtomicU64::new(0),
                read_plan_calls: AtomicU64::new(0),
            }));

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let st_loop = Arc::clone(&state);
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let st = Arc::clone(&st_loop);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Body>| {
                            let st = Arc::clone(&st);
                            async move { Ok::<_, Infallible>(handle_mock_meta(st, req).await) }
                        });
                        let _ = ServerHttp::new().serve_connection(stream, svc).await;
                    });
                }
            });
            (format!("http://{addr}"), state, handle)
        }

        async fn handle_mock_meta(
            state: Arc<Mutex<MockState>>,
            req: Request<Body>,
        ) -> Response<Body> {
            let path = req.uri().path().to_owned();
            let body_bytes = hyper::body::to_bytes(req.into_body())
                .await
                .unwrap_or_default();
            let mut st = state.lock().unwrap();
            let ok_json = |val: Vec<u8>| {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(val))
                    .unwrap()
            };
            match path.as_str() {
                "/api/v1/direct/layout" => ok_json(serde_json::to_vec(&st.layout).unwrap()),
                "/api/v1/direct/check-digests" => {
                    let _r: DirectCheckDigestsRequest =
                        serde_json::from_slice(&body_bytes).unwrap();
                    ok_json(
                        serde_json::to_vec(&DirectCheckDigestsReply {
                            durable: Vec::new(),
                        })
                        .unwrap(),
                    )
                }
                p if p.starts_with("/api/v1/direct/upload-lease") => {
                    let lid = format!("lease-{}", st.next_lease);
                    st.next_lease += 1;
                    ok_json(
                        serde_json::to_vec(&DirectUploadLeaseReply {
                            lease_id: lid,
                            expires_at_ns: now_ns() + 300_000_000_000,
                            pinned_keys: 1,
                        })
                        .unwrap(),
                    )
                }
                "/api/v1/direct/s3/list-buckets" => {
                    let buckets = st
                        .buckets
                        .iter()
                        .map(|(name, &ctime_ns)| DirectS3BucketInfo {
                            name: name.clone(),
                            ino: 10,
                            ctime_ns,
                            mtime_ns: ctime_ns,
                        })
                        .collect();
                    ok_json(
                        serde_json::to_vec(&DirectS3ListBucketsReply {
                            buckets,
                            coherence_seq: 1,
                        })
                        .unwrap(),
                    )
                }
                "/api/v1/direct/s3/stat-path" => {
                    st.stat_calls.fetch_add(1, Ordering::Relaxed);
                    let r: DirectS3StatPathRequest = serde_json::from_slice(&body_bytes).unwrap();
                    let bkt = r.path.trim_start_matches('/');
                    if !bkt.contains('/') && st.buckets.contains_key(bkt) {
                        let ctime = st.buckets[bkt];
                        let stat = Stat {
                            ino: 10,
                            kind: Kind::Dir,
                            mode: 0o755,
                            uid: 1000,
                            gid: 1000,
                            size: 0,
                            atime_ns: ctime,
                            mtime_ns: ctime,
                            ctime_ns: ctime,
                            nlink: 2,
                            rdev: 0,
                        };
                        return ok_json(
                            serde_json::to_vec(&DirectS3StatPathReply {
                                exists: true,
                                stat: Some(stat),
                                etag: None,
                                dir_marker: false,
                                xattrs: BTreeMap::new(),
                                coherence_seq: 1,
                            })
                            .unwrap(),
                        );
                    }
                    if let Some(obj) = st.objects.get(&r.path) {
                        let stat = Stat {
                            ino: obj.ino,
                            kind: Kind::File,
                            mode: 0o644,
                            uid: 1000,
                            gid: 1000,
                            size: obj.size,
                            atime_ns: obj.mtime_ns,
                            mtime_ns: obj.mtime_ns,
                            ctime_ns: obj.mtime_ns,
                            nlink: 1,
                            rdev: 0,
                        };
                        return ok_json(
                            serde_json::to_vec(&DirectS3StatPathReply {
                                exists: true,
                                stat: Some(stat),
                                etag: Some(obj.etag.clone()),
                                dir_marker: false,
                                xattrs: if r.need_xattrs {
                                    obj.xattrs.clone()
                                } else {
                                    BTreeMap::new()
                                },
                                coherence_seq: 1,
                            })
                            .unwrap(),
                        );
                    }
                    ok_json(
                        serde_json::to_vec(&DirectS3StatPathReply {
                            exists: false,
                            stat: None,
                            etag: None,
                            dir_marker: false,
                            xattrs: BTreeMap::new(),
                            coherence_seq: 1,
                        })
                        .unwrap(),
                    )
                }
                "/api/v1/direct/s3/publish-object" => {
                    let r: DirectS3PublishObjectRequest =
                        serde_json::from_slice(&body_bytes).unwrap();
                    for p in &r.packs {
                        for m in &p.members {
                            st.packs.insert(
                                m.id.clone(),
                                DirectObjectLoc::Packed {
                                    digest: m.id.clone(),
                                    pack: p.pack.clone(),
                                    pack_offset: m.offset,
                                    pack_len: m.len,
                                },
                            );
                        }
                    }
                    let ino = st.next_ino;
                    st.next_ino += 1;
                    let mtime_ns = now_ns();
                    let etag = format!("\"{ino:x}-1-{:x}\"", r.total_size);
                    let obj = MockObj {
                        ino,
                        size: r.total_size,
                        mtime_ns,
                        etag: etag.clone(),
                        xattrs: r.xattrs,
                        chunks: r.chunks,
                    };
                    st.objects.insert(r.path, obj);
                    let stat = Stat {
                        ino,
                        kind: Kind::File,
                        mode: 0o644,
                        uid: 1000,
                        gid: 1000,
                        size: r.total_size,
                        atime_ns: mtime_ns,
                        mtime_ns,
                        ctime_ns: mtime_ns,
                        nlink: 1,
                        rdev: 0,
                    };
                    ok_json(
                        serde_json::to_vec(&DirectS3PublishObjectReply {
                            precondition_status: 0,
                            precondition_code: None,
                            precondition_message: None,
                            stat: Some(stat),
                            etag: Some(etag),
                            coherence_seq: 1,
                        })
                        .unwrap(),
                    )
                }
                "/api/v1/direct/s3/copy-object" => {
                    let r: DirectS3CopyObjectRequest =
                        serde_json::from_slice(&body_bytes).unwrap();
                    if r.source_path == r.target_path && r.metadata_directive == "COPY" {
                        return Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(Body::from(
                                "{\"code\":22,\"message\":\"cannot copy an object to itself\"}",
                            ))
                            .unwrap();
                    }
                    let Some(src) = st.objects.get(&r.source_path).cloned() else {
                        return Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::from("{\"code\":2,\"message\":\"missing\"}"))
                            .unwrap();
                    };
                    let new_xattrs = if r.metadata_directive == "REPLACE" {
                        r.xattrs
                    } else {
                        src.xattrs.clone()
                    };
                    let ino = st.next_ino;
                    st.next_ino += 1;
                    let mtime_ns = now_ns();
                    let etag = format!("\"{ino:x}-1-{:x}\"", src.size);
                    st.objects.insert(
                        r.target_path,
                        MockObj {
                            ino,
                            size: src.size,
                            mtime_ns,
                            etag: etag.clone(),
                            xattrs: new_xattrs,
                            chunks: src.chunks,
                        },
                    );
                    let stat = Stat {
                        ino,
                        kind: Kind::File,
                        mode: 0o644,
                        uid: 1000,
                        gid: 1000,
                        size: src.size,
                        atime_ns: mtime_ns,
                        mtime_ns,
                        ctime_ns: mtime_ns,
                        nlink: 1,
                        rdev: 0,
                    };
                    ok_json(
                        serde_json::to_vec(&DirectS3PublishObjectReply {
                            precondition_status: 0,
                            precondition_code: None,
                            precondition_message: None,
                            stat: Some(stat),
                            etag: Some(etag),
                            coherence_seq: 2,
                        })
                        .unwrap(),
                    )
                }
                "/api/v1/direct/s3/list-objects" => {
                    let r: DirectS3ListObjectsRequest =
                        serde_json::from_slice(&body_bytes).unwrap();
                    let root_prefix = format!("{}/", r.root_path.trim_end_matches('/'));
                    let mut items = Vec::new();
                    for (full, obj) in &st.objects {
                        if let Some(key) = full.strip_prefix(&root_prefix) {
                            if key.starts_with(&r.prefix) && key > r.after.as_str() {
                                items.push(DirectS3ListItem {
                                    key: key.to_owned(),
                                    is_prefix: false,
                                    ino: obj.ino,
                                    generation: 1,
                                    size: obj.size,
                                    mtime_ns: obj.mtime_ns,
                                    etag: obj.etag.clone(),
                                    owner_uid: 1000,
                                });
                            }
                        }
                    }
                    items.truncate(r.max_keys);
                    ok_json(
                        serde_json::to_vec(&DirectS3ListObjectsReply {
                            items,
                            is_truncated: false,
                            next_after: None,
                            coherence_seq: 2,
                        })
                        .unwrap(),
                    )
                }
                "/api/v1/direct/s3/delete-object" => {
                    let r: DirectS3DeleteObjectRequest =
                        serde_json::from_slice(&body_bytes).unwrap();
                    let deleted = st.objects.remove(&r.path).is_some();
                    ok_json(
                        serde_json::to_vec(&DirectS3DeleteObjectReply {
                            deleted,
                            coherence_seq: 3,
                        })
                        .unwrap(),
                    )
                }
                "/api/v1/direct/s3/delete-objects" => {
                    let r: DirectS3DeleteObjectsRequest =
                        serde_json::from_slice(&body_bytes).unwrap();
                    let mut results = Vec::new();
                    for key in r.keys {
                        let full = format!("{}/{}", r.root_path.trim_end_matches('/'), key);
                        st.objects.remove(&full);
                        results.push(DirectS3DeleteResult {
                            key,
                            errno: 0,
                            message: String::new(),
                        });
                    }
                    ok_json(
                        serde_json::to_vec(&DirectS3DeleteObjectsReply {
                            results,
                            coherence_seq: 4,
                        })
                        .unwrap(),
                    )
                }
                "/api/v1/direct/read-plan-batch" => {
                    st.read_plan_calls.fetch_add(1, Ordering::Relaxed);
                    let batch: DirectReadPlanBatchRequest =
                        serde_json::from_slice(&body_bytes).unwrap();
                    let mut plans = Vec::new();
                    for r in batch.reads {
                        let obj = st.objects.values().find(|o| o.ino == r.ino).cloned();
                        if let Some(obj) = obj {
                            let mut extents = Vec::new();
                            let mut cur = 0u64;
                            let end = (r.offset + r.size as u64).min(obj.size);
                            for c in &obj.chunks {
                                let c_end = cur + c.chunk_len as u64;
                                if c_end > r.offset && cur < end {
                                    let inside = r.offset.saturating_sub(cur) as usize;
                                    let take = (end.min(c_end) - r.offset.max(cur)) as usize;
                                    extents.push(DirectReadExtent {
                                        chunk_index: c.chunk_index,
                                        extent_size: c.chunk_len as usize,
                                        inside_offset: inside,
                                        len: take,
                                        base: st.packs.get(&c.digest).cloned(),
                                        overlay: None,
                                        overlay_pages: Vec::new(),
                                    });
                                }
                                cur = c_end;
                            }
                            plans.push(DirectReadPlan {
                                ino: r.ino,
                                errno: 0,
                                file_size: obj.size,
                                generation: 1,
                                read_size: end.saturating_sub(r.offset) as usize,
                                extents,
                            });
                        } else {
                            plans.push(DirectReadPlan {
                                ino: r.ino,
                                errno: libc::ENOENT,
                                file_size: 0,
                                generation: 0,
                                read_size: 0,
                                extents: Vec::new(),
                            });
                        }
                    }
                    ok_json(serde_json::to_vec(&DirectReadPlanBatchReply { plans }).unwrap())
                }
                _ => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Body::empty())
                    .unwrap(),
            }
        }

        fn make_test_ctx(meta_url: String) -> Arc<HandlerContext> {
            let mut cfg = S3GatewayConfig::default();
            cfg.meta_endpoint = meta_url;
            cfg.region = "us-east-1".into();
            cfg.virtual_host_domains = vec!["s3.example.com".into()];
            cfg.admin_bearer_token = Some("admin-tok".into());
            cfg.credentials.push(S3CredentialConfig {
                access_key: TEST_AK.into(),
                secret_key_env: None,
                secret_key: Some(TEST_SK.into()),
                uid: 1000,
                gid: 1000,
                groups: vec![],
                dtfs_bearer_token_env: None,
                dtfs_bearer_token: Some("user-tok".into()),
                is_admin: false,
            });
            cfg.anonymous_rules.push(AnonymousRule {
                bucket: "mybkt".into(),
                prefix: "public/".into(),
                uid: 65534,
                gid: 65534,
                groups: vec![],
                dtfs_bearer_token_env: None,
                dtfs_bearer_token: Some("anon-tok".into()),
            });
            let resolved = Arc::new(cfg.resolve_credentials().unwrap());
            let metrics = Arc::new(S3Metrics::new());
            let meta = Arc::new(MetaClient::from_resolved(&resolved).unwrap());
            let data_plane = Arc::new(DataPlane::new(
                Arc::clone(&resolved),
                Arc::clone(&meta),
                Arc::clone(&metrics),
            ));
            let multipart = Arc::new(
                MultipartManager::new(
                    Arc::clone(&data_plane),
                    Arc::clone(&metrics),
                    16,
                    std::time::Duration::from_secs(3600),
                )
                .with_min_part_size(4),
            );
            Arc::new(HandlerContext {
                config: resolved,
                meta,
                data_plane,
                multipart,
                metrics,
            })
        }

        fn sign_sigv4_req(
            method: Method,
            uri: &str,
            extra: &[(&str, &str)],
            body: Vec<u8>,
        ) -> Request<Body> {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:19940"));
            for (k, v) in extra {
                headers.insert(
                    HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    HeaderValue::from_str(v).unwrap(),
                );
            }
            let payload_hash = hex::encode(Sha256::digest(&body));
            sign_sigv4_headers(
                method.as_str(),
                uri,
                &mut headers,
                &payload_hash,
                TEST_AK,
                TEST_SK,
                "us-east-1",
                OffsetDateTime::now_utc(),
            )
            .unwrap();
            let mut rb = Request::builder().method(method).uri(uri);
            *rb.headers_mut().unwrap() = headers;
            rb.body(Body::from(body)).unwrap()
        }

        fn sign_oss_v1_req(
            method: Method,
            uri: &str,
            canonical_res: &str,
            extra: &[(&str, &str)],
            body: Vec<u8>,
        ) -> Request<Body> {
            let date = xml::http_date(now_ns());
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:19940"));
            headers.insert(header::DATE, HeaderValue::from_str(&date).unwrap());
            let mut ct = "";
            let mut oss_hdrs: BTreeMap<String, String> = BTreeMap::new();
            for (k, v) in extra {
                let kl = k.to_ascii_lowercase();
                headers.insert(
                    HeaderName::from_bytes(kl.as_bytes()).unwrap(),
                    HeaderValue::from_str(v).unwrap(),
                );
                if kl == "content-type" {
                    ct = v;
                }
                if kl.starts_with("x-oss-") {
                    oss_hdrs.insert(kl, v.trim().to_owned());
                }
            }
            let mut can_oss = String::new();
            for (k, v) in &oss_hdrs {
                can_oss.push_str(k);
                can_oss.push(':');
                can_oss.push_str(v);
                can_oss.push('\n');
            }
            let sts = format!("{}\n\n{ct}\n{date}\n{can_oss}{canonical_res}", method.as_str());
            let sig = STANDARD.encode(hmac_sha1(TEST_SK.as_bytes(), sts.as_bytes()));
            headers.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("OSS {TEST_AK}:{sig}")).unwrap(),
            );
            let mut rb = Request::builder().method(method).uri(uri);
            *rb.headers_mut().unwrap() = headers;
            rb.body(Body::from(body)).unwrap()
        }

        fn sign_cos_req(
            method: Method,
            uri: &str,
            extra: &[(&str, &str)],
            body: Vec<u8>,
        ) -> Request<Body> {
            let now_s = OffsetDateTime::now_utc().unix_timestamp();
            let key_time = format!("{};{}", now_s - 60, now_s + 600);
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:19940"));
            let mut signed_hdrs: BTreeMap<String, String> = BTreeMap::new();
            signed_hdrs.insert("host".to_owned(), "127.0.0.1:19940".to_owned());
            for (k, v) in extra {
                let kl = k.to_ascii_lowercase();
                headers.insert(
                    HeaderName::from_bytes(kl.as_bytes()).unwrap(),
                    HeaderValue::from_str(v).unwrap(),
                );
                signed_hdrs.insert(kl, v.trim().to_owned());
            }
            let (path_only, _) = uri.split_once('?').unwrap_or((uri, ""));
            let hdr_list = signed_hdrs.keys().cloned().collect::<Vec<_>>().join(";");
            let http_hdrs = signed_hdrs
                .iter()
                .map(|(k, v)| format!("{k}={}", uri_encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            let http_str = format!(
                "{}\n{}\n\n{http_hdrs}\n",
                method.as_str().to_ascii_lowercase(),
                path_only
            );
            let sign_key = hex::encode(hmac_sha1(TEST_SK.as_bytes(), key_time.as_bytes()));
            let http_sha1 = hex::encode(Sha1::digest(http_str.as_bytes()));
            let sts = format!("sha1\n{key_time}\n{http_sha1}\n");
            let sig = hex::encode(hmac_sha1(sign_key.as_bytes(), sts.as_bytes()));
            let auth = format!(
                "q-sign-algorithm=sha1&q-ak={TEST_AK}&q-sign-time={key_time}&q-key-time={key_time}&q-header-list={hdr_list}&q-url-param-list=&q-signature={sig}"
            );
            headers.insert(header::AUTHORIZATION, HeaderValue::from_str(&auth).unwrap());
            let mut rb = Request::builder().method(method).uri(uri);
            *rb.headers_mut().unwrap() = headers;
            rb.body(Body::from(body)).unwrap()
        }

        fn sign_bos_req(
            method: Method,
            uri: &str,
            extra: &[(&str, &str)],
            body: Vec<u8>,
        ) -> Request<Body> {
            let now = OffsetDateTime::now_utc();
            let ts = format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                now.year(),
                u8::from(now.month()),
                now.day(),
                now.hour(),
                now.minute(),
                now.second()
            );
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:19940"));
            headers.insert("x-bce-date", HeaderValue::from_str(&ts).unwrap());
            for (k, v) in extra {
                let kl = k.to_ascii_lowercase();
                headers.insert(
                    HeaderName::from_bytes(kl.as_bytes()).unwrap(),
                    HeaderValue::from_str(v).unwrap(),
                );
            }
            let (path_only, raw_q) = uri.split_once('?').unwrap_or((uri, ""));
            let parsed_q = parse_raw_query(raw_q).unwrap();
            let can_q = canonical_query_string(&parsed_q);
            let auth_prefix = format!("bce-auth-v1/{TEST_AK}/{ts}/1800");
            let mut mac_k = Hmac::<Sha256>::new_from_slice(TEST_SK.as_bytes()).unwrap();
            mac_k.update(auth_prefix.as_bytes());
            let signing_key = hex::encode(mac_k.finalize().into_bytes());
            let can_req = format!(
                "{}\n{}\n{can_q}\nhost:{}",
                method.as_str(),
                path_only,
                uri_encode("127.0.0.1:19940")
            );
            let mut mac_s = Hmac::<Sha256>::new_from_slice(signing_key.as_bytes()).unwrap();
            mac_s.update(can_req.as_bytes());
            let sig = hex::encode(mac_s.finalize().into_bytes());
            let auth = format!("{auth_prefix}/host/{sig}");
            headers.insert(header::AUTHORIZATION, HeaderValue::from_str(&auth).unwrap());
            let mut rb = Request::builder().method(method).uri(uri);
            *rb.headers_mut().unwrap() = headers;
            rb.body(Body::from(body)).unwrap()
        }

        async fn resp_text(resp: Response<Body>) -> (StatusCode, HeaderMap, String) {
            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = hyper::body::to_bytes(resp.into_body()).await.unwrap();
            (status, headers, String::from_utf8_lossy(&bytes).into_owned())
        }

        #[tokio::test]
        async fn end_to_end_p0_p1_and_multicloud_oss_cos_bos_handler() {
            let tmp = MockTempDir::new("mc");
            let (meta_url, state, server_handle) = spawn_mock_meta_server(&tmp.0).await;
            let ctx = make_test_ctx(meta_url);

            // 1. AWS SigV4: aws-chunked stripped from Content-Encoding + HEAD 206 no checksum leak
            let payload = b"hello-s3-checksum-payload".to_vec();
            let sha_b64 = ChecksumAlgorithm::Sha256.hash_base64(&payload);
            let put_req = sign_sigv4_req(
                Method::PUT,
                "/mybkt/chk.bin",
                &[
                    ("content-encoding", "aws-chunked, gzip"),
                    ("x-amz-checksum-sha256", &sha_b64),
                    ("x-amz-meta-orig", "yes"),
                ],
                payload.clone(),
            );
            let (st, hdrs, _) = resp_text(handle_s3_request(Arc::clone(&ctx), put_req).await).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(hdrs["x-amz-checksum-sha256"], sha_b64.as_str());

            // HEAD 200 OK returns cleaned Content-Encoding="gzip" and checksum header.
            let head_200 = sign_sigv4_req(Method::HEAD, "/mybkt/chk.bin", &[], Vec::new());
            let (st, hdrs, _) =
                resp_text(handle_s3_request(Arc::clone(&ctx), head_200).await).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(hdrs[header::CONTENT_ENCODING], "gzip");
            assert_eq!(hdrs["x-amz-checksum-sha256"], sha_b64.as_str());

            // HEAD 206 Partial Content MUST NOT leak `x-amz-checksum-*`!
            let head_206 = sign_sigv4_req(
                Method::HEAD,
                "/mybkt/chk.bin",
                &[("range", "bytes=0-4")],
                Vec::new(),
            );
            let (st, hdrs, _) =
                resp_text(handle_s3_request(Arc::clone(&ctx), head_206).await).await;
            assert_eq!(st, StatusCode::PARTIAL_CONTENT);
            assert!(
                hdrs.get("x-amz-checksum-sha256").is_none(),
                "HEAD 206 must not leak x-amz-checksum-sha256"
            );

            // Empty object `?partNumber=1` -> 416 InvalidRange (no underflow).
            let put_empty = sign_sigv4_req(Method::PUT, "/mybkt/empty.bin", &[], Vec::new());
            assert_eq!(
                handle_s3_request(Arc::clone(&ctx), put_empty).await.status(),
                StatusCode::OK
            );
            let get_empty_p1 = sign_sigv4_req(
                Method::GET,
                "/mybkt/empty.bin?partNumber=1",
                &[],
                Vec::new(),
            );
            let (st, _, body) =
                resp_text(handle_s3_request(Arc::clone(&ctx), get_empty_p1).await).await;
            assert_eq!(st, StatusCode::RANGE_NOT_SATISFIABLE);
            assert!(body.contains("<Code>InvalidRange</Code>"));

            // Self-copy with `COPY` + `x-amz-storage-class: STANDARD_IA` succeeds & preserves metadata!
            let self_sc = sign_sigv4_req(
                Method::PUT,
                "/mybkt/chk.bin",
                &[
                    ("x-amz-copy-source", "/mybkt/chk.bin"),
                    ("x-amz-metadata-directive", "COPY"),
                    ("x-amz-storage-class", "STANDARD_IA"),
                ],
                Vec::new(),
            );
            let (st, hdrs, body) =
                resp_text(handle_s3_request(Arc::clone(&ctx), self_sc).await).await;
            assert_eq!(st, StatusCode::OK, "self-copy with storage-class failed: {body}");
            assert!(body.contains(&format!("<ChecksumSHA256>{sha_b64}</ChecksumSHA256>")));
            assert!(hdrs.contains_key(header::ETAG));
            let head_after_sc = sign_sigv4_req(Method::HEAD, "/mybkt/chk.bin", &[], Vec::new());
            let (st, hdrs, _) =
                resp_text(handle_s3_request(Arc::clone(&ctx), head_after_sc).await).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(hdrs["x-amz-storage-class"], "STANDARD_IA");
            assert_eq!(hdrs["x-amz-meta-orig"], "yes");
            assert_eq!(hdrs["x-amz-checksum-sha256"], sha_b64.as_str());

            // CopyObject REPLACE preserves internal checksums & CRC64-ECMA while replacing user meta.
            let cp_rep = sign_sigv4_req(
                Method::PUT,
                "/mybkt/chk-rep.bin",
                &[
                    ("x-amz-copy-source", "/mybkt/chk.bin"),
                    ("x-amz-metadata-directive", "REPLACE"),
                    ("x-amz-meta-new", "replaced"),
                ],
                Vec::new(),
            );
            assert_eq!(
                handle_s3_request(Arc::clone(&ctx), cp_rep).await.status(),
                StatusCode::OK
            );
            let head_rep = sign_sigv4_req(Method::HEAD, "/mybkt/chk-rep.bin", &[], Vec::new());
            let (st, hdrs, _) =
                resp_text(handle_s3_request(Arc::clone(&ctx), head_rep).await).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(hdrs["x-amz-meta-new"], "replaced");
            assert!(hdrs.get("x-amz-meta-orig").is_none());
            assert_eq!(hdrs["x-amz-checksum-sha256"], sha_b64.as_str());

            // Anonymous GET with `response-content-type` fails with 400 BEFORE touching meta/data_plane!
            let stats_before = state.lock().unwrap().stat_calls.load(Ordering::Relaxed);
            let anon_req = Request::builder()
                .method(Method::GET)
                .uri("/mybkt/public/file.txt?response-content-type=text/plain")
                .header(header::HOST, "127.0.0.1:19940")
                .body(Body::empty())
                .unwrap();
            let (st, _, body) =
                resp_text(handle_s3_request(Arc::clone(&ctx), anon_req).await).await;
            assert_eq!(st, StatusCode::BAD_REQUEST);
            assert!(body.contains("<Code>InvalidRequest</Code>"));
            assert_eq!(
                state.lock().unwrap().stat_calls.load(Ordering::Relaxed),
                stats_before,
                "response-* override validation must run before stat/BOS prefetch"
            );

            // ListParts with `encoding-type=url` encodes key with space!
            let init_lp = sign_sigv4_req(
                Method::POST,
                "/mybkt/dir/a%20b.bin?uploads",
                &[],
                Vec::new(),
            );
            let (st, _, init_xml) =
                resp_text(handle_s3_request(Arc::clone(&ctx), init_lp).await).await;
            assert_eq!(st, StatusCode::OK);
            let uid_lp = init_xml
                .split("<UploadId>")
                .nth(1)
                .unwrap()
                .split("</UploadId>")
                .next()
                .unwrap()
                .to_owned();
            let lp_req = sign_sigv4_req(
                Method::GET,
                &format!("/mybkt/dir/a%20b.bin?uploadId={uid_lp}&encoding-type=url"),
                &[],
                Vec::new(),
            );
            let (st, _, lp_xml) =
                resp_text(handle_s3_request(Arc::clone(&ctx), lp_req).await).await;
            assert_eq!(st, StatusCode::OK);
            assert!(lp_xml.contains("<EncodingType>url</EncodingType>"));
            assert!(lp_xml.contains("<Key>dir/a%20b.bin</Key>"));

            // 2. Alibaba OSS V1: XML without xmlns, x-oss-meta-*, CRC64-ECMA combine across multipart!
            let oss_lb = sign_oss_v1_req(Method::GET, "/", "/", &[], Vec::new());
            let (st, hdrs, lb_xml) =
                resp_text(handle_s3_request(Arc::clone(&ctx), oss_lb).await).await;
            assert_eq!(st, StatusCode::OK);
            assert!(hdrs.contains_key("x-oss-request-id"));
            assert!(!lb_xml.contains("xmlns="), "OSS XML must omit S3 xmlns");
            assert!(lb_xml.contains("<Location>us-east-1</Location>"));
            assert!(lb_xml.contains("<StorageClass>Standard</StorageClass>"));

            let p1 = b"part-one-oss-data".to_vec();
            let p2 = b"part-two-oss-tail".to_vec();
            let mut full_oss = Vec::new();
            full_oss.extend_from_slice(&p1);
            full_oss.extend_from_slice(&p2);
            let expected_full_crc = crc64_ecma(&full_oss).to_string();

            // PutObject with wrong x-oss-hash-crc64ecma -> 400 BadDigest.
            let bad_crc_put = sign_oss_v1_req(
                Method::PUT,
                "/mybkt/oss-bad.bin",
                "/mybkt/oss-bad.bin",
                &[("x-oss-hash-crc64ecma", "12345")],
                p1.clone(),
            );
            let (st, _, body) =
                resp_text(handle_s3_request(Arc::clone(&ctx), bad_crc_put).await).await;
            assert_eq!(st, StatusCode::BAD_REQUEST);
            assert!(body.contains("<Code>BadDigest</Code>"));

            // OSS multipart upload -> per-part CRC64 + combined full-object CRC64!
            let oss_init = sign_oss_v1_req(
                Method::POST,
                "/mybkt/oss-mp.bin?uploads",
                "/mybkt/oss-mp.bin?uploads",
                &[("x-oss-meta-vendor", "aliyun")],
                Vec::new(),
            );
            let (st, _, oss_init_xml) =
                resp_text(handle_s3_request(Arc::clone(&ctx), oss_init).await).await;
            assert_eq!(st, StatusCode::OK);
            assert!(!oss_init_xml.contains("xmlns="));
            let oss_uid = oss_init_xml
                .split("<UploadId>")
                .nth(1)
                .unwrap()
                .split("</UploadId>")
                .next()
                .unwrap()
                .to_owned();

            let oss_p1_uri = format!("/mybkt/oss-mp.bin?partNumber=1&uploadId={oss_uid}");
            let (st, h1, _) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_oss_v1_req(Method::PUT, &oss_p1_uri, &oss_p1_uri, &[], p1.clone()),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(
                h1["x-oss-hash-crc64ecma"].to_str().unwrap(),
                crc64_ecma(&p1).to_string()
            );
            let e1 = h1[header::ETAG].to_str().unwrap().to_owned();

            let oss_p2_uri = format!("/mybkt/oss-mp.bin?partNumber=2&uploadId={oss_uid}");
            let (st, h2, _) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_oss_v1_req(Method::PUT, &oss_p2_uri, &oss_p2_uri, &[], p2.clone()),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(
                h2["x-oss-hash-crc64ecma"].to_str().unwrap(),
                crc64_ecma(&p2).to_string()
            );
            let e2 = h2[header::ETAG].to_str().unwrap().to_owned();

            let oss_comp_uri = format!("/mybkt/oss-mp.bin?uploadId={oss_uid}");
            let comp_xml = format!(
                "<CompleteMultipartUpload>\
                 <Part><PartNumber>1</PartNumber><ETag>{e1}</ETag></Part>\
                 <Part><PartNumber>2</PartNumber><ETag>{e2}</ETag></Part>\
                 </CompleteMultipartUpload>"
            );
            let (st, hcomp, comp_body) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_oss_v1_req(
                        Method::POST,
                        &oss_comp_uri,
                        &oss_comp_uri,
                        &[],
                        comp_xml.into_bytes(),
                    ),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "OSS complete failed: {comp_body}");
            assert!(!comp_body.contains("xmlns="));
            assert_eq!(
                hcomp["x-oss-hash-crc64ecma"].to_str().unwrap(),
                expected_full_crc
            );

            // HEAD 200 returns x-oss-meta-vendor & x-oss-hash-crc64ecma; HEAD 206 omits CRC64!
            let (st, h_oss_200, _) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_oss_v1_req(
                        Method::HEAD,
                        "/mybkt/oss-mp.bin",
                        "/mybkt/oss-mp.bin",
                        &[],
                        Vec::new(),
                    ),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(h_oss_200["x-oss-meta-vendor"], "aliyun");
            assert_eq!(h_oss_200["x-amz-meta-vendor"], "aliyun");
            assert_eq!(
                h_oss_200["x-oss-hash-crc64ecma"].to_str().unwrap(),
                expected_full_crc
            );

            let (st, h_oss_206, _) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_oss_v1_req(
                        Method::HEAD,
                        "/mybkt/oss-mp.bin",
                        "/mybkt/oss-mp.bin",
                        &[("range", "bytes=0-3")],
                        Vec::new(),
                    ),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::PARTIAL_CONTENT);
            assert!(h_oss_206.get("x-oss-hash-crc64ecma").is_none());

            // OSS ListObjects includes <Type>Normal</Type> and omits xmlns.
            let (st, _, oss_list_xml) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_oss_v1_req(Method::GET, "/mybkt", "/mybkt/", &[], Vec::new()),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert!(!oss_list_xml.contains("xmlns="));
            assert!(oss_list_xml.contains("<Type>Normal</Type>"));

            // 3. Tencent COS: x-cos-request-id, x-cos-meta-*, x-cos-hash-crc64ecma!
            let cos_data = b"tencent-cos-payload".to_vec();
            let (st, h_cos, _) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_cos_req(
                        Method::PUT,
                        "/mybkt/cos.bin",
                        &[("x-cos-meta-team", "infra")],
                        cos_data.clone(),
                    ),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert!(h_cos.contains_key("x-cos-request-id"));
            assert_eq!(
                h_cos["x-cos-hash-crc64ecma"].to_str().unwrap(),
                crc64_ecma(&cos_data).to_string()
            );
            let (st, h_cos_head, _) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_cos_req(Method::HEAD, "/mybkt/cos.bin", &[], Vec::new()),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(h_cos_head["x-cos-meta-team"], "infra");
            assert_eq!(h_cos_head["x-amz-meta-team"], "infra");
            assert_eq!(
                h_cos_head["x-cos-hash-crc64ecma"].to_str().unwrap(),
                crc64_ecma(&cos_data).to_string()
            );

            // 4. Baidu BOS (`bce-auth-v1`): full JSON codec & error JSON!
            // 4a. Early BOS auth failure -> 403 JSON with `x-bce-request-id`
            let bad_bos = Request::builder()
                .method(Method::GET)
                .uri("/mybkt")
                .header(header::HOST, "127.0.0.1:19940")
                .header(
                    header::AUTHORIZATION,
                    format!("bce-auth-v1/{TEST_AK}/2026-12-03T12:00:00Z/1800/host/{EMPTY_SHA256}"),
                )
                .body(Body::empty())
                .unwrap();
            let (st, h_err, err_json) =
                resp_text(handle_s3_request(Arc::clone(&ctx), bad_bos).await).await;
            assert_eq!(st, StatusCode::FORBIDDEN);
            assert_eq!(h_err[header::CONTENT_TYPE], "application/json");
            assert!(h_err.contains_key("x-bce-request-id"));
            let err_val: Value = serde_json::from_str(&err_json).unwrap();
            assert!(err_val["code"].is_string());

            // 4b. BOS ListBuckets -> JSON
            let (st, h_lb, lb_json) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_bos_req(Method::GET, "/", &[], Vec::new()),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(h_lb[header::CONTENT_TYPE], "application/json");
            assert!(h_lb.contains_key("x-bce-request-id"));
            let lb_v: Value = serde_json::from_str(&lb_json).unwrap();
            assert_eq!(lb_v["buckets"][0]["name"], "mybkt");
            assert_eq!(lb_v["buckets"][0]["location"], "us-east-1");

            // 4c. BOS GetBucketLocation -> JSON
            let (st, h_loc, loc_json) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_bos_req(Method::GET, "/mybkt?location", &[], Vec::new()),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(h_loc[header::CONTENT_TYPE], "application/json");
            let loc_v: Value = serde_json::from_str(&loc_json).unwrap();
            assert_eq!(loc_v["locationConstraint"], "us-east-1");

            // 4d. BOS ListObjects with camelCase `maxKeys=5` -> JSON
            let (st, h_lo, lo_json) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_bos_req(Method::GET, "/mybkt?maxKeys=5", &[], Vec::new()),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(h_lo[header::CONTENT_TYPE], "application/json");
            let lo_v: Value = serde_json::from_str(&lo_json).unwrap();
            assert_eq!(lo_v["name"], "mybkt");
            assert_eq!(lo_v["maxKeys"], 5);
            assert!(lo_v["contents"].as_array().unwrap().len() >= 2);

            // 4e. BOS PutObject + Multipart JSON + CopyObject JSON + DeleteMultiple JSON + 404 JSON
            let bos_b1 = b"bos-part-one".to_vec();
            let bos_b2 = b"bos-part-two".to_vec();
            let mut bos_full = Vec::new();
            bos_full.extend_from_slice(&bos_b1);
            bos_full.extend_from_slice(&bos_b2);
            let bos_full_crc = crc64_ecma(&bos_full).to_string();

            let (st, h_init, init_json) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_bos_req(
                        Method::POST,
                        "/mybkt/bos-mp.bin?uploads",
                        &[("x-bce-meta-env", "prod")],
                        Vec::new(),
                    ),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(h_init[header::CONTENT_TYPE], "application/json");
            let init_v: Value = serde_json::from_str(&init_json).unwrap();
            let bos_uid = init_v["uploadId"].as_str().unwrap().to_owned();

            let (_, hp1, _) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_bos_req(
                        Method::PUT,
                        &format!("/mybkt/bos-mp.bin?partNumber=1&uploadId={bos_uid}"),
                        &[],
                        bos_b1.clone(),
                    ),
                )
                .await,
            )
            .await;
            let bp1_etag = hp1[header::ETAG].to_str().unwrap().trim_matches('"').to_owned();
            assert_eq!(
                hp1["x-bce-content-crc64ecma"].to_str().unwrap(),
                crc64_ecma(&bos_b1).to_string()
            );

            let (_, hp2, _) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_bos_req(
                        Method::PUT,
                        &format!("/mybkt/bos-mp.bin?partNumber=2&uploadId={bos_uid}"),
                        &[],
                        bos_b2.clone(),
                    ),
                )
                .await,
            )
            .await;
            let bp2_etag = hp2[header::ETAG].to_str().unwrap().trim_matches('"').to_owned();

            // BOS ListParts with camelCase `maxParts=10&partNumberMarker=0` -> JSON
            let (st, h_lp, lp_json) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_bos_req(
                        Method::GET,
                        &format!("/mybkt/bos-mp.bin?uploadId={bos_uid}&maxParts=10&partNumberMarker=0"),
                        &[],
                        Vec::new(),
                    ),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(h_lp[header::CONTENT_TYPE], "application/json");
            let lp_v: Value = serde_json::from_str(&lp_json).unwrap();
            assert_eq!(lp_v["parts"].as_array().unwrap().len(), 2);

            // BOS CompleteMultipartUpload JSON
            let comp_json_req = format!(
                "{{\"parts\":[{{\"partNumber\":1,\"eTag\":\"{bp1_etag}\"}},{{\"partNumber\":2,\"eTag\":\"{bp2_etag}\"}}]}}"
            );
            let (st, h_comp, comp_json_resp) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_bos_req(
                        Method::POST,
                        &format!("/mybkt/bos-mp.bin?uploadId={bos_uid}"),
                        &[],
                        comp_json_req.into_bytes(),
                    ),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "BOS complete failed: {comp_json_resp}");
            assert_eq!(h_comp[header::CONTENT_TYPE], "application/json");
            assert_eq!(
                h_comp["x-bce-content-crc64ecma"].to_str().unwrap(),
                bos_full_crc
            );
            let comp_v: Value = serde_json::from_str(&comp_json_resp).unwrap();
            assert_eq!(comp_v["bucket"], "mybkt");
            assert_eq!(comp_v["key"], "bos-mp.bin");

            // BOS CopyObject JSON (`x-bce-copy-source`)
            let (st, h_cp, cp_json) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_bos_req(
                        Method::PUT,
                        "/mybkt/bos-copy.bin",
                        &[("x-bce-copy-source", "/mybkt/bos-mp.bin")],
                        Vec::new(),
                    ),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "BOS copy failed: {cp_json}");
            assert_eq!(h_cp[header::CONTENT_TYPE], "application/json");
            assert!(h_cp.contains_key(header::ETAG));
            assert_eq!(
                h_cp["x-bce-content-crc64ecma"].to_str().unwrap(),
                bos_full_crc
            );
            let cp_v: Value = serde_json::from_str(&cp_json).unwrap();
            assert!(cp_v["eTag"].is_string());
            assert!(cp_v["lastModified"].is_string());

            // BOS DeleteMultipleObjects JSON
            let (st, h_del, del_json) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_bos_req(
                        Method::POST,
                        "/mybkt?delete",
                        &[],
                        br#"{"objects":[{"key":"bos-mp.bin"},{"key":"bos-copy.bin"}]}"#.to_vec(),
                    ),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "BOS delete multiple failed: {del_json}");
            assert_eq!(h_del[header::CONTENT_TYPE], "application/json");
            let del_v: Value = serde_json::from_str(&del_json).unwrap();
            assert_eq!(del_v["errors"].as_array().unwrap().len(), 0);

            // BOS 404 NoSuchKey -> JSON
            let (st, h_404, body_404) = resp_text(
                handle_s3_request(
                    Arc::clone(&ctx),
                    sign_bos_req(Method::GET, "/mybkt/bos-mp.bin", &[], Vec::new()),
                )
                .await,
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND);
            assert_eq!(h_404[header::CONTENT_TYPE], "application/json");
            let v_404: Value = serde_json::from_str(&body_404).unwrap();
            assert_eq!(v_404["code"], "NoSuchKey");

            server_handle.abort();
        }
    }
}
