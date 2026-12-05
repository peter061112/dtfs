//! Pure-metadata async HTTP/1.1 + HTTP/2 client to `dtfs-server`'s Direct API
//! (`/api/v1/direct/*`), Direct S3 API (`/api/v1/direct/s3/*`), and Coherence
//! Control Plane (`/api/v1/coherence/*`), plus the NDJSON coherence event
//! subscriber with automatic fallback to non-blocking polling.

use crate::auth::AuthOutcome;
use crate::config::ResolvedConfig;
use crate::data_plane::DataPlane;
use crate::error::S3Error;
use crate::metrics::S3Metrics;
use dtfs_core::{
    direct::{
        CoherenceAckReply, CoherenceAckRequest, CoherenceEvent, CoherenceEventKind,
        CoherenceEventsReply, CoherenceLeaseReply, CoherenceLeaseRequest, CoherenceStatusReply,
        DirectCheckDigestsReply, DirectCheckDigestsRequest, DirectReadPlan,
        DirectReadPlanBatchReply, DirectReadPlanBatchRequest, DirectReadPlanItem, DirectS3ActAs,
        DirectS3BucketOpReply, DirectS3BucketOpRequest, DirectS3CopyObjectRequest,
        DirectS3DeleteObjectReply, DirectS3DeleteObjectRequest, DirectS3DeleteObjectsReply,
        DirectS3DeleteObjectsRequest, DirectS3ListBucketsReply, DirectS3ListBucketsRequest,
        DirectS3ListObjectsReply, DirectS3ListObjectsRequest, DirectS3MakeDirReply,
        DirectS3MakeDirRequest, DirectS3PublishObjectReply, DirectS3PublishObjectRequest,
        DirectS3StageAbortRequest, DirectS3StageAppendReply, DirectS3StageAppendRequest,
        DirectS3StageBeginReply, DirectS3StageBeginRequest, DirectS3StagePublishRequest,
        DirectS3StatPathReply, DirectS3StatPathRequest, DirectStorageLayout,
        DirectUploadLeaseReply, DirectUploadLeaseRequest, COHERENCE_ACK_PATH,
        COHERENCE_EVENTS_PATH, COHERENCE_LEASE_PATH, COHERENCE_STATUS_PATH, COHERENCE_STREAM_PATH,
        DIRECT_CHECK_DIGESTS_PATH, DIRECT_LAYOUT_PATH, DIRECT_MAX_CHECK_DIGESTS,
        DIRECT_MAX_READ_PLAN_ITEMS, DIRECT_READ_PLAN_BATCH_PATH, DIRECT_S3_COPY_OBJECT_PATH,
        DIRECT_S3_CREATE_BUCKET_PATH, DIRECT_S3_DELETE_BUCKET_PATH, DIRECT_S3_DELETE_OBJECT_PATH,
        DIRECT_S3_DELETE_OBJECTS_PATH, DIRECT_S3_LIST_BUCKETS_PATH, DIRECT_S3_LIST_OBJECTS_PATH,
        DIRECT_S3_MAKE_DIR_PATH, DIRECT_S3_PUBLISH_OBJECT_PATH, DIRECT_S3_STAGE_ABORT_PATH,
        DIRECT_S3_STAGE_APPEND_PATH, DIRECT_S3_STAGE_BEGIN_PATH, DIRECT_S3_STAGE_PUBLISH_PATH,
        DIRECT_S3_STAT_PATH, DIRECT_UPLOAD_LEASE_PATH,
    },
    Error, Result,
};
use serde::{de::DeserializeOwned, Serialize};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

const META_MAX_RETRIES: usize = 3;
const META_DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const META_HEAVY_OP_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_COHERENCE_LINE_BYTES: usize = 1024 * 1024;
const COHERENCE_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const COHERENCE_POLL_INTERVAL: Duration = Duration::from_millis(250);
const COHERENCE_STREAM_RETRY_DELAY: Duration = Duration::from_secs(1);

fn retry_backoff(attempt: usize) -> Duration {
    // Bounded exponential backoff (50ms, 150ms, 450ms, capped at 1000ms) + [0..=40ms] jitter.
    let base_ms = 50u64
        .saturating_mul(3u64.saturating_pow(attempt.saturating_sub(1) as u32))
        .min(1000);
    let jitter_ms = rand::random::<u64>() % 41;
    Duration::from_millis(base_ms + jitter_ms)
}

fn full_resync_event(seq: u64) -> CoherenceEvent {
    CoherenceEvent {
        seq,
        origin_mount_id: 0,
        kind: CoherenceEventKind::FullResync,
        parent_ino: 0,
        ino: 0,
        replaced_ino: None,
        name: None,
        new_gen: 0,
        dir_gen: 0,
        target_mount_id: 0,
        lease_epoch: 0,
    }
}

/// Per-request metadata authorization envelope sent to `dtfs-server`.
///
/// Always carries either a per-user `bearer_token` (with `act_as: None`) or
/// the gateway's admin `bearer_token` paired with an explicit `act_as`
/// identity (enforcing P0-4 strict non-root isolation).
#[derive(Clone)]
pub struct CallerAuth {
    pub bearer_token: String,
    pub act_as: Option<DirectS3ActAs>,
}

impl fmt::Debug for CallerAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerAuth")
            .field("bearer_token", &"<redacted>")
            .field("act_as", &self.act_as)
            .finish()
    }
}

impl CallerAuth {
    /// Creates a `CallerAuth` directly from a bearer token and optional `act_as`.
    pub fn new(bearer_token: impl Into<String>, act_as: Option<DirectS3ActAs>) -> Self {
        Self {
            bearer_token: bearer_token.into(),
            act_as,
        }
    }

    /// Derives `CallerAuth` from a verified `AuthOutcome` and `ResolvedConfig`,
    /// enforcing fail-closed P0-4 identity isolation (never grants `uid=0` to
    /// non-admin or anonymous callers).
    pub fn from_auth_outcome(
        outcome: &AuthOutcome,
        resolved: &ResolvedConfig,
    ) -> std::result::Result<Self, S3Error> {
        match outcome {
            AuthOutcome::Authenticated { credential, .. } => {
                if credential.use_act_as {
                    Ok(Self {
                        bearer_token: credential.bearer_token.clone(),
                        act_as: Some(DirectS3ActAs {
                            uid: credential.uid,
                            gid: credential.gid,
                            groups: credential.groups.clone(),
                        }),
                    })
                } else {
                    Ok(Self {
                        bearer_token: credential.bearer_token.clone(),
                        act_as: None,
                    })
                }
            }
            AuthOutcome::Anonymous { rule } => {
                if rule.uid == 0 {
                    return Err(S3Error::access_denied(
                        "Anonymous requests cannot run as root identity",
                    ));
                }
                let entry = resolved
                    .resolved_anonymous_rule(rule)
                    .ok_or_else(|| S3Error::access_denied("Anonymous rule not resolved"))?;
                if entry.use_act_as {
                    Ok(Self {
                        bearer_token: entry.bearer_token.clone(),
                        act_as: Some(DirectS3ActAs {
                            uid: rule.uid,
                            gid: rule.gid,
                            groups: rule.groups.clone(),
                        }),
                    })
                } else {
                    Ok(Self {
                        bearer_token: entry.bearer_token.clone(),
                        act_as: None,
                    })
                }
            }
        }
    }

    /// Picks a gateway-level bearer token for service-wide non-user RPCs
    /// (`GET /api/v1/direct/layout`, `GET /api/v1/coherence/stream|events`).
    pub fn gateway_service(resolved: &ResolvedConfig) -> Option<Self> {
        if let Some(ref tok) = resolved.admin_bearer_token {
            return Some(Self::new(tok.clone(), None));
        }
        if let Some(cred) = resolved.credentials.values().next() {
            return Some(Self::new(cred.bearer_token.clone(), None));
        }
        if let Some(rule) = resolved.anonymous_rules.first() {
            return Some(Self::new(rule.bearer_token.clone(), None));
        }
        None
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.bearer_token)
    }
}

/// Pooled async pure-metadata HTTP client for `dtfs-server`.
pub struct MetaClient {
    http: reqwest::Client,
    stream_http: reqwest::Client,
    base_url: String,
    coherence_stream_url: String,
    service_auth: Option<CallerAuth>,
}

impl MetaClient {
    /// Creates a new `MetaClient` from a validated `ResolvedConfig`.
    pub fn from_resolved(resolved: &ResolvedConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .tcp_nodelay(true)
            .tcp_keepalive(Some(Duration::from_secs(30)))
            .pool_max_idle_per_host(64)
            .pool_idle_timeout(Duration::from_secs(90))
            .timeout(META_DEFAULT_TIMEOUT)
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::new(libc::EIO, format!("meta reqwest client init: {e}")))?;

        let stream_http = reqwest::Client::builder()
            .tcp_nodelay(true)
            .tcp_keepalive(Some(Duration::from_secs(30)))
            .pool_max_idle_per_host(8)
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::new(libc::EIO, format!("stream reqwest client init: {e}")))?;

        Ok(Self {
            http,
            stream_http,
            base_url: resolved.config.meta_endpoint.trim_end_matches('/').to_owned(),
            coherence_stream_url: resolved
                .coherence_stream_endpoint()
                .trim_end_matches('/')
                .to_owned(),
            service_auth: CallerAuth::gateway_service(resolved),
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn coherence_stream_url(&self) -> &str {
        &self.coherence_stream_url
    }

    fn resolve_service_auth<'a>(&'a self, auth: Option<&'a CallerAuth>) -> Result<&'a CallerAuth> {
        auth.or(self.service_auth.as_ref()).ok_or_else(|| {
            Error::new(
                libc::EACCES,
                "no dtfs bearer token configured for metadata RPC",
            )
        })
    }

    // =========================================================================
    // Direct-BOS Control Plane (`/api/v1/direct/*`)
    // =========================================================================

    pub async fn get_layout(&self, auth: Option<&CallerAuth>) -> Result<DirectStorageLayout> {
        let caller = self.resolve_service_auth(auth)?;
        self.get_json_retryable(&self.base_url, DIRECT_LAYOUT_PATH, caller, true)
            .await
    }

    pub async fn check_digests(
        &self,
        auth: &CallerAuth,
        digests: Vec<String>,
    ) -> Result<Vec<String>> {
        if digests.is_empty() {
            return Ok(Vec::new());
        }
        let mut durable = Vec::new();
        for batch in digests.chunks(DIRECT_MAX_CHECK_DIGESTS) {
            let req = DirectCheckDigestsRequest {
                digests: batch.to_vec(),
            };
            let reply: DirectCheckDigestsReply = self
                .post_json(DIRECT_CHECK_DIGESTS_PATH, auth, &req, true)
                .await?;
            durable.extend(reply.durable);
        }
        Ok(durable)
    }

    pub async fn upload_lease(
        &self,
        auth: &CallerAuth,
        req: &DirectUploadLeaseRequest,
    ) -> Result<DirectUploadLeaseReply> {
        // NEVER retry acquire (`lease_id == None`) on ambiguous transport timeout
        // to avoid leaking orphaned server leases; explicit 503/429 responses are
        // still safely retried inside `post_json_with_timeout`.
        let retry_transport = req.lease_id.is_some();
        self.post_json(DIRECT_UPLOAD_LEASE_PATH, auth, req, retry_transport)
            .await
    }

    pub async fn acquire_upload_lease(
        &self,
        auth: &CallerAuth,
        keys: Vec<String>,
        ttl_secs: u64,
    ) -> Result<DirectUploadLeaseReply> {
        let req = DirectUploadLeaseRequest {
            lease_id: None,
            mount_id: 0,
            keys,
            ttl_secs,
            release: false,
        };
        self.upload_lease(auth, &req).await
    }

    pub async fn renew_upload_lease(
        &self,
        auth: &CallerAuth,
        lease_id: String,
        keys: Vec<String>,
        ttl_secs: u64,
    ) -> Result<DirectUploadLeaseReply> {
        let req = DirectUploadLeaseRequest {
            lease_id: Some(lease_id),
            mount_id: 0,
            keys,
            ttl_secs,
            release: false,
        };
        self.upload_lease(auth, &req).await
    }

    pub async fn release_upload_lease(&self, auth: &CallerAuth, lease_id: String) -> Result<()> {
        if lease_id.is_empty() {
            return Ok(());
        }
        let req = DirectUploadLeaseRequest {
            lease_id: Some(lease_id),
            mount_id: 0,
            keys: Vec::new(),
            ttl_secs: 30,
            release: true,
        };
        let _ = self.upload_lease(auth, &req).await?;
        Ok(())
    }

    pub async fn read_plan_batch(
        &self,
        auth: &CallerAuth,
        items: Vec<DirectReadPlanItem>,
    ) -> Result<Vec<DirectReadPlan>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let mut all_plans = Vec::with_capacity(items.len());
        for batch in items.chunks(DIRECT_MAX_READ_PLAN_ITEMS) {
            let req = DirectReadPlanBatchRequest {
                reads: batch.to_vec(),
            };
            let reply: DirectReadPlanBatchReply = self
                .post_json(DIRECT_READ_PLAN_BATCH_PATH, auth, &req, true)
                .await?;
            if reply.plans.len() != batch.len() {
                return Err(Error::new(
                    libc::EIO,
                    "read-plan-batch reply length mismatch",
                ));
            }
            all_plans.extend(reply.plans);
        }
        Ok(all_plans)
    }

    // =========================================================================
    // Pure-Metadata Direct S3 API (`/api/v1/direct/s3/*`)
    // =========================================================================

    pub async fn list_buckets(
        &self,
        auth: &CallerAuth,
        root_prefix: Option<String>,
    ) -> Result<DirectS3ListBucketsReply> {
        let req = DirectS3ListBucketsRequest {
            root_prefix,
            act_as: auth.act_as.clone(),
        };
        self.post_json(DIRECT_S3_LIST_BUCKETS_PATH, auth, &req, true)
            .await
    }

    pub async fn create_bucket(
        &self,
        auth: &CallerAuth,
        path: String,
    ) -> Result<DirectS3BucketOpReply> {
        let req = DirectS3BucketOpRequest {
            path,
            mount_id: 0,
            act_as: auth.act_as.clone(),
        };
        self.post_json(DIRECT_S3_CREATE_BUCKET_PATH, auth, &req, false)
            .await
    }

    pub async fn delete_bucket(
        &self,
        auth: &CallerAuth,
        path: String,
    ) -> Result<DirectS3BucketOpReply> {
        let req = DirectS3BucketOpRequest {
            path,
            mount_id: 0,
            act_as: auth.act_as.clone(),
        };
        self.post_json(DIRECT_S3_DELETE_BUCKET_PATH, auth, &req, false)
            .await
    }

    pub async fn stat_path(
        &self,
        auth: &CallerAuth,
        path: String,
        need_xattrs: bool,
    ) -> Result<DirectS3StatPathReply> {
        let req = DirectS3StatPathRequest {
            path,
            need_xattrs,
            mount_id: 0,
            act_as: auth.act_as.clone(),
        };
        self.post_json(DIRECT_S3_STAT_PATH, auth, &req, true).await
    }

    pub async fn list_objects(
        &self,
        auth: &CallerAuth,
        mut req: DirectS3ListObjectsRequest,
    ) -> Result<DirectS3ListObjectsReply> {
        req.mount_id = 0;
        req.act_as = auth.act_as.clone();
        self.post_json(DIRECT_S3_LIST_OBJECTS_PATH, auth, &req, true)
            .await
    }

    pub async fn make_dir(
        &self,
        auth: &CallerAuth,
        mut req: DirectS3MakeDirRequest,
    ) -> Result<DirectS3MakeDirReply> {
        req.mount_id = 0;
        req.act_as = auth.act_as.clone();
        self.post_json(DIRECT_S3_MAKE_DIR_PATH, auth, &req, false)
            .await
    }

    pub async fn publish_object(
        &self,
        auth: &CallerAuth,
        mut req: DirectS3PublishObjectRequest,
    ) -> Result<DirectS3PublishObjectReply> {
        req.mount_id = 0;
        req.act_as = auth.act_as.clone();
        self.post_json_with_timeout(
            DIRECT_S3_PUBLISH_OBJECT_PATH,
            auth,
            &req,
            false,
            META_HEAVY_OP_TIMEOUT,
        )
        .await
    }

    pub async fn stage_begin(
        &self,
        auth: &CallerAuth,
        path: String,
    ) -> Result<DirectS3StageBeginReply> {
        let req = DirectS3StageBeginRequest {
            path,
            mount_id: 0,
            act_as: auth.act_as.clone(),
        };
        self.post_json(DIRECT_S3_STAGE_BEGIN_PATH, auth, &req, false)
            .await
    }

    pub async fn stage_append(
        &self,
        auth: &CallerAuth,
        mut req: DirectS3StageAppendRequest,
    ) -> Result<DirectS3StageAppendReply> {
        req.mount_id = 0;
        req.act_as = auth.act_as.clone();
        self.post_json_with_timeout(
            DIRECT_S3_STAGE_APPEND_PATH,
            auth,
            &req,
            false,
            META_HEAVY_OP_TIMEOUT,
        )
        .await
    }

    pub async fn stage_publish(
        &self,
        auth: &CallerAuth,
        mut req: DirectS3StagePublishRequest,
    ) -> Result<DirectS3PublishObjectReply> {
        req.mount_id = 0;
        req.act_as = auth.act_as.clone();
        self.post_json_with_timeout(
            DIRECT_S3_STAGE_PUBLISH_PATH,
            auth,
            &req,
            false,
            META_HEAVY_OP_TIMEOUT,
        )
        .await
    }

    pub async fn stage_abort(
        &self,
        auth: &CallerAuth,
        ino: u64,
        fh: u64,
        lease_ids: Vec<String>,
    ) -> Result<()> {
        let req = DirectS3StageAbortRequest {
            ino,
            fh,
            lease_ids,
            act_as: auth.act_as.clone(),
        };
        let _: serde_json::Value = self
            .post_json(DIRECT_S3_STAGE_ABORT_PATH, auth, &req, false)
            .await?;
        Ok(())
    }

    pub async fn copy_object(
        &self,
        auth: &CallerAuth,
        mut req: DirectS3CopyObjectRequest,
    ) -> Result<DirectS3PublishObjectReply> {
        req.mount_id = 0;
        req.act_as = auth.act_as.clone();
        self.post_json_with_timeout(
            DIRECT_S3_COPY_OBJECT_PATH,
            auth,
            &req,
            false,
            META_HEAVY_OP_TIMEOUT,
        )
        .await
    }

    pub async fn delete_object(
        &self,
        auth: &CallerAuth,
        path: String,
        is_dir_marker: bool,
    ) -> Result<DirectS3DeleteObjectReply> {
        let req = DirectS3DeleteObjectRequest {
            path,
            is_dir_marker,
            mount_id: 0,
            act_as: auth.act_as.clone(),
        };
        self.post_json(DIRECT_S3_DELETE_OBJECT_PATH, auth, &req, false)
            .await
    }

    pub async fn delete_objects(
        &self,
        auth: &CallerAuth,
        root_path: String,
        keys: Vec<String>,
    ) -> Result<DirectS3DeleteObjectsReply> {
        let req = DirectS3DeleteObjectsRequest {
            root_path,
            keys,
            mount_id: 0,
            act_as: auth.act_as.clone(),
        };
        self.post_json_with_timeout(
            DIRECT_S3_DELETE_OBJECTS_PATH,
            auth,
            &req,
            false,
            META_HEAVY_OP_TIMEOUT,
        )
        .await
    }

    // =========================================================================
    // Coherence Control Plane (`/api/v1/coherence/*`)
    // =========================================================================

    pub async fn coherence_lease(
        &self,
        auth: Option<&CallerAuth>,
        req: &CoherenceLeaseRequest,
    ) -> Result<CoherenceLeaseReply> {
        let caller = self.resolve_service_auth(auth)?;
        self.post_json(COHERENCE_LEASE_PATH, caller, req, true)
            .await
    }

    pub async fn coherence_ack(
        &self,
        auth: Option<&CallerAuth>,
        req: &CoherenceAckRequest,
    ) -> Result<CoherenceAckReply> {
        let caller = self.resolve_service_auth(auth)?;
        self.post_json(COHERENCE_ACK_PATH, caller, req, true).await
    }

    pub async fn coherence_events(
        &self,
        auth: Option<&CallerAuth>,
        mount_id: u64,
        since_seq: u64,
    ) -> Result<CoherenceEventsReply> {
        let caller = self.resolve_service_auth(auth)?;
        let path = format!("{COHERENCE_EVENTS_PATH}?mount_id={mount_id}&since_seq={since_seq}");
        self.get_json_retryable(&self.base_url, &path, caller, true)
            .await
    }

    pub async fn coherence_status(
        &self,
        auth: Option<&CallerAuth>,
    ) -> Result<CoherenceStatusReply> {
        let caller = self.resolve_service_auth(auth)?;
        self.get_json_retryable(&self.base_url, COHERENCE_STATUS_PATH, caller, true)
            .await
    }

    // =========================================================================
    // HTTP Transport Helpers
    // =========================================================================

    async fn get_json_retryable<Resp: DeserializeOwned>(
        &self,
        base: &str,
        path: &str,
        auth: &CallerAuth,
        retry_transport: bool,
    ) -> Result<Resp> {
        let url = format!("{base}{path}");
        let auth_hdr = auth.auth_header();
        let max_attempts = META_MAX_RETRIES + 1;
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            let res = self
                .http
                .get(&url)
                .header("authorization", &auth_hdr)
                .timeout(META_DEFAULT_TIMEOUT)
                .send()
                .await;
            match res {
                Ok(resp) => match read_response_bytes(resp).await {
                    Ok((status, bytes)) => {
                        if (200..300).contains(&status) {
                            return serde_json::from_slice(&bytes).map_err(|e| {
                                Error::new(libc::EIO, format!("meta API JSON decode: {e}"))
                            });
                        }
                        if matches!(status, 429 | 503) && attempt < max_attempts {
                            tokio::time::sleep(retry_backoff(attempt)).await;
                            continue;
                        }
                        return Err(decode_server_error(status, &bytes));
                    }
                    Err(e) if retry_transport && attempt < max_attempts => {
                        let _ = e;
                        tokio::time::sleep(retry_backoff(attempt)).await;
                    }
                    Err(e) => return Err(e),
                },
                Err(e) if retry_transport && attempt < max_attempts => {
                    let _ = e;
                    tokio::time::sleep(retry_backoff(attempt)).await;
                }
                Err(e) => {
                    return Err(Error::new(
                        libc::EHOSTUNREACH,
                        format!("meta GET {path} transport failed: {e}"),
                    ));
                }
            }
        }
    }

    async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        auth: &CallerAuth,
        body: &Req,
        retry_transport: bool,
    ) -> Result<Resp> {
        self.post_json_with_timeout(path, auth, body, retry_transport, META_DEFAULT_TIMEOUT)
            .await
    }

    async fn post_json_with_timeout<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        auth: &CallerAuth,
        body: &Req,
        retry_transport: bool,
        timeout: Duration,
    ) -> Result<Resp> {
        let url = format!("{}{path}", self.base_url);
        let auth_hdr = auth.auth_header();
        let max_attempts = META_MAX_RETRIES + 1;
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            let res = self
                .http
                .post(&url)
                .header("authorization", &auth_hdr)
                .timeout(timeout)
                .json(body)
                .send()
                .await;
            match res {
                Ok(resp) => match read_response_bytes(resp).await {
                    Ok((status, bytes)) => {
                        if (200..300).contains(&status) {
                            return serde_json::from_slice(&bytes).map_err(|e| {
                                Error::new(libc::EIO, format!("meta API JSON decode: {e}"))
                            });
                        }
                        if matches!(status, 429 | 503) && attempt < max_attempts {
                            tokio::time::sleep(retry_backoff(attempt)).await;
                            continue;
                        }
                        return Err(decode_server_error(status, &bytes));
                    }
                    Err(e) if retry_transport && attempt < max_attempts => {
                        let _ = e;
                        tokio::time::sleep(retry_backoff(attempt)).await;
                    }
                    Err(e) => return Err(e),
                },
                Err(e) if retry_transport && attempt < max_attempts => {
                    let _ = e;
                    tokio::time::sleep(retry_backoff(attempt)).await;
                }
                Err(e) => {
                    return Err(Error::new(
                        libc::EHOSTUNREACH,
                        format!("meta POST {path} transport failed: {e}"),
                    ));
                }
            }
        }
    }
}

/// Parses a `dtfs-server` JSON reply, preserving exact POSIX `errno` values
/// across all server error envelope shapes (`{"ok": false, "error": {"code": ..., "message": ...}}`,
/// `{"ok": false, "errno": ..., "error": "..."}`, and bare `dtfs_core::Error`).
pub fn decode_server_error(status: u16, bytes: &[u8]) -> Error {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) {
        if let Some(err_obj) = val.get("error").and_then(|v| v.as_object()) {
            if let Some(code) = err_obj
                .get("code")
                .or_else(|| err_obj.get("errno"))
                .and_then(|v| v.as_i64())
            {
                if (1..=4095).contains(&code) {
                    let msg = err_obj
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("dtfs-server error");
                    return Error::new(code as i32, msg);
                }
            }
        }
        if let Some(code) = val
            .get("errno")
            .or_else(|| val.get("code"))
            .and_then(|v| v.as_i64())
        {
            if (1..=4095).contains(&code) {
                let msg = val
                    .get("message")
                    .or_else(|| val.get("error"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("dtfs-server error");
                return Error::new(code as i32, msg);
            }
        }
    }
    if let Ok(err) = serde_json::from_slice::<Error>(bytes) {
        if (1..=4095).contains(&err.code) {
            return err;
        }
    }
    let code = match status {
        400 => libc::EINVAL,
        401 | 403 => libc::EACCES,
        404 => libc::ENOENT,
        409 => libc::EEXIST,
        413 => libc::EFBIG,
        429 | 503 => libc::EBUSY,
        501 => libc::ENOSYS,
        _ => libc::EIO,
    };
    let text = String::from_utf8_lossy(bytes);
    Error::new(code, format!("meta API HTTP {status}: {text}"))
}

async fn read_response_bytes(resp: reqwest::Response) -> Result<(u16, bytes::Bytes)> {
    let status = resp.status().as_u16();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| Error::new(libc::EHOSTUNREACH, format!("meta API body read: {e}")))?;
    Ok((status, bytes))
}

fn apply_coherence_event(data_plane: &DataPlane, metrics: &S3Metrics, ev: &CoherenceEvent) {
    match ev.kind {
        CoherenceEventKind::EntryChanged => {
            if ev.ino != 0 {
                data_plane.invalidate_inode(ev.ino);
            }
            if let Some(replaced) = ev.replaced_ino {
                if replaced != 0 {
                    data_plane.invalidate_inode(replaced);
                }
            }
            if ev.parent_ino != 0 {
                data_plane.invalidate_inode(ev.parent_ino);
            }
            metrics.inc_coherence_invalidations(1);
        }
        CoherenceEventKind::InodeDataChanged | CoherenceEventKind::InodeAttrChanged => {
            if ev.ino != 0 {
                data_plane.invalidate_inode(ev.ino);
            }
            metrics.inc_coherence_invalidations(1);
        }
        CoherenceEventKind::FullResync => {
            data_plane.invalidate_all();
            metrics.inc_coherence_invalidations(1);
        }
        CoherenceEventKind::RecallToShared | CoherenceEventKind::PromoteSingleWriter => {}
    }
}

/// Spawns the background cross-client coherence event subscriber for `dtfs-s3`.
///
/// Connects to `GET /api/v1/coherence/stream?mount_id=0&since_seq=N` (NDJSON
/// async push stream) and falls back cleanly to non-blocking polling of
/// `GET /api/v1/coherence/events` whenever the push stream endpoint is
/// unavailable (e.g., against a legacy sync-only `dtfs-server` listener).
pub fn spawn_coherence_subscriber(
    meta: Arc<MetaClient>,
    data_plane: Arc<DataPlane>,
    metrics: Arc<S3Metrics>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(auth) = meta.service_auth.clone() else {
            return;
        };
        let auth_hdr = auth.auth_header();
        let mut since_seq = 0u64;
        let mut had_disconnect = false;

        // Seed initial sequence so we don't replay stale history on cold startup.
        if let Ok(st) = meta.coherence_status(Some(&auth)).await {
            since_seq = st.current_seq;
        }

        loop {
            if *shutdown.borrow() {
                break;
            }
            if had_disconnect {
                data_plane.invalidate_all();
                had_disconnect = false;
            }

            let stream_url = format!(
                "{}{COHERENCE_STREAM_PATH}?mount_id=0&since_seq={since_seq}",
                meta.coherence_stream_url
            );
            let connect_res = tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                res = meta.stream_http.get(&stream_url).header("authorization", &auth_hdr).send() => res,
            };

            match connect_res {
                Ok(mut resp) if resp.status().is_success() => {
                    let mut line_buf: Vec<u8> = Vec::with_capacity(1024);
                    let mut line_overflowed = false;
                    loop {
                        let next_chunk = tokio::select! {
                            _ = shutdown.changed() => {
                                if *shutdown.borrow() {
                                    return;
                                }
                                continue;
                            }
                            chunk = tokio::time::timeout(COHERENCE_STREAM_IDLE_TIMEOUT, resp.chunk()) => chunk,
                        };
                        match next_chunk {
                            Ok(Ok(Some(bytes))) => {
                                for &b in bytes.as_ref() {
                                    if b == b'\n' {
                                        if line_overflowed {
                                            line_overflowed = false;
                                            line_buf.clear();
                                        } else if !line_buf.is_empty() {
                                            // Skip bare "\n" / whitespace-only keepalive lines.
                                            if line_buf.iter().any(|c| !c.is_ascii_whitespace()) {
                                                if let Ok(ev) =
                                                    serde_json::from_slice::<CoherenceEvent>(&line_buf)
                                                {
                                                    if ev.kind == CoherenceEventKind::FullResync {
                                                        since_seq = ev.seq;
                                                    } else {
                                                        since_seq = since_seq.max(ev.seq);
                                                    }
                                                    apply_coherence_event(
                                                        &data_plane,
                                                        &metrics,
                                                        &ev,
                                                    );
                                                }
                                            }
                                            line_buf.clear();
                                        }
                                    } else if !line_overflowed {
                                        if line_buf.len() < MAX_COHERENCE_LINE_BYTES {
                                            line_buf.push(b);
                                        } else {
                                            line_overflowed = true;
                                            line_buf.clear();
                                            let resync = full_resync_event(since_seq);
                                            apply_coherence_event(&data_plane, &metrics, &resync);
                                        }
                                    }
                                }
                            }
                            Err(_idle_elapsed) => {
                                // Idle read timeout (no events or keepalive within 60s):
                                // reconnect cleanly with `since_seq` rather than hanging
                                // forever on a half-open TCP socket.
                                break;
                            }
                            Ok(Ok(None)) | Ok(Err(_)) => {
                                had_disconnect = true;
                                break;
                            }
                        }
                    }
                }
                Ok(resp) if matches!(resp.status().as_u16(), 404 | 405 | 501) => {
                    let _ = resp.bytes().await;
                    // Push stream unavailable on target endpoint: run non-blocking poll loop
                    // for a bounded window before retrying the push stream.
                    for _ in 0..40 {
                        if *shutdown.borrow() {
                            return;
                        }
                        if let Ok(reply) = meta.coherence_events(Some(&auth), 0, since_seq).await {
                            let restarted = reply.current_seq < since_seq;
                            if reply.overflowed || restarted {
                                data_plane.invalidate_all();
                                metrics.inc_coherence_invalidations(1);
                                since_seq = reply.current_seq;
                            }
                            let mut saw_full_resync = false;
                            for ev in &reply.events {
                                if ev.kind == CoherenceEventKind::FullResync {
                                    since_seq = ev.seq;
                                    saw_full_resync = true;
                                } else {
                                    since_seq = since_seq.max(ev.seq);
                                }
                                apply_coherence_event(&data_plane, &metrics, ev);
                            }
                            if !restarted && !saw_full_resync {
                                since_seq = since_seq.max(reply.current_seq);
                            }
                        }
                        tokio::select! {
                            _ = shutdown.changed() => {
                                if *shutdown.borrow() {
                                    return;
                                }
                            }
                            _ = tokio::time::sleep(COHERENCE_POLL_INTERVAL) => {}
                        }
                    }
                }
                other => {
                    if let Ok(resp) = other {
                        let _ = resp.bytes().await;
                    }
                    // Transient error or connection refused: attempt single poll fallback and back off.
                    if let Ok(reply) = meta.coherence_events(Some(&auth), 0, since_seq).await {
                        let restarted = reply.current_seq < since_seq;
                        if reply.overflowed || restarted {
                            data_plane.invalidate_all();
                            metrics.inc_coherence_invalidations(1);
                            since_seq = reply.current_seq;
                        }
                        let mut saw_full_resync = false;
                        for ev in &reply.events {
                            if ev.kind == CoherenceEventKind::FullResync {
                                since_seq = ev.seq;
                                saw_full_resync = true;
                            } else {
                                since_seq = since_seq.max(ev.seq);
                            }
                            apply_coherence_event(&data_plane, &metrics, ev);
                        }
                        if !restarted && !saw_full_resync {
                            since_seq = since_seq.max(reply.current_seq);
                        }
                    } else {
                        had_disconnect = true;
                    }
                    tokio::select! {
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() {
                                return;
                            }
                        }
                        _ = tokio::time::sleep(COHERENCE_STREAM_RETRY_DELAY) => {}
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::PayloadMode;
    use crate::config::{AnonymousRule, S3CredentialConfig, S3GatewayConfig};

    #[test]
    fn decode_server_error_preserves_exact_errno_across_envelopes() {
        let nested = br#"{"ok":false,"error":{"code":116,"message":"stale digest"}}"#;
        let err = decode_server_error(409, nested);
        assert_eq!(err.code, libc::ESTALE);
        assert_eq!(err.message, "stale digest");

        let flat = br#"{"ok":false,"errno":39,"error":"directory not empty"}"#;
        let err = decode_server_error(409, flat);
        assert_eq!(err.code, libc::ENOTEMPTY);
        assert_eq!(err.message, "directory not empty");

        let bare = br#"{"code":13,"message":"denied"}"#;
        let err = decode_server_error(403, bare);
        assert_eq!(err.code, libc::EACCES);
        assert_eq!(err.message, "denied");
    }

    #[test]
    fn caller_auth_enforces_act_as_and_rejects_anonymous_root() {
        let mut cfg = S3GatewayConfig::default();
        cfg.admin_bearer_token = Some("admin-tok".into());
        cfg.credentials.push(S3CredentialConfig {
            access_key: "AKUSER".into(),
            secret_key_env: None,
            secret_key: Some("SKUSER".into()),
            uid: 1000,
            gid: 1000,
            groups: vec![1001],
            dtfs_bearer_token_env: None,
            dtfs_bearer_token: None,
            is_admin: false,
        });
        cfg.credentials.push(S3CredentialConfig {
            access_key: "AKOWN".into(),
            secret_key_env: None,
            secret_key: Some("SKOWN".into()),
            uid: 2000,
            gid: 2000,
            groups: vec![],
            dtfs_bearer_token_env: None,
            dtfs_bearer_token: Some("user-own-tok".into()),
            is_admin: false,
        });
        cfg.anonymous_rules.push(AnonymousRule {
            bucket: "pub-bkt".into(),
            prefix: "public/".into(),
            uid: 65534,
            gid: 65534,
            groups: vec![],
            dtfs_bearer_token_env: None,
            dtfs_bearer_token: None,
        });
        let resolved = cfg.resolve_credentials().unwrap();

        let cred_act = resolved.credential("AKUSER").unwrap().clone();
        let auth1 = CallerAuth::from_auth_outcome(
            &AuthOutcome::Authenticated {
                credential: cred_act,
                payload_mode: PayloadMode::Unsigned,
                scheme: crate::auth::AuthScheme::AwsSigV4,
            },
            &resolved,
        )
        .unwrap();
        assert_eq!(auth1.bearer_token, "admin-tok");
        assert_eq!(
            auth1.act_as,
            Some(DirectS3ActAs {
                uid: 1000,
                gid: 1000,
                groups: vec![1001]
            })
        );

        let cred_own = resolved.credential("AKOWN").unwrap().clone();
        let auth2 = CallerAuth::from_auth_outcome(
            &AuthOutcome::Authenticated {
                credential: cred_own,
                payload_mode: PayloadMode::Unsigned,
                scheme: crate::auth::AuthScheme::AwsSigV4,
            },
            &resolved,
        )
        .unwrap();
        assert_eq!(auth2.bearer_token, "user-own-tok");
        assert!(auth2.act_as.is_none());

        // Defensive check: synthetic uid=0 anonymous outcome MUST fail closed.
        let bad_anon = AuthOutcome::Anonymous {
            rule: AnonymousRule {
                bucket: "pub-bkt".into(),
                prefix: "".into(),
                uid: 0,
                gid: 0,
                groups: vec![],
                dtfs_bearer_token_env: None,
                dtfs_bearer_token: None,
            },
        };
        assert_eq!(
            CallerAuth::from_auth_outcome(&bad_anon, &resolved)
                .unwrap_err()
                .status,
            403
        );
    }
}
