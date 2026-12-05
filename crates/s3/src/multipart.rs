//! Zero-RAM Direct-BOS Multipart Upload Engine for `dtfs-s3`.
//!
//! Stores ONLY lightweight chunk/pack/lease metadata per part (0 raw payload
//! bytes in RAM), runs sharded renewable `UploadLease`s (`<= 2048` keys per
//! lease, renewed every 120s) with an automatic TTL reaper, provides O(1)
//! zero-copy assembly for 1 MiB-aligned parts (`5/8/16/32/64 MiB` standard S3
//! clients) and seamless Direct-BOS re-chunking for arbitrary unaligned part
//! boundaries, and enforces strict per-user `owner_uid` isolation (P0-4).

use crate::auth::EMPTY_SHA256;
use crate::checksum::{
    crc64_ecma, crc64_ecma_combine, multipart_checksum, ChecksumAlgorithm, ChecksumResults,
    MultiHasher,
};
use crate::data_plane::{
    loc_digest, sha256_hex, DataPlane, DirectStreamUploader, UploadedObjectChunks,
};
use crate::error::S3Error;
use crate::meta_client::CallerAuth;
use crate::metrics::S3Metrics;
use crate::xml::{CompletePart, MultipartUploadEntry, PartSummary};
use base64::{engine::general_purpose::STANDARD, Engine};
use dtfs_core::{
    direct::{
        DirectObjectLoc, DirectPackCommit, DirectS3ChunkRef, DirectS3Conditions,
        DIRECT_MAX_LEASE_KEYS,
    },
    model::{Kind, Stat, CHUNK},
    now_ns,
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinSet;

/// AWS S3 standard minimum size for every non-final multipart part (5 MiB).
pub const DEFAULT_MIN_PART_SIZE: u64 = 5 * 1024 * 1024;
/// Maximum part number allowed by AWS S3 (`1..=10000`).
pub const MAX_PART_NUMBER: u32 = 10_000;
/// Renewal cadence for active multipart `UploadLease`s (120 seconds).
const LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(120);
/// Maintenance tick cadence (checks reaper + lease renewals).
const MAINTENANCE_TICK: Duration = Duration::from_secs(30);
/// UploadLease TTL passed on acquisition/renewal.
const MULTIPART_LEASE_TTL_SECS: u64 = 300;
/// Maximum byte length of `user.s3-part-sizes` xattr to stay comfortably inside DTFS 64 KiB budget.
const MAX_PART_SIZES_XATTR_BYTES: usize = 32_768;
/// Plain CSV encoding threshold for `user.s3-part-sizes`; larger lists switch to compact `rle:` encoding.
const PLAIN_PART_SIZES_CSV_THRESHOLD_BYTES: usize = 1024;
/// Maximum concurrent lease renewal/release RPCs in flight during maintenance / cleanup.
const MAX_CONCURRENT_LEASE_RPCS: usize = 16;
/// Cadence for refreshing `session.last_activity` during long unaligned `CompleteMultipartUpload` re-chunking.
const COMPLETE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// Lightweight descriptor for one 1 MiB (or tail) chunk belonging to a staged part.
/// Carries ZERO raw payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedChunk {
    pub chunk_len: u32,
    pub digest: String,
    pub source_hint: Option<DirectObjectLoc>,
}

/// Lightweight metadata for one uploaded or copied multipart part.
#[derive(Debug, Clone)]
pub struct StagedPart {
    pub part_number: u32,
    pub size: u64,
    pub etag: String,
    pub modified_ns: u64,
    pub chunks: Vec<StagedChunk>,
    pub packs: Vec<DirectPackCommit>,
    pub standalone_digests: Vec<String>,
    pub checksums: BTreeMap<ChecksumAlgorithm, Vec<u8>>,
    pub crc64_ecma: Option<u64>,
    pub lease_ids: Vec<String>,
}

#[derive(Clone)]
pub struct MultipartLeaseRecord {
    pub lease_id: String,
    pub keys: Vec<String>,
    pub auth: CallerAuth,
    pub last_renewed: Instant,
}

#[derive(Clone)]
pub struct UploadSession {
    pub upload_id: String,
    pub owner_uid: u32,
    pub owner_display_name: String,
    pub bucket: String,
    pub key: String,
    pub dtfs_path: String,
    pub xattrs: BTreeMap<String, String>,
    pub checksum_algorithm: Option<ChecksumAlgorithm>,
    pub created_at: Instant,
    pub created_ns: u64,
    pub last_activity: Instant,
    pub completing: bool,
    pub parts: BTreeMap<u32, StagedPart>,
    pub leases: Vec<MultipartLeaseRecord>,
    pub pinned_keys: HashSet<String>,
    lease_coalesce_lock: Arc<tokio::sync::Mutex<()>>,
}

/// RAII drop guard that resets `session.completing = false` if `complete_upload`
/// returns an error or is cancelled/dropped before removing the session.
struct CompletingGuard {
    sessions: Arc<Mutex<HashMap<String, UploadSession>>>,
    upload_id: String,
    armed: bool,
}

impl CompletingGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CompletingGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(s) = sessions.get_mut(&self.upload_id) {
                s.completing = false;
                s.last_activity = Instant::now();
            }
        }
    }
}

/// Encodes multipart part sizes for the `user.s3-part-sizes` xattr.
///
/// Uses backward-compatible plain CSV (`"5242880,5242880,1024"`) when it fits within
/// 1024 bytes, and automatically switches to compact run-length encoding
/// (`"rle:5242880x4095,1024"`) otherwise so 10,000-part 50 GiB uploads compress
/// from ~80 KiB down to ~22 bytes.
pub fn encode_part_sizes_xattr(sizes: &[u64]) -> Option<String> {
    if sizes.is_empty() || sizes.len() > MAX_PART_NUMBER as usize {
        return None;
    }

    // Attempt plain CSV while within the 1024-byte threshold.
    let mut csv = String::new();
    let mut csv_fits = true;
    for (i, &sz) in sizes.iter().enumerate() {
        if i > 0 {
            csv.push(',');
        }
        use std::fmt::Write as _;
        let _ = write!(csv, "{sz}");
        if csv.len() > PLAIN_PART_SIZES_CSV_THRESHOLD_BYTES {
            csv_fits = false;
            break;
        }
    }
    if csv_fits {
        return Some(csv);
    }

    // Emit compact run-length encoding: `rle:<size>x<count>,<size>,...`
    let mut rle = String::from("rle:");
    let mut run_val = sizes[0];
    let mut run_cnt = 1usize;
    let mut first_token = true;
    let push_run = |out: &mut String, val: u64, cnt: usize, first: &mut bool| {
        if !*first {
            out.push(',');
        }
        *first = false;
        use std::fmt::Write as _;
        if cnt == 1 {
            let _ = write!(out, "{val}");
        } else {
            let _ = write!(out, "{val}x{cnt}");
        }
    };
    for &sz in &sizes[1..] {
        if sz == run_val {
            run_cnt += 1;
        } else {
            push_run(&mut rle, run_val, run_cnt, &mut first_token);
            run_val = sz;
            run_cnt = 1;
        }
    }
    push_run(&mut rle, run_val, run_cnt, &mut first_token);

    if rle.len() <= MAX_PART_SIZES_XATTR_BYTES {
        Some(rle)
    } else {
        None
    }
}

/// Decodes `user.s3-part-sizes` xattr supporting BOTH legacy plain CSV and
/// compact `rle:` format, strictly capping output at `<= 10_000` parts to
/// guard against malformed or adversarial xattrs.
pub fn decode_part_sizes_xattr(raw: &str) -> Option<Vec<u64>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let max_parts = MAX_PART_NUMBER as usize;

    if let Some(rest) = trimmed.strip_prefix("rle:") {
        if rest.is_empty() {
            return None;
        }
        let mut out = Vec::new();
        for tok in rest.split(',') {
            let tok = tok.trim();
            if let Some((sz_s, cnt_s)) = tok.split_once('x') {
                let sz: u64 = sz_s.trim().parse().ok()?;
                let cnt: usize = cnt_s.trim().parse().ok()?;
                if cnt == 0 {
                    return None;
                }
                let new_len = out.len().checked_add(cnt)?;
                if new_len > max_parts {
                    return None;
                }
                out.reserve(cnt);
                for _ in 0..cnt {
                    out.push(sz);
                }
            } else {
                if out.len() >= max_parts {
                    return None;
                }
                let sz: u64 = tok.parse().ok()?;
                out.push(sz);
            }
        }
        return (!out.is_empty()).then_some(out);
    }

    let mut out = Vec::new();
    for tok in trimmed.split(',') {
        if out.len() >= max_parts {
            return None;
        }
        let sz: u64 = tok.trim().parse().ok()?;
        out.push(sz);
    }
    (!out.is_empty()).then_some(out)
}

/// Output of `UploadPart` or `UploadPartCopy`.
#[derive(Debug, Clone)]
pub struct UploadedPartResult {
    pub etag: String,
    pub modified_ns: u64,
    pub checksums_b64: BTreeMap<ChecksumAlgorithm, String>,
    pub crc64_ecma: Option<u64>,
}

/// Output of `CompleteMultipartUpload`.
#[derive(Debug, Clone)]
pub struct CompletedMultipart {
    pub etag: String,
    pub stat: Stat,
    pub checksums_b64: BTreeMap<ChecksumAlgorithm, String>,
    pub checksum_type: Option<&'static str>,
    pub crc64_ecma: Option<u64>,
    pub parts_count: usize,
}

/// Paginated response for `ListParts`.
#[derive(Debug, Clone)]
pub struct ListPartsPage {
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
    pub owner_id: String,
    pub owner_display_name: String,
    pub part_number_marker: u32,
    pub next_part_number_marker: u32,
    pub max_parts: usize,
    pub is_truncated: bool,
    pub checksum_algorithm: Option<String>,
    pub parts: Vec<PartSummary>,
}

/// Paginated response for `ListMultipartUploads`.
#[derive(Debug, Clone)]
pub struct ListUploadsPage {
    pub uploads: Vec<MultipartUploadEntry>,
    pub common_prefixes: Vec<String>,
    pub is_truncated: bool,
    pub next_key_marker: Option<String>,
    pub next_upload_id_marker: Option<String>,
}

/// Pure alignment predicate: returns `true` when `CompleteMultipartUpload` can
/// assemble the object in O(1) with ZERO BOS reads/writes because every non-final
/// part is a positive multiple of `CHUNK` (1 MiB).
pub fn is_aligned_fast_path(parts: &[&StagedPart]) -> bool {
    if parts.len() <= 1 {
        return true;
    }
    parts[..parts.len() - 1]
        .iter()
        .all(|p| p.size > 0 && p.size % (CHUNK as u64) == 0)
}

/// Validates a `CompleteMultipartUpload` part list against staged parts according
/// to strict AWS S3 rules (`InvalidPartOrder`, `InvalidPart`, `EntityTooSmall`).
pub fn validate_complete_parts<'a>(
    staged_map: &'a BTreeMap<u32, StagedPart>,
    requested: &[CompletePart],
    min_part_size: u64,
) -> Result<Vec<&'a StagedPart>, S3Error> {
    if requested.is_empty() {
        return Err(S3Error::malformed_xml(
            "CompleteMultipartUpload requires at least one part.",
        ));
    }
    let mut selected: Vec<&'a StagedPart> = Vec::with_capacity(requested.len());
    let mut prev_part_num = 0u32;

    for (idx, req_part) in requested.iter().enumerate() {
        if req_part.part_number == 0 || req_part.part_number > MAX_PART_NUMBER {
            return Err(S3Error::invalid_part(format!(
                "Part number {} is out of valid range 1..={MAX_PART_NUMBER}",
                req_part.part_number
            )));
        }
        if idx > 0 && req_part.part_number <= prev_part_num {
            return Err(S3Error::invalid_part_order(
                "The list of parts was not in ascending order. Parts must be ordered by part number.",
            ));
        }
        prev_part_num = req_part.part_number;

        let staged = staged_map.get(&req_part.part_number).ok_or_else(|| {
            S3Error::invalid_part(format!(
                "One or more of the specified parts could not be found (part {}).",
                req_part.part_number
            ))
        })?;

        let req_etag = req_part.etag.trim().trim_matches('"');
        let staged_etag = staged.etag.trim().trim_matches('"');
        if req_etag != staged_etag {
            return Err(S3Error::invalid_part(format!(
                "ETag mismatch for part {}",
                req_part.part_number
            )));
        }

        // Verify optional per-part checksums included in CompleteMultipartUpload XML.
        let xml_checks = [
            (ChecksumAlgorithm::Crc32, req_part.checksum_crc32.as_deref()),
            (
                ChecksumAlgorithm::Crc32c,
                req_part.checksum_crc32c.as_deref(),
            ),
            (
                ChecksumAlgorithm::Crc64Nvme,
                req_part.checksum_crc64nvme.as_deref(),
            ),
            (ChecksumAlgorithm::Sha1, req_part.checksum_sha1.as_deref()),
            (
                ChecksumAlgorithm::Sha256,
                req_part.checksum_sha256.as_deref(),
            ),
        ];
        for (alg, opt_expected) in xml_checks {
            if let Some(expected_b64) = opt_expected {
                let actual_raw = staged.checksums.get(&alg).ok_or_else(|| {
                    S3Error::invalid_part(format!(
                        "Part {} does not have a {} checksum.",
                        req_part.part_number,
                        alg.as_str()
                    ))
                })?;
                let actual_b64 = STANDARD.encode(actual_raw);
                if actual_b64 != expected_b64.trim() {
                    return Err(S3Error::invalid_part(format!(
                        "The {} checksum for part {} did not match.",
                        alg.as_str(),
                        req_part.part_number
                    )));
                }
            }
        }

        selected.push(staged);
    }

    // AWS S3 spec: every non-final part must be >= min_part_size (5 MiB).
    if selected.len() > 1 {
        for part in &selected[..selected.len() - 1] {
            if part.size < min_part_size {
                return Err(S3Error::entity_too_small(format!(
                    "Your proposed upload is smaller than the minimum allowed object size (part {} is {} bytes, minimum {} bytes).",
                    part.part_number, part.size, min_part_size
                )));
            }
        }
    }

    Ok(selected)
}

/// Manages active multipart upload sessions, lease renewals, and assembly.
pub struct MultipartManager {
    data_plane: Arc<DataPlane>,
    metrics: Arc<S3Metrics>,
    max_uploads: usize,
    upload_ttl: Duration,
    min_part_size: u64,
    sessions: Arc<Mutex<HashMap<String, UploadSession>>>,
}

impl MultipartManager {
    pub fn new(
        data_plane: Arc<DataPlane>,
        metrics: Arc<S3Metrics>,
        max_uploads: usize,
        upload_ttl: Duration,
    ) -> Self {
        Self {
            data_plane,
            metrics,
            max_uploads: max_uploads.max(1),
            upload_ttl,
            min_part_size: DEFAULT_MIN_PART_SIZE,
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Overrides the minimum non-final part size (intended strictly for unit tests).
    pub fn with_min_part_size(mut self, min_part_size: u64) -> Self {
        self.min_part_size = min_part_size;
        self
    }

    pub fn active_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Allocates a new multipart upload session bound to `owner_uid` and `(bucket, key, dtfs_path)`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_upload(
        &self,
        owner_uid: u32,
        owner_display_name: String,
        bucket: String,
        key: String,
        dtfs_path: String,
        xattrs: BTreeMap<String, String>,
        checksum_algorithm: Option<ChecksumAlgorithm>,
    ) -> Result<String, S3Error> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if sessions.len() >= self.max_uploads {
            return Err(S3Error::slow_down(
                "Maximum number of concurrent multipart uploads exceeded.",
            ));
        }
        let upload_id = generate_upload_id();
        let now = Instant::now();
        sessions.insert(
            upload_id.clone(),
            UploadSession {
                upload_id: upload_id.clone(),
                owner_uid,
                owner_display_name,
                bucket,
                key,
                dtfs_path,
                xattrs,
                checksum_algorithm,
                created_at: now,
                created_ns: now_ns(),
                last_activity: now,
                completing: false,
                parts: BTreeMap::new(),
                leases: Vec::new(),
                pinned_keys: HashSet::new(),
                lease_coalesce_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
        self.metrics.inc_active_uploads();
        self.metrics.inc_multipart_create();
        Ok(upload_id)
    }

    /// Validates that `upload_id` exists, matches `(bucket, key, dtfs_path)`, and
    /// is owned by `caller_uid` (or admin `uid == 0`), returning its configured
    /// `ChecksumAlgorithm` if any.
    pub fn check_session_access(
        &self,
        upload_id: &str,
        caller_uid: u32,
        is_admin: bool,
        bucket: &str,
        key: &str,
        dtfs_path: &str,
    ) -> Result<Option<ChecksumAlgorithm>, S3Error> {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let session = sessions.get(upload_id).ok_or_else(|| {
            S3Error::no_such_upload(
                "The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or completed.",
            )
        })?;
        check_session_match(session, caller_uid, is_admin, bucket, key, dtfs_path)?;
        Ok(session.checksum_algorithm)
    }

    /// Commits an already-streamed `UploadedObjectChunks` + `ChecksumResults` as
    /// part `part_number` of `upload_id` (storing ZERO raw payload bytes in RAM).
    #[allow(clippy::too_many_arguments)]
    pub async fn record_uploaded_part(
        &self,
        upload_id: &str,
        part_number: u32,
        caller_uid: u32,
        is_admin: bool,
        bucket: &str,
        key: &str,
        dtfs_path: &str,
        auth: &CallerAuth,
        uploaded: UploadedObjectChunks,
        checksums: &ChecksumResults,
    ) -> Result<UploadedPartResult, S3Error> {
        self.record_uploaded_part_inner(
            upload_id,
            part_number,
            caller_uid,
            is_admin,
            bucket,
            key,
            dtfs_path,
            auth,
            uploaded,
            checksums,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_uploaded_part_inner(
        &self,
        upload_id: &str,
        part_number: u32,
        caller_uid: u32,
        is_admin: bool,
        bucket: &str,
        key: &str,
        dtfs_path: &str,
        auth: &CallerAuth,
        uploaded: UploadedObjectChunks,
        checksums: &ChecksumResults,
        is_copy: bool,
    ) -> Result<UploadedPartResult, S3Error> {
        validate_part_number(part_number)?;

        // Map pack members -> DirectObjectLoc hints so unaligned Complete can read directly from BOS.
        // Fall back to `data_plane.known_durable_loc(digest)` so deduped chunks retain their pack hint!
        let mut pack_hints: HashMap<String, DirectObjectLoc> = HashMap::new();
        for p in &uploaded.packs {
            for m in &p.members {
                pack_hints.insert(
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
        let staged_chunks: Vec<StagedChunk> = uploaded
            .chunks
            .iter()
            .map(|c| StagedChunk {
                chunk_len: c.chunk_len,
                digest: c.digest.clone(),
                source_hint: pack_hints
                    .get(&c.digest)
                    .cloned()
                    .or_else(|| self.data_plane.known_durable_loc(&c.digest)),
            })
            .collect();

        let etag = format!("\"{}\"", checksums.sha256_hex());
        let modified_ns = now_ns();

        let mut raw_checksums = BTreeMap::new();
        let mut b64_checksums = BTreeMap::new();
        for &alg in &checksums.requested {
            if let Some(raw) = checksums.raw_bytes(alg) {
                b64_checksums.insert(alg, STANDARD.encode(&raw));
                raw_checksums.insert(alg, raw);
            }
        }

        // Validate session existence & ownership and grab its per-session lease-coalescing lock.
        let coalesce_lock_res = {
            let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            match sessions.get(upload_id) {
                None => Err(S3Error::no_such_upload(
                    "The specified upload does not exist.",
                )),
                Some(session) => check_session_match(
                    session,
                    caller_uid,
                    is_admin,
                    bucket,
                    key,
                    dtfs_path,
                )
                .map(|()| Arc::clone(&session.lease_coalesce_lock)),
            }
        };
        let coalesce_lock = match coalesce_lock_res {
            Ok(lock) => lock,
            Err(err) => {
                self.data_plane.release_leases(auth, &uploaded.lease_ids).await;
                return Err(err);
            }
        };

        // Collect all unique physical keys pinned by this part's temporary leases.
        let mut part_keys: Vec<String> = Vec::new();
        let mut seen_part_keys: HashSet<String> = HashSet::new();
        for (_, shard_keys) in &uploaded.lease_shards {
            for k in shard_keys {
                if seen_part_keys.insert(k.clone()) {
                    part_keys.push(k.clone());
                }
            }
        }
        for k in &uploaded.pinned_keys {
            if seen_part_keys.insert(k.clone()) {
                part_keys.push(k.clone());
            }
        }

        // Serialize per-session lease shard coalescing so concurrent `UploadPart` RPCs and
        // `run_maintenance_pass` never race or overwrite each other's shard key lists.
        let _coalesce_guard = coalesce_lock.lock().await;

        let coalesce_plan_res = {
            let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            match sessions.get(upload_id) {
                None => Err(S3Error::no_such_upload(
                    "The specified upload does not exist.",
                )),
                Some(session) => check_session_match(
                    session,
                    caller_uid,
                    is_admin,
                    bucket,
                    key,
                    dtfs_path,
                )
                .map(|()| {
                    let unpinned: Vec<String> = part_keys
                        .iter()
                        .filter(|k| !session.pinned_keys.contains(*k))
                        .cloned()
                        .collect();
                    let active = session
                        .leases
                        .iter()
                        .enumerate()
                        .rev()
                        .find(|(_, r)| !r.lease_id.is_empty() && r.keys.len() < DIRECT_MAX_LEASE_KEYS)
                        .map(|(idx, r)| (idx, r.lease_id.clone(), r.keys.clone()));
                    (unpinned, active)
                }),
            }
        };
        let (unpinned_keys, active_shard) = match coalesce_plan_res {
            Ok(pair) => pair,
            Err(err) => {
                self.data_plane.release_leases(auth, &uploaded.lease_ids).await;
                return Err(err);
            }
        };

        // Coalesce `unpinned_keys` into session-level shared lease shards (<= DIRECT_MAX_LEASE_KEYS
        // = 2048 keys per shard) BEFORE releasing the temporary per-part lease(s) -> ZERO GC window!
        let mut adopted_lease_ids: HashSet<String> = HashSet::new();
        let mut new_shards_to_add: Vec<MultipartLeaseRecord> = Vec::new();
        let mut updated_active_shard: Option<(usize, String, Vec<String>, Instant)> = None;
        let mut newly_pinned_keys: Vec<String> = Vec::new();
        let mut part_effective_lease_ids: Vec<String> = Vec::new();

        if !unpinned_keys.is_empty() {
            // Fast path: when no existing session shard has room AND the part carries a single
            // temporary lease shard covering all `unpinned_keys` (e.g. Part #1 or first part
            // after a full 2048-key shard), adopt that lease directly with 0 extra RPCs.
            let can_adopt_directly = active_shard.is_none()
                && uploaded.lease_shards.len() == 1
                && !uploaded.lease_shards[0].0.is_empty()
                && uploaded.lease_shards[0].1.len() <= DIRECT_MAX_LEASE_KEYS
                && {
                    let temp_set: HashSet<&str> = uploaded.lease_shards[0]
                        .1
                        .iter()
                        .map(String::as_str)
                        .collect();
                    unpinned_keys.iter().all(|k| temp_set.contains(k.as_str()))
                };

            if can_adopt_directly {
                let (lid, keys) = uploaded.lease_shards[0].clone();
                let now = Instant::now();
                adopted_lease_ids.insert(lid.clone());
                part_effective_lease_ids.push(lid.clone());
                newly_pinned_keys.extend(keys.iter().cloned());
                new_shards_to_add.push(MultipartLeaseRecord {
                    lease_id: lid,
                    keys,
                    auth: auth.clone(),
                    last_renewed: now,
                });
            } else {
                let mut cursor = 0usize;
                if let Some((shard_idx, shard_lid, mut shard_keys)) = active_shard {
                    let room = DIRECT_MAX_LEASE_KEYS.saturating_sub(shard_keys.len());
                    if room > 0 {
                        let take = room.min(unpinned_keys.len());
                        shard_keys.extend_from_slice(&unpinned_keys[..take]);
                        if let Err(err) = self
                            .data_plane
                            .meta()
                            .renew_upload_lease(
                                auth,
                                shard_lid.clone(),
                                shard_keys.clone(),
                                MULTIPART_LEASE_TTL_SECS,
                            )
                            .await
                        {
                            self.data_plane.release_leases(auth, &uploaded.lease_ids).await;
                            return Err(S3Error::from_dtfs_error(&err));
                        }
                        newly_pinned_keys.extend_from_slice(&unpinned_keys[..take]);
                        part_effective_lease_ids.push(shard_lid.clone());
                        updated_active_shard =
                            Some((shard_idx, shard_lid, shard_keys, Instant::now()));
                        cursor = take;
                    }
                }

                // Overflow keys beyond the active shard's 2048-key cap go into fresh shard(s).
                while cursor < unpinned_keys.len() {
                    let end = (cursor + DIRECT_MAX_LEASE_KEYS).min(unpinned_keys.len());
                    let batch = unpinned_keys[cursor..end].to_vec();
                    match self
                        .data_plane
                        .meta()
                        .acquire_upload_lease(auth, batch.clone(), MULTIPART_LEASE_TTL_SECS)
                        .await
                    {
                        Ok(reply) => {
                            let now = Instant::now();
                            newly_pinned_keys.extend(batch.iter().cloned());
                            part_effective_lease_ids.push(reply.lease_id.clone());
                            new_shards_to_add.push(MultipartLeaseRecord {
                                lease_id: reply.lease_id,
                                keys: batch,
                                auth: auth.clone(),
                                last_renewed: now,
                            });
                            cursor = end;
                        }
                        Err(err) => {
                            if let Some((sidx, slid, skeys, renewed_at)) = updated_active_shard {
                                let mut sessions =
                                    self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                                if let Some(s) = sessions.get_mut(upload_id) {
                                    if let Some(slot) = s.leases.get_mut(sidx) {
                                        if slot.lease_id == slid {
                                            for k in &skeys {
                                                s.pinned_keys.insert(k.clone());
                                            }
                                            slot.keys = skeys;
                                            slot.last_renewed = renewed_at;
                                        }
                                    }
                                }
                            }
                            let overflow_ids: Vec<String> = new_shards_to_add
                                .iter()
                                .map(|r| r.lease_id.clone())
                                .collect();
                            self.data_plane.release_leases(auth, &overflow_ids).await;
                            self.data_plane.release_leases(auth, &uploaded.lease_ids).await;
                            return Err(S3Error::from_dtfs_error(&err));
                        }
                    }
                }
            }
        }

        let now = Instant::now();
        let mut stale_session_leases: Vec<MultipartLeaseRecord> = Vec::new();
        let part = StagedPart {
            part_number,
            size: uploaded.total_size,
            etag: etag.clone(),
            modified_ns,
            chunks: staged_chunks,
            packs: uploaded.packs,
            standalone_digests: uploaded.standalone_digests,
            checksums: raw_checksums,
            crc64_ecma: Some(checksums.crc64_ecma),
            lease_ids: part_effective_lease_ids,
        };

        let insert_res = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            match sessions.get_mut(upload_id) {
                None => Err(S3Error::no_such_upload(
                    "The specified upload does not exist.",
                )),
                Some(session) => {
                    if let Err(e) = check_session_match(
                        session,
                        caller_uid,
                        is_admin,
                        bucket,
                        key,
                        dtfs_path,
                    ) {
                        Err(e)
                    } else {
                        if let Some(alg) = session.checksum_algorithm {
                            if !part.checksums.contains_key(&alg) {
                                if let Some(raw) = checksums.raw_bytes(alg) {
                                    b64_checksums.insert(alg, STANDARD.encode(&raw));
                                }
                            }
                        }
                        if let Some((sidx, slid, skeys, renewed_at)) = updated_active_shard {
                            if let Some(slot) = session.leases.get_mut(sidx) {
                                if slot.lease_id == slid {
                                    slot.keys = skeys;
                                    slot.last_renewed = renewed_at;
                                }
                            }
                        }
                        session.leases.extend(new_shards_to_add.clone());
                        for k in newly_pinned_keys {
                            session.pinned_keys.insert(k);
                        }
                        let replaced = session.parts.insert(part_number, part);
                        if replaced.is_some() {
                            stale_session_leases = reclaim_unreferenced_session_leases(session);
                        }
                        session.last_activity = now;
                        Ok(())
                    }
                }
            }
        };

        match insert_res {
            Err(err) => {
                let mut to_release = uploaded.lease_ids.clone();
                for rec in &new_shards_to_add {
                    if !adopted_lease_ids.contains(&rec.lease_id) {
                        to_release.push(rec.lease_id.clone());
                    }
                }
                self.data_plane.release_leases(auth, &to_release).await;
                return Err(err);
            }
            Ok(()) => {
                // Session shards now pin all keys of this part; immediately release any
                // non-adopted temporary per-part leases to keep active server lease count O(N/2048).
                let temp_to_release: Vec<String> = uploaded
                    .lease_ids
                    .iter()
                    .filter(|id| !adopted_lease_ids.contains(*id))
                    .cloned()
                    .collect();
                if !temp_to_release.is_empty() {
                    self.data_plane.release_leases(auth, &temp_to_release).await;
                }
                if !stale_session_leases.is_empty() {
                    release_session_leases(&self.data_plane, &stale_session_leases).await;
                }
            }
        }

        if is_copy {
            self.metrics.inc_multipart_upload_part_copy();
        } else {
            self.metrics.inc_multipart_upload_part();
        }
        Ok(UploadedPartResult {
            etag,
            modified_ns,
            checksums_b64: b64_checksums,
            crc64_ecma: Some(checksums.crc64_ecma),
        })
    }

    /// Executes `UploadPartCopy` (`PUT /<bucket>/<key>?partNumber=N&uploadId=ID` + `x-amz-copy-source`).
    ///
    /// Uses an O(1) zero-BOS-I/O chunk-reference fast path when the copied range
    /// is 1 MiB-aligned with no overlays/holes and no part checksum recalculation is
    /// required; otherwise streams the exact byte range directly from BOS into
    /// `DirectStreamUploader`.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_part_copy(
        &self,
        upload_id: &str,
        part_number: u32,
        caller_uid: u32,
        is_admin: bool,
        bucket: &str,
        key: &str,
        dtfs_path: &str,
        auth: &CallerAuth,
        source_dtfs_path: &str,
        source_range: Option<(u64, u64)>, // inclusive (first, last)
        source_conditions: &DirectS3Conditions,
    ) -> Result<UploadedPartResult, S3Error> {
        self.upload_part_copy_with_opts(
            upload_id,
            part_number,
            caller_uid,
            is_admin,
            bucket,
            key,
            dtfs_path,
            auth,
            source_dtfs_path,
            source_range,
            source_conditions,
            false,
            None,
        )
        .await
    }

    /// Multi-cloud-aware `UploadPartCopy` supporting CRC64-ECMA computation and verification.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_part_copy_with_opts(
        &self,
        upload_id: &str,
        part_number: u32,
        caller_uid: u32,
        is_admin: bool,
        bucket: &str,
        key: &str,
        dtfs_path: &str,
        auth: &CallerAuth,
        source_dtfs_path: &str,
        source_range: Option<(u64, u64)>, // inclusive (first, last)
        source_conditions: &DirectS3Conditions,
        want_crc64: bool,
        expected_crc64: Option<u64>,
    ) -> Result<UploadedPartResult, S3Error> {
        validate_part_number(part_number)?;
        let session_alg =
            self.check_session_access(upload_id, caller_uid, is_admin, bucket, key, dtfs_path)?;

        // Stat source object with caller ACLs and evaluate source conditions.
        let stat_reply = self
            .data_plane
            .meta()
            .stat_path(auth, source_dtfs_path.to_owned(), true)
            .await
            .map_err(|e| S3Error::from_dtfs_error(&e))?;
        if !stat_reply.exists {
            return Err(S3Error::no_such_key("The specified copy source does not exist."));
        }
        let src_stat = stat_reply
            .stat
            .ok_or_else(|| S3Error::no_such_key("The specified copy source does not exist."))?;
        if src_stat.kind != Kind::File {
            return Err(S3Error::invalid_request(
                "Copy source must be a regular object.",
            ));
        }
        let src_etag = stat_reply.etag.as_deref().unwrap_or("");
        evaluate_copy_source_conditions(source_conditions, src_etag, src_stat.mtime_ns)?;

        let (copy_offset, copy_len) = match source_range {
            None => (0u64, src_stat.size),
            Some((first, last)) => {
                if src_stat.size == 0 || first > last || last >= src_stat.size {
                    return Err(S3Error::invalid_argument(format!(
                        "Range specified is not valid for source object of size {}",
                        src_stat.size
                    )));
                }
                (first, last - first + 1)
            }
        };

        let full_object_src_crc64: Option<u64> = if copy_offset == 0 && copy_len == src_stat.size {
            stat_reply
                .xattrs
                .get("user.s3-crc64ecma")
                .and_then(|s| s.trim().parse::<u64>().ok())
        } else {
            None
        };

        let src_gen = parse_etag_generation(src_etag);
        let modified_ns = now_ns();

        // O(1) fast path: empty copy OR 1 MiB-aligned range with no overlays/holes and no checksum_alg.
        if copy_len == 0 {
            let empty_crc64 = crc64_ecma(&[]);
            if let Some(exp) = expected_crc64 {
                if exp != empty_crc64 {
                    return Err(S3Error::bad_digest(format!(
                        "The CRC64-ECMA you specified ({exp}) did not match what was computed ({empty_crc64})."
                    )));
                }
            }
            let etag = format!("\"{EMPTY_SHA256}\"");
            let mut raw_checksums = BTreeMap::new();
            let mut b64_checksums = BTreeMap::new();
            if let Some(alg) = session_alg {
                let raw = alg.hash_bytes(&[]);
                b64_checksums.insert(alg, STANDARD.encode(&raw));
                raw_checksums.insert(alg, raw);
            }
            let part = StagedPart {
                part_number,
                size: 0,
                etag: etag.clone(),
                modified_ns,
                chunks: Vec::new(),
                packs: Vec::new(),
                standalone_digests: Vec::new(),
                checksums: raw_checksums,
                crc64_ecma: Some(empty_crc64),
                lease_ids: Vec::new(),
            };
            self.insert_copied_part(
                upload_id,
                caller_uid,
                is_admin,
                bucket,
                key,
                dtfs_path,
                part,
                Vec::new(),
            )
            .await?;
            self.metrics.inc_multipart_upload_part_copy();
            return Ok(UploadedPartResult {
                etag,
                modified_ns,
                checksums_b64: b64_checksums,
                crc64_ecma: Some(empty_crc64),
            });
        }

        let can_use_o1_copy = copy_offset % (CHUNK as u64) == 0
            && session_alg.is_none()
            && (!want_crc64 || full_object_src_crc64.is_some())
            && (expected_crc64.is_none() || full_object_src_crc64.is_some());
        if can_use_o1_copy {
            if let Some(exp) = expected_crc64 {
                if full_object_src_crc64 != Some(exp) {
                    return Err(S3Error::bad_digest(format!(
                        "The CRC64-ECMA you specified ({exp}) did not match the copied part."
                    )));
                }
            }
            if let Some((staged_chunks, etag)) = self
                .try_o1_copy_part(auth, src_stat.ino, src_gen, copy_offset, copy_len)
                .await?
            {
                let part = StagedPart {
                    part_number,
                    size: copy_len,
                    etag: etag.clone(),
                    modified_ns,
                    chunks: staged_chunks,
                    packs: Vec::new(),
                    standalone_digests: Vec::new(),
                    checksums: BTreeMap::new(),
                    crc64_ecma: full_object_src_crc64,
                    lease_ids: Vec::new(),
                };
                self.insert_copied_part(
                    upload_id,
                    caller_uid,
                    is_admin,
                    bucket,
                    key,
                    dtfs_path,
                    part,
                    Vec::new(),
                )
                .await?;
                self.metrics.inc_multipart_upload_part_copy();
                return Ok(UploadedPartResult {
                    etag,
                    modified_ns,
                    checksums_b64: BTreeMap::new(),
                    crc64_ecma: full_object_src_crc64,
                });
            }
        }

        // General streaming path: stream `[copy_offset .. copy_offset + copy_len)` directly from BOS
        // into DirectStreamUploader + MultiHasher.
        let mut rx = self.data_plane.stream_object_range(
            auth.clone(),
            src_stat.ino,
            src_gen,
            copy_offset,
            copy_len,
        );
        let mut uploader = DirectStreamUploader::new(Arc::clone(&self.data_plane), auth.clone());
        let mut hasher = MultiHasher::new();
        if let Some(alg) = session_alg {
            hasher.enable(alg);
        }

        while let Some(chunk_res) = rx.recv().await {
            match chunk_res {
                Ok(bytes) => {
                    hasher.update(&bytes);
                    if let Err(err) = uploader.push(&bytes).await {
                        uploader.abort().await;
                        return Err(S3Error::from_dtfs_error(&err));
                    }
                }
                Err(err) => {
                    uploader.abort().await;
                    return Err(err);
                }
            }
        }

        let uploaded = uploader
            .finish()
            .await
            .map_err(|e| S3Error::from_dtfs_error(&e))?;
        // Detect concurrent truncation/modification of copy source mid-copy (P1 #20).
        if uploaded.total_size != copy_len {
            self.data_plane
                .release_leases(auth, &uploaded.lease_ids)
                .await;
            return Err(S3Error::new(
                412,
                "PreconditionFailed",
                "Copy source object was modified during UploadPartCopy",
            ));
        }
        let checksums = hasher.finalize();
        if let Some(exp) = expected_crc64 {
            if exp != checksums.crc64_ecma {
                self.data_plane
                    .release_leases(auth, &uploaded.lease_ids)
                    .await;
                return Err(S3Error::bad_digest(format!(
                    "The CRC64-ECMA you specified ({exp}) did not match what was computed ({}).",
                    checksums.crc64_ecma
                )));
            }
        }

        let res = self
            .record_uploaded_part_inner(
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
                true,
            )
            .await?;
        Ok(res)
    }

    async fn try_o1_copy_part(
        &self,
        auth: &CallerAuth,
        ino: u64,
        min_gen: u64,
        offset: u64,
        len: u64,
    ) -> Result<Option<(Vec<StagedChunk>, String)>, S3Error> {
        const WINDOW: u64 = 8 * CHUNK as u64;
        let mut staged = Vec::new();
        let mut cursor = offset;
        let end = offset + len;

        while cursor < end {
            let take = (end - cursor).min(WINDOW) as usize;
            let plan = self
                .data_plane
                .get_read_plan(auth, ino, cursor, take, min_gen)
                .await
                .map_err(|e| S3Error::from_dtfs_error(&e))?;
            if plan.read_size != take {
                return Ok(None);
            }
            for ext in plan.extents {
                if ext.inside_offset != 0
                    || ext.overlay.is_some()
                    || !ext.overlay_pages.is_empty()
                {
                    return Ok(None);
                }
                let Some(base_loc) = ext.base else {
                    return Ok(None);
                };
                // Must match the full stored chunk length (otherwise chunk digest wouldn't equal slice bytes).
                if ext.len != ext.extent_size {
                    return Ok(None);
                }
                let digest = loc_digest(&base_loc).to_owned();
                staged.push(StagedChunk {
                    chunk_len: ext.len as u32,
                    digest,
                    source_hint: Some(base_loc),
                });
            }
            cursor += take as u64;
        }

        if staged.is_empty() {
            return Ok(None);
        }
        // Verify every non-final chunk is full 1 MiB.
        if staged.len() > 1
            && staged[..staged.len() - 1]
                .iter()
                .any(|c| c.chunk_len as usize != CHUNK)
        {
            return Ok(None);
        }

        let etag = if staged.len() == 1 {
            format!("\"{}\"", staged[0].digest)
        } else {
            let mut h = Sha256::new();
            for c in &staged {
                h.update(c.digest.as_bytes());
                h.update(c.chunk_len.to_be_bytes());
            }
            format!("\"{}\"", hex::encode(h.finalize()))
        };
        Ok(Some((staged, etag)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn insert_copied_part(
        &self,
        upload_id: &str,
        caller_uid: u32,
        is_admin: bool,
        bucket: &str,
        key: &str,
        dtfs_path: &str,
        part: StagedPart,
        leases: Vec<MultipartLeaseRecord>,
    ) -> Result<(), S3Error> {
        let coalesce_lock = {
            let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let session = sessions
                .get(upload_id)
                .ok_or_else(|| S3Error::no_such_upload("The specified upload does not exist."))?;
            check_session_match(session, caller_uid, is_admin, bucket, key, dtfs_path)?;
            Arc::clone(&session.lease_coalesce_lock)
        };
        let _coalesce = coalesce_lock.lock().await;

        let stale = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let session = sessions
                .get_mut(upload_id)
                .ok_or_else(|| S3Error::no_such_upload("The specified upload does not exist."))?;
            check_session_match(session, caller_uid, is_admin, bucket, key, dtfs_path)?;
            for rec in &leases {
                for k in &rec.keys {
                    session.pinned_keys.insert(k.clone());
                }
            }
            session.leases.extend(leases);
            let replaced = session.parts.insert(part.part_number, part);
            let stale = if replaced.is_some() {
                reclaim_unreferenced_session_leases(session)
            } else {
                Vec::new()
            };
            session.last_activity = Instant::now();
            stale
        };
        if !stale.is_empty() {
            release_session_leases(&self.data_plane, &stale).await;
        }
        Ok(())
    }

    /// Lists uploaded parts for an active multipart upload (`GET /<bucket>/<key>?uploadId=ID`).
    #[allow(clippy::too_many_arguments)]
    pub fn list_parts(
        &self,
        upload_id: &str,
        caller_uid: u32,
        is_admin: bool,
        bucket: &str,
        key: &str,
        dtfs_path: &str,
        part_number_marker: u32,
        max_parts: usize,
    ) -> Result<ListPartsPage, S3Error> {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let session = sessions
            .get(upload_id)
            .ok_or_else(|| S3Error::no_such_upload("The specified upload does not exist."))?;
        check_session_match(session, caller_uid, is_admin, bucket, key, dtfs_path)?;

        let limit = max_parts.min(1000);
        let matching: Vec<&StagedPart> = session
            .parts
            .range((part_number_marker.saturating_add(1))..)
            .map(|(_, p)| p)
            .collect();
        let is_truncated = matching.len() > limit;
        let page_parts: Vec<PartSummary> = matching
            .into_iter()
            .take(limit)
            .map(|p| PartSummary {
                part_number: p.part_number,
                last_modified_ns: p.modified_ns,
                etag: p.etag.clone(),
                size: p.size,
                checksums: p
                    .checksums
                    .iter()
                    .map(|(&alg, raw)| (alg, STANDARD.encode(raw)))
                    .collect(),
            })
            .collect();
        let next_marker = page_parts
            .last()
            .map(|p| p.part_number)
            .unwrap_or(part_number_marker);

        self.metrics.inc_multipart_list();
        Ok(ListPartsPage {
            bucket: session.bucket.clone(),
            key: session.key.clone(),
            upload_id: session.upload_id.clone(),
            owner_id: session.owner_uid.to_string(),
            owner_display_name: session.owner_display_name.clone(),
            part_number_marker,
            next_part_number_marker: next_marker,
            max_parts: limit,
            is_truncated,
            checksum_algorithm: session
                .checksum_algorithm
                .map(|a| a.as_str().to_owned()),
            parts: page_parts,
        })
    }

    /// Lists active multipart uploads in `bucket` (`GET /<bucket>?uploads`).
    #[allow(clippy::too_many_arguments)]
    pub fn list_uploads(
        &self,
        bucket: &str,
        caller_uid: u32,
        is_admin: bool,
        prefix: &str,
        delimiter: Option<&str>,
        key_marker: &str,
        upload_id_marker: &str,
        max_uploads: usize,
    ) -> ListUploadsPage {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let limit = max_uploads.min(1000);
        let delim = delimiter.filter(|d| !d.is_empty());

        let mut matching_uploads: Vec<MultipartUploadEntry> = Vec::new();
        let mut common_prefix_set: BTreeSet<String> = BTreeSet::new();

        for s in sessions.values() {
            if s.bucket != bucket {
                continue;
            }
            if !is_admin && caller_uid != 0 && s.owner_uid != caller_uid {
                continue;
            }
            if !s.key.starts_with(prefix) {
                continue;
            }
            if let Some(d) = delim {
                if let Some(pos) = s.key[prefix.len()..].find(d) {
                    let cp = format!(
                        "{}{}",
                        prefix,
                        &s.key[prefix.len()..prefix.len() + pos + d.len()]
                    );
                    if cp.as_str() > key_marker {
                        common_prefix_set.insert(cp);
                    }
                    continue;
                }
            }
            let after_marker = if key_marker.is_empty() {
                true
            } else if s.key.as_str() > key_marker {
                true
            } else if s.key.as_str() == key_marker {
                !upload_id_marker.is_empty() && s.upload_id.as_str() > upload_id_marker
            } else {
                false
            };
            if !after_marker {
                continue;
            }
            matching_uploads.push(MultipartUploadEntry {
                key: s.key.clone(),
                upload_id: s.upload_id.clone(),
                initiator_id: s.owner_uid.to_string(),
                initiator_display_name: s.owner_display_name.clone(),
                owner_id: s.owner_uid.to_string(),
                owner_display_name: s.owner_display_name.clone(),
                storage_class: "STANDARD".to_owned(),
                initiated_ns: s.created_ns,
                checksum_algorithm: s.checksum_algorithm.map(|a| a.as_str().to_owned()),
            });
        }

        matching_uploads.sort_by(|a, b| a.key.cmp(&b.key).then(a.upload_id.cmp(&b.upload_id)));

        // Interleave uploads and common prefixes in lexicographic order up to `limit`.
        let mut uploads_out = Vec::new();
        let mut prefixes_out = Vec::new();
        let mut u_idx = 0usize;
        let prefixes_vec: Vec<String> = common_prefix_set.into_iter().collect();
        let mut p_idx = 0usize;
        let mut last_key: Option<String> = None;
        let mut last_uid: Option<String> = None;

        while uploads_out.len() + prefixes_out.len() < limit
            && (u_idx < matching_uploads.len() || p_idx < prefixes_vec.len())
        {
            let take_upload = match (matching_uploads.get(u_idx), prefixes_vec.get(p_idx)) {
                (Some(u), Some(p)) => u.key.as_str() <= p.as_str(),
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            if take_upload {
                let u = matching_uploads[u_idx].clone();
                last_key = Some(u.key.clone());
                last_uid = Some(u.upload_id.clone());
                uploads_out.push(u);
                u_idx += 1;
            } else {
                let p = prefixes_vec[p_idx].clone();
                last_key = Some(p.clone());
                last_uid = None;
                prefixes_out.push(p);
                p_idx += 1;
            }
        }
        let is_truncated = u_idx < matching_uploads.len() || p_idx < prefixes_vec.len();

        self.metrics.inc_multipart_list();
        ListUploadsPage {
            uploads: uploads_out,
            common_prefixes: prefixes_out,
            is_truncated,
            next_key_marker: if is_truncated { last_key } else { None },
            next_upload_id_marker: if is_truncated { last_uid } else { None },
        }
    }

    /// Aborts a multipart upload and immediately releases ALL pinned `UploadLease`s.
    #[allow(clippy::too_many_arguments)]
    pub async fn abort_upload(
        &self,
        upload_id: &str,
        caller_uid: u32,
        is_admin: bool,
        bucket: &str,
        key: &str,
        dtfs_path: &str,
    ) -> Result<(), S3Error> {
        let removed = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let Some(session) = sessions.get(upload_id) else {
                return Err(S3Error::no_such_upload(
                    "The specified upload does not exist.",
                ));
            };
            check_session_match(session, caller_uid, is_admin, bucket, key, dtfs_path)?;
            if session.completing {
                return Err(S3Error::new(
                    409,
                    "OperationAborted",
                    "A conflicting conditional operation is currently in progress against this resource.",
                ));
            }
            sessions.remove(upload_id)
        };

        if let Some(session) = removed {
            self.metrics.dec_active_uploads();
            self.metrics.inc_multipart_abort();
            // Drain any in-flight coalesce/renewal for this session before releasing leases.
            let _coalesce = session.lease_coalesce_lock.lock().await;
            release_session_leases(&self.data_plane, &session.leases).await;
        }
        Ok(())
    }

    /// Completes a multipart upload:
    /// - O(1) zero-copy fast path when every non-final part is a multiple of 1 MiB (`CHUNK`),
    /// - Seamless Direct-BOS re-chunking general path for unaligned part boundaries,
    /// - Persists `user.s3-part-sizes` & composite/full-object multipart checksums,
    /// - Publishes via single-RTT `publish_object` (<= 8 GiB) or multi-batch staged publish (> 8 GiB)
    ///   with GC-safe `ESTALE` recovery!
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_upload(
        &self,
        upload_id: &str,
        caller_uid: u32,
        is_admin: bool,
        bucket: &str,
        key: &str,
        dtfs_path: &str,
        auth: &CallerAuth,
        requested_parts: &[CompletePart],
        conditions: DirectS3Conditions,
    ) -> Result<CompletedMultipart, S3Error> {
        self.complete_upload_with_crc64(
            upload_id,
            caller_uid,
            is_admin,
            bucket,
            key,
            dtfs_path,
            auth,
            requested_parts,
            conditions,
            None,
        )
        .await
    }

    /// Multi-cloud-aware `CompleteMultipartUpload` supporting optional client-supplied
    /// full-object CRC64-ECMA verification before publication.
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_upload_with_crc64(
        &self,
        upload_id: &str,
        caller_uid: u32,
        is_admin: bool,
        bucket: &str,
        key: &str,
        dtfs_path: &str,
        auth: &CallerAuth,
        requested_parts: &[CompletePart],
        conditions: DirectS3Conditions,
        expected_crc64: Option<u64>,
    ) -> Result<CompletedMultipart, S3Error> {
        // Atomically mark `completing = true` under mutex to reject concurrent
        // `CompleteMultipartUpload` / `AbortMultipartUpload` with `409 OperationAborted`,
        // and snapshot the session without holding the lock across network I/O.
        let session_snap = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let session = sessions.get_mut(upload_id).ok_or_else(|| {
                S3Error::no_such_upload("The specified upload does not exist.")
            })?;
            check_session_match(session, caller_uid, is_admin, bucket, key, dtfs_path)?;
            if session.completing {
                return Err(S3Error::new(
                    409,
                    "OperationAborted",
                    "A conflicting conditional operation is currently in progress against this resource.",
                ));
            }
            session.completing = true;
            session.last_activity = Instant::now();
            session.clone()
        };
        let mut completing_guard = CompletingGuard {
            sessions: Arc::clone(&self.sessions),
            upload_id: upload_id.to_owned(),
            armed: true,
        };

        let selected =
            validate_complete_parts(&session_snap.parts, requested_parts, self.min_part_size)?;
        let parts_count = selected.len();

        // Combine per-part CRC64-ECMA in ascending part order when every selected part carries one.
        let combined_crc64_ecma: Option<u64> = if selected.iter().all(|p| p.crc64_ecma.is_some()) {
            let mut acc: Option<u64> = None;
            for part in &selected {
                let pcrc = part.crc64_ecma.unwrap_or(0);
                acc = Some(match acc {
                    None => pcrc,
                    Some(prev) => crc64_ecma_combine(prev, pcrc, part.size),
                });
            }
            acc
        } else {
            None
        };
        if let Some(exp) = expected_crc64 {
            if combined_crc64_ecma != Some(exp) {
                return Err(S3Error::bad_digest(format!(
                    "The CRC64-ECMA you specified ({exp}) did not match the assembled object."
                )));
            }
        }

        // Collect all source_hints across selected parts for ESTALE recovery & unaligned re-chunking.
        let mut source_hints: HashMap<String, DirectObjectLoc> = HashMap::new();
        for part in &selected {
            for c in &part.chunks {
                if let Some(ref hint) = c.source_hint {
                    source_hints
                        .entry(c.digest.clone())
                        .or_insert_with(|| hint.clone());
                }
            }
        }

        // Assemble final `UploadedObjectChunks`: O(1) fast path vs unaligned streaming re-chunk.
        let aligned_fast_path = is_aligned_fast_path(&selected);
        let (uploaded, release_leases_on_error) = if aligned_fast_path {
            let mut all_chunks = Vec::new();
            let mut all_packs = Vec::new();
            let mut seen_packs = HashSet::new();
            let mut all_standalone = Vec::new();
            let mut seen_standalone = HashSet::new();
            let mut total_size = 0u64;
            let mut next_idx = 0u64;

            for part in &selected {
                total_size = total_size.saturating_add(part.size);
                for c in &part.chunks {
                    all_chunks.push(DirectS3ChunkRef {
                        chunk_index: next_idx,
                        chunk_len: c.chunk_len,
                        digest: c.digest.clone(),
                    });
                    next_idx = next_idx.saturating_add(1);
                }
                for p in &part.packs {
                    if seen_packs.insert(p.pack.clone()) {
                        all_packs.push(p.clone());
                    }
                }
                for d in &part.standalone_digests {
                    if seen_standalone.insert(d.clone()) {
                        all_standalone.push(d.clone());
                    }
                }
            }

            // Do NOT pass session leases to publish on the aligned fast path and set
            // `release_leases_on_error = false`: if publish fails (412/503/ESTALE), the
            // session's active part leases MUST remain pinned! Session leases are released
            // strictly AFTER publish succeeds and the session is removed.
            (
                UploadedObjectChunks {
                    total_size,
                    chunks: all_chunks,
                    packs: all_packs,
                    standalone_digests: all_standalone,
                    lease_ids: Vec::new(),
                    pinned_keys: Vec::new(),
                    lease_shards: Vec::new(),
                    retained_chunks: HashMap::new(),
                },
                false,
            )
        } else {
            // General unaligned path: stream every selected part's chunks through DirectStreamUploader
            // so the resulting DTFS file has exact 1 MiB-aligned chunk boundaries.
            let mut uploader =
                DirectStreamUploader::new(Arc::clone(&self.data_plane), auth.clone());
            let mut last_heartbeat = Instant::now();
            for part in &selected {
                for c in &part.chunks {
                    // Periodically refresh `last_activity` so the idle reaper never aborts
                    // a long >= 20 GiB unaligned CompleteMultipartUpload.
                    if last_heartbeat.elapsed() >= COMPLETE_HEARTBEAT_INTERVAL {
                        let now = Instant::now();
                        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(s) = sessions.get_mut(upload_id) {
                            s.last_activity = now;
                        }
                        last_heartbeat = now;
                    }
                    let hint = c
                        .source_hint
                        .as_ref()
                        .or_else(|| source_hints.get(&c.digest))
                        .cloned()
                        .or_else(|| self.data_plane.known_durable_loc(&c.digest));
                    let bytes = match self
                        .data_plane
                        .fetch_chunk_bytes(Some(auth), &c.digest, hint.as_ref())
                        .await
                    {
                        Ok(b) => b,
                        Err(e) => {
                            uploader.abort().await;
                            return Err(S3Error::from_dtfs_error(&e));
                        }
                    };
                    let take = (c.chunk_len as usize).min(bytes.len());
                    if let Err(e) = uploader.push(&bytes[..take]).await {
                        uploader.abort().await;
                        return Err(S3Error::from_dtfs_error(&e));
                    }
                }
            }
            let rechunked = uploader
                .finish()
                .await
                .map_err(|e| S3Error::from_dtfs_error(&e))?;
            // On the unaligned re-chunk path, `rechunked.lease_ids` contains ONLY the new
            // `extra_rechunk_leases` (NOT the session's original part leases). Passing
            // `release_leases_on_error = true` cleans up ONLY `extra_rechunk_leases` on
            // failure while preserving session part leases until publish succeeds!
            (rechunked, true)
        };

        // Build final xattrs: session metadata + compact `user.s3-part-sizes` + multipart checksum.
        let mut xattrs = session_snap.xattrs.clone();
        let part_sizes: Vec<u64> = selected.iter().map(|p| p.size).collect();
        if let Some(part_sizes_str) = encode_part_sizes_xattr(&part_sizes) {
            xattrs.insert("user.s3-part-sizes".to_owned(), part_sizes_str);
        }
        if let Some(crc64) = combined_crc64_ecma {
            xattrs.insert("user.s3-crc64ecma".to_owned(), crc64.to_string());
        }

        let mut final_checksums_b64 = BTreeMap::new();
        let mut checksum_type: Option<&'static str> = None;

        // Determine checksum algorithm(s): explicit session algorithm, or common algorithm across all parts.
        let mut algs_to_combine: Vec<ChecksumAlgorithm> = Vec::new();
        if let Some(alg) = session_snap.checksum_algorithm {
            if selected.iter().all(|p| p.checksums.contains_key(&alg)) {
                algs_to_combine.push(alg);
            }
        } else if let Some(first) = selected.first() {
            for &alg in first.checksums.keys() {
                if selected.iter().all(|p| p.checksums.contains_key(&alg)) {
                    algs_to_combine.push(alg);
                }
            }
        }

        for alg in algs_to_combine {
            let part_pairs: Vec<(&[u8], u64)> = selected
                .iter()
                .map(|p| (p.checksums[&alg].as_slice(), p.size))
                .collect();
            let combined = multipart_checksum(alg, &part_pairs);
            let ct = if alg == ChecksumAlgorithm::Crc64Nvme {
                "FULL_OBJECT"
            } else {
                "COMPOSITE"
            };
            checksum_type = Some(ct);
            xattrs.insert(alg.xattr_name().to_owned(), combined.clone());
            xattrs.insert("user.s3-checksum-type".to_owned(), ct.to_owned());
            final_checksums_b64.insert(alg, combined);
        }

        let published_lease_set: HashSet<String> = uploaded.lease_ids.iter().cloned().collect();
        let pub_reply = self
            .data_plane
            .publish_with_estale_recovery_opts(
                auth,
                dtfs_path.to_owned(),
                uploaded,
                xattrs,
                conditions,
                Some(&source_hints),
                release_leases_on_error,
            )
            .await
            .map_err(|e| S3Error::from_dtfs_error(&e))?;

        if pub_reply.precondition_status != 0 {
            let code = match pub_reply.precondition_code.as_deref() {
                Some("NotModified") => return Err(S3Error::not_modified()),
                _ => "PreconditionFailed",
            };
            return Err(S3Error::new(
                pub_reply.precondition_status,
                code,
                pub_reply
                    .precondition_message
                    .unwrap_or_else(|| "Precondition failed".to_owned()),
            ));
        }

        let stat = pub_reply
            .stat
            .ok_or_else(|| S3Error::internal_error("publish reply missing stat"))?;
        let etag = pub_reply
            .etag
            .ok_or_else(|| S3Error::internal_error("publish reply missing etag"))?;

        // Remove completed session and release all session leases strictly AFTER publish succeeded.
        let removed = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.remove(upload_id)
        };
        completing_guard.disarm();
        if let Some(session) = removed {
            self.metrics.dec_active_uploads();
            let _coalesce = session.lease_coalesce_lock.lock().await;
            let leftover: Vec<MultipartLeaseRecord> = session
                .leases
                .into_iter()
                .filter(|r| !published_lease_set.contains(&r.lease_id))
                .collect();
            release_session_leases(&self.data_plane, &leftover).await;
        }

        self.metrics.inc_multipart_complete();
        Ok(CompletedMultipart {
            etag,
            stat,
            checksums_b64: final_checksums_b64,
            checksum_type,
            crc64_ecma: combined_crc64_ecma,
            parts_count,
        })
    }

    /// Spawns the background multipart lease-renewal (every 120s) and expired-upload
    /// reaper task.
    pub fn spawn_maintenance(
        self: Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(MAINTENANCE_TICK) => {}
                }
                if *shutdown.borrow() {
                    break;
                }
                self.run_maintenance_pass().await;
            }
        })
    }

    async fn run_maintenance_pass(&self) {
        let now = Instant::now();
        let (expired_sessions, to_renew): (
            Vec<UploadSession>,
            Vec<(String, Arc<tokio::sync::Mutex<()>>, String)>,
        ) = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let expired_ids: Vec<String> = sessions
                .iter()
                .filter(|(_, s)| {
                    !s.completing && now.saturating_duration_since(s.last_activity) > self.upload_ttl
                })
                .map(|(id, _)| id.clone())
                .collect();

            let mut expired_sessions = Vec::new();
            for id in expired_ids {
                if let Some(s) = sessions.remove(&id) {
                    self.metrics.dec_active_uploads();
                    expired_sessions.push(s);
                }
            }

            let mut to_renew = Vec::new();
            for (uid, s) in sessions.iter() {
                for rec in &s.leases {
                    if !rec.lease_id.is_empty()
                        && !rec.keys.is_empty()
                        && now.saturating_duration_since(rec.last_renewed) >= LEASE_RENEW_INTERVAL
                    {
                        to_renew.push((
                            uid.clone(),
                            Arc::clone(&s.lease_coalesce_lock),
                            rec.lease_id.clone(),
                        ));
                    }
                }
            }
            (expired_sessions, to_renew)
        };

        for session in expired_sessions {
            let _coalesce = session.lease_coalesce_lock.lock().await;
            release_session_leases(&self.data_plane, &session.leases).await;
        }

        // Renew session lease shards concurrently with bounded concurrency (<= 16 in-flight RPCs).
        let mut renew_set: JoinSet<()> = JoinSet::new();
        for (upload_id, coalesce_lock, lease_id) in to_renew {
            if renew_set.len() >= MAX_CONCURRENT_LEASE_RPCS {
                let _ = renew_set.join_next().await;
            }
            let dp = Arc::clone(&self.data_plane);
            let sessions = Arc::clone(&self.sessions);
            renew_set.spawn(async move {
                let _coalesce = coalesce_lock.lock().await;
                let current = {
                    let guard = sessions.lock().unwrap_or_else(|e| e.into_inner());
                    guard.get(&upload_id).and_then(|s| {
                        s.leases
                            .iter()
                            .find(|r| r.lease_id == lease_id)
                            .map(|r| (r.auth.clone(), r.keys.clone(), r.last_renewed))
                    })
                };
                let Some((auth, keys, last_renewed)) = current else {
                    return;
                };
                if keys.is_empty()
                    || Instant::now().saturating_duration_since(last_renewed) < LEASE_RENEW_INTERVAL
                {
                    return;
                }
                let capped_keys = if keys.len() > DIRECT_MAX_LEASE_KEYS {
                    keys[..DIRECT_MAX_LEASE_KEYS].to_vec()
                } else {
                    keys
                };
                if dp
                    .meta()
                    .renew_upload_lease(
                        &auth,
                        lease_id.clone(),
                        capped_keys,
                        MULTIPART_LEASE_TTL_SECS,
                    )
                    .await
                    .is_ok()
                {
                    let mut guard = sessions.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(s) = guard.get_mut(&upload_id) {
                        if let Some(slot) = s.leases.iter_mut().find(|r| r.lease_id == lease_id) {
                            slot.last_renewed = Instant::now();
                        }
                    }
                }
            });
        }
        while renew_set.join_next().await.is_some() {}
    }
}

fn collect_session_part_keys(parts: &BTreeMap<u32, StagedPart>) -> HashSet<String> {
    let mut referenced = HashSet::new();
    for part in parts.values() {
        for p in &part.packs {
            referenced.insert(format!("group-packs/{}", p.pack));
        }
        for d in &part.standalone_digests {
            referenced.insert(format!("chunks/{d}"));
        }
        for c in &part.chunks {
            if let Some(ref hint) = c.source_hint {
                match hint {
                    DirectObjectLoc::Packed { pack, .. } => {
                        referenced.insert(format!("group-packs/{pack}"));
                    }
                    DirectObjectLoc::Chunk { digest } => {
                        referenced.insert(format!("chunks/{digest}"));
                    }
                }
            }
        }
    }
    referenced
}

fn reclaim_unreferenced_session_leases(session: &mut UploadSession) -> Vec<MultipartLeaseRecord> {
    let referenced_keys = collect_session_part_keys(&session.parts);
    let mut kept = Vec::with_capacity(session.leases.len());
    let mut stale = Vec::new();
    for rec in std::mem::take(&mut session.leases) {
        if rec.keys.iter().any(|k| referenced_keys.contains(k)) {
            kept.push(rec);
        } else {
            for k in &rec.keys {
                session.pinned_keys.remove(k);
            }
            stale.push(rec);
        }
    }
    session.leases = kept;
    stale
}

async fn release_session_leases(dp: &Arc<DataPlane>, leases: &[MultipartLeaseRecord]) {
    let mut seen = HashSet::new();
    let mut set: JoinSet<()> = JoinSet::new();
    for rec in leases {
        if rec.lease_id.is_empty() || !seen.insert(rec.lease_id.clone()) {
            continue;
        }
        if set.len() >= MAX_CONCURRENT_LEASE_RPCS {
            let _ = set.join_next().await;
        }
        let dp = Arc::clone(dp);
        let auth = rec.auth.clone();
        let lease_id = rec.lease_id.clone();
        set.spawn(async move {
            let _ = dp.meta().release_upload_lease(&auth, lease_id).await;
        });
    }
    while set.join_next().await.is_some() {}
}

fn validate_part_number(part_number: u32) -> Result<(), S3Error> {
    if part_number == 0 || part_number > MAX_PART_NUMBER {
        return Err(S3Error::invalid_argument(format!(
            "Part number must be an integer between 1 and {MAX_PART_NUMBER}, inclusive"
        )));
    }
    Ok(())
}

fn check_session_match(
    session: &UploadSession,
    caller_uid: u32,
    is_admin: bool,
    bucket: &str,
    key: &str,
    dtfs_path: &str,
) -> Result<(), S3Error> {
    if session.bucket != bucket || session.key != key || session.dtfs_path != dtfs_path {
        return Err(S3Error::no_such_upload(
            "The specified upload does not match the target bucket/key.",
        ));
    }
    if !is_admin && caller_uid != 0 && session.owner_uid != caller_uid {
        return Err(S3Error::access_denied(
            "Access Denied: multipart upload belongs to a different owner.",
        ));
    }
    Ok(())
}

fn generate_upload_id() -> String {
    let mut raw = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut raw);
    format!("mpu-{}", hex::encode(raw))
}

/// Parses DTFS authoritative ETag `"{ino:x}-{generation:x}-{size:x}"` to extract `generation`.
pub fn parse_etag_generation(etag: &str) -> u64 {
    let trimmed = etag.trim().trim_matches('"');
    let mut parts = trimmed.split('-');
    let _ino = parts.next();
    let Some(gen_hex) = parts.next() else {
        return 0;
    };
    u64::from_str_radix(gen_hex, 16).unwrap_or(0)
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

fn evaluate_copy_source_conditions(
    cond: &DirectS3Conditions,
    src_etag: &str,
    src_mtime_ns: u64,
) -> Result<(), S3Error> {
    if let Some(ref im) = cond.if_match {
        if !etag_matches(im, src_etag) {
            return Err(S3Error::precondition_failed(
                "At least one of the pre-conditions you specified did not hold",
            ));
        }
    } else if let Some(ius_ns) = cond.if_unmodified_since_ns {
        if src_mtime_ns / 1_000_000_000 > ius_ns / 1_000_000_000 {
            return Err(S3Error::precondition_failed(
                "At least one of the pre-conditions you specified did not hold",
            ));
        }
    }

    if let Some(ref inm) = cond.if_none_match {
        if etag_matches(inm, src_etag) {
            return Err(S3Error::precondition_failed(
                "At least one of the pre-conditions you specified did not hold",
            ));
        }
    } else if let Some(ims_ns) = cond.if_modified_since_ns {
        if src_mtime_ns / 1_000_000_000 <= ims_ns / 1_000_000_000 {
            return Err(S3Error::precondition_failed(
                "At least one of the pre-conditions you specified did not hold",
            ));
        }
    }
    Ok(())
}

/// Computes `sha256_hex` helper re-exported cleanly for tests.
#[allow(dead_code)]
fn _keep_sha256_used(b: &[u8]) -> String {
    sha256_hex(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::S3GatewayConfig;
    use crate::meta_client::MetaClient;

    fn make_part(part_number: u32, size: u64, etag: &str) -> StagedPart {
        StagedPart {
            part_number,
            size,
            etag: etag.to_owned(),
            modified_ns: 1_000_000_000,
            chunks: Vec::new(),
            packs: Vec::new(),
            standalone_digests: Vec::new(),
            checksums: BTreeMap::new(),
            crc64_ecma: None,
            lease_ids: Vec::new(),
        }
    }

    fn make_req_part(part_number: u32, etag: &str) -> CompletePart {
        CompletePart {
            part_number,
            etag: etag.to_owned(),
            checksum_crc32: None,
            checksum_crc32c: None,
            checksum_crc64nvme: None,
            checksum_sha1: None,
            checksum_sha256: None,
        }
    }

    fn make_test_manager() -> MultipartManager {
        let mut cfg = S3GatewayConfig::default();
        cfg.admin_bearer_token = Some("tok".into());
        let resolved = Arc::new(cfg.resolve_credentials().unwrap());
        let meta = Arc::new(MetaClient::from_resolved(&resolved).unwrap());
        let metrics = Arc::new(S3Metrics::new());
        let dp = Arc::new(DataPlane::new(resolved, meta, Arc::clone(&metrics)));
        MultipartManager::new(dp, metrics, 16, Duration::from_secs(3600))
    }

    #[test]
    fn validates_part_order_etag_and_entity_too_small() {
        let mut staged = BTreeMap::new();
        staged.insert(1, make_part(1, 5 * 1024 * 1024, "\"aaa\""));
        staged.insert(2, make_part(2, 5 * 1024 * 1024, "\"bbb\""));
        staged.insert(3, make_part(3, 1024, "\"ccc\""));
        staged.insert(4, make_part(4, 1024, "\"ddd\""));

        // Valid ascending order, non-last >= 5 MiB, last < 5 MiB allowed.
        let ok = validate_complete_parts(
            &staged,
            &[
                make_req_part(1, "\"aaa\""),
                make_req_part(2, "bbb"), // unquoted also matches per AWS S3
                make_req_part(3, "\"ccc\""),
            ],
            DEFAULT_MIN_PART_SIZE,
        )
        .unwrap();
        assert_eq!(ok.len(), 3);

        // Out-of-order -> InvalidPartOrder.
        let err = validate_complete_parts(
            &staged,
            &[make_req_part(2, "\"bbb\""), make_req_part(1, "\"aaa\"")],
            DEFAULT_MIN_PART_SIZE,
        )
        .unwrap_err();
        assert_eq!(err.code, "InvalidPartOrder");

        // Duplicate part number -> InvalidPartOrder.
        let err = validate_complete_parts(
            &staged,
            &[make_req_part(1, "\"aaa\""), make_req_part(1, "\"aaa\"")],
            DEFAULT_MIN_PART_SIZE,
        )
        .unwrap_err();
        assert_eq!(err.code, "InvalidPartOrder");

        // Wrong ETag -> InvalidPart.
        let err = validate_complete_parts(
            &staged,
            &[make_req_part(1, "\"wrong\"")],
            DEFAULT_MIN_PART_SIZE,
        )
        .unwrap_err();
        assert_eq!(err.code, "InvalidPart");

        // Missing part -> InvalidPart.
        let err = validate_complete_parts(
            &staged,
            &[make_req_part(99, "\"zzz\"")],
            DEFAULT_MIN_PART_SIZE,
        )
        .unwrap_err();
        assert_eq!(err.code, "InvalidPart");

        // Non-last part smaller than 5 MiB -> EntityTooSmall.
        let err = validate_complete_parts(
            &staged,
            &[make_req_part(3, "\"ccc\""), make_req_part(4, "\"ddd\"")],
            DEFAULT_MIN_PART_SIZE,
        )
        .unwrap_err();
        assert_eq!(err.code, "EntityTooSmall");
    }

    #[test]
    fn aligned_vs_unaligned_fast_path_detection() {
        let p5m = make_part(1, 5 * 1024 * 1024, "\"a\"");
        let p8m = make_part(2, 8 * 1024 * 1024, "\"b\"");
        let ptail = make_part(3, 123_456, "\"c\"");
        let punaligned = make_part(1, 5_000_000, "\"d\"");

        // Standard 5 MiB + 8 MiB + arbitrary tail -> O(1) aligned fast path!
        assert!(is_aligned_fast_path(&[&p5m, &p8m, &ptail]));
        // Single part of any size -> O(1) fast path!
        assert!(is_aligned_fast_path(&[&ptail]));
        // Non-final part not multiple of 1 MiB -> unaligned general re-chunk path!
        assert!(!is_aligned_fast_path(&[&punaligned, &ptail]));
    }

    #[test]
    fn enforces_uid_and_path_isolation() {
        let mgr = make_test_manager();
        let uid = mgr
            .create_upload(
                1000,
                "alice".into(),
                "mybucket".into(),
                "dir/file.bin".into(),
                "/mybucket/dir/file.bin".into(),
                BTreeMap::new(),
                None,
            )
            .unwrap();

        // Owner uid=1000 allowed.
        assert!(mgr
            .check_session_access(&uid, 1000, false, "mybucket", "dir/file.bin", "/mybucket/dir/file.bin")
            .is_ok());

        // Different non-admin user uid=2000 -> 403 AccessDenied.
        let err = mgr
            .check_session_access(&uid, 2000, false, "mybucket", "dir/file.bin", "/mybucket/dir/file.bin")
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.code, "AccessDenied");

        // Admin allowed.
        assert!(mgr
            .check_session_access(&uid, 0, true, "mybucket", "dir/file.bin", "/mybucket/dir/file.bin")
            .is_ok());

        // Wrong key/path -> 404 NoSuchUpload.
        let err = mgr
            .check_session_access(&uid, 1000, false, "mybucket", "other.bin", "/mybucket/other.bin")
            .unwrap_err();
        assert_eq!(err.status, 404);
        assert_eq!(err.code, "NoSuchUpload");

        // ListMultipartUploads hides alice's upload from bob (uid=2000).
        let bob_list = mgr.list_uploads("mybucket", 2000, false, "", None, "", "", 100);
        assert!(bob_list.uploads.is_empty());
        let alice_list = mgr.list_uploads("mybucket", 1000, false, "", None, "", "", 100);
        assert_eq!(alice_list.uploads.len(), 1);
        assert_eq!(alice_list.uploads[0].upload_id, uid);
    }

    #[test]
    fn encode_and_decode_part_sizes_xattr_rle_and_csv_roundtrip() {
        // 1. Small upload stays plain CSV (<= 1024 bytes) for full backward compatibility.
        let small = vec![5_242_880u64, 5_242_880, 1024];
        let enc_small = encode_part_sizes_xattr(&small).expect("encode small");
        assert_eq!(enc_small, "5242880,5242880,1024");
        assert_eq!(decode_part_sizes_xattr(&enc_small), Some(small));

        // 2. 10,000-part 50 GiB upload compresses via `rle:` to < 64 bytes and round-trips exactly!
        let mut ten_k = vec![5_242_880u64; 9_999];
        ten_k.push(1024);
        let enc_ten_k = encode_part_sizes_xattr(&ten_k).expect("encode 10k");
        assert_eq!(enc_ten_k, "rle:5242880x9999,1024");
        assert!(enc_ten_k.len() < 64);
        assert_eq!(decode_part_sizes_xattr(&enc_ten_k), Some(ten_k));

        // 3. Mixed runs > 1024 bytes as CSV switch to RLE and decode identically.
        let mut mixed = vec![8 * 1024 * 1024; 300];
        mixed.push(6 * 1024 * 1024);
        mixed.extend(std::iter::repeat(8 * 1024 * 1024).take(300));
        mixed.push(4096);
        let enc_mixed = encode_part_sizes_xattr(&mixed).expect("encode mixed");
        assert!(enc_mixed.starts_with("rle:"));
        assert_eq!(decode_part_sizes_xattr(&enc_mixed), Some(mixed));

        // 4. Legacy plain CSV backward compatibility & adversarial cap enforcement (<= 10_000 parts).
        assert_eq!(decode_part_sizes_xattr("100,200,300"), Some(vec![100, 200, 300]));
        assert_eq!(decode_part_sizes_xattr(""), None);
        assert_eq!(decode_part_sizes_xattr("rle:"), None);
        assert_eq!(decode_part_sizes_xattr("rle:5242880x0"), None);
        assert_eq!(decode_part_sizes_xattr("rle:5242880x10001"), None);
        assert_eq!(decode_part_sizes_xattr("rle:5242880x999999999999"), None);
        assert_eq!(decode_part_sizes_xattr("rle:5242880x5000,5242880x5001"), None);
        assert_eq!(encode_part_sizes_xattr(&[]), None);
        assert_eq!(encode_part_sizes_xattr(&vec![1u64; 10_001]), None);
    }

    #[tokio::test]
    async fn completing_guard_rejects_concurrent_complete_and_abort_and_resets_on_error() {
        let mgr = make_test_manager();
        let uid = mgr
            .create_upload(
                1000,
                "alice".into(),
                "mybucket".into(),
                "large.bin".into(),
                "/mybucket/large.bin".into(),
                BTreeMap::new(),
                None,
            )
            .unwrap();
        let auth = CallerAuth::new("tok", None);

        // Simulate an in-flight `complete_upload` holding `completing = true` via `CompletingGuard`.
        {
            {
                let mut sessions = mgr.sessions.lock().unwrap();
                sessions.get_mut(&uid).unwrap().completing = true;
            }
            let _guard = CompletingGuard {
                sessions: Arc::clone(&mgr.sessions),
                upload_id: uid.clone(),
                armed: true,
            };

            // Concurrent CompleteMultipartUpload MUST return 409 OperationAborted.
            let err = mgr
                .complete_upload(
                    &uid,
                    1000,
                    false,
                    "mybucket",
                    "large.bin",
                    "/mybucket/large.bin",
                    &auth,
                    &[],
                    DirectS3Conditions::default(),
                )
                .await
                .unwrap_err();
            assert_eq!(err.status, 409);
            assert_eq!(err.code, "OperationAborted");

            // Concurrent AbortMultipartUpload MUST ALSO return 409 OperationAborted and keep session!
            let abort_err = mgr
                .abort_upload(&uid, 1000, false, "mybucket", "large.bin", "/mybucket/large.bin")
                .await
                .unwrap_err();
            assert_eq!(abort_err.status, 409);
            assert_eq!(abort_err.code, "OperationAborted");
            assert_eq!(mgr.active_count(), 1);
        }

        // Dropping `CompletingGuard` resets `completing = false`.
        assert!(!mgr.sessions.lock().unwrap().get(&uid).unwrap().completing);

        // Calling `complete_upload` with invalid empty part list fails AFTER setting `completing = true`,
        // and its internal `CompletingGuard` must reset `completing = false` on error.
        let bad_err = mgr
            .complete_upload(
                &uid,
                1000,
                false,
                "mybucket",
                "large.bin",
                "/mybucket/large.bin",
                &auth,
                &[],
                DirectS3Conditions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_err.code, "MalformedXML");
        assert!(!mgr.sessions.lock().unwrap().get(&uid).unwrap().completing);

        // Now AbortMultipartUpload succeeds cleanly!
        mgr.abort_upload(&uid, 1000, false, "mybucket", "large.bin", "/mybucket/large.bin")
            .await
            .unwrap();
        assert_eq!(mgr.active_count(), 0);
    }
}
