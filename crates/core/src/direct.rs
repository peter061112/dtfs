//! Shared v0.2 Client-Direct BOS Bypass + Pure-Metadata Authority contracts.
//!
//! Frozen wire/JSON types shared by `dtfs-core`, `dtfs-server`, and `dtfs-clientd`.
//! Credentials (BOS AK/SK) are NEVER carried in any struct in this module.

use crate::model::{Stat, WriteMtime, CHUNK};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Maximum physical size of a single immutable `group-packs/<sha256>` blob in v0.2 (16 MiB).
pub const DIRECT_MAX_PACK_BYTES: usize = 16 * CHUNK;
/// Maximum number of digests accepted in a single `CheckDigests` request.
pub const DIRECT_MAX_CHECK_DIGESTS: usize = 4096;
/// Maximum number of packs accepted in a single `CommitDataBatch` request.
pub const DIRECT_MAX_COMMIT_PACKS: usize = 512;
/// Maximum number of chunk writes accepted in a single `CommitDataBatch` request.
pub const DIRECT_MAX_COMMIT_WRITES: usize = 8192;
/// Maximum number of read plans accepted in a single `GetReadPlanBatch` request.
pub const DIRECT_MAX_READ_PLAN_ITEMS: usize = 512;
/// Maximum number of keys pinned in a single `UploadLease` request.
pub const DIRECT_MAX_LEASE_KEYS: usize = 2048;
/// Minimum GC grace seconds enforced when `direct_bos` mode is active.
pub const DIRECT_MIN_GC_GRACE_SECS: u64 = 900;

pub const DIRECT_LAYOUT_PATH: &str = "/api/v1/direct/layout";
pub const DIRECT_CHECK_DIGESTS_PATH: &str = "/api/v1/direct/check-digests";
pub const DIRECT_COMMIT_BATCH_PATH: &str = "/api/v1/direct/commit-batch";
pub const DIRECT_READ_PLAN_BATCH_PATH: &str = "/api/v1/direct/read-plan-batch";
pub const DIRECT_UPLOAD_LEASE_PATH: &str = "/api/v1/direct/upload-lease";

// ---- v0.3 Cross-Client Coherence Control Plane ----
pub const COHERENCE_LEASE_PATH: &str = "/api/v1/coherence/lease";
pub const COHERENCE_HEARTBEAT_PATH: &str = "/api/v1/coherence/heartbeat";
pub const COHERENCE_ACK_PATH: &str = "/api/v1/coherence/ack";
pub const COHERENCE_EVENTS_PATH: &str = "/api/v1/coherence/events";
pub const COHERENCE_STREAM_PATH: &str = "/api/v1/coherence/stream";
pub const COHERENCE_STATUS_PATH: &str = "/api/v1/coherence/status";

// ---- v0.3 Pure-Metadata Direct S3 Control Plane ----
pub const DIRECT_S3_LIST_BUCKETS_PATH: &str = "/api/v1/direct/s3/list-buckets";
pub const DIRECT_S3_CREATE_BUCKET_PATH: &str = "/api/v1/direct/s3/create-bucket";
pub const DIRECT_S3_DELETE_BUCKET_PATH: &str = "/api/v1/direct/s3/delete-bucket";
pub const DIRECT_S3_STAT_PATH: &str = "/api/v1/direct/s3/stat-path";
pub const DIRECT_S3_LIST_OBJECTS_PATH: &str = "/api/v1/direct/s3/list-objects";
pub const DIRECT_S3_MAKE_DIR_PATH: &str = "/api/v1/direct/s3/make-dir";
pub const DIRECT_S3_PUBLISH_OBJECT_PATH: &str = "/api/v1/direct/s3/publish-object";
pub const DIRECT_S3_STAGE_BEGIN_PATH: &str = "/api/v1/direct/s3/stage-begin";
pub const DIRECT_S3_STAGE_APPEND_PATH: &str = "/api/v1/direct/s3/stage-append";
pub const DIRECT_S3_STAGE_PUBLISH_PATH: &str = "/api/v1/direct/s3/stage-publish";
pub const DIRECT_S3_STAGE_ABORT_PATH: &str = "/api/v1/direct/s3/stage-abort";
pub const DIRECT_S3_COPY_OBJECT_PATH: &str = "/api/v1/direct/s3/copy-object";
pub const DIRECT_S3_DELETE_OBJECT_PATH: &str = "/api/v1/direct/s3/delete-object";
pub const DIRECT_S3_DELETE_OBJECTS_PATH: &str = "/api/v1/direct/s3/delete-objects";

/// Maximum chunks accepted in a single `DirectS3PublishObjectRequest` or `DirectS3StageAppendRequest`.
pub const DIRECT_S3_MAX_PUBLISH_CHUNKS: usize = 8192;
/// Maximum keys accepted in a single `DirectS3DeleteObjectsRequest`.
pub const DIRECT_S3_MAX_DELETE_KEYS: usize = 1000;
/// Maximum keys returned per `DirectS3ListObjectsRequest`.
pub const DIRECT_S3_MAX_LIST_KEYS: usize = 1000;

/// Validate a 64-char lowercase hex SHA-256 digest string.
pub fn is_valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Non-secret storage target descriptor returned by `GET /api/v1/direct/layout`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectBucketTarget {
    /// "metadata", "metadata-data", or "data".
    pub role: String,
    pub bucket: String,
    pub prefix: String,
    pub endpoint: String,
    pub region: String,
}

/// Authoritative storage geometry discovered by `dtfs-clientd` on startup.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectStorageLayout {
    pub layout_epoch: u64,
    pub chunk_bytes: usize,
    pub max_pack_bytes: usize,
    pub gc_grace_seconds: u64,
    pub metadata_only: bool,
    /// Ordered shard targets matching server's `MultiBucketBackend` sharding (`fnv1a32(digest) % N`).
    pub targets: Vec<DirectBucketTarget>,
    /// Optional local backend root when running unit/integration tests without remote BOS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_backend: Option<String>,
}

/// Client-side deduplication batch query against server's `durable_chunks`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCheckDigestsRequest {
    pub digests: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCheckDigestsReply {
    /// Subset of requested digests already durably persisted in BOS.
    pub durable: Vec<String>,
}

/// Lease pinning in-flight client-uploaded BOS object keys against `data-gc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectUploadLeaseRequest {
    #[serde(default)]
    pub lease_id: Option<String>,
    #[serde(default)]
    pub mount_id: u64,
    /// Object keys relative to bucket prefix, e.g. `"group-packs/<sha256>"` or `"chunks/<sha256>"`.
    pub keys: Vec<String>,
    /// Requested lease TTL in seconds (clamped server-side to `[30, 600]`).
    #[serde(default = "default_lease_ttl")]
    pub ttl_secs: u64,
    /// When true, releases `lease_id` immediately.
    #[serde(default)]
    pub release: bool,
}

fn default_lease_ttl() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectUploadLeaseReply {
    pub lease_id: String,
    pub expires_at_ns: u64,
    pub pinned_keys: usize,
}

/// One chunk member packed inside an immutable `group-packs/<pack>` blob.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectPackMember {
    /// 64-hex SHA-256 digest of this member's raw chunk bytes.
    pub id: String,
    /// Byte offset inside `group-packs/<pack>`.
    pub offset: u32,
    /// Raw byte length (`1..=CHUNK`).
    pub len: u32,
}

/// Pack descriptor uploaded directly to BOS by the client before metadata commit.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectPackCommit {
    /// 64-hex SHA-256 digest of the physical `group-packs/<pack>` object.
    pub pack: String,
    pub members: Vec<DirectPackMember>,
}

/// Mtime policy for a committed write item (mirrors `DTFS_WRITE_FLAG_*`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DirectMtimeMode {
    #[default]
    Now,
    Preserve,
    Set,
}

impl DirectMtimeMode {
    pub fn to_write_mtime(self, mtime_ns: u64) -> WriteMtime {
        match self {
            DirectMtimeMode::Now => WriteMtime::Now,
            DirectMtimeMode::Preserve => WriteMtime::Preserve,
            DirectMtimeMode::Set if mtime_ns > 0 => WriteMtime::Set(mtime_ns),
            DirectMtimeMode::Set => WriteMtime::Now,
        }
    }
}

/// One committed file chunk write pointing to an already-uploaded BOS chunk/pack member.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectWriteCommit {
    pub ino: u64,
    /// 1 MiB chunk index (`offset / CHUNK`).
    pub chunk_index: u64,
    /// Valid byte length of this chunk (`1..=CHUNK`).
    pub chunk_len: u32,
    /// Minimum resulting file size (`stat.size = stat.size.max(file_size)`, or exact if `exact_size`).
    pub file_size: u64,
    /// When true, sets `stat.size = file_size` (used after local truncate + tail flush).
    #[serde(default)]
    pub exact_size: bool,
    /// 64-hex SHA-256 digest of the chunk bytes (either in `chunks/<digest>` or registered via `packs`).
    pub digest: String,
    #[serde(default)]
    pub mtime_mode: DirectMtimeMode,
    #[serde(default)]
    pub mtime_ns: u64,
}

/// Batched metadata commit sent after `dtfs-clientd` finishes uploading packs to BOS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCommitBatchRequest {
    #[serde(default)]
    pub mount_id: u64,
    #[serde(default)]
    pub claim_epoch: u64,
    #[serde(default)]
    pub lease_id: Option<String>,
    #[serde(default)]
    pub packs: Vec<DirectPackCommit>,
    /// Standalone `chunks/<digest>` digests uploaded directly (not packed) to mark durable.
    #[serde(default)]
    pub standalone_digests: Vec<String>,
    #[serde(default)]
    pub writes: Vec<DirectWriteCommit>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectWriteCommitResult {
    pub ino: u64,
    pub chunk_index: u64,
    pub errno: i32,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub file_size: u64,
    /// True when `errno == ENOENT` because `ino` was already unlinked and reaped on
    /// `dtfs-server` (so `dtfs-clientd` can drop late writeback immediately without
    /// retrying as a pending `J_CREATE` race).
    #[serde(default, skip_serializing_if = "is_false")]
    pub unlinked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCommitBatchReply {
    pub packs_registered: usize,
    pub durable_marked: usize,
    pub committed: usize,
    pub failed: usize,
    pub results: Vec<DirectWriteCommitResult>,
}

/// Request item for `POST /api/v1/direct/read-plan-batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectReadPlanItem {
    pub ino: u64,
    pub offset: u64,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectReadPlanBatchRequest {
    pub reads: Vec<DirectReadPlanItem>,
}

/// Physical object location of a single immutable chunk or overlay payload in BOS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DirectObjectLoc {
    /// Whole chunk object at `chunks/<digest>`.
    Chunk { digest: String },
    /// Slice inside a multi-MiB pack at `group-packs/<pack>` `[pack_offset .. pack_offset + pack_len)`.
    Packed {
        digest: String,
        pack: String,
        pack_offset: u32,
        pack_len: u32,
    },
}

/// Legacy 4 KiB page overlay within a 1 MiB chunk (for seamless v0.1.5 backward compatibility).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectPageOverlay {
    /// Page index within the 1 MiB chunk (`0..256`, byte offset = `page_in_chunk * 4096`).
    pub page_in_chunk: u16,
    pub loc: DirectObjectLoc,
}

/// Read slice for one 1 MiB chunk intersection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectReadExtent {
    /// 1 MiB chunk index.
    pub chunk_index: u64,
    /// Offset within the 1 MiB chunk where the requested read starts.
    pub inside_offset: usize,
    /// Number of bytes to return from this chunk.
    pub len: usize,
    /// Valid byte size of this chunk in the file (`<= CHUNK`).
    pub extent_size: usize,
    /// Base chunk location (`None` = sparse zero hole).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<DirectObjectLoc>,
    /// Legacy full-chunk overlay (`None` for all v0.2 writes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay: Option<DirectObjectLoc>,
    /// Legacy 4 KiB page overlays intersecting this read (empty for all v0.2 writes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlay_pages: Vec<DirectPageOverlay>,
}

/// Complete read plan for one `(ino, offset, size)` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectReadPlan {
    pub ino: u64,
    pub errno: i32,
    pub file_size: u64,
    pub generation: u64,
    pub read_size: usize,
    pub extents: Vec<DirectReadExtent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectReadPlanBatchReply {
    pub plans: Vec<DirectReadPlan>,
}

impl DirectPackCommit {
    pub fn validate(&self) -> Result<()> {
        if !is_valid_digest(&self.pack) {
            return Err(Error::new(libc::EINVAL, "invalid direct pack digest"));
        }
        if self.members.is_empty() {
            return Err(Error::new(libc::EINVAL, "empty direct pack commit"));
        }
        for m in &self.members {
            if !is_valid_digest(&m.id) {
                return Err(Error::new(libc::EINVAL, "invalid pack member digest"));
            }
            if m.len == 0 || m.len as usize > CHUNK {
                return Err(Error::new(libc::EINVAL, "invalid pack member length"));
            }
            let end = (m.offset as u64)
                .checked_add(m.len as u64)
                .ok_or_else(|| Error::new(libc::EINVAL, "pack member offset overflow"))?;
            if end > DIRECT_MAX_PACK_BYTES as u64 {
                return Err(Error::new(
                    libc::EINVAL,
                    "pack member exceeds 16 MiB pack limit",
                ));
            }
        }
        Ok(())
    }
}

impl DirectWriteCommit {
    pub fn validate(&self) -> Result<()> {
        if self.ino == 0 {
            return Err(Error::new(libc::EINVAL, "invalid inode 0"));
        }
        if !is_valid_digest(&self.digest) {
            return Err(Error::new(libc::EINVAL, "invalid write digest"));
        }
        if self.chunk_len == 0 || self.chunk_len as usize > CHUNK {
            return Err(Error::new(libc::EINVAL, "invalid chunk_len"));
        }
        Ok(())
    }
}

// ============================================================================
// v0.3 Cross-Client Coherence Wire Contracts (Kernel + FUSE + S3)
// ============================================================================

/// Adaptive subtree coherence lease mode granted to a mounted client.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CoherenceMode {
    /// Sole active writer on the subtree: full fast path (writeback, local
    /// metadata/dcache, passthrough, zero sync flush on close/release).
    SingleWriter,
    /// Multi-client coherent mode: close-to-open flush, immediate remote
    /// invalidation, and concurrent multi-writer access.
    SharedCoherent,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CoherenceClientKind {
    Kernel,
    Fuse,
    S3,
    Http,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CoherenceEventKind {
    /// Directory entry created, unlinked, renamed, or atomically replaced.
    EntryChanged,
    /// Inode data chunks committed / truncated / fallocated / cloned.
    InodeDataChanged,
    /// Inode metadata/xattr/ACL modified.
    InodeAttrChanged,
    /// Directed recall instructing a `SingleWriter` holder to flush & demote.
    RecallToShared,
    /// Directed hint informing a sole remaining client it may re-promote to `SingleWriter`.
    PromoteSingleWriter,
    /// Subscriber lagged past ring capacity and must drop clean local caches.
    FullResync,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoherenceEvent {
    pub seq: u64,
    #[serde(default)]
    pub origin_mount_id: u64,
    pub kind: CoherenceEventKind,
    #[serde(default)]
    pub parent_ino: u64,
    #[serde(default)]
    pub ino: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_ino: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    pub new_gen: u64,
    #[serde(default)]
    pub dir_gen: u64,
    #[serde(default)]
    pub target_mount_id: u64,
    #[serde(default)]
    pub lease_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoherenceLeaseRequest {
    pub mount_id: u64,
    pub root_ino: u64,
    pub client_kind: CoherenceClientKind,
    #[serde(default = "default_true_bool")]
    pub wants_single_writer: bool,
    #[serde(default = "default_coherence_lease_ttl")]
    pub lease_ttl_secs: u64,
    /// When true, releases the coherence session cleanly on unmount.
    #[serde(default)]
    pub release: bool,
}

fn default_true_bool() -> bool {
    true
}

fn default_coherence_lease_ttl() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoherenceLeaseReply {
    pub mount_id: u64,
    pub root_ino: u64,
    pub mode: CoherenceMode,
    pub lease_epoch: u64,
    pub coherence_seq: u64,
    pub lease_ttl_secs: u64,
    #[serde(default)]
    pub recall_pending: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoherenceAckRequest {
    pub mount_id: u64,
    pub lease_epoch: u64,
    #[serde(default = "default_true_bool")]
    pub flushed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoherenceAckReply {
    pub accepted: bool,
    pub mode: CoherenceMode,
    pub lease_epoch: u64,
    pub coherence_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoherenceEventsReply {
    pub current_seq: u64,
    pub mode: CoherenceMode,
    pub lease_epoch: u64,
    pub recall_pending: bool,
    pub overflowed: bool,
    pub events: Vec<CoherenceEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoherenceSessionStatus {
    pub mount_id: u64,
    pub uid: u32,
    pub root_ino: u64,
    pub client_kind: CoherenceClientKind,
    pub mode: CoherenceMode,
    pub lease_epoch: u64,
    pub recall_pending: bool,
    pub age_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoherenceStatusReply {
    pub current_seq: u64,
    pub active_single_writers: u64,
    pub total_sessions: usize,
    pub recalls_total: u64,
    pub recall_timeouts_total: u64,
    pub repromotions_total: u64,
    pub sessions: Vec<CoherenceSessionStatus>,
}

// ============================================================================
// v0.3 Pure-Metadata Direct S3 Wire Contracts (`/api/v1/direct/s3/*`)
// ============================================================================

/// Optional delegated identity when a trusted root-Bearer S3 gateway acts on
/// behalf of a mapped S3 user or anonymous caller. Strictly ignored/rejected
/// with `EACCES` unless the authenticated Bearer token has `uid == 0`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectS3ActAs {
    pub uid: u32,
    pub gid: u32,
    #[serde(default)]
    pub groups: Vec<u32>,
}

/// Atomic S3 conditional preconditions evaluated inside `fs.lock()`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectS3Conditions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_match: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_none_match: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_modified_since_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_unmodified_since_ns: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3ListBucketsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<DirectS3ActAs>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3BucketInfo {
    pub name: String,
    pub ino: u64,
    pub ctime_ns: u64,
    pub mtime_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3ListBucketsReply {
    pub buckets: Vec<DirectS3BucketInfo>,
    pub coherence_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3BucketOpRequest {
    pub path: String,
    #[serde(default)]
    pub mount_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<DirectS3ActAs>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3BucketOpReply {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stat: Option<Stat>,
    pub coherence_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3StatPathRequest {
    pub path: String,
    #[serde(default)]
    pub need_xattrs: bool,
    #[serde(default)]
    pub mount_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<DirectS3ActAs>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3StatPathReply {
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stat: Option<Stat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub xattrs: BTreeMap<String, String>,
    #[serde(default)]
    pub dir_marker: bool,
    pub coherence_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3ListObjectsRequest {
    /// DTFS directory path corresponding to the bucket root (e.g. `"/mybucket"`).
    pub root_path: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub delimiter: String,
    #[serde(default)]
    pub after: String,
    #[serde(default = "default_s3_max_keys")]
    pub max_keys: usize,
    #[serde(default)]
    pub fetch_owner: bool,
    #[serde(default)]
    pub mount_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<DirectS3ActAs>,
}

fn default_s3_max_keys() -> usize {
    1000
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectS3ListItem {
    pub key: String,
    pub is_prefix: bool,
    #[serde(default)]
    pub ino: u64,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub mtime_ns: u64,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub etag: String,
    #[serde(default)]
    pub owner_uid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3ListObjectsReply {
    pub items: Vec<DirectS3ListItem>,
    pub is_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_after: Option<String>,
    pub coherence_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3MakeDirRequest {
    pub path: String,
    #[serde(default)]
    pub dir_marker: bool,
    #[serde(default)]
    pub xattrs: BTreeMap<String, String>,
    #[serde(default)]
    pub mount_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<DirectS3ActAs>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3MakeDirReply {
    pub stat: Stat,
    pub etag: String,
    pub coherence_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectS3ChunkRef {
    pub chunk_index: u64,
    pub chunk_len: u32,
    pub digest: String,
}

impl DirectS3ChunkRef {
    pub fn validate(&self) -> Result<()> {
        if !is_valid_digest(&self.digest) {
            return Err(Error::new(libc::EINVAL, "invalid S3 chunk digest"));
        }
        if self.chunk_len == 0 || self.chunk_len as usize > CHUNK {
            return Err(Error::new(libc::EINVAL, "invalid S3 chunk_len"));
        }
        Ok(())
    }
}

/// Fast single-RTT atomic object publication (`<= 8192` chunks / `<= 8 GiB`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3PublishObjectRequest {
    pub path: String,
    pub total_size: u64,
    #[serde(default)]
    pub chunks: Vec<DirectS3ChunkRef>,
    #[serde(default)]
    pub packs: Vec<DirectPackCommit>,
    #[serde(default)]
    pub standalone_digests: Vec<String>,
    #[serde(default)]
    pub lease_ids: Vec<String>,
    #[serde(default)]
    pub xattrs: BTreeMap<String, String>,
    #[serde(default)]
    pub conditions: DirectS3Conditions,
    #[serde(default)]
    pub mount_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<DirectS3ActAs>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3PublishObjectReply {
    /// Non-zero HTTP precondition status (412) when a condition failed without mutating.
    #[serde(default)]
    pub precondition_status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precondition_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precondition_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stat: Option<Stat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    pub coherence_seq: u64,
}

/// Multi-batch staged publication for arbitrarily large (`> 8 GiB`) objects.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3StageBeginRequest {
    pub path: String,
    #[serde(default)]
    pub mount_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<DirectS3ActAs>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3StageBeginReply {
    pub ino: u64,
    pub fh: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3StageAppendRequest {
    pub ino: u64,
    pub fh: u64,
    #[serde(default)]
    pub chunks: Vec<DirectS3ChunkRef>,
    #[serde(default)]
    pub packs: Vec<DirectPackCommit>,
    #[serde(default)]
    pub standalone_digests: Vec<String>,
    #[serde(default)]
    pub mount_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<DirectS3ActAs>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3StageAppendReply {
    pub appended_chunks: usize,
    pub packs_registered: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3StagePublishRequest {
    pub ino: u64,
    pub fh: u64,
    pub path: String,
    pub total_size: u64,
    #[serde(default)]
    pub lease_ids: Vec<String>,
    #[serde(default)]
    pub xattrs: BTreeMap<String, String>,
    #[serde(default)]
    pub conditions: DirectS3Conditions,
    #[serde(default)]
    pub mount_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<DirectS3ActAs>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3StageAbortRequest {
    pub ino: u64,
    pub fh: u64,
    #[serde(default)]
    pub lease_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<DirectS3ActAs>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3CopyObjectRequest {
    pub source_path: String,
    pub target_path: String,
    /// `"COPY"` or `"REPLACE"`.
    #[serde(default = "default_copy_directive")]
    pub metadata_directive: String,
    #[serde(default)]
    pub xattrs: BTreeMap<String, String>,
    #[serde(default)]
    pub source_conditions: DirectS3Conditions,
    #[serde(default)]
    pub target_conditions: DirectS3Conditions,
    #[serde(default)]
    pub mount_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<DirectS3ActAs>,
}

fn default_copy_directive() -> String {
    "COPY".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3DeleteObjectRequest {
    pub path: String,
    #[serde(default)]
    pub is_dir_marker: bool,
    #[serde(default)]
    pub mount_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<DirectS3ActAs>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3DeleteObjectReply {
    pub deleted: bool,
    pub coherence_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3DeleteObjectsRequest {
    pub root_path: String,
    pub keys: Vec<String>,
    #[serde(default)]
    pub mount_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<DirectS3ActAs>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3DeleteResult {
    pub key: String,
    pub errno: i32,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectS3DeleteObjectsReply {
    pub results: Vec<DirectS3DeleteResult>,
    pub coherence_seq: u64,
}

/// Format DTFS authoritative S3 ETag (opaque, never falsely pretends to be MD5;
/// matches `crates/server/src/s3.rs` and `UC-021 A3`).
pub fn format_s3_etag(ino: u64, generation: u64, size: u64) -> String {
    format!("\"{ino:x}-{generation:x}-{size:x}\"")
}
