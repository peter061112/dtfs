//! Namespace operations are serialized at the metadata boundary; immutable data blocks
//! are replaced only after complete validation. This is a single namespace authority.
use crate::{
    budget::{Budget, Reservation},
    checkpoint_codec,
    checkpoint_delta::{self, CheckpointDelta, InodePages, PageEdit},
    direct::{
        format_s3_etag, is_valid_digest, DirectCommitBatchReply, DirectCommitBatchRequest,
        DirectObjectLoc, DirectPageOverlay, DirectReadExtent, DirectReadPlan, DirectReadPlanItem,
        DirectS3Conditions, DirectS3CopyObjectRequest, DirectS3ListItem,
        DirectS3ListObjectsRequest, DirectS3MakeDirRequest, DirectS3PublishObjectRequest,
        DirectS3StageAppendRequest, DirectS3StagePublishRequest, DirectS3StatPathReply,
        DirectWriteCommitResult, DIRECT_MAX_CHECK_DIGESTS, DIRECT_MAX_COMMIT_PACKS,
        DIRECT_MAX_COMMIT_WRITES, DIRECT_MAX_READ_PLAN_ITEMS, DIRECT_S3_MAX_LIST_KEYS,
        DIRECT_S3_MAX_PUBLISH_CHUNKS,
    },
    fencing,
    hot::HotCounts,
    model::*,
    now_ns,
    overlay_keys::{
        is_page, page_key, page_range, page_start, GROUP_BYTES as OVERLAY_GROUP,
        PAGE_BYTES as OVERLAY_PAGE, PAGE_TAG,
    },
    page_codec::{self, ColdPageRef},
    paged_inodes::{ColdMetaStats, ColdPageDirectory},
    storage::{digest, Chunks, DurableChunks, PeerPageRequest, VolatilePut, MAX_PEER_PAGE_BATCH},
    Error, Result,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    ops::Bound,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock, Weak,
    },
    time::{Duration, Instant},
};

pub use crate::model::HotOrColdInode;

/// Single directory entry returned by [`Fs::list_cookie_page_hot_or_cold`].
///
/// Hot children carry their ready `(stat, generation, xattr_hint)` directly;
/// evicted children carry their immutable `(page_id, digest, child_ino)` ref so
/// callers can batch point-read them off-lock without promoting 4,096-inode
/// cold pages into `Fs::tree.inodes`.
#[derive(Debug, Clone)]
pub enum ListCookieEntryHotOrCold {
    Hot {
        name: String,
        stat: Stat,
        generation: u64,
        xattr_hint: u8,
        cookie: u64,
    },
    Cold {
        name: String,
        child_ino: u64,
        page_id: u64,
        digest: String,
        cookie: u64,
    },
}

/// Single directory entry returned by [`Fs::list_page_hot_or_cold`] for legacy
/// offset-based directory listing without promoting cold child pages.
#[derive(Debug, Clone)]
pub enum ListEntryHotOrCold {
    Hot {
        name: String,
        stat: Stat,
        generation: u64,
        xattr_hint: u8,
    },
    Cold {
        name: String,
        child_ino: u64,
        page_id: u64,
        digest: String,
    },
}

/// Outcome of [`Fs::open_non_trunc_or_cold`] when attempting a non-truncating
/// `open` without promoting an evicted 4,096-inode cold page.
#[derive(Debug, Clone)]
pub enum ColdOpenOutcome {
    /// Handle opened cleanly (either `ino` was already hot, or the verified
    /// cold inode passed all checks and the handle was inserted without
    /// promoting the cold page).
    Opened(u64),
    /// `ino` is cold and either no pre-decoded inode was supplied or the cold
    /// page digest changed concurrently; caller should point-read `ino`
    /// off-lock from `(page_id, digest)` and retry.
    NeedColdRead { page_id: u64, digest: String },
    /// `ino` is a cold `nlink == 0` zombie; caller should fault its page so
    /// `close`/`reap` observes the hot inode.
    NeedPageFault(Vec<(u64, String)>),
}

const MAX_CHECKPOINT_UPLOAD_LANES: usize = 8;
const SHARDED_CHECKPOINT_UPLOAD_LANES: usize = 32;
pub const DEFAULT_RETAIN_ROOTS: usize = 24;
const MAX_GROUP_UPLOAD_LANES: usize = 48;
const MAX_READ_LEASES: usize = 64;
const MAX_PEER_READ_BYTES: usize = 8 * CHUNK;
const CHECKPOINT_UPLOAD_STACK_BYTES: usize = 512 * 1024;
// One chunk read buffer, one copied PUT body, a worker stack and HTTP slack.
const CHECKPOINT_UPLOAD_SCRATCH_BYTES: u64 = 3 * CHUNK as u64;
const GROUP_UPLOAD_STACK_BYTES: usize = 256 * 1024;
// A smaller stack plus bounded reads, copied PUT bodies and HTTP scratch.
const GROUP_UPLOAD_SCRATCH_BYTES: u64 = 512 * 1024;
const CHECKPOINT_SCHEMA_BASE: u32 = 1;
const CHECKPOINT_SCHEMA_PACKED: u32 = 2;
const CHECKPOINT_SCHEMA_GROUPED: u32 = 3;
const CHECKPOINT_SCHEMA_GROUP_PACKS: u32 = 4;
const CHECKPOINT_SCHEMA_PAGE_OVERLAYS: u32 = 5;
const CHECKPOINT_DELTA_CHAIN_BYTES: usize = 4 << 20;
// Each delta frame contains every added page and locator, plus bookkeeping.
// Reserve room for newly nonempty fields and larger generation numbers in a full root.
const CHECKPOINT_DELTA_GROWTH_SLACK: usize = 64;
pub(crate) const CHECKPOINT_DELTA_HEADROOM_BYTES: u64 = 16 << 20;
// A new capture can collect up to MAX_PAGES of fixed-size page keys while
// a full checkpoint uploads. It does not hold a delta record or encoder.
const CHECKPOINT_DELTA_TRACKER_BYTES: u64 = 1 << 20;
const CHECKPOINT_SPARSE_MAX_PAGES: usize = 1024;
// Periodically rebuild the live set to reclaim old pack locations.
const CHECKPOINT_MAX_SPARSE_FOLDS: u8 = 3;
const UNKNOWN_SUBTREE_QUOTA_HEADROOM: u64 = u64::MAX;
const MAX_VOLATILE_SHORT_BASE: usize = 16 * 1024;
// At most eight sparse records of 1024 digest keys and 512 cached fold edits.
const CHECKPOINT_DELTA_INDEX_BYTES: u64 = 2 << 20;
const OVERLAY_MAX_PAGES: usize = 16;
const GROUPS_PER_EXTENT: u64 = (CHUNK / OVERLAY_GROUP) as u64;
const PAGES_PER_EXTENT: u64 = (CHUNK / OVERLAY_PAGE) as u64;
// Reserve room per reference for the map, checkpoint copy and hash indexes.
const GROUP_METADATA_BYTES: u64 = 512;
const GROUP_PACK_METADATA_BYTES: u64 = 768;
const GROUP_DONOR_CAPACITY: usize = 256;
const GROUP_DONOR_MIN_REFS: usize = 48;
const GROUP_DONOR_PROBES: usize = 8;
const GROUP_DONOR_REFILL_STEPS: usize = 64;
const GROUP_DONOR_READS: u64 = 4;
// An index entry can outlive its original group when the same digest is reused.
const PACK_LOCATION_BYTES: usize = 512;
// Recovery accepts valid dense Direct-BOS pack tables already bounded by the
// decoded JSON `metadata_bytes` limit (~175 B JSON, ~216 B RAM per entry).
const PACK_LOCATION_RECOVER_BYTES: usize = 256;
/// Maximum forward jump allowed for a client-supplied `OP_INO_LEASE` `min_base`
/// above `tree.next_ino` so a remote client cannot exhaust `u64` inode space.
const MAX_INO_LEASE_MIN_BASE_JUMP: u64 = 1u64 << 32;
/// Default TTL (24 h) for unpublished Direct-S3 staging handles (`stage_begin_direct`).
pub const S3_STAGE_TTL_NS: u64 = 24 * 3600 * 1_000_000_000;
const PINNED_GROUP_BYTES: u64 = 128;
const OVERLAY_RECORD: usize = 1 + OVERLAY_PAGE;
const OVERLAY_MAGIC: &[u8; 8] = b"DTSOVL\0\x01";
const MAX_GROUP_OBJECT_BYTES: usize =
    (OVERLAY_GROUP / OVERLAY_PAGE) * OVERLAY_RECORD + OVERLAY_MAGIC.len();

fn group_range(index: u64, offset: usize, len: usize) -> std::ops::RangeInclusive<u64> {
    let first = index * GROUPS_PER_EXTENT;
    first + (offset / OVERLAY_GROUP) as u64..=first + ((offset + len - 1) / OVERLAY_GROUP) as u64
}

fn group_size(file_size: u64, group: u64) -> usize {
    file_size
        .saturating_sub(group * OVERLAY_GROUP as u64)
        .min(OVERLAY_GROUP as u64) as usize
}

fn grouped_page_span(offset: u64, len: usize) -> bool {
    len != 0
        && len % OVERLAY_PAGE == 0
        && offset % OVERLAY_PAGE as u64 == 0
        && len <= OVERLAY_GROUP - (offset % OVERLAY_GROUP as u64) as usize
}

fn remove_groups(groups: &mut Arc<BTreeMap<u64, String>>, first: u64, last: u64) -> usize {
    let legacy = first * GROUPS_PER_EXTENT..(last + 1) * GROUPS_PER_EXTENT;
    let pages = (PAGE_TAG + first * PAGES_PER_EXTENT)..(PAGE_TAG + (last + 1) * PAGES_PER_EXTENT);
    let keys: Vec<_> = groups
        .range(legacy)
        .chain(groups.range(pages))
        .map(|(&key, _)| key)
        .collect();
    if keys.is_empty() {
        return 0;
    }
    let removed = keys.len();
    let groups = Arc::make_mut(groups);
    for key in keys {
        groups.remove(&key);
    }
    removed
}

/// Result of an atomic direct S3 object publication (`publish_direct_object`,
/// `stage_publish_direct`, or `copy_direct_object`).
#[derive(Debug, Clone)]
pub struct PublishDirectOutcome {
    /// Non-zero HTTP precondition status (412) when a condition failed without mutating.
    pub precondition_status: u16,
    pub precondition_code: Option<&'static str>,
    pub precondition_message: Option<&'static str>,
    pub stat: Option<Stat>,
    pub etag: Option<String>,
    pub parent_ino: u64,
    pub replaced_ino: Option<u64>,
    pub dir_gen: u64,
    pub new_gen: u64,
    pub name: String,
}

fn has_group_overlay(inode: &Inode, index: u64, offset: usize, len: usize) -> bool {
    inode
        .overlay_groups
        .range(group_range(index, offset, len))
        .next()
        .is_some()
        || inode
            .overlay_groups
            .range(page_range(index, offset, len))
            .next()
            .is_some()
}

fn verify_page_overlay(bytes: &[u8]) -> Result<()> {
    if bytes.len() != OVERLAY_PAGE {
        return Err(Error::new(libc::EIO, "invalid overwrite page size"));
    }
    Ok(())
}

// A sorted sequence of page-number/data records, overlaid on an immutable base.
// Bounded packing avoids one backend object per page and compacts on overflow.
#[derive(Default)]
struct PackedPages<'a> {
    records: &'a [u8],
}
impl<'a> PackedPages<'a> {
    fn decode(bytes: &'a [u8], extent_size: usize) -> Result<Self> {
        let records = bytes
            .strip_prefix(OVERLAY_MAGIC)
            .ok_or_else(|| Error::new(libc::EIO, "invalid packed overwrite header"))?;
        if records.is_empty()
            || records.len() % OVERLAY_RECORD != 0
            || records.len() > OVERLAY_MAX_PAGES * OVERLAY_RECORD
            || records
                .chunks_exact(OVERLAY_RECORD)
                .zip(records.chunks_exact(OVERLAY_RECORD).skip(1))
                .any(|(a, b)| a[0] >= b[0])
        {
            return Err(Error::new(libc::EIO, "invalid packed overwrite records"));
        }
        let pack = Self { records };
        if pack.end() > extent_size {
            return Err(Error::new(
                libc::EIO,
                "packed overwrite extends past file size",
            ));
        }
        Ok(pack)
    }
    fn replace_pages(&self, first_page: u8, data: &[u8]) -> Option<Vec<u8>> {
        let pages = data.len() / OVERLAY_PAGE;
        let end_page = usize::from(first_page) + pages;
        debug_assert!(pages != 0 && data.len() % OVERLAY_PAGE == 0);
        debug_assert!(end_page <= usize::from(u8::MAX) + 1);
        let start = self
            .records
            .chunks_exact(OVERLAY_RECORD)
            .take_while(|record| record[0] < first_page)
            .count()
            * OVERLAY_RECORD;
        let end = start
            + self.records[start..]
                .chunks_exact(OVERLAY_RECORD)
                .take_while(|record| usize::from(record[0]) < end_page)
                .count()
                * OVERLAY_RECORD;
        let records = self.records.len() - (end - start) + pages * OVERLAY_RECORD;
        if records > OVERLAY_MAX_PAGES * OVERLAY_RECORD {
            return None;
        }
        let mut out = Vec::with_capacity(OVERLAY_MAGIC.len() + records);
        out.extend_from_slice(OVERLAY_MAGIC);
        out.extend_from_slice(&self.records[..start]);
        for (index, page) in data.chunks_exact(OVERLAY_PAGE).enumerate() {
            out.push(first_page + index as u8);
            out.extend_from_slice(page);
        }
        out.extend_from_slice(&self.records[end..]);
        Some(out)
    }
    fn end(&self) -> usize {
        self.records
            .chunks_exact(OVERLAY_RECORD)
            .last()
            .map_or(0, |record| (usize::from(record[0]) + 1) * OVERLAY_PAGE)
    }
    fn apply(&self, start: usize, output: &mut [u8]) -> usize {
        let mut copied = 0;
        for record in self.records.chunks_exact(OVERLAY_RECORD) {
            let page_start = usize::from(record[0]) * OVERLAY_PAGE;
            let low = start.max(page_start);
            let high = (start + output.len()).min(page_start + OVERLAY_PAGE);
            if low < high {
                output[low - start..high - start]
                    .copy_from_slice(&record[1 + low - page_start..1 + high - page_start]);
                copied += high - low;
            }
        }
        copied
    }
}

fn replace_overwrite_pages(
    chunks: &Chunks,
    old: Option<&String>,
    size: usize,
    page: u8,
    data: &[u8],
) -> Result<Option<Vec<u8>>> {
    if let Some(hash) = old {
        let bytes = chunks.get(hash)?;
        Ok(PackedPages::decode(&bytes, size)?.replace_pages(page, data))
    } else {
        Ok(PackedPages::default().replace_pages(page, data))
    }
}

fn replace_group_pages(
    chunks: &Chunks,
    old: Option<&String>,
    size: usize,
    offset: u64,
    data: &[u8],
) -> Result<Vec<u8>> {
    let page = (offset % OVERLAY_GROUP as u64 / OVERLAY_PAGE as u64) as u8;
    // A complete replacement has no dependency on the obsolete group bytes.
    let old = old.filter(|_| page != 0 || data.len() != size);
    replace_overwrite_pages(chunks, old, size, page, data)?
        .ok_or_else(|| Error::new(libc::EIO, "overwrite group capacity mismatch"))
}

struct Handle {
    ino: u64,
    uid: u32,
    flags: i32,
    view: Option<(Arc<Inode>, Option<Reservation>)>,
}

struct PinnedRead {
    ino: u64,
    layout: ReadLayout,
    _group_pin: Option<Reservation>,
    chunks: Arc<Chunks>,
    offset: u64,
    size: usize,
}

struct GroupWritePin {
    hash: String,
    _reservation: Reservation,
}

/// A pinned overwrite group that can be read without holding the namespace lock.
pub struct GroupOverwrite {
    ino: u64,
    offset: u64,
    group_size: usize,
    write_len: usize,
    pin: Arc<GroupWritePin>,
    chunks: Arc<Chunks>,
}

pub struct LoadedGroupOverwrite {
    target: GroupOverwrite,
    pack: Result<Vec<u8>>,
}

impl GroupOverwrite {
    pub fn load(self, data: &[u8]) -> LoadedGroupOverwrite {
        let pack = if data.len() == self.write_len {
            replace_group_pages(
                &self.chunks,
                Some(&self.pin.hash),
                self.group_size,
                self.offset,
                data,
            )
        } else {
            Err(Error::new(libc::EINVAL, "invalid prepared overwrite size"))
        };
        LoadedGroupOverwrite { target: self, pack }
    }
}

pub enum RawPageWrite {
    Finished(usize),
    Spill(PageSpill),
    Fallback,
}

/// A staged page with its digest protected from collection until publication.
pub struct PageSpill {
    ino: u64,
    offset: u64,
    // A page already admitted to the volatile cache needs publication only.
    bytes: Option<Vec<u8>>,
    pin: Arc<GroupWritePin>,
    chunks: Arc<Chunks>,
    durable: bool,
}

pub struct StoredPageSpill {
    target: PageSpill,
    result: Result<String>,
}

struct PageLayoutUpdate {
    new_base: Option<String>,
    size: u64,
    logical_file_bytes: u64,
}

impl PageSpill {
    pub fn store(mut self) -> StoredPageSpill {
        let result = match self.bytes.take() {
            Some(bytes) => {
                self.chunks
                    .put_for_write_known_durable(&bytes, &self.pin.hash, self.durable)
            }
            None => Ok(self.pin.hash.clone()),
        };
        StoredPageSpill {
            target: self,
            result,
        }
    }
}

/// An aligned raw extent whose digest can be computed before namespace admission.
pub struct RawExtentData<'a> {
    bytes: RawExtentBytes<'a>,
    hash: String,
}

enum RawExtentBytes<'a> {
    Borrowed(&'a [u8]),
    Shared(&'a Arc<Vec<u8>>),
}

impl RawExtentBytes<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(data) => data,
            Self::Shared(data) => data.as_slice(),
        }
    }
}

impl<'a> RawExtentData<'a> {
    pub fn new(offset: u64, data: &'a [u8]) -> Option<Self> {
        Self::from_bytes(offset, RawExtentBytes::Borrowed(data))
    }

    /// Share the request allocation with the hot cache while preserving the
    /// caller's bytes for ordinary write fallback.
    pub fn from_shared(offset: u64, data: &'a Arc<Vec<u8>>) -> Option<Self> {
        Self::from_bytes(offset, RawExtentBytes::Shared(data))
    }

    fn from_bytes(offset: u64, bytes: RawExtentBytes<'a>) -> Option<Self> {
        let data = bytes.as_slice();
        if data.len() != CHUNK || offset % CHUNK as u64 != 0 {
            return None;
        }
        let hash = digest(data);
        Some(Self { bytes, hash })
    }
}

struct RawExtentTarget {
    ino: u64,
    offset: u64,
    pin: Arc<GroupWritePin>,
    chunks: Arc<Chunks>,
}

/// The request still owns the input while its digest stays pinned through staging.
pub struct PreparedRawExtentWrite<'a> {
    target: RawExtentTarget,
    bytes: RawExtentBytes<'a>,
    durable: bool,
    volatile: bool,
}

pub struct StoredRawExtentWrite {
    target: RawExtentTarget,
    result: Result<(String, bool)>,
}

impl StoredRawExtentWrite {
    pub fn used_volatile(&self) -> bool {
        self.volatile_digest().is_some()
    }

    pub fn volatile_digest(&self) -> Option<&str> {
        match &self.result {
            Ok((hash, true)) => Some(hash),
            _ => None,
        }
    }
}

impl PreparedRawExtentWrite<'_> {
    pub fn store(self) -> StoredRawExtentWrite {
        let result = self.stage();
        StoredRawExtentWrite {
            target: self.target,
            result,
        }
    }

    fn stage(&self) -> Result<(String, bool)> {
        let chunks = &self.target.chunks;
        let hash = &self.target.pin.hash;
        let data = self.bytes.as_slice();
        if self.volatile && !self.durable {
            if let RawExtentBytes::Shared(bytes) = &self.bytes {
                if chunks.try_put_shared_volatile(bytes, hash)? {
                    return Ok((hash.clone(), true));
                }
            } else if chunks.volatile_payload_full(data.len())? {
                if chunks.try_reuse_volatile(hash, data)? {
                    return Ok((hash.clone(), true));
                }
            } else {
                // Request scratch covers the copy. Admission checks the
                // actual allocation again under the cache lock.
                let mut bytes = Vec::new();
                if bytes.try_reserve_exact(data.len()).is_ok() {
                    bytes.extend_from_slice(data);
                    if let VolatilePut::Stored(hash) =
                        chunks.put_volatile_hashed(bytes, hash.clone())?
                    {
                        return Ok((hash, true));
                    }
                }
            }
        }
        chunks
            .put_for_write_known_durable(data, hash, self.durable)
            .map(|hash| (hash, false))
    }
}

struct ReadLayout {
    file_size: u64,
    bases: Arc<BTreeMap<u64, String>>,
    packed: Arc<BTreeMap<u64, PackedLocation>>,
    valid_lens: Arc<BTreeMap<u64, u32>>,
    overlays: Arc<BTreeMap<u64, String>>,
    groups: Arc<BTreeMap<u64, String>>,
}
impl From<&Inode> for ReadLayout {
    fn from(inode: &Inode) -> Self {
        Self {
            file_size: inode.stat.size,
            bases: inode.chunks.clone(),
            packed: inode.packed_chunks.clone(),
            valid_lens: inode.chunk_valid_lens.clone(),
            overlays: inode.overlays.clone(),
            groups: inode.overlay_groups.clone(),
        }
    }
}

/// A slice of one immutable logical extent. Base and overlay travel together
/// so a packed overwrite can be applied at the selected data peer.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerReadExtent {
    pub offset: usize,
    pub size: usize,
    pub extent_size: usize,
    #[serde(deserialize_with = "nullable_digest")]
    pub base: Option<String>,
    #[serde(deserialize_with = "nullable_digest")]
    pub overlay: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<PeerReadPage>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerReadPage {
    #[serde(deserialize_with = "nullable_digest")]
    pub pack: Option<String>,
    pub offset: u32,
}

fn nullable_digest<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    serde::Deserialize::deserialize(deserializer)
}

#[derive(Debug, serde::Serialize)]
pub struct PeerReadPlan {
    pub size: usize,
    pub extents: Vec<PeerReadExtent>,
}

fn valid_peer_extent_range(extent: &PeerReadExtent) -> bool {
    extent.size != 0
        && extent.extent_size <= CHUNK
        && extent
            .offset
            .checked_add(extent.size)
            .is_some_and(|end| end <= extent.extent_size)
}

fn peer_page_request(extent: &PeerReadExtent) -> Result<PeerPageRequest<'_>> {
    let invalid = || Error::new(libc::EINVAL, "invalid peer page extent");
    let page = extent.page.as_ref().ok_or_else(invalid)?;
    let id = extent.base.as_deref().ok_or_else(invalid)?;
    if !valid_peer_extent_range(extent)
        || extent.overlay.is_some()
        || extent.size > OVERLAY_PAGE - extent.offset % OVERLAY_PAGE
        || (page.pack.is_none() && page.offset != 0)
    {
        return Err(invalid());
    }
    Ok(PeerPageRequest {
        id,
        pack: page.pack.as_deref(),
        offset: page.offset,
    })
}

/// A validated view keeps the immutable backing bytes alive through reply framing.
pub struct PeerReadSlice {
    bytes: Arc<Vec<u8>>,
    offset: usize,
    size: usize,
}

impl PeerReadSlice {
    /// Charge the entire backing allocation when retaining the view for a reply.
    pub fn backing_capacity(&self) -> usize {
        self.bytes.capacity()
    }
}

impl AsRef<[u8]> for PeerReadSlice {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[self.offset..self.offset + self.size]
    }
}

pub type PeerPageSlice = PeerReadSlice;

pub enum PeerReadBody {
    Shared(PeerReadSlice),
    Owned(Vec<u8>),
}

impl AsRef<[u8]> for PeerReadBody {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Shared(view) => view.as_ref(),
            Self::Owned(bytes) => bytes,
        }
    }
}

impl PeerReadBody {
    pub fn into_vec(self) -> Result<Vec<u8>> {
        match self {
            Self::Owned(bytes) => Ok(bytes),
            Self::Shared(view) => {
                let mut bytes = Vec::new();
                bytes
                    .try_reserve_exact(view.size)
                    .map_err(|_| Error::new(libc::ENOMEM, "read allocation"))?;
                bytes.extend_from_slice(view.as_ref());
                Ok(bytes)
            }
        }
    }
}

pub fn read_peer_page_batch(
    chunks: &Chunks,
    extents: &[PeerReadExtent],
    deadline: Instant,
) -> Result<Vec<Result<PeerPageSlice>>> {
    if extents.is_empty() || extents.len() > MAX_PEER_PAGE_BATCH {
        return Err(Error::new(libc::EINVAL, "invalid peer page batch size"));
    }
    let allocation = |_| Error::new(libc::ENOMEM, "peer page batch allocation");
    let mut requests = Vec::new();
    let mut geometry = Vec::new();
    let mut results = Vec::new();
    requests
        .try_reserve_exact(extents.len())
        .map_err(allocation)?;
    geometry
        .try_reserve_exact(extents.len())
        .map_err(allocation)?;
    results
        .try_reserve_exact(extents.len())
        .map_err(allocation)?;
    for extent in extents {
        let item = if Instant::now() < deadline {
            peer_page_request(extent).map(|request| requests.push(request))
        } else {
            Err(Error::new(
                libc::ETIMEDOUT,
                "peer read batch deadline exceeded",
            ))
        };
        geometry.push(item);
    }
    let mut pages = chunks.get_peer_pages(&requests, deadline)?.into_iter();
    results.extend(extents.iter().zip(geometry).map(|(extent, geometry)| {
        geometry?;
        let page = pages
            .next()
            .ok_or_else(|| Error::new(libc::EIO, "peer page result missing"))??;
        verify_page_overlay(&page)?;
        Ok(PeerPageSlice {
            bytes: page,
            offset: extent.offset % OVERLAY_PAGE,
            size: extent.size,
        })
    }));
    Ok(results)
}

pub fn read_peer_extent(chunks: &Chunks, extent: &PeerReadExtent) -> Result<Vec<u8>> {
    read_peer_extent_body(chunks, extent)?.into_vec()
}

pub fn read_peer_extent_body(chunks: &Chunks, extent: &PeerReadExtent) -> Result<PeerReadBody> {
    if extent.page.is_some() {
        let request = peer_page_request(extent)?;
        let location = request.pack.map(|pack| PackedLocation {
            pack: pack.to_owned(),
            offset: request.offset,
            len: OVERLAY_PAGE as u32,
        });
        let page = chunks.get_peer_page(request.id, location.as_ref())?;
        return Ok(PeerReadBody::Shared(PeerReadSlice {
            bytes: page,
            offset: extent.offset % OVERLAY_PAGE,
            size: extent.size,
        }));
    }
    let valid_hashes = [extent.base.as_deref(), extent.overlay.as_deref()]
        .into_iter()
        .flatten()
        .all(|hash| {
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
    if !valid_peer_extent_range(extent)
        || !valid_hashes
        || (extent.overlay.is_some() && extent.base.is_none())
    {
        return Err(Error::new(libc::EINVAL, "invalid peer read extent"));
    }
    if let (Some(hash), None) = (extent.base.as_deref(), extent.overlay.as_deref()) {
        let bytes = chunks.get(hash)?;
        let valid = bytes.len().min(extent.extent_size);
        if extent.offset + extent.size <= valid {
            return Ok(PeerReadBody::Shared(PeerReadSlice {
                bytes,
                offset: extent.offset,
                size: extent.size,
            }));
        }
        let mut output = zeroed_read_buffer(extent.size)?;
        copy_base_prefix(&bytes[..valid], extent.offset, &mut output);
        return Ok(PeerReadBody::Owned(output));
    }
    let mut output = zeroed_read_buffer(extent.size)?;
    copy_extent(
        chunks,
        extent.base.as_deref(),
        None,
        extent.overlay.as_deref(),
        extent.extent_size,
        extent.extent_size,
        extent.offset,
        &mut output,
    )?;
    Ok(PeerReadBody::Owned(output))
}

fn zeroed_read_buffer(size: usize) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(size)
        .map_err(|_| Error::new(libc::ENOMEM, "read allocation"))?;
    output.resize(size, 0);
    Ok(output)
}

#[allow(clippy::too_many_arguments)]
fn copy_extent(
    chunks: &Chunks,
    base: Option<&str>,
    base_loc: Option<&PackedLocation>,
    overlay: Option<&str>,
    file_extent_size: usize,
    base_valid_len: usize,
    offset: usize,
    output: &mut [u8],
) -> Result<()> {
    let single_page = offset / OVERLAY_PAGE == (offset + output.len() - 1) / OVERLAY_PAGE;
    if let Some(hash) = overlay.filter(|_| single_page) {
        let bytes = chunks.get(hash)?;
        if PackedPages::decode(&bytes, file_extent_size)?.apply(offset, output) == output.len() {
            return Ok(());
        }
    }
    if let Some(hash) = base {
        // Respect `base_valid_len` (which incorporates any pure-metadata
        // `chunk_valid_lens` ceiling from non-1MiB truncate shrinks) so bytes
        // beyond the truncated tail read back as zeroes even after extend.
        let valid = base_valid_len.saturating_sub(offset).min(output.len());
        if valid > 0 {
            let slice = chunks.get_slice_with_location(hash, offset, valid, base_loc)?;
            output[..slice.len()].copy_from_slice(&slice);
        }
    }
    if let Some(hash) = overlay.filter(|_| !single_page) {
        let bytes = chunks.get(hash)?;
        PackedPages::decode(&bytes, file_extent_size)?.apply(offset, output);
    }
    Ok(())
}

fn copy_base_prefix(bytes: &[u8], offset: usize, output: &mut [u8]) {
    if let Some(available) = bytes.get(offset..) {
        let count = output.len().min(available.len());
        output[..count].copy_from_slice(&available[..count]);
    }
}

static COLD_PREFETCH_INFLIGHT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
const MAX_COLD_PREFETCH_INFLIGHT: usize = 32;

/// An authorized immutable file range that can be read after releasing the namespace lock.
pub struct ReadLease(Arc<PinnedRead>);
impl ReadLease {
    pub fn read(&self) -> Result<Vec<u8>> {
        let pin = &self.0;
        if pin.size > 0
            && pin.offset % (CHUNK as u64) == 0
            && pin.chunks.backend_is_remote()
            && pin.layout.overlays.is_empty()
            && pin.layout.groups.is_empty()
        {
            let first_idx = pin.offset / (CHUNK as u64);
            if let Some(first_hash) = pin.layout.bases.get(&first_idx) {
                if !pin.chunks.is_local_fast(first_hash) {
                    let mut ahead: Vec<&str> = Vec::with_capacity(3);
                    for delta in 1..=3u64 {
                        if let Some(h) = pin.layout.bases.get(&(first_idx + delta)) {
                            if !pin.chunks.is_local_fast(h) {
                                ahead.push(String::as_str(h));
                            }
                        }
                    }
                    if !ahead.is_empty() {
                        return std::thread::scope(|scope| {
                            let mut guards = 0usize;
                            for &hash in &ahead {
                                let prev = COLD_PREFETCH_INFLIGHT
                                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                                        (cur < MAX_COLD_PREFETCH_INFLIGHT).then_some(cur + 1)
                                    });
                                if prev.is_ok() {
                                    guards += 1;
                                    let chunks = &pin.chunks;
                                    scope.spawn(move || {
                                        let _ = chunks.warm_remote(hash);
                                    });
                                }
                            }
                            let res = Fs::copy_read(&pin.chunks, &pin.layout, pin.offset, pin.size);
                            if guards > 0 {
                                COLD_PREFETCH_INFLIGHT.fetch_sub(guards, Ordering::Relaxed);
                            }
                            res
                        });
                    }
                }
            }
        }
        Fs::copy_read(&pin.chunks, &pin.layout, pin.offset, pin.size)
    }
}

/// One bounded donor extent, fixed in the same GC roots as an ordinary read.
pub struct PreparedGroupCompaction {
    extent: u64,
    lease: ReadLease,
    _slot: Reservation,
}

pub struct LoadedGroupCompaction {
    plan: PreparedGroupCompaction,
    block: Result<(Vec<u8>, String)>,
}

/// A capped single-page write whose existing extent can be read without the
/// namespace lock. The original request bytes remain available for fallback.
pub struct PreparedGroupFallback<'a> {
    plan: PreparedGroupCompaction,
    offset: u64,
    data: &'a [u8; OVERLAY_PAGE],
}

pub struct LoadedGroupFallback {
    plan: PreparedGroupCompaction,
    offset: u64,
    block: Option<(Vec<u8>, String)>,
}

impl PreparedGroupCompaction {
    pub fn load(self) -> LoadedGroupCompaction {
        let block = self.lease.read().and_then(|data| {
            if data.len() != CHUNK {
                return Err(Error::new(libc::EIO, "group compaction extent length"));
            }
            let hash = digest(&data);
            Ok((data, hash))
        });
        LoadedGroupCompaction { plan: self, block }
    }
}

impl PreparedGroupFallback<'_> {
    pub fn load(self) -> LoadedGroupFallback {
        let pin = &self.plan.lease.0;
        let block = (|| -> Result<(Vec<u8>, String)> {
            let mut block = Vec::new();
            block
                .try_reserve_exact(CHUNK)
                .map_err(|_| Error::new(libc::ENOMEM, "group fallback block allocation"))?;
            let mut block =
                Fs::materialize_extent(&pin.chunks, &pin.layout, self.plan.extent, CHUNK, block)?;
            let inside = (self.offset % CHUNK as u64) as usize;
            block.resize(block.len().max(inside + OVERLAY_PAGE), 0);
            block[inside..inside + OVERLAY_PAGE].copy_from_slice(self.data);
            let hash = digest(&block);
            Ok((block, hash))
        })()
        .ok();
        LoadedGroupFallback {
            plan: self.plan,
            offset: self.offset,
            block,
        }
    }
}
impl std::fmt::Debug for ReadLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadLease")
            .field("ino", &self.0.ino)
            .field("offset", &self.0.offset)
            .field("size", &self.0.size)
            .finish()
    }
}

pub struct PreparedCheckpoint {
    chunks: Arc<Chunks>,
    generation: u64,
    next_ino: u64,
    /// A08: the owning `Fs`'s durable-root fence (capability cache, observed
    /// pointer version, generation floor, counters).
    fence: Arc<fencing::RootFencer>,
    full: Option<PreparedFullCheckpoint>,
    durable: DurableChunks,
    max_bytes: usize,
    upload_lanes: usize,
    group_upload_lanes: usize,
    group_packs: bool,
    short_base_packs: bool,
    compress_metadata: bool,
    delta: Option<PreparedPageDelta>,
    published_head: Option<Arc<OnceLock<CheckpointHead>>>,
    /// Filled by `persist_phases` when the live set was deferred out of the
    /// capture window; `finish_checkpoint` reads it back through the same
    /// `Arc` slot held on `Fs`.
    live_slot: Option<Arc<OnceLock<Arc<BTreeSet<String>>>>>,
    /// Segmented checkpoint v2 settings captured at prepare time.
    segmented: bool,
    segment_inodes: usize,
    segment_parallel: usize,
    /// D11-A: change stamps captured with the frozen tree, the reuse state of
    /// the last full publish, and the slot this publication reports into.
    #[allow(dead_code)]
    range_gen: Arc<BTreeMap<u64, u64>>,
    published_segments: Option<Arc<PublishedSegments>>,
    segments_outcome: Option<Arc<OnceLock<SegmentsOutcome>>>,
    /// Admission v2 tier 1: shared with the owning `Fs`; encode phases add
    /// the changed-segment bytes they materialize here.
    pending_bytes: Arc<AtomicU64>,
    /// H9: metadata keys this publish is about to reference. Registered
    /// *before* each object PUT so the metadata GC can protect in-flight
    /// segments that are not yet reachable from `metadata/current`.
    inflight_metadata: Option<std::sync::Arc<std::sync::Mutex<BTreeSet<String>>>>,
    /// A05-C1 incremental-checkpoint breadcrumb `(hex64_digest, json_bytes)`
    /// captured under `fs.lock()` and staged to the local metadata disk in
    /// `encode_timed()` strictly AFTER `fs.lock()` is released.
    incremental_breadcrumb: Option<(String, Vec<u8>)>,
    /// `DTFSC003` two-tier cold-metadata incremental checkpoint payload.
    v3: Option<PreparedV3Checkpoint>,
    /// Outcome slot for a published `DTFSC003` checkpoint; consumed on finish.
    v3_outcome: Option<Arc<OnceLock<V3PublishOutcome>>>,
}

struct PreparedV3Checkpoint {
    generation: u64,
    next_ino: u64,
    root: u64,
    total_inodes: u64,
    logical_file_bytes: u64,
    dirty_pages: Vec<(u64, u64, Arc<BTreeMap<u64, Arc<Inode>>>)>,
    deleted_pages: Vec<u64>,
    affected_dir_existing: BTreeMap<u64, BTreeMap<u64, ColdPageRef>>,
    affected_dir_pack_shards: BTreeMap<u64, BTreeMap<u64, String>>,
    existing_dir_blocks: BTreeMap<u64, crate::checkpoint_segments::DirBlockRef>,
    snapshots: BTreeMap<String, Snapshot>,
    quotas: BTreeMap<u64, u64>,
    list_limits: BTreeMap<u64, usize>,
    metadata_store_bytes: u64,
}

#[derive(Clone)]
struct V3PublishOutcome {
    root_digest: String,
    persisted_pages: Vec<(u64, u64, ColdPageRef)>,
    deleted_pages: Vec<u64>,
    pack_shards: BTreeMap<u64, Option<String>>,
    dir_blocks: BTreeMap<u64, crate::checkpoint_segments::DirBlockRef>,
    dirty_digests: BTreeSet<String>,
}

/// Encoded checkpoint bytes awaiting publication. The encode/upload phases
/// (live derivation, data, segments) run without any server lock; only
/// `publish` — the root PUT plus pointer PUT — needs the publish window.
pub struct PendingPublish {
    bytes: Vec<u8>,
    depth: u8,
    delta_bytes: usize,
    logical_bound: usize,
    full_stored_bytes: usize,
    frames: Option<Arc<CheckpointFrames>>,
    /// D11-A: what this publication means for the range-reuse state.
    segments: Option<SegmentsOutcome>,
    /// `DTFSC003` publish outcome forwarded to `finish_checkpoint`.
    v3_outcome: Option<V3PublishOutcome>,
}
impl PendingPublish {
    /// Size of the root object this publication will PUT (status/bench aid).
    pub fn stored_bytes(&self) -> usize {
        self.bytes.len()
    }
}

/// D11-A incremental persist state from the last successful full segmented
/// publish: per-inode-range change stamps and the segment refs they describe
/// (refs keyed by range start; logical size carried for the aggregate gate).
/// In-memory only — a restart, a width change or a v1 lineage falls back to a
/// full encode.
struct PublishedSegments {
    segment_inodes: usize,
    range_gen: BTreeMap<u64, u64>,
    live: BTreeMap<u64, (crate::checkpoint_segments::SegmentRef, usize)>,
    snapshots: BTreeMap<
        String,
        (
            Arc<Tree>,
            Vec<(crate::checkpoint_segments::SegmentRef, usize)>,
        ),
    >,
}

/// What a completed publication means for `Fs::published_segments`.
#[derive(Clone)]
enum SegmentsOutcome {
    /// A full segmented manifest was published; adopt its refs.
    Publish(Arc<PublishedSegments>),
    /// A delta frame was published on top of the current base; the segment
    /// refs stay valid (the base manifest remains in the delta chain).
    Keep,
    /// A non-segmented full root replaced the manifest; refs are invalid.
    Reset,
}

/// Wall-clock time spent in reached persistence phases, including failures.
#[derive(Debug, Default)]
pub struct CheckpointTimings {
    pub data: Duration,
    pub pack_map: Duration,
    pub encode: Duration,
    pub root_put: Duration,
    pub pointer_put: Duration,
    /// Segmented v2 only: summed worker time for segment encode and PUT,
    /// plus PUT and dedup-hit counts for status evidence.
    pub segment_encode: Duration,
    pub segment_put: Duration,
    pub segments_put: u64,
    pub segments_dedup: u64,
    /// D11-A: segments carried over from the last publish without re-encoding.
    pub segments_reused: u64,
    /// Deferred live-set derivation (parallel; runs lock-free in persist).
    pub live: Duration,
    /// `DTFSC003` cold-metadata incremental checkpoint metrics.
    pub pages_put: u64,
    pub pages_dedup: u64,
    pub dir_blocks_put: u64,
}

/// Schema flags and chunk hashes of one inode; shared by the serial and
/// sharded live-set derivations.
fn visit_live_inode(inode: &Inode, schema: &mut u32, hashes: &mut BTreeSet<String>) {
    if inode.overlay_groups.range(PAGE_TAG..).next().is_some() {
        *schema = CHECKPOINT_SCHEMA_PAGE_OVERLAYS;
    } else if !inode.overlay_groups.is_empty() {
        *schema = (*schema).max(CHECKPOINT_SCHEMA_GROUPED);
    } else if !inode.overlays.is_empty() {
        *schema = (*schema).max(CHECKPOINT_SCHEMA_PACKED);
    }
    hashes.extend(inode.chunk_hashes().cloned());
}

fn time_checkpoint_phase<T>(elapsed: &mut Duration, run: impl FnOnce() -> Result<T>) -> Result<T> {
    let started = Instant::now();
    let result = run();
    *elapsed += started.elapsed();
    result
}

struct DeferredPackPrune {
    cutoff_seq: u64,
    pending_capture_pins: Vec<Arc<BTreeSet<String>>>,
    volatile_snapshot_trees: Vec<Arc<Tree>>,
    pinned_handle_inodes: Vec<Arc<Inode>>,
    extra_digests: BTreeSet<String>,
}

struct PreparedFullCheckpoint {
    /// Shared with `Fs::pending_frozen` while a deferred capture is staged so
    /// pressure GC can derive the same live set without another tree copy.
    metadata: Arc<Checkpoint>,
    /// Schema bits to encode; raised when the deferred derivation runs.
    schema: u32,
    /// `None` until the deferred derivation in `persist_phases` fills it.
    live: Option<Arc<BTreeSet<String>>>,
    /// D11-A: per-inode-range change stamps captured with `metadata`.
    range_gen: Arc<BTreeMap<u64, u64>>,
    /// When `live` derivation was deferred out of `capture_full_checkpoint`,
    /// carries the `pack_seq` cutoff and captured pin sources so
    /// `persist_phases` prunes pre-cutoff dead pack locations off-lock.
    deferred_pack_prune: Option<DeferredPackPrune>,
}

#[derive(Clone)]
struct CheckpointHead {
    digest: String,
    depth: u8,
    delta_bytes: usize,
    logical_bound: usize,
    full_stored_bytes: usize,
    next_ino: u64,
    frames: Option<Arc<CheckpointFrames>>,
}

#[derive(Default)]
struct CheckpointFrames {
    records: Vec<Arc<CheckpointDelta>>,
    pages: usize,
}

impl CheckpointFrames {
    fn with_frame(&self, frame: CheckpointDelta, bytes: usize) -> Option<Arc<Self>> {
        let pages = self.pages + frame.page_count();
        if pages > checkpoint_delta::MAX_FOLD_CACHED_PAGES
            || bytes > checkpoint_delta::MAX_FOLD_CACHED_BYTES
        {
            return None;
        }
        let mut records = self.records.clone();
        records.push(Arc::new(frame));
        Some(Arc::new(Self { records, pages }))
    }
}

struct PreparedPageDelta {
    record: CheckpointDelta,
    folded: Option<CheckpointDelta>,
    limit: usize,
    parent_delta_bytes: usize,
    parent_logical_bound: usize,
    full_stored_bytes: usize,
    sparse_capture: bool,
    fold: bool,
    frames: Option<Arc<CheckpointFrames>>,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum CheckpointCapture {
    #[default]
    Full,
    Sparse,
    SparseFold,
}

struct CheckpointBuffer {
    bytes: Vec<u8>,
    limit: usize,
}

impl std::io::Write for CheckpointBuffer {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let end = self
            .bytes
            .len()
            .checked_add(data.len())
            .filter(|end| *end <= self.limit)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOMEM))?;
        if end > self.bytes.capacity() {
            let capacity = self
                .bytes
                .capacity()
                .saturating_mul(2)
                .max(4096)
                .max(end)
                .min(self.limit);
            self.bytes
                .try_reserve_exact(capacity - self.bytes.len())
                .map_err(|_| std::io::Error::from_raw_os_error(libc::ENOMEM))?;
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct CheckpointHeadroom(usize);

impl std::io::Write for CheckpointHeadroom {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(data.len())
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFBIG))?;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(serde::Serialize)]
struct CheckpointWithPacks<'a> {
    schema: u32,
    tree: &'a Tree,
    snapshots: &'a BTreeMap<String, Snapshot>,
    quotas: &'a BTreeMap<u64, u64>,
    list_limits: &'a BTreeMap<u64, usize>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pack_locations: &'a BTreeMap<String, PackedLocation>,
}

impl PreparedCheckpoint {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    fn persist_chunks(&self, full: &PreparedFullCheckpoint) -> Result<()> {
        let location_count = self.chunks.pack_location_count()?;
        let known_packs = location_count != 0;
        let mut groups = BTreeSet::new();
        let mut pending_groups = Vec::new();
        let mut pending_pages = Vec::new();
        if full.schema >= CHECKPOINT_SCHEMA_GROUPED {
            // Keep neighboring groups of each inode together for subsequent range reads.
            for inode in Fs::checkpoint_nodes(&full.metadata.tree, &full.metadata.snapshots) {
                for (&key, id) in &*inode.overlay_groups {
                    let id = id.as_str();
                    if !self.durable.contains(id)
                        && groups.insert(id)
                        && (!known_packs || !self.chunks.has_pack_location(id)?)
                    {
                        if is_page(key) {
                            pending_pages.push(id);
                        } else {
                            pending_groups.push(id);
                        }
                    }
                }
            }
        }
        let pending_short = self.select_short_bases(
            full,
            location_count,
            pending_groups.len(),
            &mut groups,
            &mut pending_pages,
        )?;
        let live = full
            .live
            .as_ref()
            .ok_or_else(|| Error::new(libc::EIO, "deferred live set missing"))?;
        let extents = self
            .durable
            .missing_from(live)
            .map(String::as_str)
            .filter(|id| !groups.contains(id));
        self.persist_packs(
            extents,
            known_packs,
            &pending_groups,
            &pending_pages,
            &pending_short,
        )
    }

    fn select_short_bases<'a>(
        &self,
        full: &'a PreparedFullCheckpoint,
        location_count: usize,
        group_count: usize,
        packed_ids: &mut BTreeSet<&'a str>,
        pages: &mut Vec<&'a str>,
    ) -> Result<Vec<&'a str>> {
        let mut short = Vec::new();
        let free = self.pack_slots(location_count);
        let original_pages = pages.len();
        let overwrite_slots = free.min(group_count.saturating_add(original_pages));
        let mut slots = free - overwrite_slots;
        if !self.short_base_packs || slots == 0 {
            return Ok(short);
        }
        let mut sized = false;
        'files: for inode in Fs::checkpoint_nodes(&full.metadata.tree, &full.metadata.snapshots) {
            for id in inode.chunks.values().map(String::as_str) {
                if self.durable.contains(id) || packed_ids.contains(id) {
                    continue;
                }
                let Some(size) = self.chunks.resident_volatile_len(id)? else {
                    continue;
                };
                if !(1..=MAX_VOLATILE_SHORT_BASE).contains(&size)
                    || (location_count != 0 && self.chunks.has_pack_location(id)?)
                {
                    continue;
                }
                if !sized {
                    // Reserve the existing and planned overwrite locations
                    // before spending optional space on short base locations.
                    let reserved = location_count
                        .saturating_add(overwrite_slots)
                        .saturating_mul(PACK_LOCATION_BYTES)
                        .saturating_add(32); // pack_locations field and braces
                    let avail = if self.segmented {
                        // v2 manifests only carry segment refs + pack_locations,
                        // never the inline inode tree; serializing the full
                        // monolithic tree here burns seconds in data_ms and
                        // overflows max_bytes, disabling short-base packing.
                        let est_segs = full
                            .metadata
                            .tree
                            .inodes
                            .len()
                            .div_ceil(self.segment_inodes.max(1))
                            .max(1);
                        let manifest_base = est_segs
                            .saturating_mul(256)
                            .saturating_add(4096);
                        self.max_bytes.saturating_sub(reserved.saturating_add(manifest_base))
                    } else {
                        let mut headroom =
                            CheckpointHeadroom(self.max_bytes.saturating_sub(reserved));
                        if serde_json::to_writer(&mut headroom, &full.metadata).is_err() {
                            return Ok(short);
                        }
                        headroom.0
                    };
                    slots = slots.min(avail / PACK_LOCATION_BYTES);
                    if slots == 0 {
                        return Ok(short);
                    }
                    sized = true;
                }
                // A base digest can later be reused as a tagged page. Keep
                // 4 KiB objects in aligned packs for page reads and deltas.
                let batch = if size == OVERLAY_PAGE {
                    &mut *pages
                } else {
                    &mut short
                };
                if batch.try_reserve(1).is_err() {
                    break 'files;
                }
                packed_ids.insert(id);
                batch.push(id);
                slots -= 1;
                if slots == 0 {
                    break 'files;
                }
            }
        }
        // A singleton saves no PUT. Leave that base available to the ordinary
        // uploader, preserving the existing page-pack policy.
        if pages.len() > original_pages && pages.len() % (CHUNK / OVERLAY_PAGE) == 1 {
            if let Some(id) = pages.pop() {
                packed_ids.remove(id);
            }
        }
        if short.len() % (CHUNK / MAX_VOLATILE_SHORT_BASE) == 1 {
            if let Some(id) = short.pop() {
                packed_ids.remove(id);
            }
        }
        Ok(short)
    }

    fn persist_delta_pages(&self, delta: &CheckpointDelta) -> Result<()> {
        let location_count = self.chunks.pack_location_count()?;
        let mut seen = BTreeSet::new();
        let mut pending = Vec::new();
        for page in delta.inodes.values().flat_map(|inode| inode.pages.values()) {
            let digest = page.digest.as_str();
            if !self.durable.contains(digest)
                && seen.insert(digest)
                && (location_count == 0 || !self.chunks.has_pack_location(digest)?)
            {
                pending.push(digest);
            }
        }
        self.persist_packs(std::iter::empty(), false, &[], &pending, &[])
    }

    fn pack_slots(&self, location_count: usize) -> usize {
        if self.group_packs {
            (self.max_bytes / PACK_LOCATION_BYTES).saturating_sub(location_count)
        } else {
            0
        }
    }

    fn persist_packs<'a>(
        &self,
        extents: impl Iterator<Item = &'a str> + Clone + Send,
        known_packs: bool,
        pending_groups: &'a [&'a str],
        pending_pages: &'a [&'a str],
        pending_short: &'a [&'a str],
    ) -> Result<()> {
        enum Upload<'a> {
            Extent(&'a str),
            Pack(&'a [&'a str], usize),
        }

        let slots = self.chunks.reserve_pack_slots(
            self.pack_slots(0),
            pending_groups.len() + pending_pages.len() + pending_short.len(),
        )?;
        let mut free_locations = slots.count;
        let classes = [
            (pending_groups, MAX_GROUP_OBJECT_BYTES),
            (pending_pages, OVERLAY_PAGE),
            (pending_short, MAX_VOLATILE_SHORT_BASE),
        ]
        .map(|(objects, object_limit)| {
            let packed_count = objects.len().min(free_locations);
            free_locations -= packed_count;
            let (packed, standalone) = objects.split_at(packed_count);
            (packed, standalone, object_limit)
        });
        let packs = classes
            .iter()
            .copied()
            .flat_map(|(packed, _, object_limit)| {
                packed
                    .chunks(CHUNK / object_limit)
                    .map(move |batch| Upload::Pack(batch, object_limit))
            });
        // Free extent lanes can start packs while the final extent is in flight.
        self.persist_pending(
            extents.map(Upload::Extent).chain(packs),
            self.upload_lanes,
            CHECKPOINT_UPLOAD_STACK_BYTES,
            |upload| match upload {
                Upload::Extent(id) => {
                    if !known_packs || !self.chunks.has_pack_location(id)? {
                        self.chunks.persist(id)?;
                    }
                    Ok(())
                }
                Upload::Pack(batch, object_limit) => {
                    self.chunks.persist_group_batch(batch, object_limit)
                }
            },
        )?;

        for (_, standalone, object_limit) in classes {
            self.persist_pending(
                standalone.iter().copied(),
                self.group_upload_lanes,
                GROUP_UPLOAD_STACK_BYTES,
                |id| self.chunks.persist_with_limit(id, object_limit),
            )?;
        }
        self.chunks.backend().flush_data_barrier()?;
        Ok(())
    }
    fn persist_pending<T: Send>(
        &self,
        mut pending: impl Iterator<Item = T> + Clone + Send,
        max_lanes: usize,
        stack_bytes: usize,
        persist: impl Fn(T) -> Result<()> + Sync,
    ) -> Result<()> {
        let lanes = pending.clone().take(max_lanes).count();
        if lanes <= 1 {
            return pending.try_for_each(persist);
        }

        let pending = Mutex::new(Some(pending));
        let upload = || -> Result<()> {
            loop {
                let next = pending
                    .lock()
                    .map_err(|_| Error::new(libc::EIO, "checkpoint upload queue poisoned"))?
                    .as_mut()
                    .and_then(Iterator::next);
                let Some(object) = next else { return Ok(()) };
                if let Err(error) = persist(object) {
                    if let Ok(mut queue) = pending.lock() {
                        *queue = None;
                    }
                    return Err(error);
                }
            }
        };
        std::thread::scope(|scope| {
            let mut workers = Vec::with_capacity(lanes - 1);
            let mut result = Ok(());
            for _ in 1..lanes {
                match std::thread::Builder::new()
                    .name("dtfs-checkpoint-upload".into())
                    .stack_size(stack_bytes)
                    .spawn_scoped(scope, &upload)
                {
                    Ok(worker) => workers.push(worker),
                    Err(error) => {
                        if let Ok(mut queue) = pending.lock() {
                            *queue = None;
                        }
                        result = Err(error.into());
                        break;
                    }
                }
            }
            result = result.and_then(|()| upload());
            for worker in workers {
                let uploaded = worker.join().unwrap_or_else(|_| {
                    Err(Error::new(libc::EIO, "checkpoint upload worker panicked"))
                });
                result = result.and(uploaded);
            }
            result
        })
    }
    pub fn persist(&mut self) -> Result<()> {
        self.persist_timed().0
    }

    /// Convenience: encode then publish back-to-back (tests and simple
    /// callers). The server splits these around its publish gate.
    pub fn persist_timed(&mut self) -> (Result<()>, CheckpointTimings) {
        let mut timings = CheckpointTimings::default();
        let result = match self.encode_timed(&mut timings) {
            Ok(Some(pending)) => self.publish(pending, &mut timings),
            Ok(None) => Ok(()),
            Err(error) => Err(error),
        };
        (result, timings)
    }

    /// Optional incremental-checkpoint breadcrumb `(digest, bytes)` waiting to
    /// be staged to local disk off-lock during `encode_timed()`.
    pub fn incremental_breadcrumb(&self) -> Option<(&str, &[u8])> {
        self.incremental_breadcrumb
            .as_ref()
            .map(|(digest, bytes)| (digest.as_str(), bytes.as_slice()))
    }

    /// Run every lock-free phase (breadcrumb stage, data, pack map, segments,
    /// encode) and return the publication payload; `None` when the capture
    /// turned out to be a no-op (e.g. a delta fell through to nothing).
    pub fn encode_timed(
        &mut self,
        timings: &mut CheckpointTimings,
    ) -> Result<Option<PendingPublish>> {
        // Stage the A05-C1 incremental-checkpoint breadcrumb strictly off-lock
        // (before any data/segment/manifest upload or pointer commit) so
        // `prepare_checkpoint()` never blocks exclusive `fs.lock()` waiting on
        // the disk-paced `dtfs-meta-stage` worker.
        if let Some((inc_digest, inc_bytes)) = self.incremental_breadcrumb.take() {
            self.chunks.stage_metadata_blob(&inc_digest, &inc_bytes);
        }
        self.persist_phases(timings)
    }

    /// Register a shared in-flight set so segmented object PUTs performed by
    /// `encode_timed` (outside the publish gate) are protected from the
    /// metadata GC until this task finishes.
    pub fn attach_inflight_metadata(
        &mut self,
        handle: std::sync::Arc<std::sync::Mutex<BTreeSet<String>>>,
    ) {
        self.inflight_metadata = Some(handle);
    }

    /// The serialized publication window: root object PUT, pointer PUT and
    /// the in-memory head update. Keep this short; the server holds its
    /// publish gate across exactly this call plus `finish_checkpoint`.
    pub fn publish(
        &mut self,
        pending: PendingPublish,
        timings: &mut CheckpointTimings,
    ) -> Result<()> {
        self.publish_metadata(
            pending.bytes,
            pending.depth,
            pending.delta_bytes,
            pending.logical_bound,
            pending.full_stored_bytes,
            pending.frames,
            pending.segments,
            pending.v3_outcome,
            timings,
        )
    }

    fn persist_v3_phases(
        &mut self,
        timings: &mut CheckpointTimings,
    ) -> Result<Option<PendingPublish>> {
        use crate::checkpoint_segments::{
            segment_key, CheckpointManifestV3, DirBlockRef, L1DirBlock, SegmentRef,
            SnapshotManifest, SnapshotSegments, TreeSegmentView, VERSION, VERSION_V3, WRITE_MINOR,
            WRITE_MINOR_V3,
        };
        let Some(v3) = self.v3.as_ref() else {
            return Err(Error::new(libc::EIO, "missing v3 checkpoint state"));
        };

        // 1. Persist any non-durable standalone data chunks referenced by dirty pages.
        let mut dirty_digests = BTreeSet::new();
        let mut missing_chunks = BTreeSet::new();
        let mut schema = CHECKPOINT_SCHEMA_BASE;
        for (_, _, inodes) in &v3.dirty_pages {
            for inode in inodes.values() {
                if inode.overlay_groups.range(PAGE_TAG..).next().is_some() {
                    schema = CHECKPOINT_SCHEMA_PAGE_OVERLAYS;
                } else if !inode.overlay_groups.is_empty() {
                    schema = schema.max(CHECKPOINT_SCHEMA_GROUPED);
                } else if !inode.overlays.is_empty() {
                    schema = schema.max(CHECKPOINT_SCHEMA_PACKED);
                }
                for (chunk_idx, chunk_hash) in inode.chunks.iter() {
                    dirty_digests.insert(chunk_hash.clone());
                    if !inode.packed_chunks.contains_key(chunk_idx)
                        && !self.durable.contains(chunk_hash)
                        && !self.chunks.has_pack_location(chunk_hash)?
                    {
                        missing_chunks.insert(chunk_hash.clone());
                    }
                }
                for ov in inode.overlays.values().chain(inode.overlay_groups.values()) {
                    dirty_digests.insert(ov.clone());
                    if !self.durable.contains(ov) && !self.chunks.has_pack_location(ov)? {
                        missing_chunks.insert(ov.clone());
                    }
                }
            }
        }
        if !missing_chunks.is_empty() {
            time_checkpoint_phase(&mut timings.data, || {
                let ids: Vec<&str> = missing_chunks.iter().map(String::as_str).collect();
                self.persist_pending(
                    ids.into_iter(),
                    self.upload_lanes,
                    CHECKPOINT_UPLOAD_STACK_BYTES,
                    |id| self.chunks.persist(id),
                )?;
                self.chunks.backend().flush_data_barrier()
            })?;
        }
        self.durable = DurableChunks::default();

        // 2. Encode & upload ONLY dirty L0 pages (`metadata/pg/<sha256>`) in parallel.
        let dirty_count = v3.dirty_pages.len();
        let parallel = self.segment_parallel.clamp(1, 32).min(dirty_count.max(1));
        let chunks = self.chunks.clone();
        let backend = self.chunks.backend().clone();
        let inflight = self.inflight_metadata.clone();
        let pending_bytes = self.pending_bytes.clone();
        let dirty_pages = &v3.dirty_pages;
        let workers: Vec<(Vec<Result<(u64, u64, ColdPageRef, bool)>>, Duration, Duration)> =
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(parallel);
                for worker in 0..parallel {
                    let chunks = chunks.clone();
                    let backend = backend.clone();
                    let inflight = inflight.clone();
                    let pending_bytes = pending_bytes.clone();
                    handles.push(scope.spawn(move || {
                        let mut out = Vec::new();
                        let mut encode_time = Duration::ZERO;
                        let mut put_time = Duration::ZERO;
                        for idx in (worker..dirty_pages.len()).step_by(parallel) {
                            let (page_id, page_gen, ref inodes) = dirty_pages[idx];
                            let enc_started = Instant::now();
                            let encoded = page_codec::encode_page_zstd(page_id, inodes);
                            encode_time += enc_started.elapsed();
                            let put_started = Instant::now();
                            let res = encoded.and_then(|(bytes, cold_ref)| {
                                let bytes_len = bytes.len() as u64;
                                pending_bytes.fetch_add(bytes_len, Ordering::Relaxed);
                                chunks.stage_metadata_blob(&cold_ref.digest, &bytes);
                                let key = page_codec::page_object_key(&cold_ref.digest);
                                if let Some(handle) = &inflight {
                                    if let Ok(mut set) = handle.lock() {
                                        set.insert(key.clone());
                                    }
                                }
                                let existed = backend.exists(&key).map_err(|error| {
                                    Error::new(
                                        error.code,
                                        format!("cold page dedup probe: {}", error.message),
                                    )
                                })?;
                                if !existed {
                                    backend.put_owned(&key, bytes)?;
                                    chunks.record_metadata_put(bytes_len);
                                }
                                Ok((page_id, page_gen, cold_ref, existed))
                            });
                            put_time += put_started.elapsed();
                            out.push(res);
                        }
                        (out, encode_time, put_time)
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join().unwrap_or_else(|_| {
                            (
                                vec![Err(Error::new(libc::EIO, "v3 page worker panicked"))],
                                Duration::ZERO,
                                Duration::ZERO,
                            )
                        })
                    })
                    .collect()
            });

        let mut persisted_pages: Vec<(u64, u64, ColdPageRef)> = Vec::with_capacity(dirty_count);
        let mut pages_by_dir: BTreeMap<u64, Vec<(u64, ColdPageRef)>> = BTreeMap::new();
        let mut dirty_pack_updates: BTreeMap<u64, BTreeMap<u64, Vec<String>>> = BTreeMap::new();
        let mut uploaded_page_bytes: u64 = 0;
        for (results, encode_time, put_time) in workers {
            timings.segment_encode += encode_time;
            timings.segment_put += put_time;
            for res in results {
                let (page_id, page_gen, mut cold_ref, existed) = res?;
                timings.pages_put += 1;
                timings.segments_put += 1;
                if existed {
                    timings.pages_dedup += 1;
                    timings.segments_dedup += 1;
                } else {
                    uploaded_page_bytes =
                        uploaded_page_bytes.saturating_add(u64::from(cold_ref.compressed_len));
                }
                let page_packs = std::mem::take(&mut cold_ref.pack_digests);
                let shard_id = page_codec::pack_shard_id_for_page(page_id);
                dirty_pack_updates
                    .entry(shard_id)
                    .or_default()
                    .insert(page_id, page_packs);
                let dir_id = ColdPageDirectory::dir_id_for_page(page_id);
                pages_by_dir
                    .entry(dir_id)
                    .or_default()
                    .push((page_id, cold_ref.clone()));
                persisted_pages.push((page_id, page_gen, cold_ref));
            }
        }
        for &pid in &v3.deleted_pages {
            let shard_id = page_codec::pack_shard_id_for_page(pid);
            dirty_pack_updates
                .entry(shard_id)
                .or_default()
                .insert(pid, Vec::new());
        }

        // 2b. Update & upload ONLY dirty sharded `DTFSPR01` pack summaries (`metadata/pr/<sha256>`).
        let dirty_shards: Vec<(u64, BTreeMap<u64, Vec<String>>)> =
            dirty_pack_updates.into_iter().collect();
        let shard_parallel = self
            .segment_parallel
            .clamp(1, 32)
            .min(dirty_shards.len().max(1));
        let shard_workers: Vec<(Vec<Result<(u64, Option<String>, u64)>>, Duration, Duration)> =
            if dirty_shards.is_empty() {
                Vec::new()
            } else if shard_parallel == 1 {
                let mut out = Vec::with_capacity(dirty_shards.len());
                let mut enc_time = Duration::ZERO;
                let mut put_time = Duration::ZERO;
                for (shard_id, page_updates) in &dirty_shards {
                    let res = persist_one_pack_shard(
                        &self.chunks,
                        &self.inflight_metadata,
                        &self.pending_bytes,
                        v3,
                        *shard_id,
                        page_updates,
                        &mut enc_time,
                        &mut put_time,
                    );
                    out.push(res);
                }
                vec![(out, enc_time, put_time)]
            } else {
                let chunks = self.chunks.clone();
                let inflight = self.inflight_metadata.clone();
                let pending_bytes = self.pending_bytes.clone();
                std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(shard_parallel);
                    for worker in 0..shard_parallel {
                        let chunks = chunks.clone();
                        let inflight = inflight.clone();
                        let pending_bytes = pending_bytes.clone();
                        let dirty_shards = &dirty_shards;
                        handles.push(scope.spawn(move || {
                            let mut out = Vec::new();
                            let mut enc_time = Duration::ZERO;
                            let mut put_time = Duration::ZERO;
                            for idx in (worker..dirty_shards.len()).step_by(shard_parallel) {
                                let (shard_id, ref page_updates) = dirty_shards[idx];
                                let res = persist_one_pack_shard(
                                    &chunks,
                                    &inflight,
                                    &pending_bytes,
                                    v3,
                                    shard_id,
                                    page_updates,
                                    &mut enc_time,
                                    &mut put_time,
                                );
                                out.push(res);
                            }
                            (out, enc_time, put_time)
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join().unwrap_or_else(|_| {
                                (
                                    vec![Err(Error::new(
                                        libc::EIO,
                                        "v3 pack shard worker panicked",
                                    ))],
                                    Duration::ZERO,
                                    Duration::ZERO,
                                )
                            })
                        })
                        .collect()
                })
            };

        let mut shard_updates: BTreeMap<u64, Option<String>> = BTreeMap::new();
        let mut shard_updates_by_dir: BTreeMap<u64, Vec<(u64, Option<String>)>> = BTreeMap::new();
        let mut uploaded_shard_bytes: u64 = 0;
        for (results, enc_time, put_time) in shard_workers {
            timings.segment_encode += enc_time;
            timings.segment_put += put_time;
            for res in results {
                let (shard_id, new_digest, uploaded) = res?;
                uploaded_shard_bytes = uploaded_shard_bytes.saturating_add(uploaded);
                let dir_id = ColdPageDirectory::dir_id_for_shard(shard_id);
                shard_updates_by_dir
                    .entry(dir_id)
                    .or_default()
                    .push((shard_id, new_digest.clone()));
                shard_updates.insert(shard_id, new_digest);
            }
        }

        // 3. Rebuild & upload ONLY affected L1 directory blocks (`metadata/pd/<sha256>`).
        const V3_BLOCK_ENCODE_LIMIT: usize = 64 << 20;
        let mut deleted_by_dir: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for &pid in &v3.deleted_pages {
            deleted_by_dir
                .entry(ColdPageDirectory::dir_id_for_page(pid))
                .or_default()
                .push(pid);
        }
        let mut new_dir_blocks = v3.existing_dir_blocks.clone();
        for (&dir_id, existing_pages) in &v3.affected_dir_existing {
            let mut merged = existing_pages.clone();
            let mut block_pack_shards = v3
                .affected_dir_pack_shards
                .get(&dir_id)
                .cloned()
                .unwrap_or_default();
            let mut updated_shards_in_dir = BTreeSet::new();
            if let Some(updates) = shard_updates_by_dir.get(&dir_id) {
                for (shard_id, new_digest) in updates {
                    updated_shards_in_dir.insert(*shard_id);
                    match new_digest {
                        Some(d) => {
                            block_pack_shards.insert(*shard_id, d.clone());
                        }
                        None => {
                            block_pack_shards.remove(shard_id);
                        }
                    }
                }
            }
            if let Some(dels) = deleted_by_dir.get(&dir_id) {
                for pid in dels {
                    merged.remove(pid);
                }
            }
            if let Some(updates) = pages_by_dir.get(&dir_id) {
                for (pid, cold_ref) in updates {
                    merged.insert(*pid, cold_ref.clone());
                }
            }
            // Strip inline `pack_digests` for any page whose shard is now backed by
            // `DTFSPR01` (or was just migrated/emptied), while keeping untouched
            // legacy shards' inline `pack_digests` intact for backward compatibility.
            for (&pid, cold_ref) in merged.iter_mut() {
                if !cold_ref.pack_digests.is_empty() {
                    let sid = page_codec::pack_shard_id_for_page(pid);
                    if block_pack_shards.contains_key(&sid)
                        || updated_shards_in_dir.contains(&sid)
                    {
                        cold_ref.pack_digests.clear();
                    }
                }
            }
            if merged.is_empty() {
                new_dir_blocks.remove(&dir_id);
                continue;
            }
            let page_count = merged.len() as u32;
            let inode_count: u64 = merged.values().map(|r| u64::from(r.inode_count)).sum();
            let logical_bytes: u64 = merged.values().map(|r| r.logical_bytes).sum();
            let block = L1DirBlock {
                v: VERSION_V3,
                dir_id,
                pages: merged,
                pack_shards: block_pack_shards,
            };
            let encoded = time_checkpoint_phase(&mut timings.encode, || {
                checkpoint_codec::encode_v3(&block, V3_BLOCK_ENCODE_LIMIT)
            })?;
            let encoded_len = encoded.len() as u64;
            let dir_digest = crate::storage::digest(&encoded);
            self.chunks.stage_metadata_blob(&dir_digest, &encoded);
            let dir_key = page_codec::dir_block_object_key(&dir_digest);
            if let Some(handle) = &self.inflight_metadata {
                if let Ok(mut set) = handle.lock() {
                    set.insert(dir_key.clone());
                }
            }
            let existed = self.chunks.backend().exists(&dir_key).map_err(|error| {
                Error::new(
                    error.code,
                    format!("L1 dir block dedup probe: {}", error.message),
                )
            })?;
            if !existed {
                self.chunks.backend().put_owned(&dir_key, encoded)?;
                self.chunks.record_metadata_put(encoded_len);
            }
            timings.dir_blocks_put += 1;
            new_dir_blocks.insert(
                dir_id,
                DirBlockRef {
                    dir_id,
                    digest: dir_digest,
                    page_count,
                    inode_count,
                    logical_bytes,
                    bytes: encoded_len,
                },
            );
        }

        // 4. Snapshots (hot snapshots reuse v2 segments; snapshots with cold pages fail closed).
        let mut manifest_snapshots = BTreeMap::new();
        for (name, snap) in &v3.snapshots {
            if snap.tree.inodes.has_cold_pages() {
                return Err(Error::new(
                    libc::EOPNOTSUPP,
                    "persisting snapshots containing cold inode pages is not yet supported in v3",
                ));
            }
            let width = self.segment_inodes.max(1) as u64;
            let mut seg_refs = Vec::new();
            let mut next = snap.tree.inodes.keys().next().copied();
            while let Some(ino) = next {
                let start = (ino / width) * width;
                let end = start.saturating_add(width);
                let count = snap.tree.inodes.range(start..end).count() as u64;
                if count > 0 {
                    let encoded = checkpoint_codec::encode_v2(
                        &TreeSegmentView {
                            v: VERSION,
                            minor: WRITE_MINOR,
                            first_ino: start,
                            inodes: &snap.tree.inodes,
                            end_ino: end,
                        },
                        V3_BLOCK_ENCODE_LIMIT,
                    )?;
                    let seg_digest = crate::storage::digest(&encoded);
                    let seg_len = encoded.len() as u64;
                    let key = segment_key(&seg_digest);
                    if let Some(handle) = &self.inflight_metadata {
                        if let Ok(mut set) = handle.lock() {
                            set.insert(key.clone());
                        }
                    }
                    if !self.chunks.backend().exists(&key)? {
                        self.chunks.backend().put_owned(&key, encoded)?;
                        self.chunks.record_metadata_put(seg_len);
                    }
                    seg_refs.push(SegmentRef {
                        first_ino: start,
                        count,
                        digest: seg_digest,
                        bytes: seg_len,
                    });
                }
                next = snap
                    .tree
                    .inodes
                    .range(end..)
                    .next()
                    .map(|(&next_ino, _)| next_ino);
            }
            manifest_snapshots.insert(
                name.clone(),
                SnapshotManifest::Segmented(SnapshotSegments {
                    name: snap.name.clone(),
                    path: snap.path.clone(),
                    created_ns: snap.created_ns,
                    root: snap.root,
                    generation: snap.tree.generation,
                    inodes: seg_refs,
                }),
            );
        }

        // 5. Build & encode tiny CheckpointManifestV3.
        let manifest = CheckpointManifestV3 {
            v: VERSION_V3,
            minor: WRITE_MINOR_V3,
            schema,
            generation: v3.generation,
            next_ino: v3.next_ino,
            root: v3.root,
            total_inodes: v3.total_inodes,
            logical_file_bytes: v3.logical_file_bytes,
            dir_blocks: new_dir_blocks.values().cloned().collect(),
            snapshots: manifest_snapshots,
            quotas: v3.quotas.clone(),
            list_limits: v3.list_limits.clone(),
            dialect: None,
        };
        let bytes = time_checkpoint_phase(&mut timings.encode, || {
            checkpoint_codec::encode_v3(&manifest, V3_BLOCK_ENCODE_LIMIT)
        })?;
        self.chunks
            .stage_metadata_blob(&crate::storage::digest(&bytes), &bytes);
        self.pending_bytes
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);

        let dir_blocks_bytes: u64 = new_dir_blocks.values().map(|d| d.bytes).sum();
        let total_stored_bytes = (bytes.len() as u64)
            .saturating_add(dir_blocks_bytes)
            .saturating_add(uploaded_page_bytes)
            .saturating_add(uploaded_shard_bytes);
        if v3.metadata_store_bytes > 0 && total_stored_bytes > v3.metadata_store_bytes {
            return Err(Error::new(
                libc::EFBIG,
                "v3 cold metadata checkpoint exceeds metadata_store_bytes budget",
            ));
        }

        let full_stored_bytes = total_stored_bytes.min(usize::MAX as u64) as usize;
        Ok(Some(PendingPublish {
            bytes,
            depth: 0,
            delta_bytes: 0,
            logical_bound: full_stored_bytes,
            full_stored_bytes,
            frames: None,
            segments: Some(SegmentsOutcome::Reset),
            v3_outcome: Some(V3PublishOutcome {
                root_digest: String::new(),
                persisted_pages,
                deleted_pages: v3.deleted_pages.clone(),
                pack_shards: shard_updates,
                dir_blocks: new_dir_blocks,
                dirty_digests,
            }),
        }))
    }

    fn persist_phases(&mut self, timings: &mut CheckpointTimings) -> Result<Option<PendingPublish>> {
        if self.v3.is_some() {
            return self.persist_v3_phases(timings);
        }
        if self.full.as_ref().is_some_and(|full| full.live.is_none()) {
            // Deferred capture: the frozen clone below is the same inode set
            // the eager path would have visited under the fs write lock, so
            // the live set and schema bits are identical — only later, and
            // sharded across workers so the derivation leaves the serial
            // persist path.
            let full = self.full.as_mut().expect("checked above");
            let started = Instant::now();
            let parallel = self.segment_parallel.clamp(1, 32);
            let segment_inodes = self.segment_inodes.max(16);
            let (live, schema) = Fs::live_chunk_set_parallel(
                &full.metadata.tree,
                &full.metadata.snapshots,
                segment_inodes,
                parallel,
            )?;
            timings.live += started.elapsed();
            full.schema = full.schema.max(schema);
            let live = Arc::new(live);
            if let Some(slot) = &self.live_slot {
                let _ = slot.set(live.clone());
            }
            full.live = Some(live);
        }
        if let Some(prune) = self
            .full
            .as_mut()
            .and_then(|full| full.deferred_pack_prune.take())
        {
            if let Some(live) = self.full.as_ref().and_then(|full| full.live.as_ref()) {
                time_checkpoint_phase(&mut timings.pack_map, || {
                    let extra_pins = if !prune.volatile_snapshot_trees.is_empty()
                        || !prune.pinned_handle_inodes.is_empty()
                        || !prune.extra_digests.is_empty()
                    {
                        let mut pins = prune.extra_digests;
                        for tree in &prune.volatile_snapshot_trees {
                            for inode in tree.inodes.values() {
                                pins.extend(inode.chunk_hashes().cloned());
                            }
                        }
                        for inode in &prune.pinned_handle_inodes {
                            pins.extend(inode.chunk_hashes().cloned());
                        }
                        Some(pins)
                    } else {
                        None
                    };
                    let pending_capture_pins = &prune.pending_capture_pins;
                    self.chunks
                        .retain_pack_locations_before_seq_with(prune.cutoff_seq, |id| {
                            live.contains(id)
                                || self.durable.contains(id)
                                || pending_capture_pins.iter().any(|set| set.contains(id))
                                || extra_pins.as_ref().is_some_and(|pins| pins.contains(id))
                        })?;
                    Ok(())
                })?;
            }
        }
        if let Some(draft) = &self.delta {
            time_checkpoint_phase(&mut timings.data, || {
                self.persist_delta_pages(&draft.record)
            })?;
            if let Some(pending) = self.persist_page_delta(draft, timings)? {
                self.durable = DurableChunks::default();
                return Ok(Some(pending));
            }
        }
        if self.full.is_none() {
            return Err(Error::new(
                libc::EFBIG,
                "sparse checkpoint exceeded reserved encoding bound",
            ));
        }
        if self.delta.is_none() {
            let full = self.full.as_ref().expect("checked above");
            time_checkpoint_phase(&mut timings.data, || self.persist_chunks(full))?;
        }
        // Drop frozen durable Arc refs completely outside `fs.lock()` now that
        // deferred pack pruning and chunk persistence are complete.
        self.durable = DurableChunks::default();
        let full = self.full.as_ref().expect("checked above");
        let live = full
            .live
            .as_ref()
            .ok_or_else(|| Error::new(libc::EIO, "deferred live set missing"))?;
        let pack_locations = time_checkpoint_phase(&mut timings.pack_map, || {
            self.chunks.pack_locations(live)
        })?;
        if pack_locations.len() > self.max_bytes / PACK_LOCATION_BYTES {
            return Err(Error::new(
                libc::EFBIG,
                "checkpoint pack index exceeds metadata budget",
            ));
        }
        let schema = full.schema.max(if pack_locations.is_empty() {
            0
        } else {
            CHECKPOINT_SCHEMA_GROUP_PACKS
        });
        let bytes = if self.segmented {
            // v2: inode-range segments are encoded and uploaded in parallel;
            // the manifest is the root. C3: the publication gate below checks
            // the aggregate (manifest + every segment, snapshot trees
            // included) so a published root is always recoverable under the
            // same configuration.
            let (manifest, _segments_logical, segments_stored, published_segments) =
                self.build_segment_manifest(full, schema, pack_locations, timings)?;
            let bytes = time_checkpoint_phase(&mut timings.encode, || {
                checkpoint_codec::encode_v2(&manifest, self.max_bytes)
            })?;
            self.chunks
                .stage_metadata_blob(&crate::storage::digest(&bytes), &bytes);
            // Admission v2 tier 1: the manifest is part of the frozen,
            // not-yet-durable bytes of this persist.
            self.pending_bytes
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            let manifest_logical = checkpoint_codec::logical_size(&bytes)?;
            let full_stored_bytes = bytes.len() + segments_stored;
            if manifest_logical > self.max_bytes || full_stored_bytes > self.max_bytes {
                return Err(Error::new(
                    libc::EFBIG,
                    "checkpoint aggregate (manifest + segments) exceeds metadata budget",
                ));
            }
            let logical_bound = full_stored_bytes;
            return Ok(Some(PendingPublish {
                bytes,
                depth: 0,
                delta_bytes: 0,
                logical_bound,
                full_stored_bytes,
                frames: self.published_head.as_ref().map(|_| Arc::default()),
                segments: Some(SegmentsOutcome::Publish(Arc::new(published_segments))),
                v3_outcome: None,
            }));
        } else {
            let bytes = time_checkpoint_phase(&mut timings.encode, || {
                self.encode_metadata(&CheckpointWithPacks {
                    schema,
                    tree: &full.metadata.tree,
                    snapshots: &full.metadata.snapshots,
                    quotas: &full.metadata.quotas,
                    list_limits: &full.metadata.list_limits,
                    pack_locations: &pack_locations,
                })
            })?;
            drop(pack_locations);
            self.chunks
                .stage_metadata_blob(&crate::storage::digest(&bytes), &bytes);
            // Admission v2 tier 1: a v1 root carries the whole frozen change
            // set, so its encoded size is the pending-bytes estimate.
            self.pending_bytes
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            bytes
        };
        let logical_bound = checkpoint_codec::logical_size(&bytes)?;
        let full_stored_bytes = bytes.len();
        Ok(Some(PendingPublish {
            bytes,
            depth: 0,
            delta_bytes: 0,
            logical_bound,
            full_stored_bytes,
            frames: self.published_head.as_ref().map(|_| Arc::default()),
            segments: Some(SegmentsOutcome::Reset),
            v3_outcome: None,
        }))
    }

    /// Encode and upload the live tree (and, since v2.2, every snapshot tree)
    /// as content-addressed v2 segments. Segments are aligned to inode ranges
    /// of `segment_inodes`: D11-A carries a clean range's `SegmentRef` over
    /// from the last publish and re-encodes only ranges stamped dirty since,
    /// so steady-state cost tracks changed ranges, not tree size. Encoded
    /// segments keep the existence-probe dedup (an over-marked range that
    /// re-encodes to identical bytes is PUT-free).
    fn build_segment_manifest(
        &self,
        full: &PreparedFullCheckpoint,
        schema: u32,
        pack_locations: BTreeMap<String, PackedLocation>,
        timings: &mut CheckpointTimings,
    ) -> Result<(
        crate::checkpoint_segments::CheckpointManifest,
        usize,
        usize,
        PublishedSegments,
    )> {
        use crate::checkpoint_segments::{
            segment_key, CheckpointManifest, SegmentRef, SnapshotManifest, SnapshotSegments,
            VERSION, WRITE_MINOR,
        };
        let width = self.segment_inodes.max(1) as u64;
        // Reuse needs the range width the published stamps were recorded with.
        let reuse = self
            .published_segments
            .as_ref()
            .filter(|published| published.segment_inodes == self.segment_inodes);
        // Slices to encode: (tree index, inode map, range start). Each slice
        // covers exactly one ino range; an empty range emits no segment.
        let mut slices: Vec<(usize, &InodeMap, u64)> = Vec::new();
        // Encode one inode range, bisecting at the median inode whenever the
        // per-segment budget rejects the piece (ENOMEM/EFBIG). The manifest
        // format already allows arbitrary `(first_ino, count)` refs — the
        // reader only checks each ref against its own segment — so a split
        // range is recovery-compatible without a format change. A single
        // inode that alone exceeds the budget cannot be split further; its
        // original error propagates (the server retry gate memos it as a
        // deterministic failure).
        fn encode_range(
            map: &InodeMap,
            start: u64,
            end: u64,
            max_bytes: usize,
            encode_time: &mut Duration,
            out: &mut Vec<(u64, Vec<u8>, u64, usize)>,
        ) -> Result<()> {
            if map.range(start..end).next().is_none() {
                return Ok(());
            }
            let count = map.range(start..end).count() as u64;
            let encode_started = Instant::now();
            // Serialize straight out of the frozen map: materializing a
            // per-segment BTreeMap copy costs one insert/allocation per inode
            // for bytes serde is about to stream anyway.
            let encoded = crate::checkpoint_codec::encode_v2(
                &crate::checkpoint_segments::TreeSegmentView {
                    v: VERSION,
                    minor: WRITE_MINOR,
                    first_ino: start,
                    inodes: map,
                    end_ino: end,
                },
                max_bytes,
            );
            *encode_time += encode_started.elapsed();
            match encoded {
                Ok(bytes) => {
                    let logical = crate::checkpoint_codec::logical_size(&bytes)?;
                    out.push((start, bytes, count, logical));
                    Ok(())
                }
                Err(error) if matches!(error.code, libc::ENOMEM | libc::EFBIG) && count > 1 => {
                    // Split at the median inode (not the ino midpoint): a
                    // sparse range must bisect by content to make progress.
                    let mid = map
                        .range(start..end)
                        .skip(count as usize / 2)
                        .next()
                        .map(|(&ino, _)| ino)
                        .expect("count > 1 has a median inode");
                    encode_range(map, start, mid, max_bytes, encode_time, out)?;
                    encode_range(map, mid, end, max_bytes, encode_time, out)
                }
                Err(error) => Err(error),
            }
        }
        // Probe the first key of each non-empty width group instead of
        // walking every key: after inode churn the live map is sparse (a
        // restarted process or a snapshot-only publish visits millions of
        // keys to discover a few dozen occupied groups). Cost is
        // O(groups * log N), not O(inodes).
        fn push_range_slices<'a>(
            slices: &mut Vec<(usize, &'a InodeMap, u64)>,
            tree: usize,
            map: &'a InodeMap,
            width: u64,
        ) {
            let mut next = map.keys().next().copied();
            while let Some(ino) = next {
                let group_start = (ino / width) * width;
                slices.push((tree, map, group_start));
                // First key at or after the end of this group; groups without
                // keys are skipped without visiting their members.
                next = map
                    .range(group_start.saturating_add(width)..)
                    .next()
                    .map(|(&ino, _)| ino);
            }
        }
        let mut reused_live: BTreeMap<u64, (SegmentRef, usize)> = BTreeMap::new();
        let mut reused_snapshots: BTreeMap<usize, Vec<(SegmentRef, usize)>> = BTreeMap::new();
        let mut reused_ranges = 0usize;
        match reuse {
            Some(published) => {
                // C7: the range set comes from the last manifest, not from the
                // stamp vectors — stamps are sparse (a fresh process only
                // records touched ranges) and a vector-length loop would drop
                // every high range the process has not written yet. A clean
                // range keeps its published ref; a dirty one re-encodes (and
                // disappears from the manifest when it is empty now).
                //
                // A published ref may cover less than one full width group:
                // a range that overflowed the per-segment budget was
                // bisected into several refs inside the same group. Stamps
                // stay group-granular, so every ref of a clean group is
                // reused as-is and a dirty group re-encodes its whole width
                // range once (the workers bisect again if it still does not
                // fit).
                let mut planned_groups: BTreeSet<u64> = BTreeSet::new();
                let mut published_groups: BTreeSet<u64> = BTreeSet::new();
                for (start, (segment, logical)) in &published.live {
                    let index = *start / width;
                    published_groups.insert(index);
                    let current = full.range_gen.get(&index).copied().unwrap_or(0);
                    let durable = published.range_gen.get(&index).copied().unwrap_or(0);
                    if current == durable {
                        reused_live.insert(*start, (segment.clone(), *logical));
                        reused_ranges += 1;
                        continue;
                    }
                    let group_start = index.saturating_mul(width);
                    let end = group_start.saturating_add(width);
                    if planned_groups.insert(group_start)
                        && full
                            .metadata
                            .tree
                            .inodes
                            .range(group_start..end)
                            .next()
                            .is_some()
                    {
                        slices.push((0, &full.metadata.tree.inodes, group_start));
                    }
                }
                // Ranges the last manifest had no ref for (new since then):
                // encode only the dirty ones — a clean one was empty at the
                // last publish and nothing touched it since.
                for (&index, &current) in full.range_gen.iter() {
                    if published_groups.contains(&index) {
                        continue;
                    }
                    let start = index.saturating_mul(width);
                    let durable = published.range_gen.get(&index).copied().unwrap_or(0);
                    if current == durable {
                        continue;
                    }
                    let end = start.saturating_add(width);
                    if full.metadata.tree.inodes.range(start..end).next().is_some() {
                        slices.push((0, &full.metadata.tree.inodes, start));
                    }
                }
            }
            None => push_range_slices(&mut slices, 0, &full.metadata.tree.inodes, width),
        }
        let snapshot_keys: Vec<&String> = full.metadata.snapshots.keys().collect();
        for (position, key) in snapshot_keys.iter().enumerate() {
            let snapshot = &full.metadata.snapshots[key.as_str()];
            // A snapshot tree is immutable once adopted, so the exact Arc is
            // the reuse identity: same Arc, same serialized segments.
            let reusable = reuse.and_then(|published| {
                published
                    .snapshots
                    .get(*key)
                    .filter(|(tree, _)| Arc::ptr_eq(tree, &snapshot.tree))
            });
            match reusable {
                Some((_, refs)) => {
                    reused_ranges += refs.len();
                    reused_snapshots.insert(position, refs.clone());
                }
                None => {
                    push_range_slices(&mut slices, position + 1, &snapshot.tree.inodes, width)
                }
            }
        }
        timings.segments_reused += reused_ranges as u64;
        let slice_count = slices.len();
        let parallel = self.segment_parallel.clamp(1, 32).min(slice_count.max(1));
        let chunks = self.chunks.clone();
        let backend = self.chunks.backend().clone();
        let inflight = self.inflight_metadata.clone();
        let pending_bytes = self.pending_bytes.clone();
        let max_bytes = self.max_bytes;
        let workers: Vec<(Vec<(usize, Result<Vec<(SegmentRef, bool, usize)>>)>, Duration, Duration)> =
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for worker in 0..parallel {
                    let chunks = chunks.clone();
                    let backend = backend.clone();
                    let inflight = inflight.clone();
                    let pending_bytes = pending_bytes.clone();
                    let slices = &slices;
                    handles.push(scope.spawn(move || {
                        let mut out = Vec::new();
                        let mut encode_time = Duration::ZERO;
                        let mut put_time = Duration::ZERO;
                        for index in (worker..slices.len()).step_by(parallel) {
                            let (_, map, start) = slices[index];
                            let end = start.saturating_add(width);
                            let mut pieces = Vec::new();
                            let encoded =
                                encode_range(map, start, end, max_bytes, &mut encode_time, &mut pieces);
                            let put_started = Instant::now();
                            let result = encoded.and_then(|()| {
                                let mut refs = Vec::with_capacity(pieces.len());
                                for (first_ino, encoded, count, logical) in pieces {
                                    // Admission v2 tier 1: every re-encoded
                                    // (changed) range contributes its encoded
                                    // bytes to the pending estimate; reused
                                    // ranges are durable and contribute
                                    // nothing. Dedup hits still count — their
                                    // bytes were materialized in memory.
                                    pending_bytes
                                        .fetch_add(encoded.len() as u64, Ordering::Relaxed);
                                    let digest = crate::storage::digest(&encoded);
                                    // A05 P3: stage metadata segment onto local data disk
                                    // (`cache_dir/metadata/<64hex>`) before contacting BOS
                                    // so a frozen/slow BOS leaves dirty metadata carried on
                                    // disk without blocking if the data disk is suspended.
                                    chunks.stage_metadata_blob(&digest, &encoded);
                                    let key = segment_key(&digest);
                                    // Register before probing/PUT so a GC
                                    // listing that already includes the
                                    // object also sees the protection key.
                                    if let Some(handle) = &inflight {
                                        if let Ok(mut set) = handle.lock() {
                                            set.insert(key.clone());
                                        }
                                    }
                                    // A05 P2: only a positive absence (Ok(false))
                                    // is a dedupe miss. Probe failures propagate —
                                    // swallowing a transport-class EHOSTUNREACH as
                                    // "object absent" turned one 30 s S3 timeout into
                                    // a doomed duplicate PUT (another 30 s) and hid
                                    // the transport cause from the flush caller.
                                    let existed = backend.exists(&key).map_err(|error| {
                                        Error::new(
                                            error.code,
                                            format!("segment dedup probe: {}", error.message),
                                        )
                                    })?;
                                    if !existed {
                                        backend.put_owned(&key, encoded.clone())?;
                                    }
                                    refs.push((
                                        SegmentRef {
                                            first_ino,
                                            count,
                                            digest,
                                            bytes: encoded.len() as u64,
                                        },
                                        existed,
                                        logical,
                                    ));
                                }
                                Ok(refs)
                            });
                            put_time += put_started.elapsed();
                            out.push((index, result));
                        }
                        (out, encode_time, put_time)
                    }));
                }
                handles
                    .into_iter()
                    .map(|handle| {
                        handle.join().unwrap_or_else(|_| {
                            (
                                vec![(0, Err(Error::new(libc::EIO, "segment worker panicked")))],
                                Duration::ZERO,
                                Duration::ZERO,
                            )
                        })
                    })
                    .collect()
            });
        let mut live_refs: BTreeMap<u64, (SegmentRef, usize)> = reused_live;
        let mut snapshot_refs: BTreeMap<usize, Vec<(SegmentRef, usize)>> = reused_snapshots;
        for (results, encode_time, put_time) in workers {
            timings.segment_encode += encode_time;
            timings.segment_put += put_time;
            for (index, result) in results {
                let refs = result?;
                let tree = slices[index].0;
                for (segment, existed, logical) in refs {
                    timings.segments_put += 1;
                    if existed {
                        timings.segments_dedup += 1;
                    }
                    if tree == 0 {
                        live_refs.insert(segment.first_ino, (segment, logical));
                    } else {
                        snapshot_refs
                            .entry(tree - 1)
                            .or_default()
                            .push((segment, logical));
                    }
                }
            }
        }
        let mut segments_logical = 0usize;
        let mut segments_stored = 0usize;
        let mut live_manifest: Vec<SegmentRef> = Vec::with_capacity(live_refs.len());
        for (segment, logical) in live_refs.values() {
            segments_logical += *logical;
            segments_stored += segment.bytes as usize;
            live_manifest.push(segment.clone());
        }
        let mut snapshots = BTreeMap::new();
        let mut published_snapshots: BTreeMap<String, (Arc<Tree>, Vec<(SegmentRef, usize)>)> =
            BTreeMap::new();
        for (position, key) in snapshot_keys.iter().enumerate() {
            let snapshot = &full.metadata.snapshots[key.as_str()];
            let mut refs = snapshot_refs.remove(&position).unwrap_or_default();
            refs.sort_by_key(|(segment, _)| segment.first_ino);
            for (segment, logical) in &refs {
                segments_logical += *logical;
                segments_stored += segment.bytes as usize;
            }
            published_snapshots.insert((*key).clone(), (snapshot.tree.clone(), refs.clone()));
            snapshots.insert(
                (*key).clone(),
                SnapshotManifest::Segmented(SnapshotSegments {
                    name: snapshot.name.clone(),
                    path: snapshot.path.clone(),
                    created_ns: snapshot.created_ns,
                    root: snapshot.root,
                    generation: snapshot.tree.generation,
                    inodes: refs.into_iter().map(|(segment, _)| segment).collect(),
                }),
            );
        }
        // Keep the sparse stamp map; clean ranges absent from the map default to 0.
        let stamps = full.range_gen.as_ref().clone();
        let published = PublishedSegments {
            segment_inodes: self.segment_inodes,
            range_gen: stamps,
            live: live_refs,
            snapshots: published_snapshots,
        };
        Ok((
            CheckpointManifest {
                v: VERSION,
                minor: WRITE_MINOR,
                schema,
                generation: full.metadata.tree.generation,
                next_ino: full.metadata.tree.next_ino,
                root: full.metadata.tree.root,
                inodes: live_manifest,
                snapshots,
                quotas: full.metadata.quotas.clone(),
                list_limits: full.metadata.list_limits.clone(),
                pack_locations,
                dialect: None,
            },
            segments_logical,
            segments_stored,
            published,
        ))
    }

    fn persist_page_delta(
        &self,
        draft: &PreparedPageDelta,
        timings: &mut CheckpointTimings,
    ) -> Result<Option<PendingPublish>> {
        let delta = time_checkpoint_phase(&mut timings.pack_map, || {
            let mut delta = if let Some(folded) = &draft.folded {
                folded.clone()
            } else if draft.fold {
                let frames = draft.frames.as_ref().expect("fold needs captured frames");
                let Some(delta) =
                    CheckpointDelta::fold_for_publish(&frames.records, &draft.record)?
                else {
                    return Ok(None);
                };
                delta
            } else {
                draft.record.clone()
            };
            for page in delta.inodes.values().flat_map(|inode| inode.pages.values()) {
                if !delta.pack_locations.contains_key(&page.digest) {
                    if let Some(location) = self.chunks.pack_location(&page.digest)? {
                        delta.pack_locations.insert(page.digest.clone(), location);
                    }
                }
            }
            Ok(Some(delta))
        })?;
        let Some(delta) = delta else { return Ok(None) };
        let bytes = match time_checkpoint_phase(&mut timings.encode, || delta.encode(draft.limit)) {
            Ok(bytes) => bytes,
            Err(error) if error.code == libc::EFBIG => return Ok(None),
            Err(error) => return Err(error),
        };
        // Admission v2 tier 1: the encoded delta frame is this persist's
        // frozen, not-yet-durable change bytes.
        self.pending_bytes
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        let delta_bytes = draft.parent_delta_bytes + bytes.len();
        let logical_bound =
            draft.parent_logical_bound + bytes.len() + CHECKPOINT_DELTA_GROWTH_SLACK;
        let depth = delta.depth;
        let frames = if draft.fold {
            CheckpointFrames::default().with_frame(delta, delta_bytes)
        } else {
            draft
                .frames
                .as_ref()
                .and_then(|frames| frames.with_frame(delta, delta_bytes))
        };
        Ok(Some(PendingPublish {
            bytes,
            depth,
            delta_bytes,
            logical_bound,
            full_stored_bytes: draft.full_stored_bytes,
            frames,
            segments: Some(SegmentsOutcome::Keep),
            v3_outcome: None,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_metadata(
        &self,
        bytes: Vec<u8>,
        depth: u8,
        delta_bytes: usize,
        logical_bound: usize,
        full_stored_bytes: usize,
        frames: Option<Arc<CheckpointFrames>>,
        segments: Option<SegmentsOutcome>,
        v3_outcome: Option<V3PublishOutcome>,
        timings: &mut CheckpointTimings,
    ) -> Result<()> {
        let hash = time_checkpoint_phase(&mut timings.root_put, || {
            self.chunks.put_checkpoint_root(bytes)
        })?;
        time_checkpoint_phase(&mut timings.pointer_put, || {
            // A08: the root move is fenced — conditional compare-and-swap with
            // `If-Match: <observed version>` where the backend verifies
            // conditional PUTs, verified owner-epoch read-back otherwise. A
            // stale writer fails closed here instead of overwriting a newer
            // root; the monotonic generation check refuses regressions before
            // any pointer write.
            let result = self
                .fence
                .publish(hash.as_str(), self.generation, self.max_bytes);
            if result.is_ok() {
                // Count the pointer object exactly when the publication
                // succeeded (internal CAS retries still move it once).
                self.chunks.record_metadata_put(hash.len() as u64);
            }
            result
        })?;
        if let (Some(mut outcome), Some(slot)) = (v3_outcome, &self.v3_outcome) {
            outcome.root_digest = hash.clone();
            let _ = slot.set(outcome);
        }
        if let Some(head) = &self.published_head {
            let _ = head.set(CheckpointHead {
                digest: hash,
                depth,
                delta_bytes,
                logical_bound,
                full_stored_bytes,
                next_ino: self.next_ino,
                frames,
            });
        }
        if let (Some(outcome), Some(slot)) = (segments, &self.segments_outcome) {
            let _ = slot.set(outcome);
        }
        Ok(())
    }

    fn encode_metadata(&self, value: &impl serde::Serialize) -> Result<Vec<u8>> {
        if self.compress_metadata {
            match checkpoint_codec::encode(value, self.max_bytes) {
                // Preserve the plain format if framing exceeds the stored bound.
                Err(error) if error.code == libc::EFBIG => {}
                result => return result,
            }
        }
        let mut buffer = CheckpointBuffer {
            bytes: Vec::new(),
            limit: self.max_bytes,
        };
        serde_json::to_writer(&mut buffer, value).map_err(|error| {
            if error.io_error_kind() == Some(std::io::ErrorKind::OutOfMemory) {
                Error::new(libc::ENOMEM, "checkpoint metadata budget exceeded")
            } else {
                error.into()
            }
        })?;
        Ok(buffer.bytes)
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub struct GroupOverwriteStats {
    pub references: usize,
    pub limit: u64,
    pub budget_misses: u64,
    pub full_fallbacks: u64,
    pub compacted_extents: u64,
    pub reclaimed_references: u64,
    pub compaction_failures: u64,
}

/// Cheap (< 100 us) COW snapshot of all `Fs` liveness inputs captured under a
/// brief shared `fs.read()` guard so `data_gc_once` and `gc_local_from_snapshot`
/// run 100% off-lock across multi-million-inode trees without stalling writers.
pub struct LiveDataSnapshot {
    pub tree_generation: u64,
    pub staged_chunks: Vec<String>,
    chunks: Arc<Chunks>,
    tree: Tree,
    snapshots: BTreeMap<String, Snapshot>,
    durable_chunks: DurableChunks,
    pending_checkpoint: Arc<BTreeSet<String>>,
    pending_capture_pins: Vec<Arc<BTreeSet<String>>>,
    volatile_snapshot_trees: Vec<Arc<Tree>>,
    pending_live: Option<Arc<OnceLock<Arc<BTreeSet<String>>>>>,
    pending_frozen: Option<Arc<Checkpoint>>,
    group_write_pins: Vec<String>,
    pinned_handle_inodes: Vec<Arc<Inode>>,
    read_leases: Vec<Arc<PinnedRead>>,
    parallel: usize,
}

impl LiveDataSnapshot {
    pub fn tree_generation(&self) -> u64 {
        self.tree_generation
    }

    pub fn chunks(&self) -> &Arc<Chunks> {
        &self.chunks
    }
}

fn decode_pack_shard_cached(
    chunks: &Chunks,
    expected_shard_id: u64,
    pr_digest: &str,
) -> Result<BTreeMap<u64, Vec<String>>> {
    if let Some(staged) = chunks.read_staged_metadata(pr_digest) {
        if staged.len() >= 16
            && u64::from_le_bytes(staged[8..16].try_into().expect("fixed slice"))
                == expected_shard_id
        {
            if let Ok((sid, map)) = page_codec::decode_pack_shard(&staged, Some(pr_digest)) {
                if sid == expected_shard_id {
                    return Ok(map);
                }
            }
        }
        chunks.remove_staged_metadata(pr_digest);
    }
    let key = page_codec::pack_shard_object_key(pr_digest);
    let raw = chunks
        .backend()
        .get(&key, page_codec::PAGE_DECODE_MAX_BYTES)?;
    let (sid, map) = page_codec::decode_pack_shard(&raw, Some(pr_digest))?;
    if sid != expected_shard_id {
        return Err(Error::new(
            libc::EIO,
            format!("DTFSPR01 pack shard id mismatch: expected {expected_shard_id}, got {sid}"),
        ));
    }
    chunks.stage_metadata_blob(pr_digest, &raw);
    Ok(map)
}

#[allow(clippy::too_many_arguments)]
fn persist_one_pack_shard(
    chunks: &Arc<Chunks>,
    inflight: &Option<Arc<std::sync::Mutex<BTreeSet<String>>>>,
    pending_bytes: &Arc<AtomicU64>,
    v3: &PreparedV3Checkpoint,
    shard_id: u64,
    page_updates: &BTreeMap<u64, Vec<String>>,
    enc_time: &mut Duration,
    put_time: &mut Duration,
) -> Result<(u64, Option<String>, u64)> {
    let dir_id = ColdPageDirectory::dir_id_for_shard(shard_id);
    let old_pr_digest = v3
        .affected_dir_pack_shards
        .get(&dir_id)
        .and_then(|m| m.get(&shard_id));
    let mut shard_map = if let Some(old_digest) = old_pr_digest {
        let load_started = Instant::now();
        let map = decode_pack_shard_cached(chunks, shard_id, old_digest)?;
        *enc_time += load_started.elapsed();
        map
    } else {
        let mut map = BTreeMap::new();
        if let Some(existing) = v3.affected_dir_existing.get(&dir_id) {
            let start_pid = shard_id << page_codec::PACK_SHARD_SHIFT;
            let end_pid = start_pid.saturating_add(page_codec::PACK_SHARD_PAGES);
            for (&pid, cold_ref) in existing.range(start_pid..end_pid) {
                if !cold_ref.pack_digests.is_empty() {
                    map.insert(pid, cold_ref.pack_digests.clone());
                }
            }
        }
        map
    };

    for (&pid, digests) in page_updates {
        if digests.is_empty() {
            shard_map.remove(&pid);
        } else {
            shard_map.insert(pid, digests.clone());
        }
    }

    if shard_map.is_empty() {
        return Ok((shard_id, None, 0));
    }

    let enc_started = Instant::now();
    let (pr_bytes, pr_digest) = page_codec::encode_pack_shard(shard_id, &shard_map)?;
    *enc_time += enc_started.elapsed();

    let put_started = Instant::now();
    let pr_len = pr_bytes.len() as u64;
    pending_bytes.fetch_add(pr_len, Ordering::Relaxed);
    chunks.stage_metadata_blob(&pr_digest, &pr_bytes);
    let pr_key = page_codec::pack_shard_object_key(&pr_digest);
    if let Some(handle) = inflight {
        if let Ok(mut set) = handle.lock() {
            set.insert(pr_key.clone());
        }
    }
    let backend = chunks.backend();
    let existed = backend.exists(&pr_key).map_err(|error| {
        Error::new(
            error.code,
            format!("pack shard dedup probe: {}", error.message),
        )
    })?;
    let uploaded = if !existed {
        backend.put_owned(&pr_key, pr_bytes)?;
        chunks.record_metadata_put(pr_len);
        pr_len
    } else {
        0
    };
    *put_time += put_started.elapsed();
    Ok((shard_id, Some(pr_digest), uploaded))
}

fn load_one_pack_shard_digests_into(
    chunks: &Chunks,
    expected_shard_id: u64,
    pr_digest: &str,
    out: &mut HashSet<String>,
) -> Result<()> {
    if let Some(staged) = chunks.read_staged_metadata(pr_digest) {
        if staged.len() >= 16
            && u64::from_le_bytes(staged[8..16].try_into().expect("fixed slice"))
                == expected_shard_id
        {
            if let Ok(sid) =
                page_codec::decode_pack_shard_digests_into(&staged, Some(pr_digest), out)
            {
                if sid == expected_shard_id {
                    return Ok(());
                }
            }
        }
        chunks.remove_staged_metadata(pr_digest);
    }
    let key = page_codec::pack_shard_object_key(pr_digest);
    let raw = chunks
        .backend()
        .get(&key, page_codec::PAGE_DECODE_MAX_BYTES)?;
    let sid = page_codec::decode_pack_shard_digests_into(&raw, Some(pr_digest), out)?;
    if sid != expected_shard_id {
        return Err(Error::new(
            libc::EIO,
            format!("DTFSPR01 pack shard id mismatch: expected {expected_shard_id}, got {sid}"),
        ));
    }
    chunks.stage_metadata_blob(pr_digest, &raw);
    Ok(())
}

/// Fail-closed off-lock loader for `DTFSPR01` pack-summary shards (`metadata/pr/<digest>`).
///
/// Reads from local NVMe staged metadata first (zero BOS GETs when warm), falling back to
/// BOS `backend.get` (and staging locally on miss). Returns `Err` immediately if ANY shard
/// is missing, corrupted, fails SHA-256 verification, or mismatches its `shard_id`.
pub fn collect_pack_shard_digests_off_lock(
    chunks: &Chunks,
    shards: &BTreeSet<(u64, String)>,
    parallel: usize,
    out: &mut HashSet<String>,
) -> Result<()> {
    if shards.is_empty() {
        return Ok(());
    }
    let list: Vec<&(u64, String)> = shards.iter().collect();
    let workers = if list.len() < 4 || parallel <= 1 {
        1
    } else {
        parallel.clamp(1, 16).min(list.len())
    };
    if workers == 1 {
        for &(shard_id, ref pr_digest) in &list {
            load_one_pack_shard_digests_into(chunks, *shard_id, pr_digest, out)?;
        }
        return Ok(());
    }
    let results: Vec<Result<HashSet<String>>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for worker in 0..workers {
            let list = &list;
            handles.push(scope.spawn(move || {
                let mut local = HashSet::new();
                for idx in (worker..list.len()).step_by(workers) {
                    let (shard_id, ref pr_digest) = list[idx];
                    load_one_pack_shard_digests_into(chunks, *shard_id, pr_digest, &mut local)?;
                }
                Ok(local)
            }));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err(Error::new(libc::EIO, "pack shard GC worker panicked")))
            })
            .collect()
    });
    for res in results {
        let local = res?;
        out.extend(local);
    }
    Ok(())
}

fn derive_live_digests_and_packs_off_lock(
    snap: &LiveDataSnapshot,
    include_durable: bool,
) -> Result<(BTreeSet<String>, BTreeSet<String>)> {
    let pending_live_ready = snap.pending_live.as_ref().and_then(|slot| slot.get());
    let mut trees = Vec::with_capacity(
        1 + snap.snapshots.len()
            + snap.volatile_snapshot_trees.len()
            + snap
                .pending_frozen
                .as_ref()
                .filter(|_| pending_live_ready.is_none() && snap.pending_live.is_some())
                .map_or(0, |frozen| 1 + frozen.snapshots.len()),
    );
    trees.push(&snap.tree);
    for snapshot in snap.snapshots.values() {
        trees.push(snapshot.tree.as_ref());
    }
    for tree in &snap.volatile_snapshot_trees {
        trees.push(tree.as_ref());
    }
    if pending_live_ready.is_none() && snap.pending_live.is_some() {
        if let Some(frozen) = &snap.pending_frozen {
            trees.push(&frozen.tree);
            for snapshot in frozen.snapshots.values() {
                trees.push(snapshot.tree.as_ref());
            }
        }
    }
    let has_cold = trees.iter().any(|t| t.inodes.has_cold_pages());
    let mut digests = BTreeSet::new();
    let mut pack_keys = BTreeSet::new();
    if has_cold {
        // Cold-safe collection: never load cold pages (`metadata/pg/*`) from BOS/NVMe;
        // combine hot pages' chunks/inline packs with sharded `DTFSPR01` pack summaries
        // (`metadata/pr/*`, local NVMe first) and any legacy inline `ColdPageRef.pack_digests`.
        let mut pr_shards: BTreeSet<(u64, String)> = BTreeSet::new();
        for tree in &trees {
            for page in tree.inodes.pages() {
                for inode in page.values() {
                    digests.extend(inode.chunk_hashes().cloned());
                    for loc in inode.packed_chunks.values() {
                        pack_keys.insert(format!("group-packs/{}", loc.pack));
                    }
                }
            }
            let cold_dir = tree.inodes.cold_directory();
            cold_dir.for_each_pack_digest(|d| {
                if d.starts_with("group-packs/") || d.starts_with("chunks/") {
                    pack_keys.insert(d.to_owned());
                } else {
                    digests.insert(d.to_owned());
                    pack_keys.insert(format!("group-packs/{d}"));
                }
            });
            for pair in cold_dir.all_pack_shard_digests() {
                pr_shards.insert(pair);
            }
        }
        if !pr_shards.is_empty() {
            let mut shard_digests = HashSet::new();
            collect_pack_shard_digests_off_lock(
                &snap.chunks,
                &pr_shards,
                snap.parallel,
                &mut shard_digests,
            )?;
            for d in shard_digests {
                if d.starts_with("group-packs/") || d.starts_with("chunks/") {
                    pack_keys.insert(d);
                } else {
                    pack_keys.insert(format!("group-packs/{d}"));
                    digests.insert(d);
                }
            }
        }
    } else {
        if let Ok((hot_digests, _schema)) =
            Fs::live_chunk_set_for_trees_parallel(&trees, snap.parallel)
        {
            digests = hot_digests;
        }
        // Also collect inline `Inode::packed_chunks` so pack objects remain
        // protected even if `pack_index` evicted a digest in bounded LRU mode.
        for tree in &trees {
            for page in tree.inodes.pages() {
                for inode in page.values() {
                    for loc in inode.packed_chunks.values() {
                        pack_keys.insert(format!("group-packs/{}", loc.pack));
                    }
                }
            }
        }
    }
    digests.extend(snap.pending_checkpoint.iter().cloned());
    for pins in &snap.pending_capture_pins {
        digests.extend(pins.iter().cloned());
    }
    if let Some(set) = pending_live_ready {
        digests.extend(set.iter().cloned());
    }
    digests.extend(snap.group_write_pins.iter().cloned());
    for inode in &snap.pinned_handle_inodes {
        digests.extend(inode.chunk_hashes().cloned());
        for loc in inode.packed_chunks.values() {
            pack_keys.insert(format!("group-packs/{}", loc.pack));
        }
    }
    for lease in &snap.read_leases {
        let layout = &lease.layout;
        digests.extend(
            layout
                .bases
                .values()
                .chain(layout.overlays.values())
                .chain(layout.groups.values())
                .cloned(),
        );
        for loc in layout.packed.values() {
            pack_keys.insert(format!("group-packs/{}", loc.pack));
        }
    }
    digests.extend(snap.staged_chunks.iter().cloned());
    if include_durable {
        snap.durable_chunks.extend_into(&mut digests);
    }
    Ok((digests, pack_keys))
}

/// Derive all live backend data object keys (`chunks/<id>` and `group-packs/<pack>`)
/// from a [`LiveDataSnapshot`] completely outside `Fs` locks, parallelized across
/// COW 4096-inode pages. Fail-closed if any referenced `DTFSPR01` pack shard cannot
/// be loaded or verified.
pub fn derive_live_backend_data_keys_off_lock(
    snap: &LiveDataSnapshot,
) -> Result<BTreeSet<String>> {
    let (digests, pack_keys) = derive_live_digests_and_packs_off_lock(snap, true)?;
    let mut keys = backend_data_keys_for_digests_off_lock(&snap.chunks, &digests);
    keys.extend(pack_keys);
    Ok(keys)
}

/// Resolve an explicit set of chunk digests into backend object keys
/// (`chunks/<id>` and `group-packs/<pack>`) completely outside `Fs` locks.
pub fn backend_data_keys_for_digests_off_lock(
    chunks: &Chunks,
    digests: &BTreeSet<String>,
) -> BTreeSet<String> {
    if digests.is_empty() {
        return BTreeSet::new();
    }
    let mut keys = BTreeSet::new();
    for id in digests {
        keys.insert(format!("chunks/{id}"));
    }
    chunks.extend_pack_keys_for_live(digests, &mut keys);
    keys
}

/// Progress returned by [`Fs::remove_tree_chunk`], allowing callers to release
/// `fs.lock()` and yield between bounded unlink batches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveTreeProgress {
    /// Unlinked `removed` leaves/directories; more entries remain under `root_ino`.
    InProgress { removed: usize },
    /// Unlinked `removed` entries including the target `(parent_ino, name)` itself.
    Done { removed: usize },
}

/// Run volatile RAM pruning and local disk cache GC against a [`LiveDataSnapshot`]
/// completely outside `Fs` locks. Returns `Ok(0)` immediately without walking the
/// tree or calling `fs::read_dir` when `chunks.has_local_or_volatile_data()` is `false`.
pub fn gc_local_from_snapshot(chunks: &Chunks, snap: &LiveDataSnapshot) -> Result<u64> {
    if !chunks.has_local_or_volatile_data() {
        return Ok(0);
    }
    let (live, _) = derive_live_digests_and_packs_off_lock(snap, false)?;
    chunks.prune_volatile(|id| live.contains(id))?;
    chunks.gc_local(&live)
}

/// A05 P1 degraded snapshot: visible and clonable locally while it waits for
/// the next successful checkpoint to make its adoption durable.
#[derive(Clone, Debug)]
pub struct SnapshotLocalOnly {
    /// Tree generation at the degradation mark. The snapshot is durable once
    /// `durable_generation` reaches this generation (any checkpoint at or
    /// past it was captured after the adoption).
    pub generation: u64,
    /// Transport-class failure that blocked the acknowledgement barrier;
    /// surfaced by snapshot status/list as the degraded reason.
    pub reason: String,
}

#[derive(Debug, Clone, Copy)]
struct ZombieEntry {
    since: Instant,
    /// True while `(since, ino)` is queued in `Fs::zombie_order`. Cleared when
    /// an expired zombie is skipped because it still holds a graced-open handle,
    /// and restored if final close happens before wall-clock grace expiry.
    queued: bool,
}

pub struct Fs {
    pub(crate) tree: Tree,
    pub chunks: Arc<Chunks>,
    pub limits: Limits,
    pub snapshots: BTreeMap<String, Snapshot>,
    /// A05 P1: snapshots kept LOCAL_ONLY after a transport-class flush
    /// failure instead of being rolled back (`name -> mark`). This is server
    /// memory state, exactly like the rest of an unpublished tree: a crash
    /// before the next publish loses it (documented tmp-fs semantics). Entries
    /// clear themselves once `durable_generation` covers them.
    snapshot_local_only: BTreeMap<String, SnapshotLocalOnly>,
    // Counts every regular file inode in the live tree, even without links.
    logical_file_bytes: u64,
    group_entries: usize,
    group_donors: VecDeque<(u64, u64)>,
    group_donor_limit: usize,
    group_donor_cursor: Option<(u64, u64)>,
    group_donor_reads: Option<Arc<Budget>>,
    group_stats: GroupOverwriteStats,
    group_pins: Arc<Budget>,
    handles: BTreeMap<u64, Handle>,
    handle_counts: HashMap<u64, usize>,
    /// O(1) count of active writable handles (`O_WRONLY | O_RDWR`) keyed by
    /// `(ino, uid)` so `commit_data_batch` avoids scanning `self.handles`.
    writable_handles_by_ino: HashMap<(u64, u32), u32>,
    pinned_handle_views: usize,
    read_leases: Vec<Weak<PinnedRead>>,
    group_write_pins: Vec<Weak<GroupWritePin>>,
    next_handle: u64,
    external_close_seq: Arc<AtomicU64>,
    quotas: BTreeMap<u64, u64>,
    // Lower bound on remaining bytes in every quota root. Only successful
    // namespace publication can consume it. The checkpoint does not store it.
    subtree_quota_headroom: AtomicU64,
    list_limits: BTreeMap<u64, usize>,
    durable_generation: u64,
    /// A08: fenced durable-root publication (conditional CAS where the
    /// backend verifies it, verified epoch fallback otherwise) plus the
    /// monotonic generation check that refuses to move the root backwards.
    fence: Arc<fencing::RootFencer>,
    durable_chunks: DurableChunks,
    /// Per-call write mtime policy (0.1.5): threaded around commit sites under
    /// `&mut Fs` so delayed writeback (`KEEP_MTIME` / `SET_MTIME`) never
    /// clobbers explicit `utimensat` or client write timestamps.
    active_write_mtime: crate::model::WriteMtime,
    /// D11-A incremental persist: mono epoch and sparse per-inode-range stamp
    /// (`range_gen[ino / segment_inodes] = range_epoch` at the last touch).
    /// Sparse `BTreeMap` prevents OOM even when `OP_INO_LEASE` advances `next_ino`.
    range_epoch: u64,
    range_gen: BTreeMap<u64, u64>,
    /// Pure-metadata Direct-BOS mode: server never performs BOS chunk RMW
    /// (e.g. sub-chunk `fallocate` returns `EOPNOTSUPP`).
    metadata_only: bool,
    /// Volatile kernel snapshot trees (`OP_SNAPSHOT(45)`) pinned in memory so
    /// `data_gc_once`, `retain_pack_locations`, and local GC never evict chunks
    /// still referenced by an active volatile snapshot (S-P0-4).
    volatile_snapshot_trees: BTreeMap<String, Arc<Tree>>,
    /// Direct-S3 staging handles (`fh -> last_active_ns`) tracked for TTL GC
    /// so abandoned multipart/staged uploads cannot leak handles or chunks.
    staging_handles: BTreeMap<u64, u64>,
    /// Reuse state from the last successful full segmented publish.
    published_segments: Option<Arc<PublishedSegments>>,
    /// Outcome slot for the in-flight publication; consumed by
    /// `finish_checkpoint`.
    pending_segments: Option<Arc<OnceLock<SegmentsOutcome>>>,
    /// Published L1 directory block refs from the last `DTFSC003` publish/recovery
    /// (`dir_id -> DirBlockRef`; <= 597 entries even at 10B inodes).
    published_v3_dirs: BTreeMap<u64, crate::checkpoint_segments::DirBlockRef>,
    /// Outcome slot for an in-flight `DTFSC003` publication.
    pending_v3_outcome: Option<Arc<OnceLock<V3PublishOutcome>>>,
    pending_checkpoint: Arc<BTreeSet<String>>,
    /// Format of the last decoded checkpoint root: 0 unknown, 1 v1, 2 v2.
    checkpoint_read_format: AtomicU64,
    /// Chunk digests of in-flight pending snapshot captures (local-first
    /// snapshots awaiting upload/commit). Kept in the liveness set so the
    /// periodic checkpoint's volatile pruning and the local GC cannot drop
    /// chunks that only the pending capture still references.
    pending_capture_pins: BTreeMap<String, Arc<BTreeSet<String>>>,
    /// Live-set slot for a deferred (out-of-lock) capture; filled by persist
    /// and consumed by `finish_checkpoint`.
    pending_live: Option<Arc<OnceLock<Arc<BTreeSet<String>>>>>,
    /// Frozen capture trees for the same staged window: pressure GC derives
    /// the staged live set from these instead of re-visiting the live tree.
    pending_frozen: Option<Arc<Checkpoint>>,
    pending_capture: CheckpointCapture,
    sparse_folds: u8,
    durable_head: Option<CheckpointHead>,
    pending_head: Option<Arc<OnceLock<CheckpointHead>>>,
    page_edits: Option<BTreeMap<(u64, u64), bool>>,
    dirty_since_ns: u64,
    checkpoint_dirty_since_ns: Option<u64>,
    /// Admission v2 tier 1 accounting: bytes of the in-flight persist
    /// (capture-frozen change bytes plus segment PUTs, estimated as the sum of
    /// changed-segment bytes). Shared with the prepared checkpoint task and
    /// reset when a checkpoint starts and when it finishes, so a tier-1
    /// rejection never outlives its persist.
    pending_bytes: Arc<AtomicU64>,
    /// Effective tier-1 bound (`memory_bytes / 4` when limits leave it 0).
    pending_bytes_limit: u64,
    /// Admission v2 tier 2 observability. The warn tier only counts and logs —
    /// it never rejects; both counters are monotonic totals for status.
    dirty_warn_total: AtomicU64,
    dirty_reject_total: AtomicU64,
    /// Tier-1 rejections (in-flight persist bytes over budget).
    pending_reject_total: AtomicU64,
    /// Dirty period (its `dirty_since_ns`) already counted by the warn tier,
    /// so `dirty_warn_total` counts warn episodes, not individual writes.
    dirty_warn_period: AtomicU64,
    /// Replaced/unlinked inodes kept openable until their grace expires.
    zombies: BTreeMap<u64, ZombieEntry>,
    /// FIFO expiration order (`Instant::now()` is monotonic on insert) so idle
    /// sweeps check the oldest entry in O(1) and burst reaps drain in strictly
    /// bounded chunks without rescanning unexpired zombies.
    zombie_order: VecDeque<(Instant, u64)>,
    zombie_grace: Duration,
    zombie_created: u64,
    zombie_graced_opens: u64,
    zombie_reaped: u64,
    /// Bounded LRU/FIFO set of recently unlinked & reaped inode numbers so
    /// `commit_data_batch` distinguishes a permanently deleted inode (`unlinked=true`)
    /// from a not-yet-applied `J_CREATE` race (`unlinked=false`).
    removed_inos: HashSet<u64>,
    removed_inos_order: VecDeque<u64>,
    /// Optional bounded hot-file read counter (mount-time blob push). Counting
    /// happens on the logical read entry points only; internal/prefetch reads
    /// stay unmetered.
    hot: Option<Arc<HotCounts>>,
    /// §256 / U5: ring of the most recent published checkpoint root digests
    /// protected from metadata GC (default `DEFAULT_RETAIN_ROOTS = 24`).
    retained_roots: VecDeque<String>,
    retain_roots_cap: usize,
    last_clone_at: Option<Instant>,
}
/// Lock-free snapshot of `Fs` handles needed to build `DirectReadPlan`s off-lock
/// from cold-decoded inodes with identical permission, extent, and pack semantics.
#[derive(Clone)]
pub struct DirectReadPlanContext {
    chunks: Arc<Chunks>,
    hot: Option<Arc<HotCounts>>,
    max_plan_bytes: usize,
}

impl DirectReadPlanContext {
    #[inline]
    pub fn max_plan_bytes(&self) -> usize {
        self.max_plan_bytes
    }

    #[inline]
    pub fn error_plan(ino: u64, errno: i32) -> DirectReadPlan {
        DirectReadPlan {
            ino,
            errno,
            file_size: 0,
            generation: 0,
            read_size: 0,
            extents: Vec::new(),
        }
    }

    fn resolve_direct_object_loc(&self, digest: &str) -> Result<DirectObjectLoc> {
        if let Some(loc) = self.chunks.pack_location(digest)? {
            Ok(DirectObjectLoc::Packed {
                digest: digest.to_owned(),
                pack: loc.pack,
                pack_offset: loc.offset,
                pack_len: loc.len,
            })
        } else {
            Ok(DirectObjectLoc::Chunk {
                digest: digest.to_owned(),
            })
        }
    }

    fn resolve_inode_chunk_loc(
        &self,
        inode: &Inode,
        chunk_index: u64,
        digest: &str,
    ) -> Result<DirectObjectLoc> {
        if let Some(loc) = inode.packed_chunks.get(&chunk_index) {
            return Ok(DirectObjectLoc::Packed {
                digest: digest.to_owned(),
                pack: loc.pack.clone(),
                pack_offset: loc.offset,
                pack_len: loc.len,
            });
        }
        self.resolve_direct_object_loc(digest)
    }

    /// Build a [`DirectReadPlan`] for a single already-resolved `Inode`
    /// (either hot in RAM or point-read off-lock from a cold page).
    pub fn build_plan_for_inode(
        &self,
        inode: &Inode,
        item: &DirectReadPlanItem,
        id: &Identity,
    ) -> DirectReadPlan {
        match self.try_build_plan_for_inode(inode, item, id) {
            Ok(plan) => plan,
            Err(err) => Self::error_plan(item.ino, err.code),
        }
    }

    fn try_build_plan_for_inode(
        &self,
        inode: &Inode,
        item: &DirectReadPlanItem,
        id: &Identity,
    ) -> Result<DirectReadPlan> {
        if item.size > self.max_plan_bytes {
            return Err(Error::new(libc::EFBIG, "read plan exceeds request bound"));
        }
        inode.acl.check(id, 4)?;
        let read_size = Fs::read_size(inode, item.offset, item.size)?;
        let mut extents = Vec::new();
        if read_size != 0 {
            let extent_count =
                ((item.offset % CHUNK as u64) as usize + read_size).div_ceil(CHUNK);
            extents
                .try_reserve_exact(extent_count)
                .map_err(|_| Error::new(libc::ENOMEM, "direct read plan allocation"))?;
        }
        let has_groups = !inode.overlay_groups.is_empty();
        let mut pos = 0usize;
        while pos < read_size {
            let absolute = item.offset + pos as u64;
            let index = absolute / CHUNK as u64;
            let inside = (absolute % CHUNK as u64) as usize;
            let take = (CHUNK - inside).min(read_size - pos);
            if has_groups
                && inode
                    .overlay_groups
                    .range(group_range(index, inside, take))
                    .next()
                    .is_some()
            {
                return Err(Error::new(
                    libc::EOPNOTSUPP,
                    "legacy 16 KiB group overlay unsupported in direct read plan",
                ));
            }
            let base = match inode.chunks.get(&index) {
                Some(hash) => Some(self.resolve_inode_chunk_loc(inode, index, hash)?),
                None => None,
            };
            let overlay = match inode.overlays.get(&index) {
                Some(hash) => Some(self.resolve_direct_object_loc(hash)?),
                None => None,
            };
            let mut overlay_pages = Vec::new();
            if has_groups {
                for (&key, hash) in inode.overlay_groups.range(page_range(index, inside, take)) {
                    let page_in_chunk = ((key & !PAGE_TAG) % PAGES_PER_EXTENT) as u16;
                    overlay_pages.push(DirectPageOverlay {
                        page_in_chunk,
                        loc: self.resolve_direct_object_loc(hash)?,
                    });
                }
            }
            let valid_len = inode
                .chunk_valid_lens
                .get(&index)
                .map(|&v| v as usize)
                .unwrap_or(CHUNK);
            extents.push(DirectReadExtent {
                chunk_index: index,
                inside_offset: inside,
                len: take,
                extent_size: Fs::extent_size(inode.stat.size, index).min(valid_len),
                base,
                overlay,
                overlay_pages,
            });
            pos += take;
        }
        if let Some(hot) = &self.hot {
            hot.note_read(item.ino);
        }
        Ok(DirectReadPlan {
            ino: item.ino,
            errno: 0,
            file_size: inode.stat.size,
            generation: inode.generation,
            read_size,
            extents,
        })
    }
}

impl Fs {
    pub fn new(chunks: Arc<Chunks>, limits: Limits) -> Result<Self> {
        limits.validate()?;
        // A05 server dual path: local-disk staging writes run on a bounded
        // background lane; the foreground only waits up to the configured
        // bound and otherwise fails retryably instead of holding this lock
        // across a suspended/slow data disk.
        chunks.set_stage_timeout_ms(limits.stage_timeout_ms);
        chunks.start_stage_worker()?;
        let mut handle_nonce = [0u8; 8];
        std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut handle_nonce)?;
        let first_handle = (u64::from_ne_bytes(handle_nonce) & 0xffff_ffff_0000_0000) | 1;
        let pin_budget = limits.metadata_bytes / 4;
        let donor_size = std::mem::size_of::<(u64, u64)>() as u64;
        let group_donor_limit = if limits.compact_group_overwrites {
            (limits.metadata_bytes / GROUP_PACK_METADATA_BYTES / GROUP_DONOR_MIN_REFS as u64)
                .min(GROUP_DONOR_CAPACITY as u64) as usize
        } else {
            0
        };
        let mut group_donors = VecDeque::new();
        group_donors
            .try_reserve_exact(group_donor_limit)
            .map_err(|_| Error::new(libc::ENOMEM, "group compaction hint allocation"))?;
        let group_pins = Budget::new(pin_budget - group_donor_limit as u64 * donor_size);
        let group_donor_reads = (group_donor_limit != 0).then(|| Budget::new(GROUP_DONOR_READS));
        let zombie_grace = Duration::from_millis(limits.zombie_grace_ms);
        let pending_bytes_limit = if limits.admission_pending_bytes == 0 {
            limits.memory_bytes / 4
        } else {
            limits.admission_pending_bytes
        };
        // Core/library default: the epoch fallback is permitted so any backend
        // keeps working; the server config section `fencing` defaults the same
        // way and `require_conditional=true` opts into refusing fallback.
        let fence = Arc::new(fencing::RootFencer::new(
            chunks.backend().clone(),
            fencing::Config::default(),
        ));
        let durable_chunks = match limits.effective_durable_dedup_window() {
            Some(cap) => DurableChunks::new_bounded(cap),
            None => DurableChunks::default(),
        };
        Ok(Self {
            tree: Tree::new(),
            chunks,
            limits,
            snapshots: BTreeMap::new(),
            snapshot_local_only: BTreeMap::new(),
            logical_file_bytes: 0,
            group_entries: 0,
            group_donors,
            group_donor_limit,
            group_donor_cursor: None,
            group_donor_reads,
            group_stats: GroupOverwriteStats::default(),
            group_pins,
            handles: BTreeMap::new(),
            handle_counts: HashMap::new(),
            writable_handles_by_ino: HashMap::new(),
            pinned_handle_views: 0,
            read_leases: Vec::new(),
            group_write_pins: Vec::new(),
            next_handle: first_handle,
            external_close_seq: Arc::new(AtomicU64::new(0)),
            quotas: BTreeMap::new(),
            subtree_quota_headroom: AtomicU64::new(UNKNOWN_SUBTREE_QUOTA_HEADROOM),
            list_limits: BTreeMap::new(),
            durable_generation: 0,
            fence,
            durable_chunks,
            active_write_mtime: crate::model::WriteMtime::Now,
            range_epoch: 0,
            range_gen: BTreeMap::new(),
            metadata_only: false,
            volatile_snapshot_trees: BTreeMap::new(),
            staging_handles: BTreeMap::new(),
            published_segments: None,
            pending_segments: None,
            published_v3_dirs: BTreeMap::new(),
            pending_v3_outcome: None,
            pending_checkpoint: Arc::default(),
            checkpoint_read_format: AtomicU64::new(0),
            pending_capture_pins: BTreeMap::new(),
            pending_live: None,
            pending_frozen: None,
            pending_capture: CheckpointCapture::Full,
            sparse_folds: 0,
            durable_head: None,
            pending_head: None,
            page_edits: Some(BTreeMap::new()),
            dirty_since_ns: 0,
            checkpoint_dirty_since_ns: None,
            pending_bytes: Arc::new(AtomicU64::new(0)),
            pending_bytes_limit,
            dirty_warn_total: AtomicU64::new(0),
            dirty_reject_total: AtomicU64::new(0),
            pending_reject_total: AtomicU64::new(0),
            dirty_warn_period: AtomicU64::new(0),
            zombies: BTreeMap::new(),
            zombie_order: VecDeque::new(),
            zombie_grace,
            zombie_created: 0,
            zombie_graced_opens: 0,
            zombie_reaped: 0,
            removed_inos: HashSet::new(),
            removed_inos_order: VecDeque::new(),
            hot: None,
            retained_roots: VecDeque::with_capacity(DEFAULT_RETAIN_ROOTS),
            retain_roots_cap: DEFAULT_RETAIN_ROOTS,
            last_clone_at: None,
        })
    }
    pub fn clone_active_within(&self, window: Duration) -> bool {
        self.last_clone_at.is_some_and(|t| t.elapsed() < window)
    }
    pub fn set_retain_roots(&mut self, cap: usize) {
        self.retain_roots_cap = cap;
        while self.retained_roots.len() > self.retain_roots_cap {
            self.retained_roots.pop_front();
        }
    }
    pub fn retained_roots(&self) -> Vec<String> {
        self.retained_roots.iter().cloned().collect()
    }
    fn note_retained_root(&mut self, digest: String) {
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return;
        }
        if self.retain_roots_cap == 0 {
            self.retained_roots.clear();
            return;
        }
        self.retained_roots.retain(|d| d != &digest);
        while self.retained_roots.len() >= self.retain_roots_cap {
            self.retained_roots.pop_front();
        }
        self.retained_roots.push_back(digest);
    }
    /// Extra metadata keys currently referenced in memory (`published_segments`
    /// plus `durable_head`) so metadata GC protects all active segments even
    /// before reading manifests back from the backend.
    pub fn in_memory_metadata_keys(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if let Some(head) = &self.durable_head {
            out.insert(format!("metadata/{}", head.digest));
        }
        for r in &self.retained_roots {
            out.insert(format!("metadata/{r}"));
        }
        if let Some(published) = &self.published_segments {
            for (seg, _) in published.live.values() {
                out.insert(crate::checkpoint_segments::segment_key(&seg.digest));
            }
            for (_, refs) in published.snapshots.values() {
                for (seg, _) in refs {
                    out.insert(crate::checkpoint_segments::segment_key(&seg.digest));
                }
            }
        }
        for dir_ref in self.published_v3_dirs.values() {
            out.insert(page_codec::dir_block_object_key(&dir_ref.digest));
        }
        self.tree.inodes.cold_directory().for_each_page_digest(|_, d| {
            out.insert(page_codec::page_object_key(&d));
        });
        for (_, pr_digest) in self.tree.inodes.cold_directory().all_pack_shard_digests() {
            out.insert(page_codec::pack_shard_object_key(&pr_digest));
        }
        self.tree.inodes.for_each_hot_backing_digest(|d| {
            out.insert(page_codec::page_object_key(d));
        });
        for snap in self.snapshots.values() {
            let cold = snap.tree.inodes.cold_directory();
            cold.for_each_page_digest(|_, d| {
                out.insert(page_codec::page_object_key(&d));
            });
            for (_, pr_digest) in cold.all_pack_shard_digests() {
                out.insert(page_codec::pack_shard_object_key(&pr_digest));
            }
        }
        for vtree in self.volatile_snapshot_trees.values() {
            let cold = vtree.inodes.cold_directory();
            cold.for_each_page_digest(|_, d| {
                out.insert(page_codec::page_object_key(&d));
            });
            for (_, pr_digest) in cold.all_pack_shard_digests() {
                out.insert(page_codec::pack_shard_object_key(&pr_digest));
            }
        }
        out
    }
    /// Install the bounded hot-file counter (server configuration).
    pub fn set_hot_counts(&mut self, hot: Arc<HotCounts>) {
        self.hot = Some(hot);
    }
    pub fn hot_counts(&self) -> Option<&Arc<HotCounts>> {
        self.hot.as_ref()
    }
    /// Configure pure-metadata Direct-BOS mode (disables server-side chunk RMW).
    pub fn set_metadata_only(&mut self, metadata_only: bool) {
        self.metadata_only = metadata_only;
        self.chunks.set_metadata_only(metadata_only);
    }
    pub fn is_metadata_only(&self) -> bool {
        self.metadata_only
    }
    /// Pin a volatile kernel snapshot (`OP_SNAPSHOT(45)`) tree so GC and
    /// `retain_pack_locations` preserve its referenced BOS chunks/packs (S-P0-4).
    pub fn pin_volatile_snapshot(&mut self, name: &str, tree: Arc<Tree>) {
        self.volatile_snapshot_trees.insert(name.to_owned(), tree);
    }
    /// Release a volatile kernel snapshot pin when deleted (`OP_SNAPSHOT` DELETE).
    pub fn unpin_volatile_snapshot(&mut self, name: &str) {
        self.volatile_snapshot_trees.remove(name);
    }
    fn pack_location_limit(&self) -> usize {
        let raw = self.limits.metadata_bytes as usize / PACK_LOCATION_BYTES;
        if self.limits.cold_mode() {
            raw.clamp(1, 262_144)
        } else {
            raw
        }
    }
    /// True if any direct S3 staging handles are currently tracked for TTL GC.
    pub fn has_staging_handles(&self) -> bool {
        !self.staging_handles.is_empty()
    }
    /// Reap abandoned Direct-S3 staging handles older than `ttl`, closing their
    /// handles and reaping their unlinked staging inodes.
    pub fn reap_expired_stages(&mut self, ttl: Duration) -> usize {
        let ttl_ns = ttl.as_nanos().min(u64::MAX as u128) as u64;
        self.reap_expired_stages_at(now_ns(), ttl_ns)
    }
    pub fn reap_expired_stages_at(&mut self, now: u64, ttl_ns: u64) -> usize {
        if self.staging_handles.is_empty() {
            return 0;
        }
        let expired: Vec<u64> = self
            .staging_handles
            .iter()
            .filter(|(_, &touched)| now.saturating_sub(touched) >= ttl_ns)
            .map(|(&fh, _)| fh)
            .collect();
        let mut reaped = 0usize;
        for fh in expired {
            self.staging_handles.remove(&fh);
            if let Some(handle) = self.remove_handle(fh) {
                self.reap(handle.ino);
                reaped += 1;
            }
        }
        if reaped > 0 {
            self.external_close_seq.fetch_add(1, Ordering::Release);
        }
        reaped
    }
    fn note_data_read(&self, ino: u64) {
        if let Some(hot) = &self.hot {
            hot.note_read(ino);
        }
    }
    pub fn tree(&self) -> &Tree {
        &self.tree
    }
    /// Current namespace mutation generation (`tree.generation`). Callers can
    /// compare this across a lock-free GC pass to skip redundant live-set
    /// re-derivation when no metadata mutations occurred in between.
    pub fn tree_generation(&self) -> u64 {
        self.tree.generation
    }

    pub fn recover(&mut self) -> Result<bool> {
        let pointer = match self.chunks.backend().get("metadata/current", 1024) {
            Ok(p) => p,
            Err(e) if e.code == libc::ENOENT => return Ok(false),
            Err(e) => return Err(e),
        };
        let key = std::str::from_utf8(&pointer)
            .map_err(|_| Error::new(libc::EIO, "invalid checkpoint pointer"))?;
        if key.len() != 64 || !key.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::new(libc::EIO, "invalid checkpoint identity"));
        }
        let max_bytes = self.limits.metadata_bytes as usize;
        let tip_limit = if self.limits.cold_mode() {
            max_bytes.max(64 << 20)
        } else {
            max_bytes
        };
        let tip_bytes = self
            .chunks
            .backend()
            .get(&format!("metadata/{key}"), tip_limit)?;
        if digest(&tip_bytes) != key {
            return Err(Error::new(libc::EIO, "checkpoint checksum mismatch"));
        }
        if checkpoint_codec::is_v3(&tip_bytes) {
            return self.recover_v3_from_bytes(key, &tip_bytes);
        }
        if tip_bytes.len() > max_bytes {
            return Err(Error::new(
                libc::EFBIG,
                "checkpoint exceeds stored metadata budget",
            ));
        }
        let (mut checkpoint, head) = self.load_checkpoint_with_tip(key, Some(tip_bytes))?;
        if checkpoint.tree.inodes.len() > self.limits.max_inodes
            || checkpoint.snapshots.len() > self.limits.max_snapshots
        {
            return Err(Error::new(
                libc::ENOMEM,
                "checkpoint exceeds configured metadata limits",
            ));
        }
        for inode in Self::checkpoint_nodes(&checkpoint.tree, &checkpoint.snapshots) {
            if !inode.overlays.is_empty()
                && (checkpoint.schema < CHECKPOINT_SCHEMA_PACKED
                    || inode.stat.kind != Kind::File
                    || inode.overlays.iter().any(|(index, hash)| {
                        *index >= inode.stat.size.div_ceil(CHUNK as u64)
                            || !inode.chunks.contains_key(index)
                            || hash.len() != 64
                            || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                    }))
            {
                return Err(Error::new(
                    libc::EIO,
                    "invalid checkpoint packed overwrites",
                ));
            }
            if !inode.overlay_groups.is_empty()
                && (checkpoint.schema < CHECKPOINT_SCHEMA_GROUPED
                    || inode.stat.kind != Kind::File
                    || inode.overlay_groups.iter().any(|(&group, hash)| {
                        let offset = if is_page(group) {
                            if checkpoint.schema < CHECKPOINT_SCHEMA_PAGE_OVERLAYS {
                                return true;
                            }
                            let Some(offset) = page_start(group) else {
                                return true;
                            };
                            if inode.stat.size.saturating_sub(offset) < OVERLAY_PAGE as u64 {
                                return true;
                            }
                            if checkpoint
                                .pack_locations
                                .get(hash)
                                .is_some_and(|location| location.len as usize != OVERLAY_PAGE)
                            {
                                return true;
                            }
                            offset
                        } else {
                            if group >= inode.stat.size.div_ceil(OVERLAY_GROUP as u64) {
                                return true;
                            }
                            group * OVERLAY_GROUP as u64
                        };
                        let index = offset / CHUNK as u64;
                        !inode.chunks.contains_key(&index)
                            || inode.overlays.contains_key(&index)
                            || hash.len() != 64
                            || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                    }))
            {
                return Err(Error::new(libc::EIO, "invalid checkpoint overwrite groups"));
            }
        }
        let has_packs = !checkpoint.pack_locations.is_empty();
        if checkpoint.schema < CHECKPOINT_SCHEMA_PAGE_OVERLAYS
            && has_packs != (checkpoint.schema == CHECKPOINT_SCHEMA_GROUP_PACKS)
        {
            return Err(Error::new(
                libc::EIO,
                "invalid checkpoint pack index schema",
            ));
        }
        if has_packs {
            let reachable: BTreeSet<_> =
                Self::checkpoint_nodes(&checkpoint.tree, &checkpoint.snapshots)
                    .flat_map(Inode::chunk_hashes)
                    .collect();
            if head.depth != 0 {
                checkpoint
                    .pack_locations
                    .retain(|id, _| reachable.contains(id));
            }
            if checkpoint.pack_locations.len()
                > self.limits.metadata_bytes as usize / PACK_LOCATION_RECOVER_BYTES
            {
                return Err(Error::new(
                    libc::ENOMEM,
                    "checkpoint pack index exceeds budget",
                ));
            }
            if checkpoint.pack_locations.iter().any(|(id, location)| {
                !reachable.contains(id) || location.len as usize > CHUNK
            }) {
                return Err(Error::new(
                    libc::EIO,
                    "invalid checkpoint pack index reference",
                ));
            }
        }
        checkpoint.tree.inodes.retain(|_, n| n.stat.nlink > 0);
        let logical_file_bytes = checkpoint.tree.inodes.values().try_fold(0u64, |total, n| {
            total
                .checked_add(Self::logical_size(n))
                .ok_or_else(|| Error::new(libc::EOVERFLOW, "checkpoint logical size overflow"))
        })?;
        // Rebuild directory backlinks for legacy checkpoints and validate them.
        let mut parents = BTreeMap::new();
        for (parent, node) in &checkpoint.tree.inodes {
            for (name, child) in node.children.iter() {
                let child_node = checkpoint
                    .tree
                    .inodes
                    .get(child)
                    .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))?;
                if child_node.stat.kind == Kind::Dir {
                    if parents.insert(*child, (*parent, name.clone())).is_some() {
                        return Err(Error::new(libc::EIO, "directory has multiple parents"));
                    }
                }
            }
        }
        let mut normalized_backlinks = false;
        for (child, (parent, name)) in parents {
            let n = Arc::make_mut(
                checkpoint
                    .tree
                    .inodes
                    .get_mut(&child)
                    .expect("validated directory"),
            );
            normalized_backlinks |= n.parent != parent || n.name != name;
            n.parent = parent;
            n.name = name;
        }
        self.chunks
            .restore_pack_locations(checkpoint.pack_locations)?;
        self.tree = checkpoint.tree;
        self.logical_file_bytes = logical_file_bytes;
        self.snapshots = checkpoint.snapshots;
        // Everything loaded from a published checkpoint is durable by
        // definition; drop any degradation marks (a fresh process has none).
        self.snapshot_local_only.clear();
        self.quotas = checkpoint.quotas;
        self.invalidate_subtree_quota_validation();
        self.list_limits = checkpoint.list_limits;
        self.group_entries = Self::checkpoint_nodes(&self.tree, &self.snapshots)
            .map(|inode| inode.overlay_groups.len())
            .sum();
        self.seed_group_donors();
        self.range_epoch = 0;
        self.range_gen.clear();
        self.published_segments = None;
        self.pending_segments = None;
        self.published_v3_dirs.clear();
        self.pending_v3_outcome = None;
        self.durable_generation = self.tree.generation;
        // Seed the A08 fence with the pointer just read: the first
        // publication must prove this root has not moved underneath it.
        self.fence.note_recovered(key, self.tree.generation);
        self.note_retained_root(key.to_string());
        self.durable_chunks = match self.limits.effective_durable_dedup_window() {
            Some(cap) => DurableChunks::new_bounded(cap),
            None => DurableChunks::from_full(Arc::new(self.checkpoint_chunks()?.0)),
        };
        self.sparse_folds = 0;
        // Legacy roots may omit directory backlinks that increase the size of
        // the next full serialization. Establish a new full size baseline.
        self.durable_head = (!normalized_backlinks).then_some(head);
        self.page_edits = Some(BTreeMap::new());
        Ok(true)
    }

    /// Sub-100ms cold boot from `DTFSC003`: fetches only the tiny manifest,
    /// parallel L1 directory blocks (`metadata/pd/*`), and page 0 (containing
    /// root inode 1) into hot RAM; all other pages stay compactly indexed in
    /// `InodeMap.cold` and skip all 6 legacy full-tree boot scans.
    fn recover_v3_from_bytes(&mut self, key: &str, bytes: &[u8]) -> Result<bool> {
        use crate::checkpoint_segments::{
            check_version_v3, CheckpointManifestV3, DirBlockRef, L1DirBlock, VERSION_V3,
        };
        let v3_read_limit = (self.limits.metadata_bytes as usize).max(64 << 20);
        let manifest: CheckpointManifestV3 = checkpoint_codec::decode_v3(bytes, v3_read_limit)?;
        if let Some(dialect) = manifest.dialect.as_deref() {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                format!(
                    "checkpoint dialect {dialect:?} is not native; \
                     use the kernel KEP restore path"
                ),
            ));
        }
        check_version_v3(manifest.v, manifest.minor, "manifest")?;
        if manifest.total_inodes > self.limits.max_inodes as u64
            || manifest.snapshots.len() > self.limits.max_snapshots
        {
            return Err(Error::new(
                libc::ENOMEM,
                "v3 checkpoint exceeds configured metadata limits",
            ));
        }

        // Fetch L1 directory blocks in parallel.
        let refs: Vec<&DirBlockRef> = manifest.dir_blocks.iter().collect();
        let configured = self.limits.checkpoint_segment_parallel as usize;
        let parallel = if configured == 0 {
            8
        } else {
            configured.min(32)
        }
        .clamp(1, refs.len().max(1));
        let backend = self.chunks.backend().clone();
        let blocks: Vec<Result<L1DirBlock>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(parallel);
            for worker in 0..parallel {
                let refs = &refs;
                let backend = backend.clone();
                handles.push(scope.spawn(move || {
                    let mut out = Vec::new();
                    for idx in (worker..refs.len()).step_by(parallel) {
                        let dir_ref = refs[idx];
                        let dir_key = page_codec::dir_block_object_key(&dir_ref.digest);
                        let res = backend.get(&dir_key, v3_read_limit).and_then(|raw| {
                            if digest(&raw) != dir_ref.digest {
                                return Err(Error::new(
                                    libc::EIO,
                                    "v3 L1 dir block checksum mismatch",
                                ));
                            }
                            let block: L1DirBlock =
                                checkpoint_codec::decode_v3(&raw, v3_read_limit)?;
                            if block.v != VERSION_V3 || block.dir_id != dir_ref.dir_id {
                                return Err(Error::new(
                                    libc::EIO,
                                    "v3 L1 dir block header mismatch",
                                ));
                            }
                            Ok(block)
                        });
                        out.push((idx, res));
                    }
                    out
                }));
            }
            let mut slots: Vec<Option<Result<L1DirBlock>>> =
                (0..refs.len()).map(|_| None).collect();
            for handle in handles {
                match handle.join() {
                    Ok(items) => {
                        for (idx, res) in items {
                            slots[idx] = Some(res);
                        }
                    }
                    Err(_) => {
                        return vec![Err(Error::new(libc::EIO, "v3 L1 recovery worker panicked"))];
                    }
                }
            }
            slots
                .into_iter()
                .map(|s| s.unwrap_or_else(|| Err(Error::new(libc::EIO, "v3 L1 block missing"))))
                .collect()
        });

        let mut cold_dir = ColdPageDirectory::new();
        for block in blocks {
            cold_dir.insert_l1_block(&block?)?;
        }
        let published_v3_dirs: BTreeMap<u64, DirBlockRef> = manifest
            .dir_blocks
            .iter()
            .map(|d| (d.dir_id, d.clone()))
            .collect();

        // Load ONLY the root page (typically page 0 containing root inode 1) into hot RAM.
        let root_page_id = manifest.root >> INODE_PAGE_SHIFT;
        let root_ref = cold_dir
            .get(root_page_id)
            .ok_or_else(|| Error::new(libc::EIO, "v3 checkpoint missing root inode page"))?;
        let root_page_key = page_codec::page_object_key(&root_ref.digest);
        let root_page_bytes = self
            .chunks
            .backend()
            .get(&root_page_key, page_codec::PAGE_DECODE_MAX_BYTES)?;
        let (decoded_pid, root_inodes) =
            page_codec::decode_page_zstd(&root_page_bytes, Some(&root_ref.digest))?;
        if decoded_pid != root_page_id || !root_inodes.contains_key(&manifest.root) {
            return Err(Error::new(
                libc::EIO,
                "v3 checkpoint root page does not contain root inode",
            ));
        }

        let mut inodes = InodeMap::new();
        inodes.seed_cold_directory(cold_dir);
        inodes.install_cold_page(root_page_id, root_ref, root_inodes);
        inodes.reset_boot_fault_counter();

        // Assemble any snapshots (hot v2 segments / inline).
        let snapshots = if manifest.snapshots.is_empty() {
            BTreeMap::new()
        } else {
            let shim = crate::checkpoint_segments::CheckpointManifest {
                v: crate::checkpoint_segments::VERSION,
                minor: crate::checkpoint_segments::WRITE_MINOR,
                schema: manifest.schema,
                generation: manifest.generation,
                next_ino: manifest.next_ino,
                root: manifest.root,
                inodes: Vec::new(),
                snapshots: manifest.snapshots,
                quotas: BTreeMap::new(),
                list_limits: BTreeMap::new(),
                pack_locations: BTreeMap::new(),
                dialect: None,
            };
            self.assemble_snapshot_trees(&shim)?.0
        };

        self.tree = Tree {
            root: manifest.root,
            next_ino: manifest.next_ino,
            generation: manifest.generation,
            inodes,
        };
        self.logical_file_bytes = manifest.logical_file_bytes;
        self.snapshots = snapshots;
        self.snapshot_local_only.clear();
        self.quotas = manifest.quotas;
        self.invalidate_subtree_quota_validation();
        self.list_limits = manifest.list_limits;
        self.group_entries = 0;
        self.range_epoch = 0;
        self.range_gen.clear();
        self.published_segments = None;
        self.pending_segments = None;
        self.published_v3_dirs = published_v3_dirs;
        self.pending_v3_outcome = None;
        self.durable_generation = self.tree.generation;
        self.fence.note_recovered(key, self.tree.generation);
        self.note_retained_root(key.to_string());
        self.checkpoint_read_format.store(3, Ordering::Relaxed);
        let dedup_cap = self
            .limits
            .effective_durable_dedup_window()
            .unwrap_or(262_144);
        self.durable_chunks = DurableChunks::new_bounded(dedup_cap);
        self.sparse_folds = 0;
        self.durable_head = None;
        self.page_edits = None;
        Ok(true)
    }

    /// Fetch and merge v2 segments in parallel; returns the assembled tree
    /// plus the summed logical/stored bytes for delta-chain accounting.
    fn assemble_segmented(
        &self,
        manifest: &crate::checkpoint_segments::CheckpointManifest,
    ) -> Result<(Tree, usize, usize)> {
        use crate::checkpoint_segments::{check_version, SegmentRef, TreeSegment};
        let mut refs: Vec<&SegmentRef> = manifest.inodes.iter().collect();
        refs.sort_by_key(|segment| segment.first_ino);
        let configured = self.limits.checkpoint_segment_parallel as usize;
        let parallel = if configured == 0 {
            8
        } else {
            configured.min(32)
        }
        .clamp(1, refs.len().max(1));
        let fetched: Vec<Result<(TreeSegment, usize, usize)>> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for worker in 0..parallel {
                let refs = &refs;
                handles.push(scope.spawn(move || {
                    let mut out = Vec::new();
                    for index in (worker..refs.len()).step_by(parallel) {
                        out.push((index, self.fetch_segment(refs[index])));
                    }
                    out
                }));
            }
            let mut slots: Vec<Option<Result<(TreeSegment, usize, usize)>>> =
                (0..refs.len()).map(|_| None).collect();
            for handle in handles {
                match handle.join() {
                    Ok(items) => {
                        for (index, result) in items {
                            slots[index] = Some(result);
                        }
                    }
                    Err(_) => {
                        return vec![Err(Error::new(libc::EIO, "segment worker panicked"))];
                    }
                }
            }
            slots
                .into_iter()
                .map(|slot| slot.unwrap_or_else(|| Err(Error::new(libc::EIO, "segment missing"))))
                .collect()
        });
        let mut inodes = InodeMap::new();
        let mut logical = 0usize;
        let mut stored = 0usize;
        for (index, result) in fetched.into_iter().enumerate() {
            let (segment, segment_logical, segment_stored) = result?;
            check_version(segment.v, segment.minor, "segment")?;
            let expected = refs[index];
            if segment.first_ino != expected.first_ino
                || segment.inodes.len() as u64 != expected.count
            {
                return Err(Error::new(
                    libc::EIO,
                    "checkpoint segment does not match manifest",
                ));
            }
            logical += segment_logical;
            stored += segment_stored;
            if stored > self.limits.metadata_bytes as usize {
                return Err(Error::new(
                    libc::ENOMEM,
                    "checkpoint segments exceed metadata budget while assembling",
                ));
            }
            inodes.extend(segment.inodes);
        }
        Ok((
            Tree {
                root: manifest.root,
                next_ino: manifest.next_ino,
                generation: manifest.generation,
                inodes,
            },
            logical,
            stored,
        ))
    }
    /// Assemble segmented snapshot trees (v2.2) in parallel; inline v2.1
    /// manifest entries pass through unchanged.
    fn assemble_snapshot_trees(
        &self,
        manifest: &crate::checkpoint_segments::CheckpointManifest,
    ) -> Result<(BTreeMap<String, Snapshot>, usize, usize)> {
        use crate::checkpoint_segments::{check_version, SegmentRef, SnapshotManifest, TreeSegment};
        let mut snapshots = BTreeMap::new();
        let mut logical = 0usize;
        let mut stored = 0usize;
        for (key, representation) in &manifest.snapshots {
            let snapshot = match representation {
                SnapshotManifest::Inline(snapshot) => {
                    snapshots.insert(key.clone(), snapshot.clone());
                    continue;
                }
                SnapshotManifest::Segmented(snapshot) => snapshot,
            };
            let mut refs: Vec<&SegmentRef> = snapshot.inodes.iter().collect();
            refs.sort_by_key(|segment| segment.first_ino);
            let configured = self.limits.checkpoint_segment_parallel as usize;
            let parallel = if configured == 0 {
                8
            } else {
                configured.min(32)
            }
            .clamp(1, refs.len().max(1));
            let fetched: Vec<Result<(TreeSegment, usize, usize)>> = std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for worker in 0..parallel {
                    let refs = &refs;
                    handles.push(scope.spawn(move || {
                        let mut out = Vec::new();
                        for index in (worker..refs.len()).step_by(parallel) {
                            out.push((index, self.fetch_segment(refs[index])));
                        }
                        out
                    }));
                }
                let mut slots: Vec<Option<Result<(TreeSegment, usize, usize)>>> =
                    (0..refs.len()).map(|_| None).collect();
                for handle in handles {
                    match handle.join() {
                        Ok(items) => {
                            for (index, result) in items {
                                slots[index] = Some(result);
                            }
                        }
                        Err(_) => {
                            return vec![Err(Error::new(libc::EIO, "segment worker panicked"))];
                        }
                    }
                }
                slots
                    .into_iter()
                    .map(|slot| {
                        slot.unwrap_or_else(|| Err(Error::new(libc::EIO, "segment missing")))
                    })
                    .collect()
            });
            let mut inodes = InodeMap::new();
            for (index, result) in fetched.into_iter().enumerate() {
                let (segment, segment_logical, segment_stored) = result?;
                check_version(segment.v, segment.minor, "segment")?;
                let expected = refs[index];
                if segment.first_ino != expected.first_ino
                    || segment.inodes.len() as u64 != expected.count
                {
                    return Err(Error::new(
                        libc::EIO,
                        "checkpoint segment does not match manifest",
                    ));
                }
                logical += segment_logical;
                stored += segment_stored;
                if stored > self.limits.metadata_bytes as usize {
                    return Err(Error::new(
                        libc::ENOMEM,
                        "checkpoint snapshot segments exceed metadata budget while assembling",
                    ));
                }
                inodes.extend(segment.inodes);
            }
            let next_ino = inodes
                .keys()
                .next_back()
                .map(|ino| ino + 1)
                .unwrap_or(snapshot.root + 1);
            snapshots.insert(
                key.clone(),
                Snapshot {
                    name: snapshot.name.clone(),
                    path: snapshot.path.clone(),
                    created_ns: snapshot.created_ns,
                    root: snapshot.root,
                    tree: Arc::new(Tree {
                        root: snapshot.root,
                        next_ino,
                        generation: snapshot.generation,
                        inodes,
                    }),
                },
            );
        }
        Ok((snapshots, logical, stored))
    }
    fn fetch_segment(
        &self,
        segment: &crate::checkpoint_segments::SegmentRef,
    ) -> Result<(crate::checkpoint_segments::TreeSegment, usize, usize)> {
        let key = crate::checkpoint_segments::segment_key(&segment.digest);
        let max_bytes = self.limits.metadata_bytes as usize;
        let bytes = self.chunks.backend().get(&key, max_bytes)?;
        if digest(&bytes) != segment.digest {
            return Err(Error::new(libc::EIO, "checkpoint segment checksum mismatch"));
        }
        let logical = checkpoint_codec::logical_size(&bytes)?;
        let decoded = checkpoint_codec::decode_v2(&bytes, max_bytes)?;
        Ok((decoded, logical, bytes.len()))
    }
    fn load_checkpoint_with_tip(
        &self,
        tip: &str,
        mut prefetched_tip: Option<Vec<u8>>,
    ) -> Result<(Checkpoint, CheckpointHead)> {
        let max_bytes = self.limits.metadata_bytes as usize;
        let delta_headroom = self
            .limits
            .memory_bytes
            .saturating_sub(self.limits.hot_bytes)
            .saturating_sub(self.limits.inflight_bytes)
            .saturating_sub(self.limits.metadata_bytes);
        let mut deltas = Vec::new();
        let mut delta_bytes = 0usize;
        let mut key = tip.to_owned();
        let mut remaining = None;
        let (mut checkpoint, base_logical_bytes, full_stored_bytes): (Checkpoint, usize, usize) =
            loop {
            let limit = if remaining.is_some_and(|depth| depth > 0) {
                max_bytes.min(checkpoint_delta::MAX_BYTES)
            } else {
                max_bytes
            };
            let bytes = if let Some(prefetched) = prefetched_tip.take() {
                prefetched
            } else {
                let bytes = self
                    .chunks
                    .backend()
                    .get(&format!("metadata/{key}"), limit)?;
                if digest(&bytes) != key {
                    return Err(Error::new(libc::EIO, "checkpoint checksum mismatch"));
                }
                bytes
            };
            let delta_limit = max_bytes.min(CHECKPOINT_DELTA_CHAIN_BYTES - delta_bytes);
            let Some(delta) = CheckpointDelta::decode(&bytes, delta_limit)? else {
                if remaining.is_some_and(|depth| depth != 0) {
                    return Err(Error::new(libc::EIO, "checkpoint delta depth mismatch"));
                }
                if checkpoint_codec::is_v2(&bytes) {
                    let manifest: crate::checkpoint_segments::CheckpointManifest =
                        checkpoint_codec::decode_v2(&bytes, max_bytes)?;
                    // Q5 fail closed: a kernel KEP root has its own record and
                    // segment dialect; never best-effort parse it here.
                    if let Some(dialect) = manifest.dialect.as_deref() {
                        return Err(Error::new(
                            libc::EOPNOTSUPP,
                            format!(
                                "checkpoint dialect {dialect:?} is not native; \
                                 use the kernel KEP restore path"
                            ),
                        ));
                    }
                    crate::checkpoint_segments::check_version(
                        manifest.v,
                        manifest.minor,
                        "manifest",
                    )?;
                    let (tree, _segments_logical, segments_stored) =
                        self.assemble_segmented(&manifest)?;
                    let (snapshots, _snapshot_logical, snapshot_stored) =
                        self.assemble_snapshot_trees(&manifest)?;
                    let manifest_logical = checkpoint_codec::logical_size(&bytes)?;
                    if manifest_logical > max_bytes {
                        return Err(Error::new(
                            libc::ENOMEM,
                            "checkpoint manifest exceeds logical metadata budget",
                        ));
                    }
                    let full_stored = bytes.len() + segments_stored + snapshot_stored;
                    self.checkpoint_read_format.store(2, Ordering::Relaxed);
                    break (
                        Checkpoint {
                            schema: manifest.schema,
                            tree,
                            snapshots,
                            quotas: manifest.quotas,
                            list_limits: manifest.list_limits,
                            pack_locations: manifest.pack_locations,
                        },
                        full_stored,
                        full_stored,
                    );
                }
                self.checkpoint_read_format.store(1, Ordering::Relaxed);
                break (
                    checkpoint_codec::decode(&bytes, max_bytes)?,
                    checkpoint_codec::logical_size(&bytes)?,
                    bytes.len(),
                );
            };
            if delta_headroom < CHECKPOINT_DELTA_HEADROOM_BYTES {
                return Err(Error::new(
                    libc::ENOMEM,
                    "checkpoint delta recovery headroom",
                ));
            }
            if remaining.is_some_and(|depth| depth != delta.depth) {
                return Err(Error::new(libc::EIO, "checkpoint delta depth mismatch"));
            }
            delta_bytes = delta_bytes
                .checked_add(bytes.len())
                .filter(|&total| total <= CHECKPOINT_DELTA_CHAIN_BYTES)
                .ok_or_else(|| Error::new(libc::EFBIG, "checkpoint delta chain exceeds bound"))?;
            remaining = Some(delta.depth - 1);
            key.clone_from(&delta.parent);
            deltas.push(delta);
        };
        let logical_bound = base_logical_bytes
            .checked_add(delta_bytes + deltas.len() * CHECKPOINT_DELTA_GROWTH_SLACK)
            .filter(|&bound| bound <= max_bytes)
            .ok_or_else(|| {
                Error::new(
                    libc::ENOMEM,
                    "checkpoint delta exceeds logical metadata budget",
                )
            })?;
        if !matches!(
            checkpoint.schema,
            CHECKPOINT_SCHEMA_BASE
                | CHECKPOINT_SCHEMA_PACKED
                | CHECKPOINT_SCHEMA_GROUPED
                | CHECKPOINT_SCHEMA_GROUP_PACKS
                | CHECKPOINT_SCHEMA_PAGE_OVERLAYS
        ) || !checkpoint.tree.inodes.contains_key(&checkpoint.tree.root)
        {
            return Err(Error::new(libc::EIO, "invalid checkpoint root/schema"));
        }
        let depth = deltas.len() as u8;
        for delta in deltas.into_iter().rev() {
            delta.apply(&mut checkpoint)?;
        }
        let head = CheckpointHead {
            digest: tip.to_owned(),
            depth,
            delta_bytes,
            logical_bound,
            full_stored_bytes,
            next_ino: checkpoint.tree.next_ino,
            frames: (depth == 0).then(Arc::default),
        };
        Ok((checkpoint, head))
    }
    pub fn inode(&self, ino: u64) -> Result<&Inode> {
        self.tree
            .inodes
            .get_checked(&ino)?
            .map(AsRef::as_ref)
            .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))
    }
    fn mutable(&mut self, ino: u64) -> Result<&mut Inode> {
        self.require_hot_page(ino)?;
        self.mark_range(ino);
        self.tree
            .inodes
            .get_mut_checked(&ino)?
            .map(Arc::make_mut)
            .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))
    }
    fn require_hot_page(&self, ino: u64) -> Result<()> {
        let page_id = ino >> INODE_PAGE_SHIFT;
        if let Some(digest) = self.tree.inodes.cold_page_digest(page_id) {
            return Err(Error::page_fault(page_id, digest));
        }
        Ok(())
    }
    fn require_hot_pages_for_range(&self, start_ino: u64, count: usize) -> Result<()> {
        if count == 0 || !self.tree.inodes.has_cold_pages() {
            return Ok(());
        }
        let end_ino = start_ino.saturating_add(count.saturating_sub(1) as u64);
        let first_page = start_ino >> INODE_PAGE_SHIFT;
        let last_page = end_ino >> INODE_PAGE_SHIFT;
        let mut missing = Vec::new();
        for page_id in first_page..=last_page {
            if let Some(digest) = self.tree.inodes.cold_page_digest(page_id) {
                missing.push((page_id, digest));
            }
        }
        if !missing.is_empty() {
            return Err(Error::page_fault_batch(missing));
        }
        Ok(())
    }
    /// Collect all cold `(page_id, digest)` pairs needed to access `inos`
    /// (deduplicated and sorted by `page_id`) so callers can batch-fetch cold
    /// pages in one parallel round-trip before acquiring `fs.lock()`.
    pub fn missing_cold_pages_for_inodes(&self, inos: &[u64]) -> Vec<(u64, String)> {
        if !self.tree.inodes.has_cold_pages() || inos.is_empty() {
            return Vec::new();
        }
        let mut seen = BTreeSet::new();
        let mut missing = Vec::new();
        for &ino in inos {
            let page_id = ino >> INODE_PAGE_SHIFT;
            if seen.insert(page_id) {
                if let Some(digest) = self.tree.inodes.cold_page_digest(page_id) {
                    missing.push((page_id, digest));
                }
            }
        }
        missing.sort_by_key(|(pid, _)| *pid);
        missing
    }
    /// Look up the [`ColdPageRef`] for a currently cold `page_id`, if any.
    pub fn cold_page_ref(&self, page_id: u64) -> Option<ColdPageRef> {
        self.tree.inodes.is_page_cold(page_id)
    }
    /// Look up `(page_id, ColdPageRef)` for the 4096-inode page containing `ino`,
    /// if that page is currently evicted cold.
    pub fn cold_page_ref_for_ino(&self, ino: u64) -> Option<(u64, ColdPageRef)> {
        let page_id = ino >> INODE_PAGE_SHIFT;
        self.tree
            .inodes
            .is_page_cold(page_id)
            .map(|cold_ref| (page_id, cold_ref))
    }
    /// Inspect `ino` without triggering a cold-page fault.
    pub fn inode_or_cold_ref(&self, ino: u64) -> HotOrColdInode {
        self.tree.inodes.get_or_cold(ino)
    }
    /// Idempotently install a decoded cold inode page into hot RAM without
    /// bumping `tree.generation`. Returns `true` if moved from cold to hot.
    pub fn install_loaded_page(
        &mut self,
        page_id: u64,
        cold_ref: ColdPageRef,
        inodes: BTreeMap<u64, Arc<Inode>>,
    ) -> bool {
        self.tree.inodes.install_cold_page(page_id, cold_ref, inodes)
    }
    /// Evict oldest clean hot pages back to the cold directory down to
    /// `limits.hot_inode_pages_max` (no-op when `hot_inode_pages_max == 0`).
    pub fn evict_cold_pages(&mut self) -> usize {
        self.evict_cold_pages_to(self.limits.hot_inode_pages_max)
    }
    /// Evict oldest clean hot pages back to the cold directory down to
    /// `limits.hot_inode_pages_max`, returning the evicted page maps so the
    /// caller can drop them strictly outside the exclusive `Fs` write lock.
    pub fn evict_cold_pages_deferred(&mut self) -> Vec<Arc<BTreeMap<u64, Arc<Inode>>>> {
        self.evict_cold_pages_to_deferred(self.limits.hot_inode_pages_max)
    }
    /// Evict oldest clean hot pages back to the cold directory down to
    /// `target_hot_pages` (page 0 is never evicted).
    pub fn evict_cold_pages_to(&mut self, target_hot_pages: usize) -> usize {
        self.tree.inodes.evict_clean_pages(target_hot_pages)
    }
    /// Evict oldest clean hot pages back to the cold directory down to
    /// `target_hot_pages` (page 0 is never evicted), returning the evicted
    /// page maps so the caller can drop them strictly off-lock.
    pub fn evict_cold_pages_to_deferred(
        &mut self,
        target_hot_pages: usize,
    ) -> Vec<Arc<BTreeMap<u64, Arc<Inode>>>> {
        self.tree.inodes.evict_clean_pages_deferred(target_hot_pages)
    }
    /// O(1) count of resident hot 4096-inode pages.
    pub fn hot_page_count(&self) -> usize {
        self.tree.inodes.hot_page_count()
    }
    /// O(1) monotonic count of cold page evictions performed on this `Fs`.
    pub fn cold_evictions_total(&self) -> u64 {
        self.tree.inodes.evictions_total()
    }
    /// True when one or more 4096-inode pages are currently cold (evicted).
    pub fn has_cold_pages(&self) -> bool {
        self.tree.inodes.has_cold_pages()
    }
    /// Snapshot of hot/cold metadata page counters and eviction/fault totals.
    pub fn cold_meta_stats(&self) -> ColdMetaStats {
        ColdMetaStats {
            hot_pages: self.tree.inodes.hot_page_count(),
            cold_pages: self.tree.inodes.cold_page_count(),
            dirty_pages: self.tree.inodes.dirty_page_count(),
            total_inodes: self.tree.inodes.len() as u64,
            evictions_total: self.tree.inodes.evictions_total(),
            faults_installed_total: self.tree.inodes.faults_installed_total(),
            l1_dir_blocks: self.tree.inodes.l1_dir_block_count(),
        }
    }
    /// Current number of chunk digests held in `DurableChunks` (RAM dedup set).
    pub fn durable_chunks_len(&self) -> usize {
        self.durable_chunks.total_len()
    }
    /// Alias for [`Self::finish_checkpoint`] that marks persisted pages clean
    /// and evicts excess clean hot pages in `DTFSC003` cold mode.
    pub fn commit_checkpoint(&mut self, generation: u64, success: bool) {
        self.finish_checkpoint(generation, success);
    }
    pub fn resolve(&self, path: &str, id: &Identity) -> Result<u64> {
        if !path.starts_with('/') || path.len() > 4096 || path.as_bytes().contains(&0) {
            return Err(Error::new(libc::EINVAL, "invalid absolute path"));
        }
        let mut at = self.tree.root;
        for part in path.split('/').filter(|s| !s.is_empty()) {
            if part == "." {
                continue;
            }
            if part == ".." {
                return Err(Error::new(
                    libc::EINVAL,
                    "parent traversal must be normalized by caller",
                ));
            }
            if part.len() > 255 {
                return Err(Error::new(libc::ENAMETOOLONG, "name too long"));
            }
            let node = self.inode(at)?;
            if node.stat.kind != Kind::Dir {
                return Err(Error::new(libc::ENOTDIR, "path component not directory"));
            }
            node.acl.check(id, 1)?;
            at = *node
                .children
                .get(part)
                .ok_or_else(|| Error::new(libc::ENOENT, "path missing"))?;
        }
        Ok(at)
    }
    fn parent(&self, path: &str, id: &Identity) -> Result<(u64, String)> {
        let path = path.trim_end_matches('/');
        let (parent, name) = path
            .rsplit_once('/')
            .ok_or_else(|| Error::new(libc::EINVAL, "absolute path required"))?;
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.len() > 255
            || name.as_bytes().contains(&0)
        {
            return Err(Error::new(libc::EINVAL, "invalid entry name"));
        }
        let ino = self.resolve(if parent.is_empty() { "/" } else { parent }, id)?;
        let n = self.inode(ino)?;
        if n.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "parent not directory"));
        }
        n.acl.check(id, 3)?;
        Ok((ino, name.to_owned()))
    }
    pub fn child_path(&self, parent: u64, name: &str, id: &Identity) -> Result<String> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.len() > 255
            || name.as_bytes().contains(&0)
            || name.contains('/')
        {
            return Err(Error::new(libc::EINVAL, "invalid entry name"));
        }
        let mut components = vec![name.to_owned()];
        let mut at = parent;
        let mut bytes = name.len() + 1;
        let mut visited = BTreeSet::new();
        loop {
            if !visited.insert(at) {
                return Err(Error::new(libc::EIO, "directory ancestry cycle"));
            }
            let node = self.inode(at)?;
            if node.stat.kind != Kind::Dir {
                return Err(Error::new(libc::ENOTDIR, "not directory"));
            }
            node.acl.check(id, 1)?;
            if at == self.tree.root {
                break;
            }
            if node.parent == 0 || self.inode(node.parent)?.children.get(&node.name) != Some(&at) {
                return Err(Error::new(libc::ESTALE, "detached directory"));
            }
            bytes += node.name.len() + 1;
            if bytes > 4096 {
                return Err(Error::new(libc::ENAMETOOLONG, "path too long"));
            }
            components.push(node.name.clone());
            at = node.parent;
        }
        components.reverse();
        Ok(format!("/{}", components.join("/")))
    }
    pub fn lookup_child(&self, parent: u64, name: &str, id: &Identity) -> Result<Stat> {
        let n = self.inode(parent)?;
        if n.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "lookup parent"));
        }
        n.acl.check(id, 1)?;
        let ino = *n
            .children
            .get(name)
            .ok_or_else(|| Error::new(libc::ENOENT, "entry missing"))?;
        self.stat(ino)
    }
    /// Look up child `name` inside directory `parent` (validating directory kind,
    /// ACL `X` bit, and entry existence; faulting ONLY `parent` if `parent` itself
    /// is cold), returning `(child_ino, HotOrColdInode)` WITHOUT faulting the
    /// child's 4096-inode page.
    pub fn lookup_child_ino_or_cold(
        &self,
        parent: u64,
        name: &str,
        id: &Identity,
    ) -> Result<(u64, HotOrColdInode)> {
        let n = self.inode(parent)?;
        if n.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "lookup parent"));
        }
        n.acl.check(id, 1)?;
        let child_ino = *n
            .children
            .get(name)
            .ok_or_else(|| Error::new(libc::ENOENT, "entry missing"))?;
        Ok((child_ino, self.inode_or_cold_ref(child_ino)))
    }
    /// True when the directory's READDIR_COOKIE(39) ordered index is already
    /// materialized, so the page can be served under the shared read guard.
    /// Directories build it lazily on the first cookie readdir.
    pub fn cookie_index_ready(&self, ino: u64) -> Result<bool> {
        let n = self.inode(ino)?;
        if n.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "readdir"));
        }
        Ok(n.dir_cookies.as_ref().is_some_and(|index| index.ordered))
    }
    /// Build (or rebuild) the DTF1 READDIR_COOKIE(39) ordered index for one
    /// directory. It is created lazily at the first cookie readdir, when the
    /// current entries are stamped with cookies in name order, and rebuilt
    /// after a checkpoint restore (only `by_name` is persisted). Cookies that
    /// already exist are never reassigned, so an in-flight cursor stays
    /// valid: entries created later receive strictly larger cookies and are
    /// simply appended to the index.
    pub fn ensure_cookie_index(&mut self, ino: u64) -> Result<()> {
        let n = self.inode(ino)?;
        if n.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "readdir"));
        }
        if n.dir_cookies.as_ref().is_some_and(|index| index.ordered) {
            return Ok(());
        }
        let children = Arc::clone(&n.children);
        if children.len() > self.list_limit(ino) {
            return Err(Error::new(libc::EOVERFLOW, "DirectoryListingDisabled"));
        }
        let was_none = n.dir_cookies.is_none();
        let prev_next = n.dir_cookies.as_ref().map_or(0, |index| index.next);
        let prev_len = n.dir_cookies.as_ref().map_or(0, |index| index.by_name.len());
        let p = self
            .tree
            .inodes
            .get_mut(&ino)
            .map(Arc::make_mut)
            .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))?;
        let index = Arc::make_mut(
            p.dir_cookies
                .get_or_insert_with(|| Arc::new(DirCookies::default())),
        );
        let before_retain = index.by_name.len();
        index.by_name.retain(|name, _| children.contains_key(name));
        let mut persisted_changed = was_none || index.by_name.len() != before_retain;
        let mut next = index.next.max(1);
        for cookie in index.by_name.values() {
            next = next.max(cookie.saturating_add(1));
        }
        for name in children.keys() {
            if !index.by_name.contains_key(name) {
                index.by_name.insert(name.clone(), next);
                persisted_changed = true;
                next = next
                    .checked_add(1)
                    .ok_or_else(|| Error::new(libc::EOVERFLOW, "readdir cookie space exhausted"))?;
            }
        }
        if next != prev_next || index.by_name.len() != prev_len {
            persisted_changed = true;
        }
        index.next = next;
        index.by_cookie = index
            .by_name
            .iter()
            .map(|(name, cookie)| (*cookie, name.clone()))
            .collect();
        if index.by_cookie.len() != index.by_name.len() {
            return Err(Error::new(libc::EIO, "readdir cookie index corrupt"));
        }
        index.ordered = true;
        // Only dirty the checkpoint tree when the persisted cookie assignment
        // (`by_name` / `next`) actually changed. Rebuilding derived in-memory
        // `by_cookie` after a restart is purely read-only and must not bump
        // `tree.generation` or schedule a redundant checkpoint.
        if persisted_changed {
            self.mark_range(ino);
            self.changed();
        }
        Ok(())
    }
    /// DTF1 READDIR_COOKIE(39) page: entries whose stable cookie is strictly
    /// greater than `after`, walked in creation order. Mirrors the kernel
    /// server (`dts_op_readdir_cookie` in kernel/srv/dtfs_srv_proto.c): a
    /// multi-call scan that races with create/unlink never skips an entry
    /// that existed for the whole scan and never replays one. An unknown or
    /// stale cursor is not an error -- it simply selects no earlier entry
    /// (empty reply once it is past the newest cookie), as on the kernel
    /// server.
    pub fn list_cookie_page(
        &self,
        ino: u64,
        after: u64,
        max_bytes: usize,
        id: &Identity,
    ) -> Result<Vec<(String, Stat, u64)>> {
        let n = self.inode(ino)?;
        if n.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "readdir"));
        }
        n.acl.check(id, 5)?;
        if n.children.len() > self.list_limit(ino) {
            return Err(Error::new(libc::EOVERFLOW, "DirectoryListingDisabled"));
        }
        let index = n
            .dir_cookies
            .as_ref()
            .filter(|index| index.ordered)
            .ok_or_else(|| Error::new(libc::EIO, "readdir cookie index missing"))?;
        let mut used = 4;
        let mut out = Vec::new();
        for (cookie, name) in index
            .by_cookie
            .range((Bound::Excluded(after), Bound::Unbounded))
        {
            let size = 4 + 64 + 8 + name.len();
            if used + size > max_bytes {
                break;
            }
            let child = *n
                .children
                .get(name)
                .ok_or_else(|| Error::new(libc::EIO, "readdir cookie index out of sync"))?;
            out.push((name.clone(), self.stat(child)?, *cookie));
            used += size;
        }
        Ok(out)
    }
    /// Extract `(stat, generation, xattr_hint)` from a resident or cold-decoded
    /// `Inode` so hot and cold directory-listing paths stay byte-for-byte identical.
    #[inline]
    pub fn inode_list_meta(node: &Inode) -> (Stat, u64, u8) {
        let xattr_hint = if node.xattrs.is_empty() { 1 } else { 2 };
        (node.stat.clone(), node.generation, xattr_hint)
    }
    /// Xattr presence hint for a single inode:
    /// `1` = exists with no xattrs, `2` = exists with >= 1 xattr, `0` = missing/unknown.
    pub fn xattr_hint_for_ino(&self, ino: u64) -> u8 {
        match self.tree.inodes.get(&ino) {
            Some(n) if n.xattrs.is_empty() => 1,
            Some(_) => 2,
            None => 0,
        }
    }
    /// Single-pass cookie readdir page returning `(name, stat, generation, xattr_hint, cookie)`.
    ///
    /// - Empty directories return `Ok(Some(Vec::new()))` immediately under `&self`.
    /// - Single-page unindexed directories (`dir_cookies.is_none() && cookie == 0
    ///   && children.len() < max_entries`) return `Ok(Some(entries))` directly from
    ///   `BTreeMap` `children` order with synthetic monotonic cookies `1..=len` under
    ///   `&self` — ZERO `ensure_cookie_index`, ZERO exclusive `fs.lock()`, and ZERO
    ///   `self.changed()`. Because `fuse_grpc` requests `max_entries = limit + 1`,
    ///   strict `< max_entries` guarantees `eof == true` so the client never issues
    ///   a follow-up `cookie > 0` page for this listing.
    /// - Multi-page unindexed directories (`children.len() >= max_entries`),
    ///   resumptions (`cookie > 0`), and restored directories whose ordered
    ///   `by_cookie` map is not yet rebuilt return `Ok(None)` so callers invoke
    ///   `ensure_cookie_index(dir_ino)`.
    pub fn list_cookie_page_with_meta(
        &self,
        dir_ino: u64,
        cookie: u64,
        max_entries: usize,
        id: &Identity,
    ) -> Result<Option<Vec<(String, Stat, u64, u8, u64)>>> {
        let n = self.inode(dir_ino)?;
        if n.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "readdir"));
        }
        n.acl.check(id, 5)?;
        if n.children.is_empty() {
            return Ok(Some(Vec::new()));
        }
        if n.children.len() > self.list_limit(dir_ino) {
            return Err(Error::new(libc::EOVERFLOW, "DirectoryListingDisabled"));
        }
        if max_entries == 0 {
            return Ok(Some(Vec::new()));
        }
        if n.dir_cookies.is_none() {
            if cookie == 0 && n.children.len() < max_entries {
                if self.has_cold_pages() {
                    let child_inos: Vec<u64> = n.children.values().copied().collect();
                    let missing = self.missing_cold_pages_for_inodes(&child_inos);
                    if !missing.is_empty() {
                        return Err(Error::page_fault_batch(missing));
                    }
                }
                let mut out = Vec::with_capacity(n.children.len());
                for (idx, (name, &child_ino)) in n.children.iter().enumerate() {
                    let (stat, generation, xattr_hint) = Self::inode_list_meta(self.inode(child_ino)?);
                    out.push((name.clone(), stat, generation, xattr_hint, (idx as u64) + 1));
                }
                return Ok(Some(out));
            }
            return Ok(None);
        }
        let Some(index) = n.dir_cookies.as_ref().filter(|index| index.ordered) else {
            return Ok(None);
        };
        if self.has_cold_pages() {
            let mut child_inos = Vec::with_capacity(max_entries.min(n.children.len()));
            for (_, name) in index
                .by_cookie
                .range((Bound::Excluded(cookie), Bound::Unbounded))
                .take(max_entries)
            {
                if let Some(&child_ino) = n.children.get(name) {
                    child_inos.push(child_ino);
                }
            }
            let missing = self.missing_cold_pages_for_inodes(&child_inos);
            if !missing.is_empty() {
                return Err(Error::page_fault_batch(missing));
            }
        }
        let mut out = Vec::with_capacity(max_entries.min(n.children.len()));
        for (&entry_cookie, name) in index
            .by_cookie
            .range((Bound::Excluded(cookie), Bound::Unbounded))
        {
            if out.len() >= max_entries {
                break;
            }
            let child_ino = *n
                .children
                .get(name)
                .ok_or_else(|| Error::new(libc::EIO, "readdir cookie index out of sync"))?;
            let (stat, generation, xattr_hint) = Self::inode_list_meta(self.inode(child_ino)?);
            out.push((name.clone(), stat, generation, xattr_hint, entry_cookie));
        }
        Ok(Some(out))
    }
    /// Zero-promotion variant of [`Self::list_cookie_page_with_meta`]:
    /// faults ONLY `dir_ino` if the directory itself is cold, while returning
    /// [`ListCookieEntryHotOrCold::Cold`] references for evicted children so
    /// the server can batch point-read them off-lock without promoting 4,096-inode
    /// child pages into `Fs::tree.inodes`.
    pub fn list_cookie_page_hot_or_cold(
        &self,
        dir_ino: u64,
        cookie: u64,
        max_entries: usize,
        id: &Identity,
    ) -> Result<Option<Vec<ListCookieEntryHotOrCold>>> {
        let n = self.inode(dir_ino)?;
        if n.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "readdir"));
        }
        n.acl.check(id, 5)?;
        if n.children.is_empty() {
            return Ok(Some(Vec::new()));
        }
        if n.children.len() > self.list_limit(dir_ino) {
            return Err(Error::new(libc::EOVERFLOW, "DirectoryListingDisabled"));
        }
        if max_entries == 0 {
            return Ok(Some(Vec::new()));
        }
        if n.dir_cookies.is_none() {
            if cookie == 0 && n.children.len() < max_entries {
                let mut out = Vec::with_capacity(n.children.len());
                for (idx, (name, &child_ino)) in n.children.iter().enumerate() {
                    let entry_cookie = (idx as u64) + 1;
                    match self.tree.inodes.get_or_cold(child_ino) {
                        HotOrColdInode::Hot(child) => {
                            let (stat, generation, xattr_hint) = Self::inode_list_meta(&child);
                            out.push(ListCookieEntryHotOrCold::Hot {
                                name: name.clone(),
                                stat,
                                generation,
                                xattr_hint,
                                cookie: entry_cookie,
                            });
                        }
                        HotOrColdInode::Cold { page_id, digest } => {
                            out.push(ListCookieEntryHotOrCold::Cold {
                                name: name.clone(),
                                child_ino,
                                page_id,
                                digest,
                                cookie: entry_cookie,
                            });
                        }
                        HotOrColdInode::Missing => {
                            return Err(Error::new(libc::ENOENT, "inode missing"));
                        }
                    }
                }
                return Ok(Some(out));
            }
            return Ok(None);
        }
        let Some(index) = n.dir_cookies.as_ref().filter(|index| index.ordered) else {
            return Ok(None);
        };
        let mut out = Vec::with_capacity(max_entries.min(n.children.len()));
        for (&entry_cookie, name) in index
            .by_cookie
            .range((Bound::Excluded(cookie), Bound::Unbounded))
        {
            if out.len() >= max_entries {
                break;
            }
            let child_ino = *n
                .children
                .get(name)
                .ok_or_else(|| Error::new(libc::EIO, "readdir cookie index out of sync"))?;
            match self.tree.inodes.get_or_cold(child_ino) {
                HotOrColdInode::Hot(child) => {
                    let (stat, generation, xattr_hint) = Self::inode_list_meta(&child);
                    out.push(ListCookieEntryHotOrCold::Hot {
                        name: name.clone(),
                        stat,
                        generation,
                        xattr_hint,
                        cookie: entry_cookie,
                    });
                }
                HotOrColdInode::Cold { page_id, digest } => {
                    out.push(ListCookieEntryHotOrCold::Cold {
                        name: name.clone(),
                        child_ino,
                        page_id,
                        digest,
                        cookie: entry_cookie,
                    });
                }
                HotOrColdInode::Missing => {
                    return Err(Error::new(libc::ENOENT, "inode missing"));
                }
            }
        }
        Ok(Some(out))
    }
    /// Zero-promotion offset-based directory page listing: faults ONLY `ino` if
    /// the directory itself is cold, returning [`ListEntryHotOrCold::Cold`] refs
    /// for evicted children.
    pub fn list_page_hot_or_cold(
        &self,
        ino: u64,
        offset: u64,
        max_bytes: usize,
        id: &Identity,
    ) -> Result<Vec<ListEntryHotOrCold>> {
        let n = self.inode(ino)?;
        if n.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "readdir"));
        }
        n.acl.check(id, 5)?;
        if n.children.len() > self.list_limit(ino) {
            return Err(Error::new(libc::EOVERFLOW, "DirectoryListingDisabled"));
        }
        let offset =
            usize::try_from(offset).map_err(|_| Error::new(libc::EINVAL, "directory offset"))?;
        let mut used = 4usize;
        let mut out = Vec::new();
        for (name, &child_ino) in n.children.iter().skip(offset) {
            let size = 68 + name.len();
            if used + size > max_bytes {
                if out.is_empty() {
                    return Err(Error::new(libc::ERANGE, "directory response too small"));
                }
                break;
            }
            match self.tree.inodes.get_or_cold(child_ino) {
                HotOrColdInode::Hot(child) => {
                    let (stat, generation, xattr_hint) = Self::inode_list_meta(&child);
                    out.push(ListEntryHotOrCold::Hot {
                        name: name.clone(),
                        stat,
                        generation,
                        xattr_hint,
                    });
                }
                HotOrColdInode::Cold { page_id, digest } => {
                    out.push(ListEntryHotOrCold::Cold {
                        name: name.clone(),
                        child_ino,
                        page_id,
                        digest,
                    });
                }
                HotOrColdInode::Missing => {
                    return Err(Error::new(libc::ENOENT, "inode missing"));
                }
            }
            used += size;
        }
        Ok(out)
    }
    pub fn list_page(
        &self,
        ino: u64,
        offset: u64,
        max_bytes: usize,
        id: &Identity,
    ) -> Result<Vec<(String, Stat)>> {
        let n = self.inode(ino)?;
        if n.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "readdir"));
        }
        n.acl.check(id, 5)?;
        if n.children.len()
            > self
                .list_limits
                .get(&ino)
                .copied()
                .unwrap_or(self.limits.list_entries)
        {
            return Err(Error::new(libc::EOVERFLOW, "DirectoryListingDisabled"));
        }
        let offset =
            usize::try_from(offset).map_err(|_| Error::new(libc::EINVAL, "directory offset"))?;
        if self.has_cold_pages() {
            let mut used_est = 4usize;
            let mut child_inos = Vec::new();
            for (name, &child) in n.children.iter().skip(offset) {
                let size = 68 + name.len();
                if used_est + size > max_bytes && !child_inos.is_empty() {
                    break;
                }
                child_inos.push(child);
                used_est += size;
            }
            let missing = self.missing_cold_pages_for_inodes(&child_inos);
            if !missing.is_empty() {
                return Err(Error::page_fault_batch(missing));
            }
        }
        let mut used = 4;
        let mut out = Vec::new();
        for (name, child) in n.children.iter().skip(offset) {
            let size = 68 + name.len();
            if used + size > max_bytes {
                if out.is_empty() {
                    return Err(Error::new(libc::ERANGE, "directory response too small"));
                }
                break;
            }
            out.push((name.clone(), self.stat(*child)?));
            used += size;
        }
        Ok(out)
    }
    pub fn stat(&self, ino: u64) -> Result<Stat> {
        Ok(self.inode(ino)?.stat.clone())
    }
    /// Effective readdir entry cap for one directory (`list_limit_set`
    /// overrides the global limit). Shared with the server metadata cache so
    /// its hit path enforces the same `DirectoryListingDisabled` rule.
    pub fn list_limit(&self, ino: u64) -> usize {
        self.list_limits
            .get(&ino)
            .copied()
            .unwrap_or(self.limits.list_entries)
    }
    pub fn list(&self, ino: u64, id: &Identity) -> Result<Vec<(String, Stat)>> {
        let n = self.inode(ino)?;
        n.acl.check(id, 5)?;
        if n.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "not a directory"));
        }
        if n.children.len()
            > self
                .list_limits
                .get(&ino)
                .copied()
                .unwrap_or(self.limits.list_entries)
        {
            return Err(Error::new(libc::EOVERFLOW, "DirectoryListingDisabled"));
        }
        if self.has_cold_pages() {
            let child_inos: Vec<u64> = n.children.values().copied().collect();
            let missing = self.missing_cold_pages_for_inodes(&child_inos);
            if !missing.is_empty() {
                return Err(Error::page_fault_batch(missing));
            }
        }
        n.children
            .iter()
            .map(|(name, ino)| Ok((name.clone(), self.stat(*ino)?)))
            .collect()
    }
    fn changed(&mut self) {
        self.page_edits = None;
        self.advance_generation();
    }

    fn advance_generation(&mut self) {
        if self.checkpoint_dirty_since_ns == Some(0) {
            self.checkpoint_dirty_since_ns = Some(now_ns());
        }
        if self.dirty_since_ns == 0 {
            self.dirty_since_ns = now_ns();
        }
        self.tree.generation = self.tree.generation.saturating_add(1);
    }

    /// D11-A: stamp the inode's segment-width range as changed. Called from
    /// every path that can alter serialized tree content (`mutable`, the raw
    /// inode insert/remove sites); the epoch is monotonic so a stamp always
    /// differs from the one recorded at the last full publish.
    fn mark_range(&mut self, ino: u64) {
        let width = self.limits.checkpoint_segment_inodes.max(1) as u64;
        let index = ino / width;
        self.range_epoch = self.range_epoch.wrapping_add(1).max(1);
        self.range_gen.insert(index, self.range_epoch);
    }
    fn validate_entry_name(name: &str) -> Result<()> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.len() > 255
            || name.as_bytes().contains(&0)
            || name.contains('/')
        {
            return Err(Error::new(libc::EINVAL, "invalid entry name"));
        }
        Ok(())
    }

    fn validate_parent_dir_access(&self, parent: u64, id: &Identity, want: u8) -> Result<&Inode> {
        let p = self.inode(parent)?;
        if p.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "parent not directory"));
        }
        if parent != self.tree.root && (p.stat.nlink == 0 || p.parent == 0) {
            return Err(Error::new(libc::ESTALE, "detached directory"));
        }
        p.acl.check(id, want)?;
        Ok(p)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_node_in_parent(
        &mut self,
        parent: u64,
        name: &str,
        kind: Kind,
        mode: u32,
        rdev: u32,
        target: Option<&str>,
        id: &Identity,
        owner_override: Option<(u32, u32)>,
    ) -> Result<Stat> {
        let p = self.inode(parent)?;
        if p.children.contains_key(name) {
            return Err(Error::new(libc::EEXIST, "entry exists"));
        }
        if self.tree.inodes.len() >= self.limits.max_inodes {
            return Err(Error::new(libc::ENOSPC, "inode quota exceeded"));
        }
        let ino = self.tree.next_ino;
        let next = ino
            .checked_add(1)
            .ok_or_else(|| Error::new(libc::ENOSPC, "inode space exhausted"))?;
        if p.dir_cookies
            .as_ref()
            .is_some_and(|idx| idx.next.max(1).checked_add(1).is_none())
        {
            return Err(Error::new(libc::EOVERFLOW, "readdir cookie space exhausted"));
        }
        let mut inode = Inode::new(ino, kind.clone(), mode, id);
        inode.stat.rdev = rdev;
        inode.parent = parent;
        inode.name = name.to_owned();
        if id.uid == 0 {
            if let Some((uid, gid)) = owner_override {
                inode.stat.uid = uid;
                inode.acl.owner = uid;
                inode.stat.gid = gid;
                inode.acl.group = gid;
            }
        }
        if p.stat.mode & 0o2000 != 0 {
            inode.stat.gid = p.stat.gid;
            inode.acl.group = p.stat.gid;
            if kind == Kind::Dir {
                inode.stat.mode |= 0o2000;
                inode.acl.mode |= 0o2000;
            }
        }
        if let Some(default) = p
            .xattrs
            .get(crate::acl::DEFAULT)
            .filter(|_| kind != Kind::Symlink)
        {
            inode.acl =
                crate::acl::inherit(default, inode.stat.uid, inode.stat.gid, inode.stat.mode)?;
            inode.stat.mode = inode.acl.mode;
            inode
                .xattrs
                .insert(crate::acl::ACCESS.into(), crate::acl::encode(&inode.acl));
            if kind == Kind::Dir {
                inode
                    .xattrs
                    .insert(crate::acl::DEFAULT.into(), default.clone());
            }
        }
        if let Some(target) = target {
            if target.len() > 4096 || target.as_bytes().contains(&0) {
                return Err(Error::new(libc::ENAMETOOLONG, "invalid symlink target"));
            }
            inode.target = target.to_owned();
            inode.stat.size = target.len() as u64;
        }
        let stat = inode.stat.clone();
        let logical_file_bytes = self
            .logical_file_bytes
            .checked_add(Self::logical_size(&inode))
            .ok_or_else(|| Error::new(libc::EOVERFLOW, "logical size overflow"))?;
        if stat.size != 0 && self.dir_has_ancestor_quota(parent)? {
            self.debit_or_invalidate_subtree_quota_headroom(stat.size);
        }
        self.require_hot_page(ino)?;
        self.tree.next_ino = next;
        self.tree.inodes.insert_checked(ino, Arc::new(inode))?;
        self.mark_range(ino);
        let p = self.mutable(parent)?;
        p.dirent_cookie_assign(name)?;
        Arc::make_mut(&mut p.children).insert(name.to_owned(), ino);
        if kind == Kind::Dir {
            p.stat.nlink += 1;
        }
        p.touched();
        self.logical_file_bytes = logical_file_bytes;
        self.changed();
        Ok(stat)
    }

    pub fn create(
        &mut self,
        path: &str,
        kind: Kind,
        mode: u32,
        id: &Identity,
        target: Option<&str>,
    ) -> Result<Stat> {
        self.create_node(path, kind, mode, 0, id, target)
    }
    /// Create any inode kind, carrying the encoded dev_t for Char/Block nodes.
    /// `create` keeps the historical zero-rdev signature for regular nodes.
    pub fn create_node(
        &mut self,
        path: &str,
        kind: Kind,
        mode: u32,
        rdev: u32,
        id: &Identity,
        target: Option<&str>,
    ) -> Result<Stat> {
        if !matches!(kind, Kind::Char | Kind::Block) && rdev != 0 {
            return Err(Error::new(
                libc::EINVAL,
                "device number on non-device inode",
            ));
        }
        let (parent, name) = self.parent(path, id)?;
        self.create_node_in_parent(parent, &name, kind, mode, rdev, target, id, None)
    }
    /// Create any inode kind directly under `parent` inode without path
    /// construction or root-to-leaf path walks, atomically applying
    /// `owner_override` (when `id.uid == 0`, preserving parent SGID and default
    /// ACL inheritance) in the same operation.
    #[allow(clippy::too_many_arguments)]
    pub fn create_node_at(
        &mut self,
        parent: u64,
        name: &str,
        kind: Kind,
        mode: u32,
        rdev: u64,
        target: Option<&str>,
        id: &Identity,
        owner_override: Option<(u32, u32)>,
    ) -> Result<Stat> {
        Self::validate_entry_name(name)?;
        let rdev =
            u32::try_from(rdev).map_err(|_| Error::new(libc::EOVERFLOW, "device number"))?;
        if !matches!(kind, Kind::Char | Kind::Block) && rdev != 0 {
            return Err(Error::new(
                libc::EINVAL,
                "device number on non-device inode",
            ));
        }
        self.validate_parent_dir_access(parent, id, 3)?;
        self.create_node_in_parent(parent, name, kind, mode, rdev, target, id, owner_override)
    }
    /// Atomically open an existing regular file or create and open a new one
    /// directly under `(parent, name)` in a single operation (zero path walks).
    /// Handles `O_CREAT`, `O_EXCL`, `O_TRUNC`, `O_APPEND`, POSIX permissions,
    /// SGID/default-ACL inheritance, handle allocation, and atomic
    /// `owner_override` (when `id.uid == 0`). Returns `(stat, fh, created)`.
    pub fn create_open_at_ino(
        &mut self,
        parent: u64,
        name: &str,
        mode: u32,
        flags: u32,
        id: &Identity,
        owner_override: Option<(u32, u32)>,
    ) -> Result<(Stat, u64, bool)> {
        Self::validate_entry_name(name)?;
        let flags = (flags as i32) | libc::O_CREAT;
        if flags & libc::O_ACCMODE == libc::O_ACCMODE || flags & libc::O_PATH != 0 {
            return Err(Error::new(libc::EINVAL, "invalid creation handle flags"));
        }
        let existing = self
            .validate_parent_dir_access(parent, id, 1)?
            .children
            .get(name)
            .copied();
        if let Some(ino) = existing {
            if flags & libc::O_EXCL != 0 {
                return Err(Error::new(libc::EEXIST, "exclusive create collision"));
            }
            if self.inode(ino)?.stat.kind != Kind::File {
                return Err(Error::new(
                    libc::EISDIR,
                    "create_open requires regular file",
                ));
            }
            let fh = self.open(ino, flags & !(libc::O_CREAT | libc::O_EXCL), id)?;
            return Ok((self.stat(ino)?, fh, false));
        }
        let p = self.validate_parent_dir_access(parent, id, 3)?;
        if self.tree.inodes.len() >= self.limits.max_inodes {
            return Err(Error::new(libc::ENOSPC, "inode quota exceeded"));
        }
        let ino = self.tree.next_ino;
        let next_ino = ino
            .checked_add(1)
            .ok_or_else(|| Error::new(libc::ENOSPC, "inode space exhausted"))?;
        if self.handles.len() >= self.limits.max_handles {
            return Err(Error::new(libc::EMFILE, "handle limit"));
        }
        let fh = self.next_handle;
        let next_handle = fh
            .checked_add(1)
            .ok_or_else(|| Error::new(libc::EMFILE, "handle overflow"))?;
        if p.dir_cookies
            .as_ref()
            .is_some_and(|idx| idx.next.max(1).checked_add(1).is_none())
        {
            return Err(Error::new(libc::EOVERFLOW, "readdir cookie space exhausted"));
        }
        let mut inode = Inode::new(ino, Kind::File, mode, id);
        inode.parent = parent;
        inode.name = name.to_owned();
        if id.uid == 0 {
            if let Some((uid, gid)) = owner_override {
                inode.stat.uid = uid;
                inode.acl.owner = uid;
                inode.stat.gid = gid;
                inode.acl.group = gid;
            }
        }
        if p.stat.mode & 0o2000 != 0 {
            inode.stat.gid = p.stat.gid;
            inode.acl.group = p.stat.gid;
        }
        if let Some(default) = p.xattrs.get(crate::acl::DEFAULT) {
            inode.acl =
                crate::acl::inherit(default, inode.stat.uid, inode.stat.gid, inode.stat.mode)?;
            inode.stat.mode = inode.acl.mode;
            inode
                .xattrs
                .insert(crate::acl::ACCESS.into(), crate::acl::encode(&inode.acl));
        }
        let stat = inode.stat.clone();
        self.require_hot_page(ino)?;
        self.tree.next_ino = next_ino;
        self.tree.inodes.insert_checked(ino, Arc::new(inode))?;
        self.mark_range(ino);
        let p = self.mutable(parent)?;
        p.dirent_cookie_assign(name)?;
        Arc::make_mut(&mut p.children).insert(name.to_owned(), ino);
        p.touched();
        self.next_handle = next_handle;
        self.insert_handle(
            fh,
            Handle {
                ino,
                uid: id.uid,
                flags: flags & !(libc::O_CREAT | libc::O_EXCL | libc::O_TRUNC),
                view: None,
            },
        );
        self.changed();
        Ok((stat, fh, true))
    }

    /// Allocate a contiguous inode lease `[base, base + count)` for DTF1
    /// `INO_LEASE(41)` (`R1`). Allocated compactly from `self.tree.next_ino`
    /// so segmented checkpoint range stamps remain dense in memory.
    pub fn lease_inodes(&mut self, requested: u32) -> Result<(u64, u32)> {
        self.lease_inodes_from(requested, 0)
    }

    /// Allocate a contiguous inode lease `[base, base + count)` starting at or
    /// above `min_base` (client-observed inode high-water mark so an unclean
    /// server restart whose checkpoint rewound `tree.next_ino` never re-issues
    /// inode numbers still live in a reconnecting client's icache). Also
    /// enforces `limits.max_inodes` synchronously before issuing new leases.
    pub fn lease_inodes_from(&mut self, requested: u32, min_base: u64) -> Result<(u64, u32)> {
        if min_base > self.tree.next_ino.saturating_add(MAX_INO_LEASE_MIN_BASE_JUMP) {
            return Err(Error::new(
                libc::EINVAL,
                "inode lease min_base exceeds bounded jump",
            ));
        }
        let live = self.tree.inodes.len();
        if live >= self.limits.max_inodes {
            return Err(Error::new(libc::ENOSPC, "inode quota exceeded"));
        }
        let remaining = (self.limits.max_inodes - live).min(u32::MAX as usize) as u32;
        let count = requested.clamp(1, 65_536).min(remaining);
        let base = self.tree.next_ino.max(min_base).max(2);
        let next = base
            .checked_add(count as u64)
            .ok_or_else(|| Error::new(libc::ENOSPC, "inode space exhausted"))?;
        self.tree.next_ino = next;
        self.changed();
        Ok((base, count))
    }

    fn validate_journal_name(name: &str) -> Result<()> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.len() > 255
            || name.contains('/')
            || name.as_bytes().contains(&0)
        {
            return Err(Error::new(libc::EINVAL, "invalid journal entry name"));
        }
        Ok(())
    }

    /// Apply a `DTFS_J_CREATE` / `DTFS_J_SYMLINK` record (`JOURNAL(42)`).
    #[allow(clippy::too_many_arguments)]
    pub fn journal_create_at(
        &mut self,
        dir_ino: u64,
        ino: u64,
        kind: Kind,
        mode: u32,
        uid: u32,
        gid: u32,
        rdev: u32,
        name: &str,
        target: Option<&str>,
        v2: bool,
    ) -> Result<()> {
        Self::validate_journal_name(name)?;
        if ino < 2 {
            return Err(Error::new(libc::EINVAL, "invalid journal inode number"));
        }
        if !matches!(kind, Kind::Char | Kind::Block) && rdev != 0 {
            return Err(Error::new(
                libc::EINVAL,
                "device number on non-device inode",
            ));
        }
        let dir = self.inode(dir_ino)?;
        if dir.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "not a directory"));
        }
        if let Some(&existing) = dir.children.get(name) {
            if existing == ino {
                return Ok(());
            }
            return Err(Error::new(
                if v2 { libc::ESTALE } else { libc::EEXIST },
                "journal create conflict",
            ));
        }
        if self.tree.inodes.contains_key_checked(&ino)? {
            return Err(Error::new(
                if v2 { libc::ESTALE } else { libc::EEXIST },
                "journal inode collision",
            ));
        }
        if self.tree.inodes.len() >= self.limits.max_inodes {
            return Err(Error::new(libc::ENOSPC, "inode quota exceeded"));
        }
        let creator = Identity {
            uid,
            gid,
            groups: vec![gid],
        };
        let mut inode = Inode::new(ino, kind.clone(), mode & 0o7777, &creator);
        inode.stat.rdev = rdev;
        inode.parent = dir_ino;
        inode.name = name.to_owned();
        if dir.stat.mode & 0o2000 != 0 {
            inode.stat.gid = dir.stat.gid;
            inode.acl.group = dir.stat.gid;
            if kind == Kind::Dir {
                inode.stat.mode |= 0o2000;
                inode.acl.mode |= 0o2000;
            }
        }
        if let Some(default) = dir
            .xattrs
            .get(crate::acl::DEFAULT)
            .filter(|_| kind != Kind::Symlink)
        {
            inode.acl =
                crate::acl::inherit(default, inode.stat.uid, inode.stat.gid, inode.stat.mode)?;
            inode.stat.mode = inode.acl.mode;
            inode
                .xattrs
                .insert(crate::acl::ACCESS.into(), crate::acl::encode(&inode.acl));
            if kind == Kind::Dir {
                inode
                    .xattrs
                    .insert(crate::acl::DEFAULT.into(), default.clone());
            }
        }
        if let Some(target) = target {
            if target.len() > 4096 || target.as_bytes().contains(&0) {
                return Err(Error::new(libc::ENAMETOOLONG, "invalid symlink target"));
            }
            inode.target = target.to_owned();
            inode.stat.size = target.len() as u64;
        }
        let logical_file_bytes = self
            .logical_file_bytes
            .checked_add(Self::logical_size(&inode))
            .ok_or_else(|| Error::new(libc::EOVERFLOW, "logical size overflow"))?;
        if inode.stat.size != 0 && self.dir_has_ancestor_quota(dir_ino)? {
            self.debit_or_invalidate_subtree_quota_headroom(inode.stat.size);
        }
        if ino >= self.tree.next_ino {
            self.tree.next_ino = ino.saturating_add(1);
        }
        self.tree.inodes.insert_checked(ino, Arc::new(inode))?;
        self.mark_range(ino);
        let p = self.mutable(dir_ino)?;
        p.dirent_cookie_assign(name)?;
        Arc::make_mut(&mut p.children).insert(name.to_owned(), ino);
        if kind == Kind::Dir {
            p.stat.nlink += 1;
        }
        p.touched();
        self.logical_file_bytes = logical_file_bytes;
        self.changed();
        Ok(())
    }

    /// Apply a `DTFS_J_UNLINK` record (`JOURNAL(42)`).
    pub fn journal_unlink_at(
        &mut self,
        dir_ino: u64,
        expected_ino: u64,
        directory: bool,
        name: &str,
        v2: bool,
    ) -> Result<()> {
        Self::validate_journal_name(name)?;
        let dir = self.inode(dir_ino)?;
        if dir.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "not a directory"));
        }
        let Some(&ino) = dir.children.get(name) else {
            return Ok(());
        };
        if expected_ino != 0 && ino != expected_ino {
            return if v2 {
                Err(Error::new(libc::ESTALE, "journal unlink target changed"))
            } else {
                Ok(())
            };
        }
        let n = self.inode(ino)?;
        if directory {
            if n.stat.kind != Kind::Dir {
                return Err(Error::new(libc::ENOTDIR, "not a directory"));
            }
            if !n.children.is_empty() {
                return Err(Error::new(libc::ENOTEMPTY, "directory not empty"));
            }
        } else if n.stat.kind == Kind::Dir {
            return Err(Error::new(libc::EISDIR, "is a directory"));
        }
        let p = self.mutable(dir_ino)?;
        p.dirent_cookie_forget(name);
        Arc::make_mut(&mut p.children).remove(name);
        if directory {
            p.stat.nlink = p.stat.nlink.saturating_sub(1);
        }
        p.touched();
        let n = self.mutable(ino)?;
        n.stat.nlink = if directory {
            0
        } else {
            n.stat.nlink.saturating_sub(1)
        };
        n.stat.ctime_ns = now_ns();
        self.reap(ino);
        self.changed();
        Ok(())
    }

    /// Apply a `DTFS_J_RENAME` record (`JOURNAL(42)`).
    #[allow(clippy::too_many_arguments)]
    pub fn journal_rename_at(
        &mut self,
        old_dir: u64,
        new_dir: u64,
        expected_old_ino: u64,
        expected_new_ino: u64,
        flags: u32,
        old_name: &str,
        new_name: &str,
        v2: bool,
    ) -> Result<()> {
        Self::validate_journal_name(old_name)?;
        Self::validate_journal_name(new_name)?;
        if flags & !7 != 0 || flags == 3 || flags & 6 == 6 {
            return Err(Error::new(libc::EINVAL, "unsupported rename flags"));
        }
        if self.inode(old_dir)?.stat.kind != Kind::Dir
            || self.inode(new_dir)?.stat.kind != Kind::Dir
        {
            return Err(Error::new(libc::ENOTDIR, "not a directory"));
        }
        let ode = self.inode(old_dir)?.children.get(old_name).copied();
        let nde = self.inode(new_dir)?.children.get(new_name).copied();
        let Some(ino) = ode else {
            return if v2 {
                Err(Error::new(libc::ESTALE, "journal rename source missing"))
            } else {
                Ok(())
            };
        };
        if expected_old_ino != 0 && ino != expected_old_ino {
            return if v2 {
                Err(Error::new(libc::ESTALE, "journal rename source changed"))
            } else {
                Ok(())
            };
        }
        if (flags & 2 != 0) && expected_new_ino != 0 && nde != Some(expected_new_ino) {
            return if v2 {
                Err(Error::new(libc::ESTALE, "journal exchange target changed"))
            } else {
                Ok(())
            };
        }
        if old_dir == new_dir && old_name == new_name {
            return Ok(());
        }
        if nde == Some(ino) {
            return Ok(());
        }
        if flags & 1 != 0 && nde.is_some() {
            return Err(Error::new(libc::EEXIST, "target exists"));
        }
        if flags & 2 != 0 && nde.is_none() {
            return Err(Error::new(libc::ENOENT, "exchange target missing"));
        }
        if flags & 4 != 0 {
            if self.tree.inodes.len() >= self.limits.max_inodes
                || self.tree.next_ino.checked_add(1).is_none()
            {
                return Err(Error::new(libc::ENOSPC, "inode quota exceeded"));
            }
            self.require_hot_page(self.tree.next_ino.max(2))?;
        }
        let is_dir = self.inode(ino)?.stat.kind == Kind::Dir;
        if is_dir && self.is_dir_ancestor(ino, new_dir)? {
            return Err(Error::new(libc::EINVAL, "rename directory into itself"));
        }
        if let Some(d) = nde {
            let n = self.inode(d)?;
            if flags & 2 != 0 {
                if n.stat.kind == Kind::Dir && self.is_dir_ancestor(d, old_dir)? {
                    return Err(Error::new(libc::EINVAL, "exchange creates cycle"));
                }
            } else {
                if is_dir && n.stat.kind != Kind::Dir {
                    return Err(Error::new(libc::ENOTDIR, "target type"));
                }
                if !is_dir && n.stat.kind == Kind::Dir {
                    return Err(Error::new(libc::EISDIR, "target type"));
                }
                if n.stat.kind == Kind::Dir && !n.children.is_empty() {
                    return Err(Error::new(libc::ENOTEMPTY, "target not empty"));
                }
            }
        }
        if old_dir != new_dir && self.dirs_cross_quota_boundary(old_dir, new_dir)? {
            self.invalidate_subtree_quota_validation();
        }
        {
            let n = self.mutable(ino)?;
            n.parent = new_dir;
            n.name = new_name.to_owned();
        }
        if flags & 2 != 0 {
            let d = nde.unwrap();
            let d_dir = {
                let n = self.mutable(d)?;
                n.parent = old_dir;
                n.name = old_name.to_owned();
                n.stat.kind == Kind::Dir
            };
            Arc::make_mut(&mut self.mutable(old_dir)?.children).insert(old_name.to_owned(), d);
            Arc::make_mut(&mut self.mutable(new_dir)?.children).insert(new_name.to_owned(), ino);
            if old_dir != new_dir && is_dir != d_dir {
                if is_dir {
                    self.mutable(old_dir)?.stat.nlink -= 1;
                    self.mutable(new_dir)?.stat.nlink += 1;
                } else {
                    self.mutable(new_dir)?.stat.nlink -= 1;
                    self.mutable(old_dir)?.stat.nlink += 1;
                }
            }
        } else {
            {
                let sp = self.mutable(old_dir)?;
                sp.dirent_cookie_forget(old_name);
                Arc::make_mut(&mut sp.children).remove(old_name);
            }
            let tp = self.mutable(new_dir)?;
            if nde.is_some() {
                tp.dirent_cookie_forget(new_name);
            }
            tp.dirent_cookie_assign(new_name)?;
            Arc::make_mut(&mut tp.children).insert(new_name.to_owned(), ino);
            if let Some(d) = nde {
                let n = self.mutable(d)?;
                n.stat.nlink = if is_dir {
                    0
                } else {
                    n.stat.nlink.saturating_sub(1)
                };
                self.reap(d);
                if is_dir {
                    self.mutable(new_dir)?.stat.nlink =
                        self.mutable(new_dir)?.stat.nlink.saturating_sub(1);
                }
            }
            if is_dir && old_dir != new_dir {
                self.mutable(old_dir)?.stat.nlink =
                    self.mutable(old_dir)?.stat.nlink.saturating_sub(1);
                self.mutable(new_dir)?.stat.nlink += 1;
            }
            if flags & 4 != 0 {
                let wino = self.tree.next_ino.max(2);
                self.tree.next_ino = wino + 1;
                let root = Identity::root();
                let mut whiteout = Inode::new(wino, Kind::Char, 0, &root);
                whiteout.parent = old_dir;
                whiteout.name = old_name.to_owned();
                self.tree.inodes.insert_checked(wino, Arc::new(whiteout))?;
                self.mark_range(wino);
                let sp = self.mutable(old_dir)?;
                sp.dirent_cookie_assign(old_name)?;
                Arc::make_mut(&mut sp.children).insert(old_name.to_owned(), wino);
            }
        }
        self.mutable(old_dir)?.touched();
        self.mutable(new_dir)?.touched();
        self.mutable(ino)?.stat.ctime_ns = now_ns();
        self.changed();
        Ok(())
    }

    /// Apply a `DTFS_J_LINK` record (`JOURNAL(42)`).
    pub fn journal_link_at(&mut self, dir_ino: u64, ino: u64, name: &str, v2: bool) -> Result<()> {
        Self::validate_journal_name(name)?;
        let n = self.inode(ino)?;
        if n.stat.kind == Kind::Dir {
            return Err(Error::new(libc::EPERM, "directory hard link"));
        }
        if n.stat.nlink == u32::MAX {
            return Err(Error::new(libc::EMLINK, "too many links"));
        }
        let dir = self.inode(dir_ino)?;
        if dir.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "not a directory"));
        }
        if let Some(&existing) = dir.children.get(name) {
            if existing == ino {
                return Ok(());
            }
            return Err(Error::new(
                if v2 { libc::ESTALE } else { libc::EEXIST },
                "journal link conflict",
            ));
        }
        let link_size = self.inode(ino)?.stat.size;
        if link_size != 0 && self.dir_has_ancestor_quota(dir_ino)? {
            self.debit_or_invalidate_subtree_quota_headroom(link_size);
        }
        let p = self.mutable(dir_ino)?;
        p.dirent_cookie_assign(name)?;
        Arc::make_mut(&mut p.children).insert(name.to_owned(), ino);
        p.touched();
        let m = self.mutable(ino)?;
        m.stat.nlink += 1;
        if m.parent == 0 {
            m.parent = dir_ino;
            m.name = name.to_owned();
        }
        m.stat.ctime_ns = now_ns();
        self.zombies.remove(&ino);
        self.changed();
        Ok(())
    }

    /// Apply a `DTFS_J_SETATTR` record (`JOURNAL(42)`).
    #[allow(clippy::too_many_arguments)]
    pub fn journal_setattr_at(
        &mut self,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime_ns: Option<u64>,
        mtime_ns: Option<u64>,
        keep_ctime: bool,
        expected_gen: Option<u64>,
    ) -> Result<()> {
        let cur_gen = self.inode(ino)?.generation;
        if let Some(exp) = expected_gen {
            if cur_gen != exp {
                return Err(Error::new(libc::ESTALE, "journal setattr generation mismatch"));
            }
        }
        let saved_ctime = self.inode(ino)?.stat.ctime_ns;
        if let Some(new_size) = size {
            let root = Identity::root();
            self.truncate(ino, new_size, &root)?;
        }
        let n = self.mutable(ino)?;
        if let Some(v) = mode {
            n.stat.mode = v & 0o7777;
            n.acl.mode = n.stat.mode;
        }
        if let Some(v) = uid {
            n.stat.uid = v;
            n.acl.owner = v;
        }
        if let Some(v) = gid {
            n.stat.gid = v;
            n.acl.group = v;
        }
        if let Some(v) = atime_ns {
            n.stat.atime_ns = v;
        }
        if let Some(v) = mtime_ns {
            n.stat.mtime_ns = v;
        }
        if n.xattrs.contains_key(crate::acl::ACCESS) {
            n.xattrs
                .insert(crate::acl::ACCESS.into(), crate::acl::encode(&n.acl));
        }
        n.stat.ctime_ns = if keep_ctime { saved_ctime } else { now_ns() };
        n.generation = n.generation.saturating_add(1);
        self.changed();
        Ok(())
    }

    /// Apply a `DTFS_J_XATTR_SET` or `DTFS_J_XATTR_RM` record (`JOURNAL(42)`).
    pub fn journal_xattr_at(
        &mut self,
        ino: u64,
        name: &str,
        value: Option<Vec<u8>>,
    ) -> Result<()> {
        let root = Identity::root();
        self.set_xattr(ino, name, value, 0, &root)
    }
    pub fn open(&mut self, ino: u64, flags: i32, id: &Identity) -> Result<u64> {
        let graced_zombie = self.zombies.contains_key(&ino);
        let n = self.inode(ino)?;
        let access = match flags & libc::O_ACCMODE {
            libc::O_RDONLY => 4,
            libc::O_WRONLY => 2,
            _ => 6,
        };
        n.acl.check(id, access)?;
        if n.stat.kind == Kind::Dir && access & 2 != 0 {
            return Err(Error::new(libc::EISDIR, "directory write open"));
        }
        if self.handles.len() >= self.limits.max_handles {
            return Err(Error::new(libc::EMFILE, "handle limit"));
        }
        if flags & libc::O_TRUNC != 0 && access & 2 != 0 {
            self.truncate(ino, 0, id)?;
        }
        if graced_zombie {
            self.zombie_graced_opens = self.zombie_graced_opens.saturating_add(1);
        }
        let fh = self.next_handle;
        self.next_handle = fh
            .checked_add(1)
            .ok_or_else(|| Error::new(libc::EMFILE, "handle overflow"))?;
        self.insert_handle(
            fh,
            Handle {
                ino,
                uid: id.uid,
                flags,
                view: None,
            },
        );
        Ok(fh)
    }
    /// Non-truncating `open` that avoids promoting evicted 4,096-inode cold
    /// pages into `Fs::tree.inodes`.
    ///
    /// When `ino` is hot, delegates directly to [`Self::open`]. When `ino` is
    /// cold and `decoded_cold` supplies the matching `(page_id, digest, inode)`
    /// point-read off-lock, validates ACL/kind/handle limits against that
    /// immutable snapshot and inserts the handle with zero page promotion.
    pub fn open_non_trunc_or_cold(
        &mut self,
        ino: u64,
        flags: i32,
        id: &Identity,
        decoded_cold: Option<(u64, &str, Option<&Inode>)>,
    ) -> Result<ColdOpenOutcome> {
        let access = match flags & libc::O_ACCMODE {
            libc::O_RDONLY => 4,
            libc::O_WRONLY => 2,
            _ => 6,
        };
        if flags & libc::O_TRUNC != 0 && access & 2 != 0 {
            return self.open(ino, flags, id).map(ColdOpenOutcome::Opened);
        }
        match self.tree.inodes.get_or_cold(ino) {
            HotOrColdInode::Hot(_) => self.open(ino, flags, id).map(ColdOpenOutcome::Opened),
            HotOrColdInode::Missing => Err(Error::new(libc::ENOENT, "inode missing")),
            HotOrColdInode::Cold { page_id, digest } => {
                let Some((dec_pid, dec_dig, dec_opt)) = decoded_cold else {
                    return Ok(ColdOpenOutcome::NeedColdRead { page_id, digest });
                };
                if dec_pid != page_id || dec_dig != digest {
                    return Ok(ColdOpenOutcome::NeedColdRead { page_id, digest });
                }
                let Some(n) = dec_opt else {
                    return Err(Error::new(libc::ENOENT, "inode missing"));
                };
                if n.stat.nlink == 0 || self.zombies.contains_key(&ino) {
                    return Ok(ColdOpenOutcome::NeedPageFault(vec![(page_id, digest)]));
                }
                n.acl.check(id, access)?;
                if n.stat.kind == Kind::Dir && access & 2 != 0 {
                    return Err(Error::new(libc::EISDIR, "directory write open"));
                }
                if self.handles.len() >= self.limits.max_handles {
                    return Err(Error::new(libc::EMFILE, "handle limit"));
                }
                let fh = self.next_handle;
                self.next_handle = fh
                    .checked_add(1)
                    .ok_or_else(|| Error::new(libc::EMFILE, "handle overflow"))?;
                self.insert_handle(
                    fh,
                    Handle {
                        ino,
                        uid: id.uid,
                        flags,
                        view: None,
                    },
                );
                Ok(ColdOpenOutcome::Opened(fh))
            }
        }
    }
    pub fn handle_inode(&self, fh: u64, id: &Identity, write: bool) -> Result<u64> {
        let h = self
            .handles
            .get(&fh)
            .ok_or_else(|| Error::new(libc::EBADF, "unknown handle"))?;
        if h.uid != id.uid && id.uid != 0 {
            return Err(Error::new(libc::EACCES, "handle owner mismatch"));
        }
        let mode = h.flags & libc::O_ACCMODE;
        if (write && mode == libc::O_RDONLY) || (!write && mode == libc::O_WRONLY) {
            return Err(Error::new(libc::EBADF, "handle access mode"));
        }
        Ok(h.ino)
    }
    /// Resolve a handle for a VFS-approved open(2) truncate.  Existence and
    /// ownership are enforced; the access mode is not, because the VFS only
    /// issues this request after opening the file with O_TRUNC, which it has
    /// already authorised.  Enforcing the mode here rejected write-only
    /// handles with EBADF and broke open(O_WRONLY|O_TRUNC) on existing files.
    pub fn handle_inode_approved(&self, fh: u64, id: &Identity) -> Result<u64> {
        let h = self
            .handles
            .get(&fh)
            .ok_or_else(|| Error::new(libc::EBADF, "unknown handle"))?;
        if h.uid != id.uid && id.uid != 0 {
            return Err(Error::new(libc::EACCES, "handle owner mismatch"));
        }
        Ok(h.ino)
    }
    pub fn restrict_creation_handle(&mut self, fh: u64, flags: i32, id: &Identity) -> Result<()> {
        if flags & libc::O_ACCMODE == libc::O_ACCMODE || flags & libc::O_PATH != 0 {
            return Err(Error::new(libc::EINVAL, "invalid creation handle flags"));
        }
        let handle = self
            .handles
            .get(&fh)
            .ok_or_else(|| Error::new(libc::EBADF, "creation handle missing"))?;
        if handle.uid != id.uid || self.inode(handle.ino)?.stat.nlink != 0 {
            return Err(Error::new(
                libc::EPERM,
                "creation grant requires own unnamed inode",
            ));
        }
        let new_flags = flags & !(libc::O_CREAT | libc::O_EXCL | libc::O_TRUNC);
        let (ino, uid, was_writable) = {
            let handle = self
                .handles
                .get_mut(&fh)
                .ok_or_else(|| Error::new(libc::EBADF, "creation handle missing"))?;
            let was_writable = Self::is_writable_handle_flags(handle.flags);
            handle.flags = new_flags;
            (handle.ino, handle.uid, was_writable)
        };
        let now_writable = Self::is_writable_handle_flags(new_flags);
        if was_writable != now_writable {
            if now_writable {
                *self.writable_handles_by_ino.entry((ino, uid)).or_insert(0) += 1;
            } else if let Some(count) = self.writable_handles_by_ino.get_mut(&(ino, uid)) {
                if *count <= 1 {
                    self.writable_handles_by_ino.remove(&(ino, uid));
                } else {
                    *count -= 1;
                }
            }
        }
        Ok(())
    }
    pub fn dup_handle(&mut self, fh: u64, flags: i32, id: &Identity) -> Result<u64> {
        if flags & !libc::O_ACCMODE != 0 {
            return Err(Error::new(libc::EINVAL, "dup accepts access mode only"));
        }
        let source = self
            .handles
            .get(&fh)
            .ok_or_else(|| Error::new(libc::EBADF, "unknown source handle"))?;
        if source.uid != id.uid && id.uid != 0 {
            return Err(Error::new(libc::EACCES, "handle owner mismatch"));
        }
        if source.flags & libc::O_PATH != 0 {
            return Err(Error::new(libc::EBADF, "O_PATH is not a data handle"));
        }
        let access = |f: i32| match f & libc::O_ACCMODE {
            libc::O_RDONLY => 4,
            libc::O_WRONLY => 2,
            libc::O_RDWR => 6,
            _ => 0,
        };
        if access(flags) == 0 || access(flags) & access(source.flags) != access(flags) {
            return Err(Error::new(libc::EACCES, "handle permission escalation"));
        }
        if self.handles.len() >= self.limits.max_handles {
            return Err(Error::new(libc::EMFILE, "handle limit"));
        }
        let dup = self.next_handle;
        self.next_handle = dup
            .checked_add(1)
            .ok_or_else(|| Error::new(libc::EMFILE, "handle overflow"))?;
        let handle = Handle {
            ino: source.ino,
            uid: id.uid,
            flags,
            view: None,
        };
        self.insert_handle(dup, handle);
        Ok(dup)
    }
    pub fn owns_handle(&self, fh: u64, uid: u32) -> bool {
        self.handles.get(&fh).is_some_and(|h| h.uid == uid)
    }
    #[inline]
    fn is_writable_handle_flags(flags: i32) -> bool {
        (flags & (libc::O_WRONLY | libc::O_RDWR)) != 0
    }
    #[inline]
    fn has_writable_handle(&self, ino: u64, uid: u32) -> bool {
        self.writable_handles_by_ino
            .get(&(ino, uid))
            .is_some_and(|&count| count > 0)
    }
    /// Active writable handle count for `(ino, uid)` (O(1)).
    pub fn writable_handle_count(&self, ino: u64, uid: u32) -> u32 {
        self.writable_handles_by_ino
            .get(&(ino, uid))
            .copied()
            .unwrap_or(0)
    }
    fn insert_handle(&mut self, fh: u64, handle: Handle) {
        if handle.view.is_some() {
            self.pinned_handle_views += 1;
        }
        *self.handle_counts.entry(handle.ino).or_insert(0) += 1;
        if Self::is_writable_handle_flags(handle.flags) {
            *self
                .writable_handles_by_ino
                .entry((handle.ino, handle.uid))
                .or_insert(0) += 1;
        }
        self.handles.insert(fh, handle);
    }
    fn remove_handle(&mut self, fh: u64) -> Option<Handle> {
        let removed = self.handles.remove(&fh)?;
        if removed.view.is_some() {
            self.pinned_handle_views = self.pinned_handle_views.saturating_sub(1);
        }
        if let Some(count) = self.handle_counts.get_mut(&removed.ino) {
            if *count <= 1 {
                self.handle_counts.remove(&removed.ino);
            } else {
                *count -= 1;
            }
        }
        if Self::is_writable_handle_flags(removed.flags) {
            if let Some(count) = self
                .writable_handles_by_ino
                .get_mut(&(removed.ino, removed.uid))
            {
                if *count <= 1 {
                    self.writable_handles_by_ino.remove(&(removed.ino, removed.uid));
                } else {
                    *count -= 1;
                }
            }
        }
        Some(removed)
    }
    fn inode_has_handles(&self, ino: u64) -> bool {
        self.handle_counts.get(&ino).is_some_and(|count| *count > 0)
    }
    pub fn touch_access(
        &mut self,
        ino: u64,
        time: u64,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Stat> {
        if let Some(fh) = fh {
            if self.handle_inode(fh, id, false)? != ino {
                return Err(Error::new(libc::EBADF, "atime handle mismatch"));
            }
        } else {
            self.inode(ino)?.acl.check(id, 4)?;
        }
        self.mutable(ino)?.stat.atime_ns = time;
        self.changed();
        self.stat(ino)
    }
    pub fn close(&mut self, fh: u64, id: &Identity) -> Result<()> {
        self.close_inner(fh, id)?;
        self.external_close_seq.fetch_add(1, Ordering::Release);
        Ok(())
    }
    pub fn close_native(&mut self, fh: u64, id: &Identity) -> Result<()> {
        self.close_inner(fh, id)
    }
    fn close_inner(&mut self, fh: u64, id: &Identity) -> Result<()> {
        let h = self
            .handles
            .get(&fh)
            .ok_or_else(|| Error::new(libc::EBADF, "unknown handle"))?;
        if h.uid != id.uid && id.uid != 0 {
            return Err(Error::new(libc::EACCES, "handle owner mismatch"));
        }
        let ino = h.ino;
        self.staging_handles.remove(&fh);
        self.remove_handle(fh);
        self.reap(ino);
        Ok(())
    }
    fn reap(&mut self, ino: u64) {
        let unreachable = self
            .tree
            .inodes
            .get(&ino)
            .is_some_and(|n| n.stat.nlink == 0)
            && !self.inode_has_handles(ino);
        if !unreachable {
            return;
        }
        if self.zombie_grace.is_zero() {
            self.remove_inode(ino);
            return;
        }
        if let Some(entry) = self.zombies.get_mut(&ino) {
            let since = entry.since;
            if since.elapsed() >= self.zombie_grace {
                self.zombies.remove(&ino);
                self.remove_inode(ino);
                self.zombie_reaped = self.zombie_reaped.saturating_add(1);
            } else if !entry.queued {
                entry.queued = true;
                self.zombie_order.push_front((since, ino));
            }
            return;
        }
        // Rename-over/unlink target: keep it openable by inode for the grace
        // window (overlay copy-up reopens the replaced inode by ino).
        let now = Instant::now();
        self.zombies
            .insert(ino, ZombieEntry { since: now, queued: true });
        self.zombie_order.push_back((now, ino));
        self.zombie_created = self.zombie_created.saturating_add(1);
    }
    fn record_removed_ino(&mut self, ino: u64) {
        const REMOVED_INOS_CAP: usize = 262_144;
        if self.removed_inos.insert(ino) {
            self.removed_inos_order.push_back(ino);
            while self.removed_inos.len() > REMOVED_INOS_CAP {
                let Some(old) = self.removed_inos_order.pop_front() else {
                    break;
                };
                self.removed_inos.remove(&old);
            }
        }
    }
    fn remove_inode(&mut self, ino: u64) -> Option<Arc<Inode>> {
        let removed = self.tree.inodes.remove(&ino)?;
        self.record_removed_ino(ino);
        self.mark_range(ino);
        self.logical_file_bytes = self
            .logical_file_bytes
            .checked_sub(Self::logical_size(&removed))
            .expect("logical bytes account for every live file");
        self.group_entries -= removed.overlay_groups.len();
        self.quotas.remove(&ino);
        self.changed();
        Some(removed)
    }
    /// O(1) read-only check for whether the oldest queued zombie has reached
    /// `zombie_grace` at `now`. Lets the periodic sweeper skip taking exclusive
    /// `fs.lock()` entirely when no zombies have expired yet.
    pub fn has_expired_zombies(&self, now: Instant) -> bool {
        self.zombie_order
            .front()
            .is_some_and(|(since, _)| now.saturating_duration_since(*since) >= self.zombie_grace)
    }
    /// Drop up to `max_reap` expired zombies whose grace elapsed and which have
    /// no open handles. Returns `(reaped_count, has_more_expired, dropped_inodes)`
    /// so the caller can release `fs.lock()`, drop removed `Arc<Inode>`s
    /// off-lock, and yield between bounded chunks during 100k+ unlink bursts.
    pub fn reap_expired_zombies_bounded(
        &mut self,
        now: Instant,
        max_reap: usize,
    ) -> (usize, bool, Vec<Arc<Inode>>) {
        if max_reap == 0 {
            return (0, self.has_expired_zombies(now), Vec::new());
        }
        let max_scan = max_reap.saturating_mul(8).max(4_096);
        let mut reaped = 0usize;
        let mut scanned = 0usize;
        let mut dropped = Vec::with_capacity(max_reap.min(4_096));
        while reaped < max_reap && scanned < max_scan {
            let Some(&(since, ino)) = self.zombie_order.front() else {
                break;
            };
            if now.saturating_duration_since(since) < self.zombie_grace {
                break;
            }
            self.zombie_order.pop_front();
            scanned += 1;

            let Some(entry) = self.zombies.get(&ino).copied() else {
                continue;
            };
            if entry.since != since {
                continue;
            }
            if self.tree.inodes.cold_page_digest(ino >> INODE_PAGE_SHIFT).is_some() {
                continue;
            }
            if self.tree.inodes.get(&ino).is_none_or(|n| n.stat.nlink > 0) {
                self.zombies.remove(&ino);
                continue;
            }
            if self.inode_has_handles(ino) {
                // Still pinned by a graced open; dequeue so later chunks don't
                // repeatedly re-scan it. Final close either reaps immediately
                // or re-enqueues if wall-clock grace hasn't elapsed yet.
                if let Some(live) = self.zombies.get_mut(&ino) {
                    live.queued = false;
                }
                continue;
            }
            self.zombies.remove(&ino);
            if let Some(removed) = self.remove_inode(ino) {
                dropped.push(removed);
            }
            self.zombie_reaped = self.zombie_reaped.saturating_add(1);
            reaped += 1;
        }
        let has_more = self.has_expired_zombies(now);
        (reaped, has_more, dropped)
    }
    /// Drop all zombies whose grace elapsed and which have no open handles.
    /// Also prunes entries for inodes that were relinked (nlink > 0) in the
    /// meantime.
    pub fn reap_expired_zombies(&mut self, now: Instant) -> usize {
        let mut total = 0usize;
        loop {
            let (reaped, has_more, _dropped) =
                self.reap_expired_zombies_bounded(now, usize::MAX);
            total += reaped;
            if !has_more {
                break;
            }
        }
        total
    }
    pub fn zombie_active(&self) -> usize {
        self.zombies.len()
    }
    pub fn zombie_created(&self) -> u64 {
        self.zombie_created
    }
    pub fn zombie_graced_opens(&self) -> u64 {
        self.zombie_graced_opens
    }
    pub fn zombie_reaped(&self) -> u64 {
        self.zombie_reaped
    }
    /// Live server-side handles in the global index.  G14: compared against
    /// `limits.max_handles` this exposes handle-index saturation (kernel
    /// clients hold one pooled/writeback handle per cached inode) before it
    /// turns into mount-wide EMFILE.
    pub fn handles_live(&self) -> u64 {
        self.handles.len() as u64
    }
    pub fn external_close_seq(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.external_close_seq)
    }
    pub fn zombie_grace(&self) -> Duration {
        self.zombie_grace
    }
    pub fn pin_read(&mut self, ino: u64, id: &Identity) -> Result<(u64, Arc<Inode>)> {
        let view = self
            .tree
            .inodes
            .get_checked(&ino)?
            .cloned()
            .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))?;
        view.acl.check(id, 4)?;
        let reservation = self.reserve_group_pin(view.overlay_groups.len())?;
        let fh = self.open(ino, libc::O_RDONLY, id)?;
        let handle = self
            .handles
            .get_mut(&fh)
            .ok_or_else(|| Error::new(libc::EBADF, "pin handle"))?;
        if handle.view.replace((view.clone(), reservation)).is_none() {
            self.pinned_handle_views += 1;
        }
        Ok((fh, view))
    }
    pub fn create_stage(&mut self, target: &str, id: &Identity) -> Result<(u64, u64)> {
        let (parent, _) = self.parent(target, id)?;
        let inherited_gid =
            (self.inode(parent)?.stat.mode & 0o2000 != 0).then_some(self.inode(parent)?.stat.gid);
        if self.tree.inodes.len() >= self.limits.max_inodes {
            return Err(Error::new(libc::ENOSPC, "inode quota"));
        }
        let ino = self.tree.next_ino;
        let next = ino
            .checked_add(1)
            .ok_or_else(|| Error::new(libc::ENOSPC, "inode overflow"))?;
        self.require_hot_page(ino)?;
        self.tree.next_ino = next;
        let mut n = Inode::new(ino, Kind::File, 0o600, id);
        if let Some(gid) = inherited_gid {
            n.stat.gid = gid;
            n.acl.group = gid;
        }
        n.stat.nlink = 0;
        self.tree.inodes.insert_checked(ino, Arc::new(n))?;
        self.mark_range(ino);
        match self.open(ino, libc::O_RDWR, id) {
            Ok(fh) => Ok((ino, fh)),
            Err(e) => {
                self.tree.inodes.remove(&ino);
                Err(e)
            }
        }
    }
    pub fn publish_stage(&mut self, ino: u64, target: &str, id: &Identity) -> Result<Stat> {
        let (parent, name) = self.parent(target, id)?;
        let n = self.inode(ino)?;
        if (id.uid != 0 && n.stat.uid != id.uid) || n.stat.nlink != 0 {
            return Err(Error::new(libc::EPERM, "not owned staging inode"));
        }
        let extra = n.stat.size;
        let old = self.inode(parent)?.children.get(&name).copied();
        let old_size = if let Some(old) = old {
            self.sticky(parent, old, id)?;
            let old_node = self.inode(old)?;
            if old_node.stat.kind == Kind::Dir {
                return Err(Error::new(libc::EISDIR, "target directory"));
            }
            old_node.stat.size
        } else {
            0
        };
        let net_extra = extra.saturating_sub(old_size);
        self.check_subtree_quota(parent, net_extra, "upload target quota")?;
        let parent_node = self.mutable(parent)?;
        if old.is_some() {
            // O_TMPFILE publication over an existing name is a dirent
            // replace: the old cookie dies with the old dirent.
            parent_node.dirent_cookie_forget(&name);
        }
        parent_node.dirent_cookie_assign(&name)?;
        Arc::make_mut(&mut parent_node.children).insert(name.clone(), ino);
        self.mutable(parent)?.touched();
        {
            let published = self.mutable(ino)?;
            published.stat.nlink = 1;
            published.parent = parent;
            published.name = name;
        }
        if let Some(old) = old {
            self.mutable(old)?.stat.nlink -= 1;
            self.reap(old);
        }
        if old.is_some() && extra < old_size {
            self.invalidate_subtree_quota_validation();
        } else {
            self.charge_subtree_quota_growth(net_extra);
        }
        self.changed();
        self.stat(ino)
    }
    pub fn read(
        &self,
        ino: u64,
        offset: u64,
        size: usize,
        id: &Identity,
        opened: bool,
    ) -> Result<Vec<u8>> {
        if size > self.limits.max_request_bytes {
            return Err(Error::new(libc::EFBIG, "read exceeds request bound"));
        }
        let n = self.inode(ino)?;
        if !opened {
            n.acl.check(id, 4)?;
        }
        self.note_data_read(ino);
        self.read_version(n, offset, size)
    }
    pub fn read_version(&self, n: &Inode, offset: u64, size: usize) -> Result<Vec<u8>> {
        if size > self.limits.max_request_bytes {
            return Err(Error::new(libc::EFBIG, "read bound"));
        }
        Self::copy_read(
            &self.chunks,
            &ReadLayout::from(n),
            offset,
            Self::read_size(n, offset, size)?,
        )
    }
    pub fn prepare_read(
        &mut self,
        ino: u64,
        offset: u64,
        size: usize,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<ReadLease> {
        let lease = self.prepare_read_unmetered(ino, offset, size, id, fh)?;
        self.note_data_read(ino);
        Ok(lease)
    }

    /// Prepare a read without charging the hot-file counter. Mount-time
    /// prefetch uses this so pushing a file never makes it hotter.
    pub fn prepare_read_unmetered(
        &mut self,
        ino: u64,
        offset: u64,
        size: usize,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<ReadLease> {
        let (inode, size) = self.authorized_read(ino, offset, size, id, fh)?;
        let mut layout = ReadLayout::from(inode.as_ref());
        self.admit_read_lease()?;
        let mut group_pin = None;
        if !layout.groups.is_empty() {
            if size == 0 {
                layout.groups = Arc::default();
            } else {
                let last = offset + (size - 1) as u64;
                let legacy = (offset / OVERLAY_GROUP as u64)..=(last / OVERLAY_GROUP as u64);
                let pages = page_key(offset)..=page_key(last);
                let groups = layout
                    .groups
                    .range(legacy)
                    .chain(layout.groups.range(pages));
                group_pin = self.reserve_group_pin(groups.clone().count())?;
                layout.groups = Arc::new(groups.map(|(&key, hash)| (key, hash.clone())).collect());
            }
        }
        let pin = Arc::new(PinnedRead {
            ino,
            layout,
            _group_pin: group_pin,
            chunks: self.chunks.clone(),
            offset,
            size,
        });
        // The lease keeps just the grouped references intersecting this read.
        self.read_leases.push(Arc::downgrade(&pin));
        Ok(ReadLease(pin))
    }

    fn admit_read_lease(&mut self) -> Result<()> {
        let limit = self.limits.max_handles.min(MAX_READ_LEASES);
        if self.read_leases.len() >= limit {
            self.read_leases.retain(|lease| lease.strong_count() != 0);
            if self.read_leases.len() >= limit {
                return Err(Error::new(libc::EAGAIN, "read lease capacity exhausted"));
            }
        }
        Ok(())
    }

    fn reserve_group_pin(&self, groups: usize) -> Result<Option<Reservation>> {
        if groups == 0 {
            return Ok(None);
        }
        self.group_pins
            .reserve((groups as u64).saturating_mul(PINNED_GROUP_BYTES))
            .map(Some)
            .map_err(|_| Error::new(libc::EAGAIN, "overwrite group pin budget exhausted"))
    }

    /// Build one version-consistent layout. The shared backend retains immutable
    /// objects referenced by published roots. Dirty extents stay with the
    /// authority until a checkpoint publishes their object identities.
    pub fn plan_peer_read(
        &self,
        ino: u64,
        offset: u64,
        size: usize,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<PeerReadPlan>> {
        self.plan_peer_read_with_pages(ino, offset, size, id, fh, false)
    }

    pub fn plan_peer_read_with_pages(
        &self,
        ino: u64,
        offset: u64,
        size: usize,
        id: &Identity,
        fh: Option<u64>,
        allow_pages: bool,
    ) -> Result<Option<PeerReadPlan>> {
        if size > MAX_PEER_READ_BYTES {
            return Err(Error::new(libc::EFBIG, "peer read exceeds request bound"));
        }
        let (inode, size) = self.authorized_read(ino, offset, size, id, fh)?;
        let mut extents = Vec::new();
        if size != 0 {
            let extent_count = ((offset % CHUNK as u64) as usize + size).div_ceil(CHUNK);
            extents
                .try_reserve_exact(extent_count)
                .map_err(|_| Error::new(libc::ENOMEM, "peer read layout allocation"))?;
        }
        if allow_pages && size != 0 && size <= OVERLAY_PAGE - offset as usize % OVERLAY_PAGE {
            if let Some(hash) = inode.overlay_groups.get(&page_key(offset)) {
                if !self.durable_chunks.contains(hash) {
                    return Ok(None);
                }
                let page = match self.chunks.pack_location(hash)? {
                    Some(location)
                        if location.len as usize == OVERLAY_PAGE
                            && location.offset as usize % OVERLAY_PAGE == 0 =>
                    {
                        PeerReadPage {
                            pack: Some(location.pack),
                            offset: location.offset,
                        }
                    }
                    Some(_) => return Ok(None),
                    None => PeerReadPage {
                        pack: None,
                        offset: 0,
                    },
                };
                let index = offset / CHUNK as u64;
                extents.push(PeerReadExtent {
                    offset: offset as usize % CHUNK,
                    size,
                    extent_size: Self::extent_size(inode.stat.size, index),
                    base: Some(hash.clone()),
                    overlay: None,
                    page: Some(page),
                });
                self.note_data_read(ino);
                return Ok(Some(PeerReadPlan { size, extents }));
            }
        }
        let mut pos = 0;
        while pos < size {
            let absolute = offset + pos as u64;
            let index = absolute / CHUNK as u64;
            let inside = (absolute % CHUNK as u64) as usize;
            let take = (CHUNK - inside).min(size - pos);
            let base = inode.chunks.get(&index);
            let overlay = inode.overlays.get(&index);
            if has_group_overlay(inode, index, inside, take) {
                return Ok(None);
            }
            for hash in base.into_iter().chain(overlay) {
                if !self.durable_chunks.contains(hash) || self.chunks.has_pack_location(hash)? {
                    return Ok(None);
                }
            }
            if inode.packed_chunks.contains_key(&index) {
                return Ok(None);
            }
            let file_extent_size = Self::extent_size(inode.stat.size, index);
            let valid_len = inode
                .chunk_valid_lens
                .get(&index)
                .map(|&v| v as usize)
                .unwrap_or(CHUNK);
            let base_valid_len = file_extent_size.min(valid_len);
            if base_valid_len < file_extent_size {
                if overlay.is_some() {
                    return Ok(None);
                }
                if inside >= base_valid_len {
                    extents.push(PeerReadExtent {
                        offset: inside,
                        size: take,
                        extent_size: file_extent_size,
                        base: None,
                        overlay: None,
                        page: None,
                    });
                } else if inside + take <= base_valid_len {
                    extents.push(PeerReadExtent {
                        offset: inside,
                        size: take,
                        extent_size: base_valid_len,
                        base: base.cloned(),
                        overlay: None,
                        page: None,
                    });
                } else {
                    let prefix = base_valid_len - inside;
                    extents
                        .try_reserve(2)
                        .map_err(|_| Error::new(libc::ENOMEM, "peer read layout allocation"))?;
                    extents.push(PeerReadExtent {
                        offset: inside,
                        size: prefix,
                        extent_size: base_valid_len,
                        base: base.cloned(),
                        overlay: None,
                        page: None,
                    });
                    extents.push(PeerReadExtent {
                        offset: base_valid_len,
                        size: take - prefix,
                        extent_size: file_extent_size,
                        base: None,
                        overlay: None,
                        page: None,
                    });
                }
            } else {
                extents.push(PeerReadExtent {
                    offset: inside,
                    size: take,
                    extent_size: file_extent_size,
                    base: base.cloned(),
                    overlay: overlay.cloned(),
                    page: None,
                });
            }
            pos += take;
        }
        self.note_data_read(ino);
        Ok(Some(PeerReadPlan { size, extents }))
    }

    fn authorized_read(
        &self,
        ino: u64,
        offset: u64,
        size: usize,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<(&Arc<Inode>, usize)> {
        if size > self.limits.max_request_bytes {
            return Err(Error::new(libc::EFBIG, "read exceeds request bound"));
        }
        if let Some(handle) = fh {
            if self.handle_inode(handle, id, false)? != ino {
                return Err(Error::new(libc::EBADF, "inode/handle mismatch"));
            }
        }
        let inode = self
            .tree
            .inodes
            .get_checked(&ino)?
            .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))?;
        if fh.is_none() {
            inode.acl.check(id, 4)?;
        }
        Ok((inode, Self::read_size(inode, offset, size)?))
    }
    fn read_size(n: &Inode, offset: u64, size: usize) -> Result<usize> {
        if n.stat.kind != Kind::File {
            return Err(Error::new(libc::EISDIR, "not a regular file"));
        }
        Ok((n.stat.size.saturating_sub(offset)).min(size as u64) as usize)
    }
    fn copy_read(
        chunks: &Chunks,
        layout: &ReadLayout,
        offset: u64,
        size: usize,
    ) -> Result<Vec<u8>> {
        let mut out = zeroed_read_buffer(size)?;
        let mut pos = 0;
        while pos < size {
            let absolute = offset + pos as u64;
            let index = absolute / CHUNK as u64;
            let inside = absolute as usize % CHUNK;
            let take = (CHUNK - inside).min(size - pos);
            Self::copy_layout_extent(chunks, layout, index, inside, &mut out[pos..pos + take])?;
            pos += take;
        }
        Ok(out)
    }
    fn copy_layout_extent(
        chunks: &Chunks,
        layout: &ReadLayout,
        index: u64,
        offset: usize,
        output: &mut [u8],
    ) -> Result<()> {
        if layout
            .groups
            .last_key_value()
            .is_none_or(|(&key, _)| !is_page(key))
        {
            return Self::copy_legacy_extent(chunks, layout, index, offset, output);
        }
        let range = page_range(index, offset, output.len());
        let page_count = (*range.end() - *range.start() + 1) as usize;
        if page_count == 1 {
            if let Some(hash) = layout.groups.get(range.start()) {
                let bytes = chunks.get(hash)?;
                verify_page_overlay(&bytes)?;
                let inside = offset % OVERLAY_PAGE;
                output.copy_from_slice(&bytes[inside..inside + output.len()]);
                return Ok(());
            }
        }
        let mut pages = layout.groups.range(range).peekable();
        if pages.clone().count() != page_count {
            Self::copy_legacy_extent(chunks, layout, index, offset, output)?;
        }
        while pages.peek().is_some() {
            // Keep each storage range window within its existing 64-item budget.
            chunks.read_group_ranges(
                pages
                    .by_ref()
                    .take(GROUPS_PER_EXTENT as usize)
                    .map(|(&key, hash)| (key, hash.as_str())),
                |key, bytes| {
                    verify_page_overlay(bytes)?;
                    let start = (key % PAGES_PER_EXTENT) as usize * OVERLAY_PAGE;
                    let low = start.max(offset);
                    let high = (start + OVERLAY_PAGE).min(offset + output.len());
                    output[low - offset..high - offset]
                        .copy_from_slice(&bytes[low - start..high - start]);
                    Ok(())
                },
            )?;
        }
        Ok(())
    }

    fn copy_legacy_extent(
        chunks: &Chunks,
        layout: &ReadLayout,
        index: u64,
        offset: usize,
        output: &mut [u8],
    ) -> Result<()> {
        let base = layout.bases.get(&index).map(String::as_str);
        let base_loc = layout.packed.get(&index);
        let file_extent_size = Self::extent_size(layout.file_size, index);
        let valid_len = layout
            .valid_lens
            .get(&index)
            .map(|&v| v as usize)
            .unwrap_or(CHUNK);
        let base_valid_len = file_extent_size.min(valid_len);
        let range = group_range(index, offset, output.len());
        if range.start() == range.end() {
            let group = *range.start();
            if let Some(hash) = layout.groups.get(&group) {
                let bytes = chunks.get(hash)?;
                let pack = PackedPages::decode(&bytes, group_size(layout.file_size, group))?;
                let inside = offset % OVERLAY_GROUP;
                if pack.apply(inside, output) == output.len() {
                    return Ok(());
                }
                copy_extent(
                    chunks,
                    base,
                    base_loc,
                    None,
                    file_extent_size,
                    base_valid_len,
                    offset,
                    output,
                )?;
                pack.apply(inside, output);
                return Ok(());
            }
        }
        copy_extent(
            chunks,
            base,
            base_loc,
            layout.overlays.get(&index).map(String::as_str),
            file_extent_size,
            base_valid_len,
            offset,
            output,
        )?;
        chunks.read_group_ranges(
            layout
                .groups
                .range(range)
                .map(|(&group, hash)| (group, hash.as_str())),
            |group, bytes| {
                let pack = PackedPages::decode(bytes, group_size(layout.file_size, group))?;
                let start = (group % GROUPS_PER_EXTENT) as usize * OVERLAY_GROUP;
                let low = start.max(offset);
                let high = (start + OVERLAY_GROUP).min(offset + output.len());
                pack.apply(low - start, &mut output[low - offset..high - offset]);
                Ok(())
            },
        )
    }
    fn extent_size(file_size: u64, index: u64) -> usize {
        file_size
            .saturating_sub(index * CHUNK as u64)
            .min(CHUNK as u64) as usize
    }
    fn extent_bytes(&self, inode: &Inode, index: u64, limit: usize) -> Result<Vec<u8>> {
        Self::materialize_extent(
            &self.chunks,
            &ReadLayout::from(inode),
            index,
            limit,
            Vec::new(),
        )
    }
    fn materialize_extent(
        chunks: &Chunks,
        layout: &ReadLayout,
        index: u64,
        limit: usize,
        mut block: Vec<u8>,
    ) -> Result<Vec<u8>> {
        if let Some(hash) = layout.bases.get(&index) {
            let base = chunks.get_with_location(hash, layout.packed.get(&index))?;
            let valid_len = layout
                .valid_lens
                .get(&index)
                .map(|&v| v as usize)
                .unwrap_or(CHUNK);
            let bytes = &base[..base.len().min(valid_len).min(limit)];
            block
                .try_reserve_exact(bytes.len())
                .map_err(|_| Error::new(libc::ENOMEM, "extent materialization buffer"))?;
            block.extend_from_slice(bytes);
        }
        if let Some(hash) = layout.overlays.get(&index) {
            let bytes = chunks.get(hash)?;
            let overlay = PackedPages::decode(&bytes, Self::extent_size(layout.file_size, index))?;
            block.resize(block.len().max(overlay.end().min(limit)), 0);
            overlay.apply(0, &mut block);
        }
        for (&group, hash) in layout.groups.range(group_range(index, 0, limit)) {
            let bytes = chunks.get(hash)?;
            let pack = PackedPages::decode(&bytes, group_size(layout.file_size, group))?;
            let start = (group % GROUPS_PER_EXTENT) as usize * OVERLAY_GROUP;
            block.resize(block.len().max((start + pack.end()).min(limit)), 0);
            pack.apply(0, &mut block[start..]);
        }
        for (&key, hash) in layout.groups.range(page_range(index, 0, limit)) {
            let page = chunks.get(hash)?;
            verify_page_overlay(&page)?;
            let start = (key % PAGES_PER_EXTENT) as usize * OVERLAY_PAGE;
            let take = OVERLAY_PAGE.min(limit - start);
            block.resize(block.len().max(start + take), 0);
            block[start..start + take].copy_from_slice(&page[..take]);
        }
        Ok(block)
    }
    pub fn logical_used(&self) -> u64 {
        self.logical_file_bytes
    }
    fn logical_size(n: &Inode) -> u64 {
        if n.stat.kind == Kind::File {
            n.stat.size
        } else {
            0
        }
    }
    fn subtree(&self, root: u64) -> Result<BTreeSet<u64>> {
        let mut seen = BTreeSet::new();
        let mut todo = vec![root];
        while let Some(ino) = todo.pop() {
            if seen.insert(ino) {
                let node = self.inode(ino)?;
                if node.stat.kind == Kind::Dir {
                    todo.extend(node.children.values().copied());
                }
                if seen.len() > self.limits.max_inodes {
                    return Err(Error::new(libc::EOVERFLOW, "subtree too large"));
                }
            }
        }
        Ok(seen)
    }
    /// Returns true when directory `ancestor` is `desc` itself or an ancestor of
    /// directory `desc`, walking directory `.parent` backlinks in O(depth).
    fn is_dir_ancestor(&self, ancestor: u64, mut desc: u64) -> Result<bool> {
        let limit = self.tree.inodes.len();
        for _ in 0..=limit {
            if desc == ancestor {
                return Ok(true);
            }
            if desc == self.tree.root {
                return Ok(false);
            }
            let node = self.inode(desc)?;
            if node.stat.kind != Kind::Dir
                || node.stat.nlink == 0
                || node.parent == 0
                || node.parent == desc
            {
                return Ok(false);
            }
            desc = node.parent;
        }
        Err(Error::new(libc::EIO, "directory ancestry cycle"))
    }

    /// Collects the quota-root ancestors enclosing `dir` (including `dir`
    /// itself) in bottom-up order, or `None` when ancestry passes through a
    /// detached or non-directory node.
    fn dir_ancestor_quotas(&self, mut dir: u64) -> Result<Option<Vec<u64>>> {
        if self.quotas.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let mut out = Vec::new();
        let limit = self.tree.inodes.len();
        for _ in 0..=limit {
            let node = self.inode(dir)?;
            if node.stat.kind != Kind::Dir {
                return Ok(None);
            }
            if dir != self.tree.root && node.stat.nlink == 0 {
                return Ok(None);
            }
            if self.quotas.contains_key(&dir) {
                out.push(dir);
            }
            if dir == self.tree.root {
                return Ok(Some(out));
            }
            if node.parent == 0 || node.parent == dir {
                return Ok(None);
            }
            dir = node.parent;
        }
        Err(Error::new(libc::EIO, "directory ancestry cycle"))
    }

    /// True when `dir` is enclosed by at least one quota root (or when its
    /// ancestry is detached/unknown and must be treated conservatively).
    fn dir_has_ancestor_quota(&self, mut dir: u64) -> Result<bool> {
        if self.quotas.is_empty() {
            return Ok(false);
        }
        let limit = self.tree.inodes.len();
        for _ in 0..=limit {
            let node = self.inode(dir)?;
            if node.stat.kind != Kind::Dir {
                return Ok(true);
            }
            if dir != self.tree.root && node.stat.nlink == 0 {
                return Ok(true);
            }
            if self.quotas.contains_key(&dir) {
                return Ok(true);
            }
            if dir == self.tree.root {
                return Ok(false);
            }
            if node.parent == 0 || node.parent == dir {
                return Ok(true);
            }
            dir = node.parent;
        }
        Err(Error::new(libc::EIO, "directory ancestry cycle"))
    }

    /// True when moving entries between `old_dir` and `new_dir` crosses a
    /// subtree quota boundary (their enclosing quota-root sets differ or are
    /// indeterminate). Intra-quota renames preserve every quota's byte usage.
    fn dirs_cross_quota_boundary(&self, old_dir: u64, new_dir: u64) -> Result<bool> {
        if self.quotas.is_empty() || old_dir == new_dir {
            return Ok(false);
        }
        Ok(match (
            self.dir_ancestor_quotas(old_dir)?,
            self.dir_ancestor_quotas(new_dir)?,
        ) {
            (Some(old_q), Some(new_q)) => old_q != new_q,
            _ => true,
        })
    }

    /// Single-pass DFS summing `stat.size` over the subtree rooted at `root`
    /// (deduplicating hardlinked non-directories) and testing whether `target`
    /// is reachable under `root`, without allocating a `BTreeSet` for
    /// single-link inodes.
    fn subtree_usage_and_contains(
        &self,
        root: u64,
        target: Option<u64>,
    ) -> Result<(Option<u64>, bool)> {
        let mut todo = vec![root];
        let mut seen_multi = HashSet::<u64>::new();
        let mut visited = 0usize;
        let mut total = Some(0u64);
        let mut found = false;
        while let Some(ino) = todo.pop() {
            let node = self.inode(ino)?;
            if node.stat.kind != Kind::Dir && node.stat.nlink > 1 && !seen_multi.insert(ino) {
                continue;
            }
            visited += 1;
            if visited > self.limits.max_inodes {
                return Err(Error::new(libc::EOVERFLOW, "subtree too large"));
            }
            if target == Some(ino) {
                found = true;
            }
            total = total.and_then(|acc| acc.checked_add(node.stat.size));
            if node.stat.kind == Kind::Dir {
                todo.extend(node.children.values().copied());
            }
        }
        Ok((total, found))
    }

    pub(crate) fn known_subtree_quota_headroom(&self) -> Option<u64> {
        if self.quotas.is_empty() {
            return Some(u64::MAX);
        }
        let headroom = self.subtree_quota_headroom.load(Ordering::Relaxed);
        (headroom != UNKNOWN_SUBTREE_QUOTA_HEADROOM
            && self.tree.inodes.len() <= self.limits.max_inodes)
            .then_some(headroom)
    }

    fn invalidate_subtree_quota_validation(&mut self) {
        *self.subtree_quota_headroom.get_mut() = UNKNOWN_SUBTREE_QUOTA_HEADROOM;
    }

    fn charge_subtree_quota_growth(&mut self, bytes: u64) {
        let headroom = self.subtree_quota_headroom.get_mut();
        if *headroom != UNKNOWN_SUBTREE_QUOTA_HEADROOM {
            // Growth can belong to any number of roots. Debit all of them
            // conservatively, and let the next exact check recover slack.
            *headroom = headroom.saturating_sub(bytes);
        }
    }

    /// Conservatively accounts for unchecked namespace byte growth (symlink or
    /// hardlink inside a quota subtree). Debits certified headroom in O(1) when
    /// it can absorb `bytes`; invalidates only when `bytes` could exceed a
    /// quota limit.
    fn debit_or_invalidate_subtree_quota_headroom(&mut self, bytes: u64) {
        if bytes == 0 || self.quotas.is_empty() {
            return;
        }
        let headroom = self.subtree_quota_headroom.get_mut();
        if *headroom != UNKNOWN_SUBTREE_QUOTA_HEADROOM {
            *headroom = headroom
                .checked_sub(bytes)
                .unwrap_or(UNKNOWN_SUBTREE_QUOTA_HEADROOM);
        }
    }

    fn check_subtree_quota(&self, ino: u64, extra: u64, error: &'static str) -> Result<()> {
        if self
            .known_subtree_quota_headroom()
            .is_some_and(|headroom| extra <= headroom)
        {
            return Ok(());
        }
        let mut minimum = Some(UNKNOWN_SUBTREE_QUOTA_HEADROOM - 1);
        for (&root, &limit) in &self.quotas {
            let (used, affected) = self.subtree_usage_and_contains(root, Some(ino))?;
            if !affected && minimum.is_none() {
                continue;
            }
            let headroom = used.and_then(|used| limit.checked_sub(used));
            if affected && headroom.is_none_or(|headroom| extra > headroom) {
                return Err(Error::new(libc::EDQUOT, error));
            }
            minimum = minimum.zip(headroom).map(|(a, b)| a.min(b));
        }
        self.subtree_quota_headroom.store(
            minimum.unwrap_or(UNKNOWN_SUBTREE_QUOTA_HEADROOM),
            Ordering::Relaxed,
        );
        Ok(())
    }

    fn logical_used_after_resize(&self, ino: u64, new_size: u64) -> Result<u64> {
        let inode = self.inode(ino)?;
        let old = inode.stat.size;
        let extra = new_size.saturating_sub(old);
        let grown = self
            .logical_used()
            .checked_add(extra)
            .filter(|v| *v <= self.limits.logical_bytes)
            .ok_or_else(|| Error::new(libc::EDQUOT, "logical quota exceeded"))?;
        self.check_subtree_quota(ino, extra, "subtree quota exceeded")?;
        if inode.stat.kind == Kind::File {
            grown
                .checked_sub(old.saturating_sub(new_size))
                .ok_or_else(|| Error::new(libc::EIO, "logical file size accounting mismatch"))
        } else {
            Ok(self.logical_file_bytes)
        }
    }
    fn store_overwrite_pack(
        &self,
        staged_refs: &BTreeMap<u64, String>,
        mut bytes: Vec<u8>,
    ) -> Result<String> {
        if self.limits.volatile_packed_writes {
            let mut staged = self.chunks.put_volatile(bytes)?;
            if !self.limits.page_overwrites {
                if let VolatilePut::Pressure(bytes) = staged {
                    let mut live = if self.has_cold_pages()
                        || self.snapshots.values().any(|s| s.tree.inodes.has_cold_pages())
                    {
                        let mut set = BTreeSet::new();
                        for page in self.tree.inodes.pages() {
                            for inode in page.values() {
                                set.extend(inode.chunk_hashes().cloned());
                            }
                        }
                        for d in self.cold_safe_live_pack_digests()? {
                            set.insert(d);
                        }
                        set
                    } else {
                        self.checkpoint_chunks()?.0
                    };
                    self.extend_live_pins(&mut live);
                    self.chunks.prune_volatile(|id| live.contains(id))?;
                    staged = self.chunks.put_volatile(bytes)?;
                }
            }
            bytes = match staged {
                VolatilePut::Stored(id) => return Ok(id),
                VolatilePut::Pressure(bytes) | VolatilePut::Disk(bytes) => bytes,
            };
        }
        let mut reclaimed = false;
        self.store_chunk(&bytes, staged_refs, &mut reclaimed)
    }
    fn grouped_overwrite_index(&self, inode: &Inode, offset: u64, len: usize) -> Option<u64> {
        let extent = offset / CHUNK as u64;
        (self.limits.packed_overwrites
            && self.limits.grouped_overwrites
            && grouped_page_span(offset, len)
            && len <= self.limits.max_request_bytes
            && inode.stat.size.saturating_sub(offset) >= len as u64
            && inode.chunks.contains_key(&extent)
            && !inode.overlays.contains_key(&extent))
        .then_some(offset / OVERLAY_GROUP as u64)
    }
    pub fn prepare_group_overwrite(
        &mut self,
        ino: u64,
        offset: u64,
        len: usize,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<GroupOverwrite>> {
        if !self.limits.grouped_overwrites || !grouped_page_span(offset, len) {
            return Ok(None);
        }
        let (inode, offset) = self.write_target(ino, offset, id, fh)?;
        let Some(group) = self.grouped_overwrite_index(inode, offset, len) else {
            return Ok(None);
        };
        if self.limits.page_overwrites
            && len == OVERLAY_PAGE
            && self
                .page_overlay_replacement(inode, offset, group)
                .is_some()
        {
            return Ok(None);
        }
        let Some(hash) = inode.overlay_groups.get(&group).cloned() else {
            return Ok(None);
        };
        let group_size = group_size(inode.stat.size, group);
        let Some(pin) = self.pin_group_write(hash) else {
            return Ok(None);
        };
        Ok(Some(GroupOverwrite {
            ino,
            offset,
            group_size,
            write_len: len,
            pin,
            chunks: self.chunks.clone(),
        }))
    }

    fn pin_group_write(&mut self, hash: String) -> Option<Arc<GroupWritePin>> {
        let limit = self.limits.max_handles.min(MAX_READ_LEASES);
        if self.group_write_pins.len() >= limit {
            self.group_write_pins.retain(|pin| pin.strong_count() != 0);
            if self.group_write_pins.len() >= limit {
                return None;
            }
        }
        let reservation = self.group_pins.reserve(PINNED_GROUP_BYTES).ok()?;
        let pin = Arc::new(GroupWritePin {
            hash,
            _reservation: reservation,
        });
        self.group_write_pins.push(Arc::downgrade(&pin));
        Some(pin)
    }
    /// None means the group changed during the fetch and no write was published.
    pub fn commit_group_overwrite(
        &mut self,
        prepared: LoadedGroupOverwrite,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<usize>> {
        let LoadedGroupOverwrite { target, pack } = prepared;
        let (inode, offset) = self.write_target(target.ino, target.offset, id, fh)?;
        let Some(group) = self.grouped_overwrite_index(inode, offset, target.write_len) else {
            return Ok(None);
        };
        if offset != target.offset
            || !Arc::ptr_eq(&self.chunks, &target.chunks)
            || group_size(inode.stat.size, group) != target.group_size
            || inode.overlay_groups.get(&group) != Some(&target.pin.hash)
        {
            return Ok(None);
        }
        self.logical_used_after_resize(target.ino, inode.stat.size)?;
        let hash = self.store_overwrite_pack(&inode.chunks, pack?)?;
        self.publish_group_overwrite(target.ino, group, hash, offset, target.write_len, 0)?;
        Ok(Some(target.write_len))
    }
    fn publish_group_overwrite(
        &mut self,
        ino: u64,
        group: u64,
        hash: String,
        offset: u64,
        len: usize,
        additional: usize,
    ) -> Result<()> {
        let write_mtime = self.active_write_mtime;
        let inode = self.mutable(ino)?;
        let groups = Arc::make_mut(&mut inode.overlay_groups);
        let mut removed = 0;
        for key in page_key(offset)..=page_key(offset + (len - 1) as u64) {
            removed += usize::from(groups.remove(&key).is_some());
        }
        groups.insert(group, hash);
        inode.touched_with_mtime(write_mtime);
        self.group_entries = self.group_entries + additional - removed;
        self.changed();
        if additional != 0 {
            self.remember_group_donor(ino, group / GROUPS_PER_EXTENT);
        }
        Ok(())
    }

    fn page_overlay_replacement(&self, inode: &Inode, offset: u64, group: u64) -> Option<bool> {
        let key = page_key(offset);
        let first = page_key(group * OVERLAY_GROUP as u64);
        let full_pages = (group_size(inode.stat.size, group) / OVERLAY_PAGE) as u64;
        let supersedes_group = inode.overlay_groups.contains_key(&group)
            && (first..first + full_pages)
                .all(|page| page == key || inode.overlay_groups.contains_key(&page));
        // Leave the last quarter of reference capacity to 16 KiB groups.
        // Replacing an existing reference is always eligible at this watermark.
        let limit = self.group_entry_limit();
        let grows = !supersedes_group && !inode.overlay_groups.contains_key(&key);
        (!grows || (self.group_entries as u64) < limit - limit / 4).then_some(supersedes_group)
    }

    fn try_write_page_overlay(
        &mut self,
        ino: u64,
        offset: u64,
        data: &[u8],
        size: u64,
        logical_file_bytes: u64,
    ) -> Result<bool> {
        let inode = self.inode(ino)?;
        let extent = offset / CHUNK as u64;
        let needs_base = !inode.chunks.contains_key(&extent);
        // A page at the start of an empty extent is already stored as a short
        // base by the ordinary writer. Legacy extent overlays must be merged.
        if (needs_base && offset % CHUNK as u64 == 0) || inode.overlays.contains_key(&extent) {
            return Ok(false);
        }
        let group = offset / OVERLAY_GROUP as u64;
        let Some(supersedes_group) = self.page_overlay_replacement(inode, offset, group) else {
            return Ok(false);
        };
        let layout_changed = needs_base || size != inode.stat.size;
        let bytes = Self::raw_page_buffer(data)?;
        let staged = if needs_base {
            // Readers zero-fill beyond a short base. Protect the zero seed
            // from disk-pressure GC until the page is also ready to publish.
            let seed = digest(&[0]);
            let base = if self.durable_chunks.contains(&seed) {
                // Do not re-admit a cold durable seed as dirty volatile data.
                Ok(seed)
            } else {
                self.store_overwrite_pack(&inode.chunks, Self::raw_page_buffer(&[0])?)
            };
            base.and_then(|base| {
                let mut refs = BTreeMap::from([(extent, base)]);
                let hash = self.store_overwrite_pack(&refs, bytes)?;
                Ok((hash, refs.remove(&extent)))
            })
        } else {
            self.store_overwrite_pack(&inode.chunks, bytes)
                .map(|hash| (hash, None))
        };
        let (hash, new_base) = match staged {
            // On a tight physical disk the ordinary short extent may still
            // fit as one object. Its GC may reclaim an unpublished seed.
            Err(error) if layout_changed && error.code == libc::ENOSPC => return Ok(false),
            result => result?,
        };
        let layout = layout_changed.then_some(PageLayoutUpdate {
            new_base,
            size,
            logical_file_bytes,
        });
        self.publish_page_overlay(ino, offset, group, hash, supersedes_group, layout)?;
        Ok(true)
    }

    fn raw_page_target(
        &self,
        ino: u64,
        offset: u64,
        len: usize,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<(u64, u64, bool)>> {
        if !self.limits.page_overwrites || len != OVERLAY_PAGE {
            return Ok(None);
        }
        let (inode, offset) = self.write_target(ino, offset, id, fh)?;
        let Some(group) = self.grouped_overwrite_index(inode, offset, len) else {
            return Ok(None);
        };
        let Some(supersedes_group) = self.page_overlay_replacement(inode, offset, group) else {
            return Ok(None);
        };
        self.logical_used_after_resize(ino, inode.stat.size)?;
        Ok(Some((offset, group, supersedes_group)))
    }

    fn raw_page_buffer(data: &[u8]) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(data.len())
            .map_err(|_| Error::new(libc::ENOMEM, "raw page staging buffer"))?;
        bytes.extend_from_slice(data);
        Ok(bytes)
    }

    /// Attempt an in-place batch page without disk I/O or cache eviction.
    /// None leaves namespace state untouched for the ordinary write path.
    pub fn try_write_raw_hot_page(
        &mut self,
        ino: u64,
        offset: u64,
        data: &[u8],
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<usize>> {
        // Let the ordinary writer rebuild unknown quota validation outside the
        // shared batch window.
        if !self.limits.volatile_packed_writes || self.known_subtree_quota_headroom().is_none() {
            return Ok(None);
        }
        let Some((offset, group, supersedes_group)) =
            self.raw_page_target(ino, offset, data.len(), id, fh)?
        else {
            return Ok(None);
        };
        let Some(hash) = self.chunks.try_put_hot_volatile(data, digest(data))? else {
            return Ok(None);
        };
        self.publish_page_overlay(ino, offset, group, hash, supersedes_group, None)?;
        Ok(Some(OVERLAY_PAGE))
    }

    pub fn begin_raw_page_write(
        &mut self,
        ino: u64,
        offset: u64,
        data: &[u8],
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<RawPageWrite> {
        let Some((offset, group, supersedes_group)) =
            self.raw_page_target(ino, offset, data.len(), id, fh)?
        else {
            return Ok(RawPageWrite::Fallback);
        };
        let hash = digest(data);
        let mut bytes = Self::raw_page_buffer(data)?;
        if self.limits.volatile_packed_writes {
            bytes = match self.chunks.put_volatile_hashed(bytes, hash.clone())? {
                VolatilePut::Stored(hash) => {
                    self.publish_page_overlay(ino, offset, group, hash, supersedes_group, None)?;
                    return Ok(RawPageWrite::Finished(OVERLAY_PAGE));
                }
                VolatilePut::Pressure(bytes) | VolatilePut::Disk(bytes) => bytes,
            };
        }
        // Keep just the durable proof for this digest, not an old root index.
        let durable = self.durable_chunks.contains(&hash);
        let Some(pin) = self.pin_group_write(hash) else {
            return Ok(RawPageWrite::Fallback);
        };
        Ok(RawPageWrite::Spill(PageSpill {
            ino,
            offset,
            bytes: Some(bytes),
            pin,
            chunks: self.chunks.clone(),
            durable,
        }))
    }

    pub fn raw_page_spill_window_needed(&self) -> Result<bool> {
        if !self.limits.page_overwrites {
            return Ok(false);
        }
        if !self.limits.volatile_packed_writes {
            return Ok(true);
        }
        self.chunks.volatile_page_full()
    }

    /// Prepare a full page for ordered publication after a batch has staged its bytes.
    pub fn prepare_raw_batch_page_write(
        &mut self,
        ino: u64,
        offset: u64,
        data: &[u8],
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<PageSpill>> {
        let Some((offset, _, _)) = self.raw_page_target(ino, offset, data.len(), id, fh)? else {
            return Ok(None);
        };
        let hash = digest(data);
        let durable = self.durable_chunks.contains(&hash);
        let Some(pin) = self.pin_group_write(hash) else {
            return Ok(None);
        };
        let bytes = Self::raw_page_buffer(data)?;
        let bytes = if self.limits.volatile_packed_writes {
            match self.chunks.put_volatile_hashed(bytes, pin.hash.clone())? {
                VolatilePut::Stored(_) => None,
                VolatilePut::Pressure(bytes) | VolatilePut::Disk(bytes) => Some(bytes),
            }
        } else {
            Some(bytes)
        };
        Ok(Some(PageSpill {
            ino,
            offset,
            bytes,
            pin,
            chunks: self.chunks.clone(),
            durable,
        }))
    }

    /// None leaves the namespace untouched and lets the caller use the original write path.
    pub fn commit_raw_page_spill(
        &mut self,
        staged: StoredPageSpill,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<usize>> {
        let StoredPageSpill { target, result } = staged;
        if !self.limits.page_overwrites || !Arc::ptr_eq(&self.chunks, &target.chunks) {
            return Ok(None);
        }
        let (inode, offset) = self.write_target(target.ino, target.offset, id, fh)?;
        if offset != target.offset {
            return Ok(None);
        }
        let Some(group) = self.grouped_overwrite_index(inode, offset, OVERLAY_PAGE) else {
            return Ok(None);
        };
        let Some(supersedes_group) = self.page_overlay_replacement(inode, offset, group) else {
            return Ok(None);
        };
        self.logical_used_after_resize(target.ino, inode.stat.size)?;
        let hash = match result {
            Ok(hash) => hash,
            // The ordinary writer owns orphan collection and disk-pressure eviction.
            Err(error) if error.code == libc::ENOSPC => return Ok(None),
            Err(error) => return Err(error),
        };
        self.publish_page_overlay(target.ino, offset, group, hash, supersedes_group, None)?;
        Ok(Some(OVERLAY_PAGE))
    }

    /// Publish a page from a verified data-peer receipt after its pack PUT.
    pub fn commit_peer_page(
        &mut self,
        ino: u64,
        offset: u64,
        id: &Identity,
        fh: Option<u64>,
        hash: &str,
        pack: &str,
        page_index: usize,
    ) -> Result<Option<usize>> {
        if !self.limits.checkpoint_group_packs {
            return Ok(None);
        }
        let Some((effective_offset, group, supersedes_group)) =
            self.raw_page_target(ino, offset, OVERLAY_PAGE, id, fh)?
        else {
            return Ok(None);
        };
        if effective_offset != offset {
            return Ok(None);
        }
        let pack_offset = page_index
            .checked_mul(OVERLAY_PAGE)
            .filter(|offset| *offset < CHUNK)
            .ok_or_else(|| Error::new(libc::EINVAL, "invalid peer page location"))?;
        let location = PackedLocation {
            pack: pack.to_owned(),
            offset: pack_offset as u32,
            len: OVERLAY_PAGE as u32,
        };
        if !self.chunks.register_durable_page(
            hash,
            location,
            self.limits.metadata_bytes as usize / PACK_LOCATION_BYTES,
        )? {
            return Ok(None);
        }
        self.publish_page_overlay(ino, offset, group, hash.to_owned(), supersedes_group, None)?;
        Ok(Some(OVERLAY_PAGE))
    }

    fn publish_page_overlay(
        &mut self,
        ino: u64,
        offset: u64,
        group: u64,
        hash: String,
        supersedes_group: bool,
        layout: Option<PageLayoutUpdate>,
    ) -> Result<()> {
        let key = page_key(offset);
        let write_mtime = self.active_write_mtime;
        let inode = self.mutable(ino)?;
        let layout_usage = layout.map(|update| {
            if let Some(base) = update.new_base {
                let idx = offset / CHUNK as u64;
                Arc::make_mut(&mut inode.chunks).insert(idx, base);
                if inode.packed_chunks.contains_key(&idx) {
                    Arc::make_mut(&mut inode.packed_chunks).remove(&idx);
                }
            }
            let growth = update.size.saturating_sub(inode.stat.size);
            inode.stat.size = update.size;
            (update.logical_file_bytes, growth)
        });
        let groups = Arc::make_mut(&mut inode.overlay_groups);
        let additional = usize::from(!groups.contains_key(&key));
        let removed = usize::from(supersedes_group);
        if supersedes_group {
            groups.remove(&group);
        }
        groups.insert(key, hash);
        inode.touched_with_mtime(write_mtime);
        let linked = inode.stat.nlink != 0;
        self.group_entries = self.group_entries + additional - removed;
        if let Some((logical_file_bytes, growth)) = layout_usage {
            self.logical_file_bytes = logical_file_bytes;
            self.charge_subtree_quota_growth(growth);
            // A page delta cannot express a new base or inode size.
            self.changed();
        } else if self.limits.checkpoint_page_deltas && linked {
            if let Some(edits) = &mut self.page_edits {
                if edits.len() < checkpoint_delta::MAX_PAGES || edits.contains_key(&(ino, key)) {
                    *edits.entry((ino, key)).or_default() |= supersedes_group;
                } else {
                    self.page_edits = None;
                }
            }
            self.advance_generation();
        } else {
            self.changed();
        }
        Ok(())
    }
    fn group_entry_limit(&self) -> u64 {
        let cost = if self.limits.checkpoint_group_packs {
            GROUP_PACK_METADATA_BYTES
        } else {
            GROUP_METADATA_BYTES
        };
        self.limits.metadata_bytes / cost
    }

    fn group_budget_allows(&self, additional: usize) -> bool {
        additional == 0
            || self.group_entries.saturating_add(additional) as u64 <= self.group_entry_limit()
    }

    pub fn group_overwrite_stats(&self) -> GroupOverwriteStats {
        GroupOverwriteStats {
            references: self.group_entries,
            limit: self.group_entry_limit(),
            ..self.group_stats
        }
    }

    fn seed_group_donors(&mut self) {
        self.group_donors.clear();
        self.group_donor_cursor = (self.group_donor_limit != 0).then_some((0, 0));
        // Recovery already traverses the namespace and performs no donor I/O.
        self.fill_group_donors(usize::MAX);
    }

    fn fill_group_donors(&mut self, mut steps: usize) {
        let Some((first_ino, first_group)) = self.group_donor_cursor else {
            return;
        };
        for (&ino, inode) in self.tree.inodes.range(first_ino..) {
            let mut next = if ino == first_ino { first_group } else { 0 };
            if steps == 0 {
                self.group_donor_cursor = Some((ino, next));
                return;
            }
            steps -= 1;
            while let Some((&group, _)) = inode.overlay_groups.range(next..PAGE_TAG).next() {
                if steps == 0 || self.group_donors.len() == self.group_donor_limit {
                    self.group_donor_cursor = Some((ino, next));
                    return;
                }
                steps -= 1;
                let extent = group / GROUPS_PER_EXTENT;
                if !self.group_donors.contains(&(ino, extent))
                    && inode
                        .overlay_groups
                        .range(group_range(extent, 0, CHUNK))
                        .take(GROUP_DONOR_MIN_REFS)
                        .count()
                        == GROUP_DONOR_MIN_REFS
                {
                    self.group_donors.push_back((ino, extent));
                }
                next = (extent + 1) * GROUPS_PER_EXTENT;
            }
        }
        self.group_donor_cursor = None;
    }

    fn remember_group_donor(&mut self, ino: u64, extent: u64) {
        if self.group_donor_limit == 0 {
            return;
        }
        if self.group_donors.len() == self.group_donor_limit {
            self.group_donor_cursor
                .get_or_insert((ino, extent * GROUPS_PER_EXTENT));
            return;
        }
        if !self.group_donors.contains(&(ino, extent))
            && self.tree.inodes[&ino]
                .overlay_groups
                .range(group_range(extent, 0, CHUNK))
                .take(GROUP_DONOR_MIN_REFS)
                .count()
                == GROUP_DONOR_MIN_REFS
        {
            self.group_donors.push_back((ino, extent));
        }
    }

    fn requeue_group_donor(&mut self, donor: (u64, u64)) {
        if self.group_donors.len() < self.group_donor_limit && !self.group_donors.contains(&donor) {
            self.group_donors.push_back(donor);
        }
    }

    fn donor_layout_eligible(inode: &Inode, extent: u64) -> bool {
        inode.stat.nlink != 0
            && Self::extent_size(inode.stat.size, extent) == CHUNK
            && inode.chunks.contains_key(&extent)
            && !inode.overlays.contains_key(&extent)
            && inode
                .overlay_groups
                .range(page_range(extent, 0, CHUNK))
                .next()
                .is_none()
            && inode
                .overlay_groups
                .range(group_range(extent, 0, CHUNK))
                .take(GROUP_DONOR_MIN_REFS)
                .count()
                == GROUP_DONOR_MIN_REFS
    }

    fn donor_layout_unshared(inode: &Arc<Inode>) -> bool {
        Arc::strong_count(inode) == 1
            && Arc::strong_count(&inode.chunks) == 1
            && Arc::strong_count(&inode.overlay_groups) == 1
    }

    fn take_group_donor(&mut self, target: (u64, u64)) -> Option<(u64, u64)> {
        if self.group_donors.is_empty() {
            self.fill_group_donors(GROUP_DONOR_REFILL_STEPS);
        }
        for _ in 0..self.group_donors.len().min(GROUP_DONOR_PROBES) {
            let (ino, extent) = self.group_donors.pop_front()?;
            let Some(inode) = self.tree.inodes.get(&ino) else {
                continue;
            };
            if !Self::donor_layout_eligible(inode, extent) {
                continue;
            }
            // Avoid cloning an unrelated large map for a pinned view, a
            // captured checkpoint, or a shared clone. Such hints may retry.
            if (ino, extent) == target || !Self::donor_layout_unshared(inode) {
                self.requeue_group_donor((ino, extent));
                continue;
            }
            return Some((ino, extent));
        }
        None
    }

    fn publish_group_donor(&mut self, ino: u64, extent: u64, hash: String) {
        let inode = self
            .mutable(ino)
            .expect("validated donor is live under the namespace lock");
        Arc::make_mut(&mut inode.chunks).insert(extent, hash);
        if inode.packed_chunks.contains_key(&extent) {
            Arc::make_mut(&mut inode.packed_chunks).remove(&extent);
        }
        if inode.chunk_valid_lens.contains_key(&extent) {
            Arc::make_mut(&mut inode.chunk_valid_lens).remove(&extent);
        }
        let removed = remove_groups(&mut inode.overlay_groups, extent, extent);
        inode.generation = inode.generation.saturating_add(1);
        self.group_entries -= removed;
        self.group_stats.compacted_extents += 1;
        self.group_stats.reclaimed_references += removed as u64;
        self.changed();
    }

    fn compact_group_donor(&mut self, target: (u64, u64)) {
        let Some((ino, extent)) = self.take_group_donor(target) else {
            return;
        };
        let inode = &self.tree.inodes[&ino];
        let hash = (|| -> Result<String> {
            let mut block = Vec::new();
            block
                .try_reserve_exact(CHUNK)
                .map_err(|_| Error::new(libc::ENOMEM, "group compaction block allocation"))?;
            block.resize(CHUNK, 0);
            Self::copy_legacy_extent(
                &self.chunks,
                &ReadLayout::from(inode.as_ref()),
                extent,
                0,
                &mut block,
            )?;
            self.chunks
                .put_for_write(&block, &digest(&block), &self.durable_chunks)
        })();
        if let Ok(hash) = hash {
            self.publish_group_donor(ino, extent, hash);
        } else {
            self.group_stats.compaction_failures += 1;
        }
    }

    fn group_pressure_target(
        &self,
        ino: u64,
        offset: u64,
        len: usize,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<u64>> {
        let (inode, offset) = self.write_target(ino, offset, id, fh)?;
        let Some(group) = self.grouped_overwrite_index(inode, offset, len) else {
            return Ok(None);
        };
        let additional = usize::from(!inode.overlay_groups.contains_key(&group));
        let superseded = inode
            .overlay_groups
            .range(page_key(offset)..=page_key(offset + (len - 1) as u64))
            .count();
        if self.group_budget_allows(additional.saturating_sub(superseded)) {
            return Ok(None);
        }
        self.logical_used_after_resize(ino, inode.stat.size)?;
        Ok(Some(offset / CHUNK as u64))
    }

    pub fn prepare_raw_group_compaction(
        &mut self,
        ino: u64,
        offset: u64,
        len: usize,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<PreparedGroupCompaction>> {
        if self.group_donor_reads.is_none() {
            return Ok(None);
        }
        let Some(target_extent) = self.group_pressure_target(ino, offset, len, id, fh)? else {
            return Ok(None);
        };
        let Some(slot) = self.reserve_group_extent_read() else {
            return Ok(None);
        };
        let Some((donor, extent)) = self.take_group_donor((ino, target_extent)) else {
            return Ok(None);
        };
        let plan = self.pin_group_extent(donor, extent, slot);
        if plan.is_none() {
            self.requeue_group_donor((donor, extent));
        }
        Ok(plan)
    }

    fn reserve_group_extent_read(&mut self) -> Option<Reservation> {
        let slot = self.group_donor_reads.as_ref()?.reserve(1).ok()?;
        self.admit_read_lease().ok()?;
        Some(slot)
    }

    fn pin_group_extent(
        &mut self,
        ino: u64,
        extent: u64,
        slot: Reservation,
    ) -> Option<PreparedGroupCompaction> {
        let inode = self.tree.inodes.get(&ino)?;
        let base = inode.chunks.get(&extent)?;
        let groups = inode.overlay_groups.range(group_range(extent, 0, CHUNK));
        let group_pin = self.reserve_group_pin(groups.clone().count() + 1).ok()?;
        // Pin only this extent's digests. Holding entire live index maps
        // would add unrelated copy-on-write allocations while the read waits.
        let valid_lens = match inode.chunk_valid_lens.get(&extent) {
            Some(&v) => Arc::new(BTreeMap::from([(extent, v)])),
            None => Arc::default(),
        };
        let packed = match inode.packed_chunks.get(&extent) {
            Some(loc) => Arc::new(BTreeMap::from([(extent, loc.clone())])),
            None => Arc::default(),
        };
        let layout = ReadLayout {
            file_size: inode.stat.size,
            bases: Arc::new(BTreeMap::from([(extent, base.clone())])),
            packed,
            valid_lens,
            overlays: Arc::default(),
            groups: Arc::new(groups.map(|(&key, hash)| (key, hash.clone())).collect()),
        };
        let pin = Arc::new(PinnedRead {
            ino,
            layout,
            _group_pin: group_pin,
            chunks: self.chunks.clone(),
            offset: extent * CHUNK as u64,
            size: CHUNK,
        });
        self.read_leases.push(Arc::downgrade(&pin));
        Some(PreparedGroupCompaction {
            extent,
            lease: ReadLease(pin),
            _slot: slot,
        })
    }

    pub fn prepare_raw_group_fallback<'a>(
        &mut self,
        ino: u64,
        offset: u64,
        data: &'a [u8],
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<PreparedGroupFallback<'a>>> {
        let Ok(data) = <&[u8; OVERLAY_PAGE]>::try_from(data) else {
            return Ok(None);
        };
        let Some(extent) = self.group_fallback_target(ino, offset, id, fh)? else {
            return Ok(None);
        };
        self.logical_used_after_resize(ino, self.inode(ino)?.stat.size)?;
        let Some(slot) = self.reserve_group_extent_read() else {
            return Ok(None);
        };
        Ok(self
            .pin_group_extent(ino, extent, slot)
            .map(|plan| PreparedGroupFallback { plan, offset, data }))
    }

    fn group_fallback_target(
        &self,
        ino: u64,
        offset: u64,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<u64>> {
        if self.group_donor_reads.is_none()
            || self.limits.page_overwrites
            || offset % OVERLAY_PAGE as u64 != 0
            // Small synthesized extents may use the original volatile
            // short-base path. Exclude those offsets before loading a base.
            || (self.limits.volatile_raw_extents
                && offset % CHUNK as u64 + OVERLAY_PAGE as u64 <= MAX_VOLATILE_SHORT_BASE as u64)
            || fh
                .and_then(|handle| self.handles.get(&handle))
                .is_some_and(|handle| handle.flags & libc::O_APPEND != 0)
        {
            return Ok(None);
        }
        let Some(extent) = self.group_pressure_target(ino, offset, OVERLAY_PAGE, id, fh)? else {
            return Ok(None);
        };
        let inode = self.inode(ino)?;
        // A v4 writer can read older v5 tagged pages. Keep their existing
        // fallback rather than omitting them from this scoped group lease.
        Ok((Self::extent_size(inode.stat.size, extent) == CHUNK
            && inode
                .overlay_groups
                .range(page_range(extent, 0, CHUNK))
                .next()
                .is_none())
        .then_some(extent))
    }

    pub fn commit_raw_group_fallback(
        &mut self,
        loaded: LoadedGroupFallback,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<usize>> {
        let LoadedGroupFallback {
            plan,
            offset,
            block,
        } = loaded;
        let Some((block, hash)) = block else {
            return Ok(None);
        };
        let pin = &plan.lease.0;
        let ino = pin.ino;
        let extent = plan.extent;
        if self.group_fallback_target(ino, offset, id, fh)? != Some(extent) {
            return Ok(None);
        }
        let inode = self.inode(ino)?;
        if !self.matches_pinned_group_extent(&plan, inode) {
            return Ok(None);
        }
        let size = inode.stat.size;
        let logical_file_bytes = self.logical_used_after_resize(ino, size)?;
        // Do not run collection or eviction in this optional path. The
        // ordinary writer retains its original disk-pressure behavior.
        let Ok(hash) = self
            .chunks
            .put_for_write(&block, &hash, &self.durable_chunks)
        else {
            return Ok(None);
        };
        self.publish_full_extent(ino, pin.offset, size, logical_file_bytes, hash)?;
        self.group_stats.budget_misses += 1;
        self.group_stats.full_fallbacks += 1;
        Ok(Some(OVERLAY_PAGE))
    }

    fn matches_pinned_group_extent(&self, plan: &PreparedGroupCompaction, inode: &Inode) -> bool {
        let pin = &plan.lease.0;
        let extent = plan.extent;
        // Only this extent's immutable objects determine its bytes. A write
        // to another extent may advance the inode generation independently.
        Arc::ptr_eq(&self.chunks, &pin.chunks)
            && inode.stat.size == pin.layout.file_size
            && inode.chunks.get(&extent) == pin.layout.bases.get(&extent)
            && inode.chunk_valid_lens.get(&extent) == pin.layout.valid_lens.get(&extent)
            && inode
                .overlay_groups
                .range(group_range(extent, 0, CHUNK))
                .eq(pin.layout.groups.iter())
    }

    pub fn commit_raw_group_compaction(
        &mut self,
        loaded: LoadedGroupCompaction,
        ino: u64,
        offset: u64,
        len: usize,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<()> {
        let LoadedGroupCompaction { plan, block } = loaded;
        let donor = plan.lease.0.ino;
        let extent = plan.extent;
        let Ok((block, hash)) = block else {
            self.group_stats.compaction_failures += 1;
            return Ok(());
        };
        let target = self.group_pressure_target(ino, offset, len, id, fh)?;
        if target.is_none() || target.map(|extent| (ino, extent)) == Some((donor, extent)) {
            self.requeue_group_donor((donor, extent));
            return Ok(());
        }
        let Some(inode) = self.tree.inodes.get(&donor) else {
            return Ok(());
        };
        if !Self::donor_layout_eligible(inode, extent)
            || !self.matches_pinned_group_extent(&plan, inode)
        {
            self.remember_group_donor(donor, extent);
            return Ok(());
        }
        if !Self::donor_layout_unshared(inode) {
            self.requeue_group_donor((donor, extent));
            return Ok(());
        }
        // Cold backing reads and hashing are complete. Admit one local cache
        // write without sweeping the namespace or evicting durable objects.
        if let Ok(hash) = self
            .chunks
            .put_for_write(&block, &hash, &self.durable_chunks)
        {
            self.group_stats.budget_misses += 1;
            self.publish_group_donor(donor, extent, hash);
        } else {
            self.group_stats.compaction_failures += 1;
        }
        Ok(())
    }

    pub fn with_write_mtime<T>(
        &mut self,
        mtime: crate::model::WriteMtime,
        f: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let prev = std::mem::replace(&mut self.active_write_mtime, mtime);
        let out = f(self);
        self.active_write_mtime = prev;
        out
    }

    pub fn write(
        &mut self,
        ino: u64,
        offset: u64,
        data: &[u8],
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<usize> {
        self.write_impl(ino, offset, data, id, fh, true)
    }

    pub fn write_without_group_compaction(
        &mut self,
        ino: u64,
        offset: u64,
        data: &[u8],
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<usize> {
        self.write_impl(ino, offset, data, id, fh, false)
    }

    fn write_impl(
        &mut self,
        ino: u64,
        offset: u64,
        data: &[u8],
        id: &Identity,
        fh: Option<u64>,
        compact_in_lock: bool,
    ) -> Result<usize> {
        if data.len() > self.limits.max_request_bytes {
            return Err(Error::new(libc::EFBIG, "write exceeds bound"));
        }
        let (n, offset) = self.write_target(ino, offset, id, fh)?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::new(libc::EFBIG, "file offset overflow"))?;
        if data.is_empty() {
            return Ok(0);
        }
        let size = n.stat.size.max(end);
        let growth = size - n.stat.size;
        let logical_file_bytes = self.logical_used_after_resize(ino, size)?;
        let first_index = offset / CHUNK as u64;
        if self.limits.page_overwrites
            && data.len() == OVERLAY_PAGE
            && offset % OVERLAY_PAGE as u64 == 0
            && self.try_write_page_overlay(ino, offset, data, size, logical_file_bytes)?
        {
            return Ok(data.len());
        }
        let n = self.inode(ino)?;
        if let Some(group) = self.grouped_overwrite_index(n, offset, data.len()) {
            let existing = n.overlay_groups.get(&group);
            let additional = usize::from(existing.is_none());
            let superseded = n
                .overlay_groups
                .range(page_key(offset)..=page_key(end - 1))
                .count();
            let growth = additional.saturating_sub(superseded);
            if !self.group_budget_allows(growth) {
                self.group_stats.budget_misses += 1;
                if compact_in_lock {
                    self.compact_group_donor((ino, first_index));
                }
            }
            if self.group_budget_allows(growth) {
                let n = self.inode(ino)?;
                let pack = replace_group_pages(
                    &self.chunks,
                    n.overlay_groups.get(&group),
                    group_size(n.stat.size, group),
                    offset,
                    data,
                )?;
                let hash = self.store_overwrite_pack(&n.chunks, pack)?;
                self.publish_group_overwrite(ino, group, hash, offset, data.len(), additional)?;
                return Ok(data.len());
            }
            self.group_stats.full_fallbacks += 1;
        } else if self.limits.packed_overwrites
            && data.len() == OVERLAY_PAGE
            && offset % OVERLAY_PAGE as u64 == 0
            && end <= n.stat.size
            && n.chunks.contains_key(&first_index)
            && !has_group_overlay(n, first_index, 0, CHUNK)
        {
            let legacy = n.overlays.get(&first_index);
            let page = ((offset % CHUNK as u64) / OVERLAY_PAGE as u64) as u8;
            if let Some(pack) = replace_overwrite_pages(
                &self.chunks,
                legacy,
                Self::extent_size(n.stat.size, first_index),
                page,
                data,
            )? {
                let hash = self.store_overwrite_pack(&n.chunks, pack)?;
                let write_mtime = self.active_write_mtime;
                let inode = self.mutable(ino)?;
                Arc::make_mut(&mut inode.overlays).insert(first_index, hash);
                inode.touched_with_mtime(write_mtime);
                self.changed();
                return Ok(data.len());
            }
        }
        // Replace the full extent when a pack fills or its index budget is exhausted.
        let n = self.inode(ino)?;
        let mut map = (*n.chunks).clone();
        let mut reclaimed = false;
        let mut pos = 0;
        while pos < data.len() {
            let absolute = offset + pos as u64;
            let index = absolute / CHUNK as u64;
            let inside = (absolute % CHUNK as u64) as usize;
            let take = (CHUNK - inside).min(data.len() - pos);
            let part = &data[pos..pos + take];
            let hash = if take == CHUNK {
                self.store_chunk(part, &map, &mut reclaimed)?
            } else {
                let block_end = (size - index * CHUNK as u64).min(CHUNK as u64) as usize;
                let mut block = self.extent_bytes(n, index, block_end)?;
                let length = block.len().max(inside + take);
                let mut short =
                    self.limits.volatile_raw_extents && length <= MAX_VOLATILE_SHORT_BASE;
                // Count at least a page per resident digest to bound the
                // number of tiny immutable versions in the same cache.
                if short
                    && block
                        .try_reserve_exact(length.max(OVERLAY_PAGE) - block.len())
                        .is_err()
                {
                    block
                        .try_reserve_exact(length - block.len())
                        .map_err(|_| Error::new(libc::ENOMEM, "short base staging buffer"))?;
                    short = false;
                }
                block.resize(length, 0);
                block[inside..inside + take].copy_from_slice(part);
                if short {
                    self.store_short_base(block, &map, &mut reclaimed)?
                } else {
                    self.store_chunk(&block, &map, &mut reclaimed)?
                }
            };
            map.insert(index, hash);
            pos += take;
        }
        let write_mtime = self.active_write_mtime;
        let n = self.mutable(ino)?;
        n.chunks = Arc::new(map);
        let last_index = (end - 1) / CHUNK as u64;
        if !n.packed_chunks.is_empty() {
            let packed = Arc::make_mut(&mut n.packed_chunks);
            for index in first_index..=last_index {
                packed.remove(&index);
            }
        }
        if !n.chunk_valid_lens.is_empty() {
            let lens = Arc::make_mut(&mut n.chunk_valid_lens);
            for index in first_index..=last_index {
                lens.remove(&index);
            }
        }
        if !n.overlays.is_empty() {
            let overlays = Arc::make_mut(&mut n.overlays);
            for index in first_index..=last_index {
                overlays.remove(&index);
            }
        }
        let removed = remove_groups(&mut n.overlay_groups, first_index, last_index);
        n.stat.size = size;
        n.touched_with_mtime(write_mtime);
        self.group_entries -= removed;
        self.logical_file_bytes = logical_file_bytes;
        self.charge_subtree_quota_growth(growth);
        self.changed();
        Ok(data.len())
    }

    pub fn prepare_raw_extent_write<'a>(
        &mut self,
        ino: u64,
        offset: u64,
        data: RawExtentData<'a>,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<PreparedRawExtentWrite<'a>>> {
        let Some(size) = self.raw_extent_target(ino, offset, id, fh)? else {
            return Ok(None);
        };
        self.logical_used_after_resize(ino, size)?;
        let durable = self.durable_chunks.contains(&data.hash);
        let Some(pin) = self.pin_group_write(data.hash) else {
            return Ok(None);
        };
        Ok(Some(PreparedRawExtentWrite {
            target: RawExtentTarget {
                ino,
                offset,
                pin,
                chunks: self.chunks.clone(),
            },
            bytes: data.bytes,
            durable,
            volatile: self.limits.volatile_raw_extents,
        }))
    }

    /// Publish a complete overwrite against the current inode and quota state.
    /// None leaves metadata unchanged and hands recovery to the ordinary writer.
    pub fn commit_raw_extent_write(
        &mut self,
        staged: StoredRawExtentWrite,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<usize>> {
        let StoredRawExtentWrite { target, result } = staged;
        if !Arc::ptr_eq(&self.chunks, &target.chunks) {
            return Ok(None);
        }
        let Some(size) = self.raw_extent_target(target.ino, target.offset, id, fh)? else {
            return Ok(None);
        };
        let logical_file_bytes = self.logical_used_after_resize(target.ino, size)?;
        let hash = match result {
            Ok((hash, _)) => hash,
            // The ordinary writer owns orphan collection and disk-pressure eviction.
            Err(error) if error.code == libc::ENOSPC => return Ok(None),
            Err(error) => return Err(error),
        };
        self.publish_full_extent(target.ino, target.offset, size, logical_file_bytes, hash)
            .map(Some)
    }

    fn raw_extent_target(
        &self,
        ino: u64,
        offset: u64,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<Option<u64>> {
        if offset % CHUNK as u64 != 0 {
            return Ok(None);
        }
        if self.limits.max_request_bytes < CHUNK {
            return Err(Error::new(libc::EFBIG, "write exceeds bound"));
        }
        let (inode, _) = self.write_target(ino, offset, id, fh)?;
        if fh.is_some_and(|handle| self.handles[&handle].flags & libc::O_APPEND != 0) {
            return Ok(None);
        }
        let end = offset
            .checked_add(CHUNK as u64)
            .ok_or_else(|| Error::new(libc::EFBIG, "file offset overflow"))?;
        Ok(Some(inode.stat.size.max(end)))
    }

    /// Publish the immutable full extent described by an already-validated
    /// peer receipt. Durability is handled by the normal checkpoint barrier.
    pub fn commit_peer_extent(
        &mut self,
        ino: u64,
        offset: u64,
        hash: &str,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<usize> {
        if !self.chunks.backend().staged_writes() {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "peer write staging is disabled",
            ));
        }
        if self.limits.max_request_bytes < CHUNK {
            return Err(Error::new(libc::EFBIG, "peer extent exceeds write bound"));
        }
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::new(libc::EINVAL, "invalid peer extent digest"));
        }
        let (inode, offset) = self.write_target(ino, offset, id, fh)?;
        if offset % CHUNK as u64 != 0 {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "peer commit requires an aligned effective offset",
            ));
        }
        let end = offset
            .checked_add(CHUNK as u64)
            .ok_or_else(|| Error::new(libc::EFBIG, "peer extent offset overflow"))?;
        let size = inode.stat.size.max(end);
        let logical_file_bytes = self.logical_used_after_resize(ino, size)?;
        self.publish_full_extent(ino, offset, size, logical_file_bytes, hash.to_owned())
    }

    fn publish_full_extent(
        &mut self,
        ino: u64,
        offset: u64,
        size: u64,
        logical_file_bytes: u64,
        hash: String,
    ) -> Result<usize> {
        let index = offset / CHUNK as u64;
        let write_mtime = self.active_write_mtime;
        let inode = self.mutable(ino)?;
        let growth = size.saturating_sub(inode.stat.size);
        Arc::make_mut(&mut inode.chunks).insert(index, hash);
        if inode.packed_chunks.contains_key(&index) {
            Arc::make_mut(&mut inode.packed_chunks).remove(&index);
        }
        if inode.chunk_valid_lens.contains_key(&index) {
            Arc::make_mut(&mut inode.chunk_valid_lens).remove(&index);
        }
        if inode.overlays.contains_key(&index) {
            Arc::make_mut(&mut inode.overlays).remove(&index);
        }
        let removed = remove_groups(&mut inode.overlay_groups, index, index);
        inode.stat.size = size;
        inode.touched_with_mtime(write_mtime);
        self.group_entries -= removed;
        self.logical_file_bytes = logical_file_bytes;
        self.charge_subtree_quota_growth(growth);
        self.changed();
        Ok(CHUNK)
    }

    fn resolve_direct_object_loc(&self, digest: &str) -> Result<DirectObjectLoc> {
        if let Some(loc) = self.chunks.pack_location(digest)? {
            Ok(DirectObjectLoc::Packed {
                digest: digest.to_owned(),
                pack: loc.pack,
                pack_offset: loc.offset,
                pack_len: loc.len,
            })
        } else {
            Ok(DirectObjectLoc::Chunk {
                digest: digest.to_owned(),
            })
        }
    }

    fn inode_chunk_pack_location(
        &self,
        inode: &Inode,
        chunk_index: u64,
        digest: &str,
    ) -> Result<Option<PackedLocation>> {
        if let Some(loc) = inode.packed_chunks.get(&chunk_index) {
            return Ok(Some(loc.clone()));
        }
        self.chunks.pack_location(digest)
    }

    /// Pure-metadata batch dedup probe strictly under `&self` (`Fs::read()`).
    /// Returns the deduplicated subset of valid 64-hex digests already present
    /// in `self.durable_chunks`.
    pub fn check_durable_digests(&self, digests: &[String]) -> Result<Vec<String>> {
        if digests.len() > DIRECT_MAX_CHECK_DIGESTS {
            return Err(Error::new(
                libc::EFBIG,
                "too many digests in check-digests request",
            ));
        }
        let mut seen = BTreeSet::new();
        let mut durable = Vec::new();
        for digest in digests {
            if !is_valid_digest(digest) {
                continue;
            }
            if seen.insert(digest.as_str()) && self.durable_chunks.contains(digest) {
                durable.push(digest.clone());
            }
        }
        Ok(durable)
    }

    /// Extended dedup probe returning both the durable digest list and their
    /// physical BOS object locations (`Chunk` vs `Packed`).
    pub fn check_durable_digests_with_locations(
        &self,
        digests: &[String],
    ) -> Result<(Vec<String>, BTreeMap<String, DirectObjectLoc>)> {
        let durable = self.check_durable_digests(digests)?;
        let mut locations = BTreeMap::new();
        for digest in &durable {
            locations.insert(digest.clone(), self.resolve_direct_object_loc(digest)?);
        }
        Ok((durable, locations))
    }

    /// Capture a cheap lock-free [`DirectReadPlanContext`] under `fs.read()` so
    /// callers can construct `DirectReadPlan`s off-lock from cold-decoded inodes
    /// with 100% identical permission, extent, and pack-location semantics.
    pub fn direct_read_plan_context(&self) -> DirectReadPlanContext {
        // Metadata-only read plans carry 0 payload bytes, so allow up to 64 MiB
        // logical range per item even when payload `limits.max_request_bytes` is 4–8 MiB.
        const DIRECT_MAX_READ_PLAN_BYTES: usize = 64 * CHUNK;
        DirectReadPlanContext {
            chunks: Arc::clone(&self.chunks),
            hot: self.hot.clone(),
            max_plan_bytes: self.limits.max_request_bytes.max(DIRECT_MAX_READ_PLAN_BYTES),
        }
    }

    /// Pure-metadata batch read-plan builder strictly under `&self` (`Fs::read()`).
    /// Per-item errors (`ENOENT`, `EACCES`, `EISDIR`, `EFBIG`, etc.) are encoded
    /// into that item's `DirectReadPlan` without aborting the rest of the batch.
    pub fn get_direct_read_plan_batch(
        &self,
        reads: &[DirectReadPlanItem],
        id: &Identity,
    ) -> Result<Vec<DirectReadPlan>> {
        if reads.len() > DIRECT_MAX_READ_PLAN_ITEMS {
            return Err(Error::new(
                libc::EFBIG,
                "too many items in direct read-plan batch",
            ));
        }
        if self.has_cold_pages() {
            let inos: Vec<u64> = reads.iter().map(|r| r.ino).collect();
            let missing = self.missing_cold_pages_for_inodes(&inos);
            if !missing.is_empty() {
                return Err(Error::page_fault_batch(missing));
            }
        }
        let ctx = self.direct_read_plan_context();
        let max_plan_bytes = ctx.max_plan_bytes();
        let mut plans = Vec::with_capacity(reads.len());
        for item in reads {
            if item.size > max_plan_bytes {
                plans.push(DirectReadPlanContext::error_plan(item.ino, libc::EFBIG));
                continue;
            }
            match self.tree.inodes.get_checked(&item.ino) {
                Ok(Some(inode)) => plans.push(ctx.build_plan_for_inode(inode, item, id)),
                Ok(None) => plans.push(DirectReadPlanContext::error_plan(item.ino, libc::ENOENT)),
                Err(err) => plans.push(DirectReadPlanContext::error_plan(item.ino, err.code)),
            }
        }
        Ok(plans)
    }

    /// Pure CPU pre-validation for `DirectCommitBatchRequest` intended to run
    /// strictly BEFORE acquiring exclusive `fs.lock()`.
    pub fn validate_direct_commit_batch(req: &DirectCommitBatchRequest) -> Result<()> {
        if req.packs.len() > DIRECT_MAX_COMMIT_PACKS {
            return Err(Error::new(
                libc::EFBIG,
                "too many packs in direct commit batch",
            ));
        }
        if req.writes.len() > DIRECT_MAX_COMMIT_WRITES {
            return Err(Error::new(
                libc::EFBIG,
                "too many writes in direct commit batch",
            ));
        }
        if req.standalone_digests.len() > DIRECT_MAX_COMMIT_WRITES {
            return Err(Error::new(
                libc::EFBIG,
                "too many standalone digests in direct commit batch",
            ));
        }
        for pack in &req.packs {
            pack.validate()?;
        }
        for digest in &req.standalone_digests {
            if !is_valid_digest(digest) {
                return Err(Error::new(libc::EINVAL, "invalid standalone digest"));
            }
        }
        for w in &req.writes {
            w.validate()?;
        }
        Ok(())
    }

    /// Pure-metadata batch commit for client-direct BOS writes. Registers every
    /// pack in `Chunks::pack_index`, marks all pack members, standalone digests,
    /// and committed write digests durable so subsequent checkpoints upload 0
    /// data bytes, and applies per-item inode updates with error isolation.
    pub fn commit_data_batch(
        &mut self,
        req: &DirectCommitBatchRequest,
        id: &Identity,
    ) -> Result<DirectCommitBatchReply> {
        self.commit_data_batch_inner(req, id, false)
    }

    /// Fast path for callers (`direct_api`) that already validated `packs`,
    /// `standalone_digests`, and `writes` before acquiring `fs.lock()`.
    pub fn commit_data_batch_prevalidated(
        &mut self,
        req: &DirectCommitBatchRequest,
        id: &Identity,
    ) -> Result<DirectCommitBatchReply> {
        self.commit_data_batch_inner(req, id, true)
    }

    fn commit_data_batch_inner(
        &mut self,
        req: &DirectCommitBatchRequest,
        id: &Identity,
        prevalidated: bool,
    ) -> Result<DirectCommitBatchReply> {
        if !prevalidated {
            if req.packs.len() > DIRECT_MAX_COMMIT_PACKS {
                return Err(Error::new(
                    libc::EFBIG,
                    "too many packs in direct commit batch",
                ));
            }
            if req.writes.len() > DIRECT_MAX_COMMIT_WRITES {
                return Err(Error::new(
                    libc::EFBIG,
                    "too many writes in direct commit batch",
                ));
            }
            if req.standalone_digests.len() > DIRECT_MAX_COMMIT_WRITES {
                return Err(Error::new(
                    libc::EFBIG,
                    "too many standalone digests in direct commit batch",
                ));
            }
            for pack in &req.packs {
                pack.validate()?;
            }
            for digest in &req.standalone_digests {
                if !is_valid_digest(digest) {
                    return Err(Error::new(libc::EINVAL, "invalid standalone digest"));
                }
            }
        }

        if self.has_cold_pages() {
            let inos: Vec<u64> = req.writes.iter().map(|w| w.ino).collect();
            let missing = self.missing_cold_pages_for_inodes(&inos);
            if !missing.is_empty() {
                return Err(Error::page_fault_batch(missing));
            }
        }

        let pack_limit = self.pack_location_limit();
        let cold_mode = self.limits.cold_mode();
        let mut newly_durable = BTreeSet::new();
        let mut batch_pack_locs: HashMap<&str, PackedLocation> = HashMap::new();
        let mut packs_registered = 0usize;
        for pack in &req.packs {
            // `pack.validate()` already ran either above or off-lock before
            // entering `commit_data_batch_prevalidated`.
            if cold_mode {
                self.chunks
                    .register_direct_pack_lru_validated(pack, pack_limit)?;
            } else {
                self.chunks
                    .register_direct_pack_bounded_validated(pack, pack_limit)?;
            }
            packs_registered += 1;
            for member in &pack.members {
                newly_durable.insert(member.id.clone());
                batch_pack_locs.entry(member.id.as_str()).or_insert_with(|| {
                    PackedLocation {
                        pack: pack.pack.clone(),
                        offset: member.offset,
                        len: member.len,
                    }
                });
            }
        }
        for digest in &req.standalone_digests {
            newly_durable.insert(digest.clone());
        }

        let mut results = Vec::with_capacity(req.writes.len());
        let mut committed = 0usize;
        let mut failed = 0usize;
        for w in &req.writes {
            let outcome: Result<(u64, u64)> = (|| {
                if !prevalidated {
                    w.validate()?;
                }
                let inode = self.inode(w.ino)?;
                if inode.stat.kind != Kind::File {
                    return Err(Error::new(libc::EISDIR, "not a regular file"));
                }
                // POSIX writeback semantics: a process may legally `open(O_CREAT|O_RDWR, 0444)`
                // (e.g. `git` loose objects, `tar`, `dpkg`, `bazel`) and flush buffered writes
                // through that writeback channel even though the inode mode is read-only.
                // Kernel VFS / FUSE `default_permissions` already enforced open-time write ACLs,
                // so allow the file owner (on a mounted client) or any active writable handle
                // owned by `id.uid` alongside standard `inode.acl.check(id, 2)`.
                let has_write_access = inode.acl.check(id, 2).is_ok()
                    || (req.mount_id != 0 && inode.stat.uid == id.uid)
                    || self.has_writable_handle(w.ino, id.uid);
                if !has_write_access {
                    inode.acl.check(id, 2)?;
                }
                // Fail-closed GC safety: never let a client commit a digest whose
                // BOS object was garbage-collected or never registered. Returning
                // ESTALE instructs `dtfs-clientd` to evict its local dedup cache,
                // re-upload the chunk to BOS, and re-commit.
                if !newly_durable.contains(&w.digest) && !self.durable_chunks.contains(&w.digest) {
                    return Err(Error::new(
                        libc::ESTALE,
                        "chunk digest is not durable on server; client must re-upload",
                    ));
                }
                let old_size = inode.stat.size;
                let new_size = if w.exact_size {
                    w.file_size
                } else {
                    old_size.max(w.file_size)
                };
                let growth = new_size.saturating_sub(old_size);
                let logical_file_bytes = self.logical_used_after_resize(w.ino, new_size)?;
                let packed_loc = match batch_pack_locs.get(w.digest.as_str()) {
                    Some(loc) => Some(loc.clone()),
                    None => self.chunks.pack_location(&w.digest)?,
                };
                let inode = self.mutable(w.ino)?;
                Arc::make_mut(&mut inode.chunks).insert(w.chunk_index, w.digest.clone());
                if let Some(loc) = packed_loc {
                    Arc::make_mut(&mut inode.packed_chunks).insert(w.chunk_index, loc);
                } else if inode.packed_chunks.contains_key(&w.chunk_index) {
                    Arc::make_mut(&mut inode.packed_chunks).remove(&w.chunk_index);
                }
                if inode.chunk_valid_lens.contains_key(&w.chunk_index) {
                    Arc::make_mut(&mut inode.chunk_valid_lens).remove(&w.chunk_index);
                }
                if inode.overlays.contains_key(&w.chunk_index) {
                    Arc::make_mut(&mut inode.overlays).remove(&w.chunk_index);
                }
                let mut removed =
                    remove_groups(&mut inode.overlay_groups, w.chunk_index, w.chunk_index);
                if w.exact_size {
                    let keep_chunks = new_size.div_ceil(CHUNK as u64);
                    if inode.chunks.range(keep_chunks..).next().is_some() {
                        Arc::make_mut(&mut inode.chunks).retain(|idx, _| *idx < keep_chunks);
                    }
                    if inode.packed_chunks.range(keep_chunks..).next().is_some() {
                        Arc::make_mut(&mut inode.packed_chunks).retain(|idx, _| *idx < keep_chunks);
                    }
                    if inode.chunk_valid_lens.range(keep_chunks..).next().is_some() {
                        Arc::make_mut(&mut inode.chunk_valid_lens)
                            .retain(|idx, _| *idx < keep_chunks);
                    }
                    if inode.overlays.range(keep_chunks..).next().is_some() {
                        Arc::make_mut(&mut inode.overlays).retain(|idx, _| *idx < keep_chunks);
                    }
                    let tail_group = new_size.div_ceil(OVERLAY_GROUP as u64);
                    let tail_page = PAGE_TAG.saturating_add(new_size / OVERLAY_PAGE as u64);
                    if inode
                        .overlay_groups
                        .range(tail_group..PAGE_TAG)
                        .next()
                        .is_some()
                        || inode.overlay_groups.range(tail_page..).next().is_some()
                    {
                        let groups = Arc::make_mut(&mut inode.overlay_groups);
                        let before = groups.len();
                        groups.retain(|&key, _| {
                            key < tail_group || (is_page(key) && key < tail_page)
                        });
                        removed += before - groups.len();
                    }
                }
                inode.stat.size = new_size;
                inode.touched_with_mtime(w.mtime_mode.to_write_mtime(w.mtime_ns));
                let generation = inode.generation;
                self.group_entries -= removed;
                self.logical_file_bytes = logical_file_bytes;
                self.charge_subtree_quota_growth(growth);
                Ok((generation, new_size))
            })();
            match outcome {
                Ok((generation, file_size)) => {
                    committed += 1;
                    newly_durable.insert(w.digest.clone());
                    results.push(DirectWriteCommitResult {
                        ino: w.ino,
                        chunk_index: w.chunk_index,
                        errno: 0,
                        generation,
                        file_size,
                        unlinked: false,
                    });
                }
                Err(err) => {
                    let unlinked = err.code == libc::ENOENT && self.removed_inos.contains(&w.ino);
                    if !unlinked {
                        failed += 1;
                    }
                    results.push(DirectWriteCommitResult {
                        ino: w.ino,
                        chunk_index: w.chunk_index,
                        errno: err.code,
                        generation: 0,
                        file_size: 0,
                        unlinked,
                    });
                }
            }
        }

        if committed > 0 {
            self.changed();
        }
        let commit_gen = if committed > 0 {
            self.tree.generation
        } else {
            self.tree
                .generation
                .saturating_add(u64::from(self.checkpoint_dirty_since_ns.is_some()))
        };
        let durable_marked = self.durable_chunks.insert_direct(newly_durable, commit_gen);

        Ok(DirectCommitBatchReply {
            packs_registered,
            durable_marked,
            committed,
            failed,
            results,
        })
    }

    // =========================================================================
    // v0.3 Pure-Metadata Direct S3 Operations (0 payload bytes through server)
    // =========================================================================

    fn split_s3_abs_path(path: &str) -> Result<Vec<&str>> {
        if !path.starts_with('/') || path.len() > 4096 || path.as_bytes().contains(&0) {
            return Err(Error::new(libc::EINVAL, "invalid S3 path"));
        }
        let body = &path[1..];
        let body = body.strip_suffix('/').unwrap_or(body);
        if body.is_empty() {
            return Err(Error::new(libc::EINVAL, "invalid empty S3 path"));
        }
        let parts: Vec<&str> = body.split('/').collect();
        for part in &parts {
            if part.is_empty() || *part == "." || *part == ".." || part.len() > 255 {
                return Err(Error::new(libc::EINVAL, "invalid S3 path component"));
            }
        }
        Ok(parts)
    }

    fn validate_s3_xattrs(xattrs: &BTreeMap<String, String>, id: &Identity) -> Result<()> {
        let mut total = 0usize;
        for (k, v) in xattrs {
            if k.is_empty()
                || k.len() > 255
                || !k.contains('.')
                || k.as_bytes().contains(&0)
                || k == crate::acl::ACCESS
                || k == crate::acl::DEFAULT
            {
                return Err(Error::new(libc::EINVAL, "invalid S3 xattr name"));
            }
            if !k.starts_with("user.") && id.uid != 0 {
                return Err(Error::new(libc::EPERM, "privileged S3 xattr"));
            }
            total = total
                .checked_add(k.len())
                .and_then(|n| n.checked_add(v.len()))
                .ok_or_else(|| Error::new(libc::E2BIG, "S3 xattr budget overflow"))?;
            if total > 65536 {
                return Err(Error::new(libc::E2BIG, "S3 xattr budget exceeded"));
            }
        }
        Ok(())
    }

    fn is_s3_dir_marker(node: &Inode) -> bool {
        node.xattrs
            .get("user.s3-dir-marker")
            .map(|v| v.as_slice())
            == Some(b"1")
    }

    fn s3_etag_matches(header: &str, actual: &str) -> bool {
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

    /// Pre-validate target path, parent permissions, sticky bit, and `EISDIR`
    /// completely read-only BEFORE performing any mutation.
    /// Returns `(deepest_existing_dir_ino, missing_parent_dirs, existing_target_ino, leaf_name, normalized_path)`.
    fn precheck_s3_target(
        &self,
        path: &str,
        id: &Identity,
    ) -> Result<(u64, usize, Option<u64>, String, String)> {
        let parts = Self::split_s3_abs_path(path)?;
        let normalized = format!("/{}", parts.join("/"));
        let leaf_name = parts[parts.len() - 1].to_owned();
        let parent_parts = &parts[..parts.len() - 1];

        let mut at = self.tree.root;
        let mut missing_dirs = 0usize;
        for (idx, part) in parent_parts.iter().enumerate() {
            let node = self.inode(at)?;
            if node.stat.kind != Kind::Dir {
                return Err(Error::new(libc::ENOTDIR, "prefix conflicts with file"));
            }
            match node.children.get(*part) {
                Some(&child_ino) => {
                    node.acl.check(id, 1)?;
                    at = child_ino;
                }
                None => {
                    // Creating the first missing parent dir requires write+exec on `at`.
                    node.acl.check(id, 3)?;
                    missing_dirs = parent_parts.len() - idx;
                    return Ok((at, missing_dirs, None, leaf_name, normalized));
                }
            }
        }
        let parent_node = self.inode(at)?;
        if parent_node.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "parent not directory"));
        }
        parent_node.acl.check(id, 3)?;
        let existing = parent_node.children.get(&leaf_name).copied();
        if let Some(old_ino) = existing {
            self.sticky(at, old_ino, id)?;
            if self.inode(old_ino)?.stat.kind == Kind::Dir {
                return Err(Error::new(libc::EISDIR, "target directory"));
            }
        }
        Ok((at, missing_dirs, existing, leaf_name, normalized))
    }

    /// Pure-metadata stat for S3 HeadObject / GetObject / HeadBucket.
    pub fn resolve_s3_stat(
        &self,
        path: &str,
        need_xattrs: bool,
        id: &Identity,
    ) -> Result<DirectS3StatPathReply> {
        let ino = match self.resolve(path, id) {
            Ok(ino) => ino,
            Err(e) if e.code == libc::ENOENT || e.code == libc::ENOTDIR => {
                return Ok(DirectS3StatPathReply {
                    exists: false,
                    stat: None,
                    etag: None,
                    xattrs: BTreeMap::new(),
                    dir_marker: false,
                    coherence_seq: 0,
                });
            }
            Err(e) => return Err(e),
        };
        let node = self.inode(ino)?;
        if node.stat.kind == Kind::Dir {
            node.acl.check(id, 5)?;
        } else {
            node.acl.check(id, 4)?;
        }
        let etag = format_s3_etag(ino, node.generation, node.stat.size);
        let dir_marker = Self::is_s3_dir_marker(node);
        let mut xattrs = BTreeMap::new();
        if need_xattrs {
            for (k, v) in &node.xattrs {
                if k.starts_with("user.s3-") {
                    if let Ok(s) = std::str::from_utf8(v) {
                        xattrs.insert(k.clone(), s.to_owned());
                    }
                }
            }
        }
        Ok(DirectS3StatPathReply {
            exists: true,
            stat: Some(node.stat.clone()),
            etag: Some(etag),
            xattrs,
            dir_marker,
            coherence_seq: 0,
        })
    }

    /// Prefix-pruned S3 listing with exact UTF-8 lexicographic sort order (P0-5).
    /// When `req.delimiter == "/"`, scans ONLY the resolved directory's direct children
    /// (O(entries_in_dir), zero recursion into child directories).
    pub fn list_s3_prefix(
        &self,
        req: &DirectS3ListObjectsRequest,
        id: &Identity,
    ) -> Result<(Vec<DirectS3ListItem>, bool, Option<String>)> {
        let root_ino = self.resolve(&req.root_path, id)?;
        let root_node = self.inode(root_ino)?;
        if root_node.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "list root is not a directory"));
        }
        root_node.acl.check(id, 5)?;

        let limit = req.max_keys.min(DIRECT_S3_MAX_LIST_KEYS);
        if limit == 0 {
            return Ok((Vec::new(), false, None));
        }

        // Prefix pruning: split `req.prefix` at its last '/' to jump directly to the
        // deepest matching directory under `root_path`.
        let (dir_prefix, name_prefix) = match req.prefix.rfind('/') {
            Some(pos) => (&req.prefix[..=pos], &req.prefix[pos + 1..]),
            None => ("", req.prefix.as_str()),
        };

        let mut start_ino = root_ino;
        if !dir_prefix.is_empty() {
            let trimmed = &dir_prefix[..dir_prefix.len() - 1];
            for seg in trimmed.split('/') {
                if seg.is_empty() || seg == "." || seg == ".." || seg.len() > 255 {
                    return Ok((Vec::new(), false, None));
                }
                let node = self.inode(start_ino)?;
                if node.stat.kind != Kind::Dir {
                    return Ok((Vec::new(), false, None));
                }
                node.acl.check(id, 1)?;
                match node.children.get(seg) {
                    Some(&child_ino) => start_ino = child_ino,
                    None => return Ok((Vec::new(), false, None)),
                }
            }
        }
        let start_node = self.inode(start_ino)?;
        if start_node.stat.kind != Kind::Dir {
            return Ok((Vec::new(), false, None));
        }
        start_node.acl.check(id, 5)?;

        let mut candidates = BTreeMap::<String, DirectS3ListItem>::new();

        if req.delimiter == "/" {
            if start_node.children.len() > self.list_limit(start_ino) {
                return Err(Error::new(libc::EOVERFLOW, "DirectoryListingDisabled"));
            }
            if !dir_prefix.is_empty()
                && name_prefix.is_empty()
                && Self::is_s3_dir_marker(start_node)
                && dir_prefix > req.after.as_str()
            {
                candidates.insert(
                    dir_prefix.to_owned(),
                    DirectS3ListItem {
                        key: dir_prefix.to_owned(),
                        is_prefix: false,
                        ino: start_ino,
                        size: 0,
                        mtime_ns: start_node.stat.mtime_ns,
                        generation: start_node.generation,
                        etag: format_s3_etag(start_ino, start_node.generation, start_node.stat.size),
                        owner_uid: if req.fetch_owner {
                            start_node.stat.uid
                        } else {
                            0
                        },
                    },
                );
            }

            // Use range scan starting at `name_prefix` when non-empty for O(log N + K) pruning.
            let iter: Box<dyn Iterator<Item = (&String, &u64)>> = if name_prefix.is_empty() {
                Box::new(start_node.children.iter())
            } else {
                Box::new(
                    start_node
                        .children
                        .range::<str, _>((Bound::Included(name_prefix), Bound::Unbounded)),
                )
            };
            for (name, &child_ino) in iter {
                if !name_prefix.is_empty() && !name.starts_with(name_prefix) {
                    break;
                }
                let child = self.inode(child_ino)?;
                match child.stat.kind {
                    Kind::File => {
                        let key = format!("{dir_prefix}{name}");
                        if key.starts_with(&req.prefix) && key.as_str() > req.after.as_str() {
                            candidates.insert(
                                key.clone(),
                                DirectS3ListItem {
                                    key,
                                    is_prefix: false,
                                    ino: child_ino,
                                    size: child.stat.size,
                                    mtime_ns: child.stat.mtime_ns,
                                    generation: child.generation,
                                    etag: format_s3_etag(
                                        child_ino,
                                        child.generation,
                                        child.stat.size,
                                    ),
                                    owner_uid: if req.fetch_owner { child.stat.uid } else { 0 },
                                },
                            );
                        }
                    }
                    Kind::Dir => {
                        if !child.children.is_empty() || Self::is_s3_dir_marker(child) {
                            let key = format!("{dir_prefix}{name}/");
                            if key.starts_with(&req.prefix) && key.as_str() > req.after.as_str() {
                                candidates.insert(
                                    key.clone(),
                                    DirectS3ListItem {
                                        key,
                                        is_prefix: true,
                                        ino: 0,
                                        size: 0,
                                        mtime_ns: 0,
                                        generation: 0,
                                        etag: String::new(),
                                        owner_uid: 0,
                                    },
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        } else {
            let add_item = |candidates: &mut BTreeMap<String, DirectS3ListItem>,
                            key: String,
                            item: DirectS3ListItem| {
                if !key.starts_with(&req.prefix) {
                    return;
                }
                if !req.delimiter.is_empty() {
                    if let Some(pos) = key[req.prefix.len()..].find(&req.delimiter) {
                        let cp = format!(
                            "{}{}",
                            req.prefix,
                            &key[req.prefix.len()..req.prefix.len() + pos + req.delimiter.len()]
                        );
                        if cp.as_str() > req.after.as_str() {
                            candidates.entry(cp.clone()).or_insert(DirectS3ListItem {
                                key: cp,
                                is_prefix: true,
                                ino: 0,
                                size: 0,
                                mtime_ns: 0,
                                generation: 0,
                                etag: String::new(),
                                owner_uid: 0,
                            });
                        }
                        return;
                    }
                }
                if key.as_str() > req.after.as_str() {
                    candidates.insert(key, item);
                }
            };

            if !dir_prefix.is_empty()
                && name_prefix.is_empty()
                && Self::is_s3_dir_marker(start_node)
            {
                let key = dir_prefix.to_owned();
                add_item(
                    &mut candidates,
                    key.clone(),
                    DirectS3ListItem {
                        key,
                        is_prefix: false,
                        ino: start_ino,
                        size: 0,
                        mtime_ns: start_node.stat.mtime_ns,
                        generation: start_node.generation,
                        etag: format_s3_etag(start_ino, start_node.generation, start_node.stat.size),
                        owner_uid: if req.fetch_owner {
                            start_node.stat.uid
                        } else {
                            0
                        },
                    },
                );
            }

            let mut pending = vec![(dir_prefix.to_owned(), start_ino, true)];
            let mut inspected = 0usize;
            while let Some((cur_dir, cur_ino, is_start)) = pending.pop() {
                let node = self.inode(cur_ino)?;
                if !is_start {
                    node.acl.check(id, 5)?;
                }
                if node.children.len() > self.list_limit(cur_ino) {
                    return Err(Error::new(libc::EOVERFLOW, "DirectoryListingDisabled"));
                }
                for (name, &child_ino) in node.children.iter() {
                    if is_start && !name_prefix.is_empty() && !name.starts_with(name_prefix) {
                        continue;
                    }
                    inspected += 1;
                    if inspected > self.limits.list_entries {
                        return Err(Error::new(
                            libc::EOVERFLOW,
                            "DirectoryListingDisabled: recursive scan budget",
                        ));
                    }
                    let child = self.inode(child_ino)?;
                    match child.stat.kind {
                        Kind::File => {
                            let key = format!("{cur_dir}{name}");
                            add_item(
                                &mut candidates,
                                key.clone(),
                                DirectS3ListItem {
                                    key,
                                    is_prefix: false,
                                    ino: child_ino,
                                    size: child.stat.size,
                                    mtime_ns: child.stat.mtime_ns,
                                    generation: child.generation,
                                    etag: format_s3_etag(
                                        child_ino,
                                        child.generation,
                                        child.stat.size,
                                    ),
                                    owner_uid: if req.fetch_owner { child.stat.uid } else { 0 },
                                },
                            );
                        }
                        Kind::Dir => {
                            let sub_dir = format!("{cur_dir}{name}/");
                            if Self::is_s3_dir_marker(child) {
                                add_item(
                                    &mut candidates,
                                    sub_dir.clone(),
                                    DirectS3ListItem {
                                        key: sub_dir.clone(),
                                        is_prefix: false,
                                        ino: child_ino,
                                        size: 0,
                                        mtime_ns: child.stat.mtime_ns,
                                        generation: child.generation,
                                        etag: format_s3_etag(
                                            child_ino,
                                            child.generation,
                                            child.stat.size,
                                        ),
                                        owner_uid: if req.fetch_owner { child.stat.uid } else { 0 },
                                    },
                                );
                            }
                            pending.push((sub_dir, child_ino, false));
                        }
                        _ => {}
                    }
                }
            }
        }

        let is_truncated = candidates.len() > limit;
        let items: Vec<DirectS3ListItem> = candidates.into_values().take(limit).collect();
        let next_after = if is_truncated {
            items.last().map(|item| item.key.clone())
        } else {
            None
        };
        Ok((items, is_truncated, next_after))
    }

    /// Create missing intermediate parent directories with `0o755` for an S3 path.
    /// Intermediate subdirectories created implicitly below the bucket root carry
    /// `user.s3-implicit-dir = "1"` so `delete_s3_object` can prune empty implicit
    /// S3 prefixes without ever removing explicit POSIX directories or dir markers.
    /// Returns the immediate parent directory inode or `ENOTDIR` if a prefix hits a non-dir.
    pub fn ensure_parents_s3(&mut self, path: &str, id: &Identity) -> Result<u64> {
        let parts = Self::split_s3_abs_path(path)?;
        let mut current = String::new();
        let mut cur_ino = self.tree.root;
        for (idx, part) in parts[..parts.len().saturating_sub(1)].iter().enumerate() {
            current.push('/');
            current.push_str(part);
            match self.resolve(&current, id) {
                Ok(ino) => {
                    if self.inode(ino)?.stat.kind != Kind::Dir {
                        return Err(Error::new(libc::ENOTDIR, "prefix conflicts with file"));
                    }
                    cur_ino = ino;
                }
                Err(e) if e.code == libc::ENOENT => {
                    let stat = self.create(&current, Kind::Dir, 0o755, id, None)?;
                    if idx > 0 {
                        if let Ok(node) = self.mutable(stat.ino) {
                            node.xattrs
                                .insert("user.s3-implicit-dir".to_owned(), b"1".to_vec());
                        }
                    }
                    cur_ino = stat.ino;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(cur_ino)
    }

    /// Evaluate RFC 9110 / AWS S3 conditional preconditions (`If-Match`,
    /// `If-Unmodified-Since`, `If-None-Match`, `If-Modified-Since`) with exact precedence.
    /// Returns `Ok(Some((http_status, s3_code, message)))` when a precondition fails/short-circuits.
    pub fn evaluate_s3_conditions(
        &self,
        path: &str,
        cond: &DirectS3Conditions,
        id: &Identity,
        is_read: bool,
    ) -> Result<Option<(u16, &'static str, &'static str)>> {
        if cond.if_match.is_none()
            && cond.if_none_match.is_none()
            && cond.if_modified_since_ns.is_none()
            && cond.if_unmodified_since_ns.is_none()
        {
            return Ok(None);
        }
        let existing = match self.resolve(path, id) {
            Ok(ino) => {
                let node = self.inode(ino)?;
                Some((
                    format_s3_etag(ino, node.generation, node.stat.size),
                    node.stat.mtime_ns,
                ))
            }
            Err(e) if e.code == libc::ENOENT || e.code == libc::ENOTDIR => None,
            Err(e) => return Err(e),
        };

        // Step 1: If-Match
        if let Some(ref im) = cond.if_match {
            let matched = existing
                .as_ref()
                .is_some_and(|(tag, _)| Self::s3_etag_matches(im, tag));
            if !matched {
                return Ok(Some((
                    412,
                    "PreconditionFailed",
                    "At least one of the pre-conditions you specified did not hold",
                )));
            }
        } else if let Some(ius_ns) = cond.if_unmodified_since_ns {
            // Step 2: If-Unmodified-Since (evaluated only when If-Match is absent)
            if let Some((_, mtime_ns)) = existing {
                if mtime_ns / 1_000_000_000 > ius_ns / 1_000_000_000 {
                    return Ok(Some((
                        412,
                        "PreconditionFailed",
                        "At least one of the pre-conditions you specified did not hold",
                    )));
                }
            }
        }

        // Step 3: If-None-Match
        if let Some(ref inm) = cond.if_none_match {
            let matched = existing
                .as_ref()
                .is_some_and(|(tag, _)| Self::s3_etag_matches(inm, tag));
            if matched {
                return Ok(Some(if is_read {
                    (304, "NotModified", "Not Modified")
                } else {
                    (
                        412,
                        "PreconditionFailed",
                        "At least one of the pre-conditions you specified did not hold",
                    )
                }));
            }
        } else if let Some(ims_ns) = cond.if_modified_since_ns {
            // Step 4: If-Modified-Since (evaluated only when If-None-Match is absent)
            if let Some((_, mtime_ns)) = existing {
                if mtime_ns / 1_000_000_000 <= ims_ns / 1_000_000_000 {
                    return Ok(Some(if is_read {
                        (304, "NotModified", "Not Modified")
                    } else {
                        (
                            412,
                            "PreconditionFailed",
                            "At least one of the pre-conditions you specified did not hold",
                        )
                    }));
                }
            }
        }

        Ok(None)
    }

    /// Create an S3 directory (or directory marker) atomically with missing parents.
    pub fn make_dir_s3(
        &mut self,
        req: &DirectS3MakeDirRequest,
        id: &Identity,
    ) -> Result<(Stat, String, u64, u64, String)> {
        let parts = Self::split_s3_abs_path(&req.path)?;
        let normalized = format!("/{}", parts.join("/"));
        let leaf_name = parts[parts.len() - 1].to_owned();
        Self::validate_s3_xattrs(&req.xattrs, id)?;

        let parent_ino = self.ensure_parents_s3(&normalized, id)?;
        let ino = match self.resolve(&normalized, id) {
            Ok(existing) => {
                let node = self.inode(existing)?;
                if node.stat.kind != Kind::Dir {
                    return Err(Error::new(
                        libc::EEXIST,
                        "directory marker collides with existing file",
                    ));
                }
                node.acl.check(id, 2)?;
                existing
            }
            Err(e) if e.code == libc::ENOENT => {
                self.create(&normalized, Kind::Dir, 0o755, id, None)?.ino
            }
            Err(e) => return Err(e),
        };
        if req.dir_marker || !req.xattrs.is_empty() {
            let n = self.mutable(ino)?;
            if req.dir_marker {
                n.xattrs.remove("user.s3-implicit-dir");
                n.xattrs.insert("user.s3-dir-marker".to_owned(), b"1".to_vec());
            }
            for (k, v) in &req.xattrs {
                n.xattrs.insert(k.clone(), v.as_bytes().to_vec());
            }
            n.stat.ctime_ns = now_ns();
            n.generation = n.generation.saturating_add(1);
            self.changed();
        }
        let node = self.inode(ino)?;
        let stat = node.stat.clone();
        let etag = format_s3_etag(ino, node.generation, stat.size);
        let dir_gen = self.inode(parent_ino)?.generation;
        Ok((stat, etag, parent_ino, dir_gen, leaf_name))
    }

    /// Delete an S3 object or directory marker.
    /// Returns `(deleted, parent_ino, target_ino, dir_gen, name)`.
    pub fn delete_s3_object(
        &mut self,
        path: &str,
        is_dir_marker: bool,
        id: &Identity,
    ) -> Result<(bool, u64, u64, u64, String)> {
        let parts = Self::split_s3_abs_path(path)?;
        let normalized = format!("/{}", parts.join("/"));
        let leaf_name = parts[parts.len() - 1].to_owned();
        let ino = match self.resolve(&normalized, id) {
            Ok(ino) => ino,
            Err(e) if e.code == libc::ENOENT || e.code == libc::ENOTDIR => {
                return Ok((false, 0, 0, 0, leaf_name));
            }
            Err(e) => return Err(e),
        };
        if is_dir_marker {
            let (is_dir, is_empty, parent_ino, has_marker) = {
                let n = self.inode(ino)?;
                (
                    n.stat.kind == Kind::Dir,
                    n.children.is_empty(),
                    n.parent,
                    Self::is_s3_dir_marker(n),
                )
            };
            if !is_dir {
                return Ok((false, 0, 0, 0, leaf_name));
            }
            if has_marker {
                self.inode(ino)?.acl.check(id, 2)?;
                let n = self.mutable(ino)?;
                n.xattrs.remove("user.s3-dir-marker");
                n.stat.ctime_ns = now_ns();
                n.generation = n.generation.saturating_add(1);
                self.changed();
            }
            if is_empty {
                self.unlink(&normalized, true, id)?;
                self.prune_empty_s3_implicit_parents(&parts, id);
            }
            let dir_gen = self
                .inode(parent_ino)
                .map(|p| p.generation)
                .unwrap_or(0);
            return Ok((true, parent_ino, ino, dir_gen, leaf_name));
        }
        let (kind, parent_ino, is_implicit_dir) = {
            let n = self.inode(ino)?;
            let implicit = n.stat.kind == Kind::Dir
                && !Self::is_s3_dir_marker(n)
                && n.xattrs
                    .get("user.s3-implicit-dir")
                    .map(Vec::as_slice)
                    == Some(b"1");
            (n.stat.kind.clone(), n.parent, implicit)
        };
        if kind == Kind::Dir {
            if is_implicit_dir {
                // S3 prefix directories created implicitly by nested keys are
                // not objects; DELETE on the bare prefix key is idempotent 204.
                return Ok((false, 0, 0, 0, leaf_name));
            }
            return Err(Error::new(
                libc::EISDIR,
                "object key is a directory",
            ));
        }
        self.unlink(&normalized, false, id)?;
        self.prune_empty_s3_implicit_parents(&parts, id);
        let dir_gen = self
            .inode(parent_ino)
            .map(|p| p.generation)
            .unwrap_or(0);
        Ok((true, parent_ino, ino, dir_gen, leaf_name))
    }

    /// Prune empty intermediate directories that were implicitly created by S3
    /// object uploads (`user.s3-implicit-dir == "1"` and not an explicit dir
    /// marker), stopping strictly below the bucket root (`parts[0]`).
    fn prune_empty_s3_implicit_parents(&mut self, parts: &[&str], id: &Identity) {
        if parts.len() <= 2 {
            return;
        }
        for end in (2..parts.len()).rev() {
            let anc_path = format!("/{}", parts[..end].join("/"));
            let should_prune = match self.resolve(&anc_path, id) {
                Ok(anc_ino) => match self.inode(anc_ino) {
                    Ok(n) => {
                        n.stat.kind == Kind::Dir
                            && n.children.is_empty()
                            && !Self::is_s3_dir_marker(n)
                            && n.xattrs
                                .get("user.s3-implicit-dir")
                                .map(Vec::as_slice)
                                == Some(b"1")
                    }
                    Err(_) => false,
                },
                Err(_) => false,
            };
            if !should_prune {
                break;
            }
            if self.unlink(&anc_path, true, id).is_err() {
                break;
            }
        }
    }

    /// Single-RTT atomic direct S3 object publication (0 payload bytes, zero partial
    /// state on error, single quota debit, fail-closed ESTALE durability check).
    pub fn publish_direct_object(
        &mut self,
        req: &DirectS3PublishObjectRequest,
        id: &Identity,
    ) -> Result<PublishDirectOutcome> {
        if req.chunks.len() > DIRECT_S3_MAX_PUBLISH_CHUNKS {
            return Err(Error::new(
                libc::EFBIG,
                "too many chunks in direct s3 publish-object",
            ));
        }
        if req.packs.len() > DIRECT_MAX_COMMIT_PACKS {
            return Err(Error::new(
                libc::EFBIG,
                "too many packs in direct s3 publish-object",
            ));
        }
        if req.standalone_digests.len() > DIRECT_S3_MAX_PUBLISH_CHUNKS {
            return Err(Error::new(
                libc::EFBIG,
                "too many standalone digests in direct s3 publish-object",
            ));
        }
        for pack in &req.packs {
            pack.validate()?;
        }
        for d in &req.standalone_digests {
            if !is_valid_digest(d) {
                return Err(Error::new(libc::EINVAL, "invalid standalone digest"));
            }
        }
        for chunk in &req.chunks {
            chunk.validate()?;
            let end = chunk
                .chunk_index
                .checked_mul(CHUNK as u64)
                .and_then(|off| off.checked_add(chunk.chunk_len as u64))
                .ok_or_else(|| Error::new(libc::EINVAL, "S3 chunk offset overflow"))?;
            if end > req.total_size {
                return Err(Error::new(
                    libc::EINVAL,
                    "S3 chunk extends past total_size",
                ));
            }
        }
        Self::validate_s3_xattrs(&req.xattrs, id)?;

        // Pre-validate path, ACLs, EISDIR, sticky bit without mutating anything.
        let (deepest_dir, missing_dirs, existing_target, leaf_name, normalized) =
            self.precheck_s3_target(&req.path, id)?;

        // Evaluate atomic CAS conditions BEFORE mutating anything.
        if let Some((status, code, msg)) =
            self.evaluate_s3_conditions(&normalized, &req.conditions, id, false)?
        {
            return Ok(PublishDirectOutcome {
                precondition_status: status,
                precondition_code: Some(code),
                precondition_message: Some(msg),
                stat: None,
                etag: None,
                parent_ino: deepest_dir,
                replaced_ino: existing_target,
                dir_gen: 0,
                new_gen: 0,
                name: leaf_name,
            });
        }

        // Pre-validate GC-safe durability of EVERY chunk digest BEFORE mutating anything.
        let mut newly_durable = BTreeSet::new();
        for pack in &req.packs {
            for member in &pack.members {
                newly_durable.insert(member.id.clone());
            }
        }
        for d in &req.standalone_digests {
            newly_durable.insert(d.clone());
        }
        for chunk in &req.chunks {
            if !newly_durable.contains(&chunk.digest)
                && !self.durable_chunks.contains(&chunk.digest)
            {
                return Err(Error::new(
                    libc::ESTALE,
                    "direct s3 chunk digest not durable (re-upload required)",
                ));
            }
        }

        // Pre-validate inode, handle, logical-bytes, and subtree quota capacities.
        // Account for an existing file target being atomically replaced so overwrites
        // do not double-charge global or subtree logical-byte quotas.
        let (existing_size, reclaimable_existing) = match existing_target {
            Some(ino) => {
                let n = self.inode(ino)?;
                if n.stat.kind == Kind::File {
                    (n.stat.size, if n.stat.nlink == 1 { n.stat.size } else { 0 })
                } else {
                    (0, 0)
                }
            }
            None => (0, 0),
        };
        let needed_inodes = missing_dirs.saturating_add(1);
        if self.tree.inodes.len().saturating_add(needed_inodes) > self.limits.max_inodes
            || self.tree.next_ino.checked_add(needed_inodes as u64).is_none()
        {
            return Err(Error::new(libc::ENOSPC, "inode quota exceeded"));
        }
        self.require_hot_pages_for_range(self.tree.next_ino, needed_inodes)?;
        if self.handles.len() >= self.limits.max_handles {
            return Err(Error::new(libc::EMFILE, "handle quota exceeded"));
        }
        self.logical_file_bytes
            .saturating_sub(reclaimable_existing)
            .checked_add(req.total_size)
            .filter(|v| *v <= self.limits.logical_bytes)
            .ok_or_else(|| Error::new(libc::EDQUOT, "logical quota exceeded"))?;
        let new_logical = self
            .logical_file_bytes
            .checked_add(req.total_size)
            .ok_or_else(|| Error::new(libc::EDQUOT, "logical quota exceeded"))?;
        self.check_subtree_quota(
            deepest_dir,
            req.total_size.saturating_sub(existing_size),
            "upload target quota",
        )?;

        // All pre-validations succeeded; commit atomically.
        let pack_limit = self.pack_location_limit();
        let cold_mode = self.limits.cold_mode();
        let mut batch_pack_locs: HashMap<&str, PackedLocation> = HashMap::new();
        for pack in &req.packs {
            if cold_mode {
                self.chunks.register_direct_pack_lru(pack, pack_limit)?;
            } else {
                self.chunks.register_direct_pack_bounded(pack, pack_limit)?;
            }
            for member in &pack.members {
                batch_pack_locs.entry(member.id.as_str()).or_insert_with(|| {
                    PackedLocation {
                        pack: pack.pack.clone(),
                        offset: member.offset,
                        len: member.len,
                    }
                });
            }
        }
        let parent_ino = self.ensure_parents_s3(&normalized, id)?;
        let replaced_ino = self.inode(parent_ino)?.children.get(&leaf_name).copied();
        let (stage_ino, fh) = self.create_stage(&normalized, id)?;

        let commit_result: Result<Stat> = (|| {
            let mut chunk_map = BTreeMap::new();
            let mut packed_map = BTreeMap::new();
            for c in &req.chunks {
                chunk_map.insert(c.chunk_index, c.digest.clone());
                if let Some(loc) = batch_pack_locs.get(c.digest.as_str()) {
                    packed_map.insert(c.chunk_index, loc.clone());
                } else if let Some(loc) = self.chunks.pack_location(&c.digest)? {
                    packed_map.insert(c.chunk_index, loc);
                }
            }
            {
                let n = self.mutable(stage_ino)?;
                n.chunks = Arc::new(chunk_map);
                if !packed_map.is_empty() {
                    n.packed_chunks = Arc::new(packed_map);
                }
                n.stat.size = req.total_size;
                n.stat.mode = 0o644;
                n.acl.mode = 0o644;
                for (k, v) in &req.xattrs {
                    n.xattrs.insert(k.clone(), v.as_bytes().to_vec());
                }
                if n.xattrs.contains_key(crate::acl::ACCESS) {
                    n.xattrs
                        .insert(crate::acl::ACCESS.into(), crate::acl::encode(&n.acl));
                }
                let now = now_ns();
                n.stat.ctime_ns = now;
                n.stat.mtime_ns = now;
            }
            self.logical_file_bytes = new_logical;
            // publish_stage sets parent/name/nlink=1, replaces old, and debits subtree quota ONCE.
            self.publish_stage(stage_ino, &normalized, id)
        })();

        let close_res = self.close(fh, id);
        let stat = match commit_result {
            Ok(stat) => {
                close_res?;
                stat
            }
            Err(err) => return Err(err),
        };
        let commit_gen = self.tree.generation;
        self.durable_chunks.insert_direct(newly_durable, commit_gen);
        let new_gen = self.inode(stat.ino)?.generation;
        let dir_gen = self.inode(parent_ino)?.generation;
        let etag = format_s3_etag(stat.ino, new_gen, stat.size);
        Ok(PublishDirectOutcome {
            precondition_status: 0,
            precondition_code: None,
            precondition_message: None,
            stat: Some(stat),
            etag: Some(etag),
            parent_ino,
            replaced_ino,
            dir_gen,
            new_gen,
            name: leaf_name,
        })
    }

    /// Begin a multi-batch staged publication for objects `> 8 GiB` (P0-3).
    pub fn stage_begin_direct(&mut self, path: &str, id: &Identity) -> Result<(u64, u64)> {
        let now = now_ns();
        self.reap_expired_stages_at(now, S3_STAGE_TTL_NS);
        let (_deepest_dir, missing_dirs, _existing, _leaf, normalized) =
            self.precheck_s3_target(path, id)?;
        let needed_inodes = missing_dirs.saturating_add(1);
        if self.tree.inodes.len().saturating_add(needed_inodes) > self.limits.max_inodes
            || self.tree.next_ino.checked_add(needed_inodes as u64).is_none()
        {
            return Err(Error::new(libc::ENOSPC, "inode quota exceeded"));
        }
        if self.handles.len() >= self.limits.max_handles {
            return Err(Error::new(libc::EMFILE, "handle quota exceeded"));
        }
        self.ensure_parents_s3(&normalized, id)?;
        let (ino, fh) = self.create_stage(&normalized, id)?;
        self.staging_handles.insert(fh, now);
        Ok((ino, fh))
    }

    /// Append a batch of durable chunk references to an open staging inode (P0-3).
    pub fn stage_append_direct(
        &mut self,
        req: &DirectS3StageAppendRequest,
        id: &Identity,
    ) -> Result<(usize, usize)> {
        if req.chunks.len() > DIRECT_S3_MAX_PUBLISH_CHUNKS {
            return Err(Error::new(
                libc::EFBIG,
                "too many chunks in direct s3 stage-append",
            ));
        }
        if req.packs.len() > DIRECT_MAX_COMMIT_PACKS {
            return Err(Error::new(
                libc::EFBIG,
                "too many packs in direct s3 stage-append",
            ));
        }
        if req.standalone_digests.len() > DIRECT_S3_MAX_PUBLISH_CHUNKS {
            return Err(Error::new(
                libc::EFBIG,
                "too many standalone digests in direct s3 stage-append",
            ));
        }
        for pack in &req.packs {
            pack.validate()?;
        }
        for d in &req.standalone_digests {
            if !is_valid_digest(d) {
                return Err(Error::new(libc::EINVAL, "invalid standalone digest"));
            }
        }
        for chunk in &req.chunks {
            chunk.validate()?;
        }

        let handle_ino = self.handle_inode(req.fh, id, true)?;
        if handle_ino != req.ino {
            return Err(Error::new(libc::EBADF, "stage handle mismatch"));
        }
        let n = self.inode(req.ino)?;
        if (id.uid != 0 && n.stat.uid != id.uid) || n.stat.nlink != 0 || n.stat.kind != Kind::File {
            return Err(Error::new(libc::EPERM, "not an owned staging inode"));
        }

        let mut newly_durable = BTreeSet::new();
        for pack in &req.packs {
            for member in &pack.members {
                newly_durable.insert(member.id.clone());
            }
        }
        for d in &req.standalone_digests {
            newly_durable.insert(d.clone());
        }
        for chunk in &req.chunks {
            if !newly_durable.contains(&chunk.digest)
                && !self.durable_chunks.contains(&chunk.digest)
            {
                return Err(Error::new(
                    libc::ESTALE,
                    "direct s3 stage chunk digest not durable (re-upload required)",
                ));
            }
        }

        let pack_limit = self.pack_location_limit();
        let cold_mode = self.limits.cold_mode();
        let mut batch_pack_locs: HashMap<&str, PackedLocation> = HashMap::new();
        let mut packs_registered = 0usize;
        for pack in &req.packs {
            if cold_mode {
                self.chunks.register_direct_pack_lru(pack, pack_limit)?;
            } else {
                self.chunks.register_direct_pack_bounded(pack, pack_limit)?;
            }
            packs_registered += 1;
            for member in &pack.members {
                batch_pack_locs.entry(member.id.as_str()).or_insert_with(|| {
                    PackedLocation {
                        pack: pack.pack.clone(),
                        offset: member.offset,
                        len: member.len,
                    }
                });
            }
        }
        let mut resolved_packed: Vec<(u64, Option<PackedLocation>)> =
            Vec::with_capacity(req.chunks.len());
        for c in &req.chunks {
            let loc = match batch_pack_locs.get(c.digest.as_str()) {
                Some(loc) => Some(loc.clone()),
                None => self.chunks.pack_location(&c.digest)?,
            };
            resolved_packed.push((c.chunk_index, loc));
        }
        {
            let stage = self.mutable(req.ino)?;
            let map = Arc::make_mut(&mut stage.chunks);
            for c in &req.chunks {
                map.insert(c.chunk_index, c.digest.clone());
            }
            for (idx, loc) in resolved_packed {
                if let Some(loc) = loc {
                    Arc::make_mut(&mut stage.packed_chunks).insert(idx, loc);
                } else if stage.packed_chunks.contains_key(&idx) {
                    Arc::make_mut(&mut stage.packed_chunks).remove(&idx);
                }
            }
        }
        self.staging_handles.insert(req.fh, now_ns());
        let commit_gen = self.tree.generation.saturating_add(1);
        self.durable_chunks.insert_direct(newly_durable, commit_gen);
        Ok((req.chunks.len(), packs_registered))
    }

    /// Atomically publish an open staging inode after all chunks have been appended (P0-3).
    pub fn stage_publish_direct(
        &mut self,
        req: &DirectS3StagePublishRequest,
        id: &Identity,
    ) -> Result<PublishDirectOutcome> {
        Self::validate_s3_xattrs(&req.xattrs, id)?;
        let handle_ino = self.handle_inode(req.fh, id, true)?;
        if handle_ino != req.ino {
            return Err(Error::new(libc::EBADF, "stage handle mismatch"));
        }
        let old_stage_size = {
            let n = self.inode(req.ino)?;
            if (id.uid != 0 && n.stat.uid != id.uid)
                || n.stat.nlink != 0
                || n.stat.kind != Kind::File
            {
                return Err(Error::new(libc::EPERM, "not an owned staging inode"));
            }
            if let Some((&last_idx, _)) = n.chunks.iter().next_back() {
                if last_idx.saturating_mul(CHUNK as u64) >= req.total_size && req.total_size > 0 {
                    return Err(Error::new(
                        libc::EINVAL,
                        "staged chunk extends past total_size",
                    ));
                }
                if req.total_size == 0 {
                    return Err(Error::new(
                        libc::EINVAL,
                        "non-empty staged chunks with total_size == 0",
                    ));
                }
            }
            n.stat.size
        };

        let (deepest_dir, missing_dirs, existing_target, leaf_name, normalized) =
            self.precheck_s3_target(&req.path, id)?;

        if let Some((status, code, msg)) =
            self.evaluate_s3_conditions(&normalized, &req.conditions, id, false)?
        {
            let _ = self.close(req.fh, id);
            return Ok(PublishDirectOutcome {
                precondition_status: status,
                precondition_code: Some(code),
                precondition_message: Some(msg),
                stat: None,
                etag: None,
                parent_ino: deepest_dir,
                replaced_ino: existing_target,
                dir_gen: 0,
                new_gen: 0,
                name: leaf_name,
            });
        }

        let (existing_size, reclaimable_existing) = match existing_target {
            Some(ino) => {
                let n = self.inode(ino)?;
                if n.stat.kind == Kind::File {
                    (n.stat.size, if n.stat.nlink == 1 { n.stat.size } else { 0 })
                } else {
                    (0, 0)
                }
            }
            None => (0, 0),
        };
        if missing_dirs > 0 {
            if self.tree.inodes.len().saturating_add(missing_dirs) > self.limits.max_inodes
                || self.tree.next_ino.checked_add(missing_dirs as u64).is_none()
            {
                return Err(Error::new(libc::ENOSPC, "inode quota exceeded"));
            }
            self.require_hot_pages_for_range(self.tree.next_ino, missing_dirs)?;
        }
        self.logical_file_bytes
            .saturating_sub(reclaimable_existing)
            .saturating_sub(old_stage_size)
            .checked_add(req.total_size)
            .filter(|v| *v <= self.limits.logical_bytes)
            .ok_or_else(|| Error::new(libc::EDQUOT, "logical quota exceeded"))?;
        let size_delta = req.total_size.saturating_sub(old_stage_size);
        let new_logical = self
            .logical_file_bytes
            .checked_add(size_delta)
            .and_then(|v| v.checked_sub(old_stage_size.saturating_sub(req.total_size)))
            .ok_or_else(|| Error::new(libc::EDQUOT, "logical quota exceeded"))?;
        self.check_subtree_quota(
            deepest_dir,
            req.total_size.saturating_sub(existing_size),
            "upload target quota",
        )?;

        let parent_ino = self.ensure_parents_s3(&normalized, id)?;
        let replaced_ino = self.inode(parent_ino)?.children.get(&leaf_name).copied();
        let commit_result: Result<Stat> = (|| {
            {
                let n = self.mutable(req.ino)?;
                n.stat.size = req.total_size;
                n.stat.mode = 0o644;
                n.acl.mode = 0o644;
                for (k, v) in &req.xattrs {
                    n.xattrs.insert(k.clone(), v.as_bytes().to_vec());
                }
                if n.xattrs.contains_key(crate::acl::ACCESS) {
                    n.xattrs
                        .insert(crate::acl::ACCESS.into(), crate::acl::encode(&n.acl));
                }
                let now = now_ns();
                n.stat.ctime_ns = now;
                n.stat.mtime_ns = now;
            }
            self.logical_file_bytes = new_logical;
            self.publish_stage(req.ino, &normalized, id)
        })();

        let close_res = self.close(req.fh, id);
        let stat = match commit_result {
            Ok(stat) => {
                close_res?;
                stat
            }
            Err(err) => return Err(err),
        };
        let new_gen = self.inode(stat.ino)?.generation;
        let dir_gen = self.inode(parent_ino)?.generation;
        let etag = format_s3_etag(stat.ino, new_gen, stat.size);
        Ok(PublishDirectOutcome {
            precondition_status: 0,
            precondition_code: None,
            precondition_message: None,
            stat: Some(stat),
            etag: Some(etag),
            parent_ino,
            replaced_ino,
            dir_gen,
            new_gen,
            name: leaf_name,
        })
    }

    /// Abort and reap an unpublished staging inode.
    pub fn stage_abort_direct(&mut self, ino: u64, fh: u64, id: &Identity) -> Result<()> {
        let handle_ino = self.handle_inode(fh, id, true)?;
        if handle_ino != ino {
            return Err(Error::new(libc::EBADF, "stage handle mismatch"));
        }
        let n = self.inode(ino)?;
        if (id.uid != 0 && n.stat.uid != id.uid) || n.stat.nlink != 0 {
            return Err(Error::new(libc::EPERM, "not an owned staging inode"));
        }
        self.close(fh, id)
    }

    /// Pure-metadata O(1) COW object copy (0 BOS data reads/writes).
    /// Supports both `"COPY"` and `"REPLACE"` metadata directives including atomic
    /// self-copy with `"REPLACE"`.
    pub fn copy_direct_object(
        &mut self,
        req: &DirectS3CopyObjectRequest,
        id: &Identity,
    ) -> Result<PublishDirectOutcome> {
        let directive = req.metadata_directive.as_str();
        if directive != "COPY" && directive != "REPLACE" {
            return Err(Error::new(libc::EINVAL, "invalid metadata directive"));
        }
        let src_parts = Self::split_s3_abs_path(&req.source_path)?;
        let src_norm = format!("/{}", src_parts.join("/"));
        let dst_parts = Self::split_s3_abs_path(&req.target_path)?;
        let dst_norm = format!("/{}", dst_parts.join("/"));
        let has_storage_class_change = req.xattrs.contains_key("user.s3-storage-class");
        if src_norm == dst_norm && directive == "COPY" && !has_storage_class_change {
            return Err(Error::new(
                libc::EINVAL,
                "This copy request is illegal because it is trying to copy an object to itself without changing the object's metadata",
            ));
        }
        if directive == "REPLACE" || !req.xattrs.is_empty() {
            Self::validate_s3_xattrs(&req.xattrs, id)?;
        }

        let src_ino = self.resolve(&src_norm, id)?;
        {
            let src = self.inode(src_ino)?;
            if src.stat.kind != Kind::File {
                return Err(Error::new(libc::EINVAL, "copy source not a regular file"));
            }
            src.acl.check(id, 4)?;
        }

        // Source conditions evaluated before target checks/mutations.
        if let Some((status, code, msg)) =
            self.evaluate_s3_conditions(&src_norm, &req.source_conditions, id, false)?
        {
            return Ok(PublishDirectOutcome {
                precondition_status: status,
                precondition_code: Some(code),
                precondition_message: Some(msg),
                stat: None,
                etag: None,
                parent_ino: 0,
                replaced_ino: None,
                dir_gen: 0,
                new_gen: 0,
                name: String::new(),
            });
        }

        let (deepest_dir, missing_dirs, existing_target, leaf_name, normalized) =
            self.precheck_s3_target(&dst_norm, id)?;

        if let Some((status, code, msg)) =
            self.evaluate_s3_conditions(&normalized, &req.target_conditions, id, false)?
        {
            return Ok(PublishDirectOutcome {
                precondition_status: status,
                precondition_code: Some(code),
                precondition_message: Some(msg),
                stat: None,
                etag: None,
                parent_ino: deepest_dir,
                replaced_ino: existing_target,
                dir_gen: 0,
                new_gen: 0,
                name: leaf_name,
            });
        }

        let (
            src_size,
            src_chunks,
            src_packed_chunks,
            src_valid_lens,
            src_overlays,
            src_overlay_groups,
            copied_xattrs,
        ) = {
            let src = self.inode(src_ino)?;
            let mut xattrs: BTreeMap<String, Vec<u8>> = if directive == "COPY" {
                src.xattrs
                    .iter()
                    .filter(|(k, _)| k.starts_with("user.s3-"))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            } else {
                // Metadata-only REPLACE keeps content-derived checksums and
                // multipart part-size manifests intact unless explicitly replaced.
                src.xattrs
                    .iter()
                    .filter(|(k, _)| {
                        k.starts_with("user.s3-checksum-") || k.as_str() == "user.s3-part-sizes"
                    })
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            };
            for (k, v) in &req.xattrs {
                xattrs.insert(k.clone(), v.as_bytes().to_vec());
            }
            (
                src.stat.size,
                Arc::clone(&src.chunks),
                Arc::clone(&src.packed_chunks),
                Arc::clone(&src.chunk_valid_lens),
                Arc::clone(&src.overlays),
                Arc::clone(&src.overlay_groups),
                xattrs,
            )
        };
        let src_group_count = src_overlay_groups.len();
        if !self.group_budget_allows(src_group_count) {
            return Err(Error::new(
                libc::ENOSPC,
                "copy overwrite group budget exceeded",
            ));
        }

        let (existing_size, reclaimable_existing) = match existing_target {
            Some(ino) => {
                let n = self.inode(ino)?;
                if n.stat.kind == Kind::File {
                    (n.stat.size, if n.stat.nlink == 1 { n.stat.size } else { 0 })
                } else {
                    (0, 0)
                }
            }
            None => (0, 0),
        };
        let needed_inodes = missing_dirs.saturating_add(1);
        if self.tree.inodes.len().saturating_add(needed_inodes) > self.limits.max_inodes
            || self.tree.next_ino.checked_add(needed_inodes as u64).is_none()
        {
            return Err(Error::new(libc::ENOSPC, "inode quota exceeded"));
        }
        self.require_hot_pages_for_range(self.tree.next_ino, needed_inodes)?;
        if self.handles.len() >= self.limits.max_handles {
            return Err(Error::new(libc::EMFILE, "handle quota exceeded"));
        }
        self.logical_file_bytes
            .saturating_sub(reclaimable_existing)
            .checked_add(src_size)
            .filter(|v| *v <= self.limits.logical_bytes)
            .ok_or_else(|| Error::new(libc::EDQUOT, "logical quota exceeded"))?;
        let new_logical = self
            .logical_file_bytes
            .checked_add(src_size)
            .ok_or_else(|| Error::new(libc::EDQUOT, "logical quota exceeded"))?;
        self.check_subtree_quota(
            deepest_dir,
            src_size.saturating_sub(existing_size),
            "upload target quota",
        )?;

        let parent_ino = self.ensure_parents_s3(&normalized, id)?;
        let replaced_ino = self.inode(parent_ino)?.children.get(&leaf_name).copied();
        let (stage_ino, fh) = self.create_stage(&normalized, id)?;

        let commit_result: Result<Stat> = (|| {
            {
                let n = self.mutable(stage_ino)?;
                n.chunks = src_chunks;
                n.packed_chunks = src_packed_chunks;
                n.chunk_valid_lens = src_valid_lens;
                n.overlays = src_overlays;
                n.overlay_groups = src_overlay_groups;
                n.stat.size = src_size;
                n.stat.mode = 0o644;
                n.acl.mode = 0o644;
                for (k, v) in copied_xattrs {
                    n.xattrs.insert(k, v);
                }
                if n.xattrs.contains_key(crate::acl::ACCESS) {
                    n.xattrs
                        .insert(crate::acl::ACCESS.into(), crate::acl::encode(&n.acl));
                }
                let now = now_ns();
                n.stat.ctime_ns = now;
                n.stat.mtime_ns = now;
            }
            self.group_entries += src_group_count;
            self.logical_file_bytes = new_logical;
            self.publish_stage(stage_ino, &normalized, id)
        })();

        let close_res = self.close(fh, id);
        let stat = match commit_result {
            Ok(stat) => {
                close_res?;
                stat
            }
            Err(err) => return Err(err),
        };
        let new_gen = self.inode(stat.ino)?.generation;
        let dir_gen = self.inode(parent_ino)?.generation;
        let etag = format_s3_etag(stat.ino, new_gen, stat.size);
        Ok(PublishDirectOutcome {
            precondition_status: 0,
            precondition_code: None,
            precondition_message: None,
            stat: Some(stat),
            etag: Some(etag),
            parent_ino,
            replaced_ino,
            dir_gen,
            new_gen,
            name: leaf_name,
        })
    }

    /// O(1) whole-file COW reflink (`DTFS_CLONE(38)`), enforcing the
    /// `kernel/WIRE.md` CLONE errno contract.
    pub fn clone_file_handle(
        &mut self,
        src_ino: u64,
        src_fh: Option<u64>,
        dst_ino: u64,
        dst_fh: Option<u64>,
        id: &Identity,
    ) -> Result<()> {
        if src_ino == 0 || dst_ino == 0 || src_ino == dst_ino {
            return Err(Error::new(libc::EINVAL, "invalid clone inode pair"));
        }
        if let Some(h) = src_fh {
            if self.handle_inode(h, id, false)? != src_ino {
                return Err(Error::new(libc::EBADF, "source clone handle mismatch"));
            }
        }
        if let Some(h) = dst_fh {
            if self.handle_inode(h, id, true)? != dst_ino {
                return Err(Error::new(libc::EBADF, "destination clone handle mismatch"));
            }
        }
        let src = self.inode(src_ino)?;
        let dst = self.inode(dst_ino)?;
        if src_fh.is_none() {
            src.acl.check(id, 4)?;
        }
        if dst_fh.is_none() {
            dst.acl.check(id, 2)?;
        }
        for node in [src, dst] {
            match node.stat.kind {
                Kind::File => {}
                Kind::Dir => return Err(Error::new(libc::EISDIR, "cannot clone directory")),
                _ => return Err(Error::new(libc::EINVAL, "clone requires regular files")),
            }
        }
        if dst.stat.size != 0
            || !dst.chunks.is_empty()
            || !dst.overlays.is_empty()
            || !dst.overlay_groups.is_empty()
        {
            return Err(Error::new(libc::EBUSY, "clone target must be empty"));
        }
        let src_size = src.stat.size;
        let src_chunks = Arc::clone(&src.chunks);
        let src_packed_chunks = Arc::clone(&src.packed_chunks);
        let src_valid_lens = Arc::clone(&src.chunk_valid_lens);
        let src_overlays = Arc::clone(&src.overlays);
        let src_overlay_groups = Arc::clone(&src.overlay_groups);
        let src_group_count = src_overlay_groups.len();
        if !self.group_budget_allows(src_group_count) {
            return Err(Error::new(
                libc::ENOSPC,
                "clone overwrite group budget exceeded",
            ));
        }
        let logical_file_bytes = self.logical_used_after_resize(dst_ino, src_size)?;
        let dst_mut = self.mutable(dst_ino)?;
        dst_mut.chunks = src_chunks;
        dst_mut.packed_chunks = src_packed_chunks;
        dst_mut.chunk_valid_lens = src_valid_lens;
        dst_mut.overlays = src_overlays;
        dst_mut.overlay_groups = src_overlay_groups;
        dst_mut.stat.size = src_size;
        dst_mut.touched();
        self.group_entries += src_group_count;
        self.logical_file_bytes = logical_file_bytes;
        self.charge_subtree_quota_growth(src_size);
        self.changed();
        Ok(())
    }

    fn write_target(
        &self,
        ino: u64,
        mut offset: u64,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<(&Inode, u64)> {
        let inode = self.inode(ino)?;
        if let Some(handle) = fh {
            if self.handle_inode(handle, id, true)? != ino {
                return Err(Error::new(libc::EBADF, "write handle mismatch"));
            }
            if self.handles[&handle].flags & libc::O_APPEND != 0 {
                offset = inode.stat.size;
            }
        } else {
            inode.acl.check(id, 2)?;
        }
        if inode.stat.kind != Kind::File {
            return Err(Error::new(libc::EISDIR, "not a regular file"));
        }
        Ok((inode, offset))
    }
    pub fn truncate(&mut self, ino: u64, size: u64, id: &Identity) -> Result<()> {
        self.truncate_with_handle(ino, size, id, None)
    }
    pub fn truncate_with_handle(
        &mut self,
        ino: u64,
        size: u64,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<()> {
        let n = self.inode(ino)?;
        if let Some(fh) = fh {
            if self.handle_inode(fh, id, true)? != ino {
                return Err(Error::new(libc::EBADF, "truncate handle mismatch"));
            }
        } else {
            n.acl.check(id, 2)?;
        }
        if n.stat.kind != Kind::File {
            return Err(Error::new(libc::EISDIR, "not a file"));
        }
        let growth = size.saturating_sub(n.stat.size);
        let logical_file_bytes = self.logical_used_after_resize(ino, size)?;
        let mut map = (*n.chunks).clone();
        let mut packed = (*n.packed_chunks).clone();
        let mut valid_lens = (*n.chunk_valid_lens).clone();
        let shrinking = size < n.stat.size;
        if shrinking {
            map.retain(|idx, _| *idx * (CHUNK as u64) < size);
            packed.retain(|idx, _| *idx * (CHUNK as u64) < size);
            valid_lens.retain(|idx, _| *idx * (CHUNK as u64) < size);
            if size % CHUNK as u64 != 0 {
                let index = size / CHUNK as u64;
                if let Some(hash) = map.get(&index) {
                    let tail = size as usize % CHUNK;
                    let mut reclaimed = false;
                    if n.overlays.contains_key(&index) || has_group_overlay(n, index, 0, CHUNK) {
                        let bytes = self.extent_bytes(n, index, tail)?;
                        let hash = self.store_chunk(&bytes, &map, &mut reclaimed)?;
                        map.insert(index, hash);
                        packed.remove(&index);
                        valid_lens.remove(&index);
                    } else if self
                        .inode_chunk_pack_location(n, index, hash)?
                        .map(|loc| loc.len as usize <= tail)
                        .unwrap_or(false)
                    {
                        // Direct-BOS client already uploaded the trimmed tail chunk;
                        // skip server-side backend read & store (0 server data bytes!).
                    } else if self.durable_chunks.contains(hash) {
                        // Pure-metadata Direct-BOS shrink: keep the existing durable
                        // chunk reference in BOS (0 server chunk reads, 0 server chunk
                        // writes, immediately readable by S3/FUSE/Kernel without waiting
                        // for checkpoint!) and clamp valid byte ceiling to `tail` so
                        // any subsequent extend zero-fills `[tail..CHUNK)`.
                        let clamped = valid_lens
                            .get(&index)
                            .copied()
                            .unwrap_or(CHUNK as u32)
                            .min(tail as u32);
                        valid_lens.insert(index, clamped);
                    } else {
                        let bytes = self
                            .chunks
                            .get_with_location(hash, n.packed_chunks.get(&index))?;
                        if tail < bytes.len() {
                            let hash = self.store_chunk(&bytes[..tail], &map, &mut reclaimed)?;
                            map.insert(index, hash);
                            packed.remove(&index);
                            valid_lens.remove(&index);
                        }
                    }
                }
            }
        }
        let n = self.mutable(ino)?;
        n.stat.size = size;
        n.chunks = Arc::new(map);
        n.packed_chunks = Arc::new(packed);
        n.chunk_valid_lens = Arc::new(valid_lens);
        if shrinking && !n.overlays.is_empty() {
            Arc::make_mut(&mut n.overlays).retain(|index, _| *index < size / CHUNK as u64);
        }
        let mut removed = 0;
        if shrinking {
            let extent = size / CHUNK as u64;
            let first_group = extent * GROUPS_PER_EXTENT;
            let first_page = PAGE_TAG + extent * PAGES_PER_EXTENT;
            if n.overlay_groups
                .range(first_group..PAGE_TAG)
                .next()
                .is_some()
                || n.overlay_groups.range(first_page..).next().is_some()
            {
                let groups = Arc::make_mut(&mut n.overlay_groups);
                let before = groups.len();
                if groups.range(PAGE_TAG..).next().is_some() {
                    groups
                        .retain(|&key, _| key < first_group || (is_page(key) && key < first_page));
                } else {
                    groups.split_off(&first_group);
                }
                removed = before - groups.len();
            }
        }
        n.touched();
        self.group_entries -= removed;
        self.logical_file_bytes = logical_file_bytes;
        self.charge_subtree_quota_growth(growth);
        self.changed();
        Ok(())
    }
    fn sticky(&self, parent: u64, child: u64, id: &Identity) -> Result<()> {
        let p = self.inode(parent)?;
        if p.stat.mode & 0o1000 != 0
            && id.uid != 0
            && id.uid != p.stat.uid
            && id.uid != self.inode(child)?.stat.uid
        {
            Err(Error::new(libc::EPERM, "sticky directory"))
        } else {
            Ok(())
        }
    }
    fn unlink_in_parent(
        &mut self,
        parent: u64,
        name: &str,
        directory: bool,
        id: &Identity,
    ) -> Result<()> {
        let ino = *self
            .inode(parent)?
            .children
            .get(name)
            .ok_or_else(|| Error::new(libc::ENOENT, "entry missing"))?;
        self.sticky(parent, ino, id)?;
        let n = self.inode(ino)?;
        if directory {
            if n.stat.kind != Kind::Dir {
                return Err(Error::new(libc::ENOTDIR, "not a directory"));
            }
            if !n.children.is_empty() {
                return Err(Error::new(libc::ENOTEMPTY, "directory not empty"));
            }
        } else if n.stat.kind == Kind::Dir {
            return Err(Error::new(libc::EISDIR, "is a directory"));
        }
        let p = self.mutable(parent)?;
        p.dirent_cookie_forget(name);
        Arc::make_mut(&mut p.children).remove(name);
        if directory {
            p.stat.nlink -= 1;
        }
        p.touched();
        let n = self.mutable(ino)?;
        n.stat.nlink = if directory { 0 } else { n.stat.nlink - 1 };
        n.stat.ctime_ns = now_ns();
        self.reap(ino);
        self.changed();
        Ok(())
    }
    pub fn unlink(&mut self, path: &str, directory: bool, id: &Identity) -> Result<()> {
        let (parent, name) = self.parent(path, id)?;
        self.unlink_in_parent(parent, &name, directory, id)
    }
    /// Unlink a file (`directory == false`) or remove an empty directory
    /// (`directory == true`) directly under `parent` inode without path walks.
    pub fn unlink_at(
        &mut self,
        parent: u64,
        name: &str,
        directory: bool,
        id: &Identity,
    ) -> Result<()> {
        Self::validate_entry_name(name)?;
        self.validate_parent_dir_access(parent, id, 3)?;
        self.unlink_in_parent(parent, name, directory, id)
    }
    fn validate_link_source(&self, source: u64, id: &Identity) -> Result<()> {
        let n = self.inode(source)?;
        if n.stat.kind == Kind::Dir {
            return Err(Error::new(libc::EPERM, "directory hard link"));
        }
        if id.uid != n.stat.uid {
            n.acl.check(id, 4)?;
        }
        if n.stat.nlink == u32::MAX {
            return Err(Error::new(libc::EMLINK, "too many links"));
        }
        Ok(())
    }
    fn link_in_parent(&mut self, source: u64, parent: u64, name: &str) -> Result<Stat> {
        let p_node = self.inode(parent)?;
        if p_node.children.contains_key(name) {
            return Err(Error::new(libc::EEXIST, "target exists"));
        }
        if p_node
            .dir_cookies
            .as_ref()
            .is_some_and(|idx| idx.next.max(1).checked_add(1).is_none())
        {
            return Err(Error::new(libc::EOVERFLOW, "readdir cookie space exhausted"));
        }
        let link_size = self.inode(source)?.stat.size;
        if link_size != 0 && self.dir_has_ancestor_quota(parent)? {
            self.debit_or_invalidate_subtree_quota_headroom(link_size);
        }
        let parent_node = self.mutable(parent)?;
        parent_node.dirent_cookie_assign(name)?;
        Arc::make_mut(&mut parent_node.children).insert(name.to_owned(), source);
        {
            let src = self.mutable(source)?;
            src.stat.nlink += 1;
            if src.parent == 0 {
                // O_TMPFILE / staged inode promoted into the namespace via link():
                // establish canonical parent/name backlinks for claim ancestry,
                // coherence recall, clone, and snapshot resolution.
                src.parent = parent;
                src.name = name.to_owned();
            }
            src.stat.ctime_ns = now_ns();
        }
        self.zombies.remove(&source);
        self.mutable(parent)?.touched();
        self.changed();
        self.stat(source)
    }
    pub fn link(&mut self, source: u64, target: &str, id: &Identity) -> Result<Stat> {
        self.validate_link_source(source, id)?;
        let (p, name) = self.parent(target, id)?;
        self.link_in_parent(source, p, &name)
    }
    /// Create a hard link directly by `(ino, new_parent, new_name)` without path walks.
    pub fn link_at(
        &mut self,
        ino: u64,
        new_parent: u64,
        new_name: &str,
        id: &Identity,
    ) -> Result<Stat> {
        self.validate_link_source(ino, id)?;
        Self::validate_entry_name(new_name)?;
        self.validate_parent_dir_access(new_parent, id, 3)?;
        self.link_in_parent(ino, new_parent, new_name)
    }
    #[allow(clippy::too_many_arguments)]
    fn rename_in_parents(
        &mut self,
        sp: u64,
        sn: &str,
        tp: u64,
        tn: &str,
        flags: u32,
        id: &Identity,
    ) -> Result<()> {
        let ino = *self
            .inode(sp)?
            .children
            .get(sn)
            .ok_or_else(|| Error::new(libc::ENOENT, "source missing"))?;
        let dest = self.inode(tp)?.children.get(tn).copied();
        if sp == tp && sn == tn {
            return Ok(());
        }
        if dest == Some(ino) {
            return Ok(());
        }
        self.sticky(sp, ino, id)?;
        if flags & 1 != 0 && dest.is_some() {
            return Err(Error::new(libc::EEXIST, "target exists"));
        }
        if flags & 2 != 0 && dest.is_none() {
            return Err(Error::new(libc::ENOENT, "exchange target missing"));
        }
        let is_dir = self.inode(ino)?.stat.kind == Kind::Dir;
        if is_dir && self.is_dir_ancestor(ino, tp)? {
            return Err(Error::new(libc::EINVAL, "rename directory into itself"));
        }
        if let Some(d) = dest {
            self.sticky(tp, d, id)?;
            let n = self.inode(d)?;
            if flags & 2 != 0 {
                if n.stat.kind == Kind::Dir && self.is_dir_ancestor(d, sp)? {
                    return Err(Error::new(libc::EINVAL, "exchange creates cycle"));
                }
            } else {
                if is_dir && n.stat.kind != Kind::Dir {
                    return Err(Error::new(libc::ENOTDIR, "target type"));
                }
                if !is_dir && n.stat.kind == Kind::Dir {
                    return Err(Error::new(libc::EISDIR, "target type"));
                }
                if n.stat.kind == Kind::Dir && !n.children.is_empty() {
                    return Err(Error::new(libc::ENOTEMPTY, "target not empty"));
                }
            }
        }
        // Only cross-quota-boundary moves can increase the reachable bytes of a quota.
        if sp != tp && self.dirs_cross_quota_boundary(sp, tp)? {
            self.invalidate_subtree_quota_validation();
        }
        // Update primary parent/name backlinks alongside the atomic dentry mutation
        // for both directories and regular files (including both swapped inodes on RENAME_EXCHANGE).
        {
            let n = self.mutable(ino)?;
            n.parent = tp;
            n.name = tn.to_owned();
        }
        if flags & 2 != 0 {
            let d = dest.unwrap();
            let d_dir = {
                let n = self.mutable(d)?;
                n.parent = sp;
                n.name = sn.to_owned();
                n.stat.kind == Kind::Dir
            };
            Arc::make_mut(&mut self.mutable(sp)?.children).insert(sn.to_owned(), d);
            Arc::make_mut(&mut self.mutable(tp)?.children).insert(tn.to_owned(), ino);
            if sp != tp && is_dir != d_dir {
                if is_dir {
                    self.mutable(sp)?.stat.nlink -= 1;
                    self.mutable(tp)?.stat.nlink += 1;
                } else {
                    self.mutable(tp)?.stat.nlink -= 1;
                    self.mutable(sp)?.stat.nlink += 1;
                }
            }
        } else {
            {
                let source_parent = self.mutable(sp)?;
                source_parent.dirent_cookie_forget(sn);
                Arc::make_mut(&mut source_parent.children).remove(sn);
            }
            let target_parent = self.mutable(tp)?;
            if dest.is_some() {
                // Rename-over deletes the replaced dirent and creates a new
                // one, exactly like the kernel server: the destination name
                // receives a fresh cookie.
                target_parent.dirent_cookie_forget(tn);
            }
            target_parent.dirent_cookie_assign(tn)?;
            Arc::make_mut(&mut target_parent.children).insert(tn.to_owned(), ino);
            if let Some(d) = dest {
                let n = self.mutable(d)?;
                n.stat.nlink = if is_dir { 0 } else { n.stat.nlink - 1 };
                self.reap(d);
                if is_dir {
                    self.mutable(tp)?.stat.nlink -= 1;
                }
            }
            if is_dir && sp != tp {
                self.mutable(sp)?.stat.nlink -= 1;
                self.mutable(tp)?.stat.nlink += 1;
            }
            if flags & 4 != 0 {
                // RENAME_WHITEOUT: the source name now holds a char 0:0
                // whiteout, exactly what overlayfs looks for on its upper
                // filesystem.  Capacity was checked before any mutation, and
                // a device node adds no logical file bytes.
                let wino = self.tree.next_ino;
                self.tree.next_ino += 1;
                let mut whiteout = Inode::new(wino, Kind::Char, 0, id);
                whiteout.parent = sp;
                whiteout.name = sn.to_owned();
                self.tree.inodes.insert_checked(wino, Arc::new(whiteout))?;
                self.mark_range(wino);
                let source_parent = self.mutable(sp)?;
                source_parent.dirent_cookie_assign(sn)?;
                Arc::make_mut(&mut source_parent.children).insert(sn.to_owned(), wino);
            }
        }
        self.mutable(sp)?.touched();
        self.mutable(tp)?.touched();
        self.mutable(ino)?.stat.ctime_ns = now_ns();
        self.changed();
        Ok(())
    }
    pub fn rename(&mut self, source: &str, target: &str, flags: u32, id: &Identity) -> Result<()> {
        // flags: 1 RENAME_NOREPLACE, 2 RENAME_EXCHANGE, 4 RENAME_WHITEOUT.
        // Exchange and whiteout cannot be requested together.
        if flags & !7 != 0 || flags == 3 || flags & 6 == 6 {
            return Err(Error::new(libc::EINVAL, "unsupported rename flags"));
        }
        // The whiteout inode is created in the source directory after the
        // move; refuse up front instead of leaving a half-applied rename.
        if flags & 4 != 0 {
            if self.tree.inodes.len() >= self.limits.max_inodes
                || self.tree.next_ino.checked_add(1).is_none()
            {
                return Err(Error::new(libc::ENOSPC, "inode quota exceeded"));
            }
            self.require_hot_page(self.tree.next_ino.max(2))?;
        }
        let (sp, sn) = self.parent(source, id)?;
        let (tp, tn) = self.parent(target, id)?;
        self.rename_in_parents(sp, &sn, tp, &tn, flags, id)
    }
    /// Directly rename between parent inodes without path walks (supports
    /// `RENAME_NOREPLACE`, `RENAME_EXCHANGE`, `RENAME_WHITEOUT`, sticky bit,
    /// directory cycle detection, and quota boundary invalidation).
    pub fn rename_at(
        &mut self,
        old_parent: u64,
        old_name: &str,
        new_parent: u64,
        new_name: &str,
        flags: u32,
        id: &Identity,
    ) -> Result<()> {
        if flags & !7 != 0 || flags == 3 || flags & 6 == 6 {
            return Err(Error::new(libc::EINVAL, "unsupported rename flags"));
        }
        if flags & 4 != 0 {
            if self.tree.inodes.len() >= self.limits.max_inodes
                || self.tree.next_ino.checked_add(1).is_none()
            {
                return Err(Error::new(libc::ENOSPC, "inode quota exceeded"));
            }
            self.require_hot_page(self.tree.next_ino.max(2))?;
        }
        Self::validate_entry_name(old_name)?;
        Self::validate_entry_name(new_name)?;
        self.validate_parent_dir_access(old_parent, id, 3)?;
        if new_parent != old_parent {
            self.validate_parent_dir_access(new_parent, id, 3)?;
        }
        self.rename_in_parents(old_parent, old_name, new_parent, new_name, flags, id)
    }
    pub fn validate_setattr(
        &self,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        atime: Option<u64>,
        mtime: Option<u64>,
        id: &Identity,
    ) -> Result<()> {
        if mode.is_none() && uid.is_none() && gid.is_none() && atime.is_none() && mtime.is_none() {
            self.inode(ino)?;
            return Ok(());
        }
        let n = self.inode(ino)?;
        if id.uid != 0 && id.uid != n.stat.uid {
            return Err(Error::new(libc::EPERM, "not owner"));
        }
        if id.uid != 0
            && (uid.is_some_and(|v| v != id.uid)
                || gid.is_some_and(|v| v != id.gid && !id.groups.contains(&v)))
        {
            return Err(Error::new(libc::EPERM, "chown denied"));
        }
        Ok(())
    }
    pub fn setattr(
        &mut self,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        atime: Option<u64>,
        mtime: Option<u64>,
        id: &Identity,
    ) -> Result<Stat> {
        self.validate_setattr(ino, mode, uid, gid, atime, mtime, id)?;
        let n = self.mutable(ino)?;
        if let Some(v) = mode {
            n.stat.mode = v & 0o7777;
            n.acl.mode = n.stat.mode;
        }
        if let Some(v) = uid {
            n.stat.uid = v;
            n.acl.owner = v;
        }
        if let Some(v) = gid {
            n.stat.gid = v;
            n.acl.group = v;
        }
        if let Some(v) = atime {
            n.stat.atime_ns = v;
        }
        if let Some(v) = mtime {
            n.stat.mtime_ns = v;
        }
        if n.xattrs.contains_key(crate::acl::ACCESS) {
            n.xattrs
                .insert(crate::acl::ACCESS.into(), crate::acl::encode(&n.acl));
        }
        if mode.is_some() || uid.is_some() || gid.is_some() || mtime.is_some() {
            n.generation = n.generation.saturating_add(1);
        }
        n.stat.ctime_ns = now_ns();
        self.changed();
        self.stat(ino)
    }
    pub fn set_acl(&mut self, ino: u64, acl: Acl, id: &Identity) -> Result<()> {
        let n = self.inode(ino)?;
        if id.uid != 0 && id.uid != n.stat.uid {
            return Err(Error::new(libc::EPERM, "ACL owner required"));
        }
        if id.uid != 0 && (acl.owner != n.stat.uid || acl.group != n.stat.gid) {
            return Err(Error::new(libc::EPERM, "ACL cannot change ownership"));
        }
        if acl.group_permissions.is_some_and(|v| v > 7)
            || acl.users.len() + acl.groups.len() > 1024
            || acl
                .users
                .values()
                .chain(acl.groups.values())
                .any(|v| *v > 7)
        {
            return Err(Error::new(libc::EINVAL, "ACL exceeds limit"));
        }
        let n = self.mutable(ino)?;
        n.stat.uid = acl.owner;
        n.stat.gid = acl.group;
        n.stat.mode = acl.mode & 0o7777;
        n.acl = acl;
        n.xattrs
            .insert(crate::acl::ACCESS.into(), crate::acl::encode(&n.acl));
        n.stat.ctime_ns = now_ns();
        n.generation += 1;
        self.changed();
        Ok(())
    }
    fn compute_lazy_sha256_digest(&self, n: &Inode) -> Result<Vec<u8>> {
        use sha2::{Digest as _, Sha256};
        if n.stat.kind != Kind::File {
            return Err(Error::new(libc::ENODATA, "attribute missing"));
        }
        let enabled = std::env::var("DTFS_DIGEST_XATTR")
            .ok()
            .map(|v| v.trim() != "0" && !v.trim().eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        if !enabled {
            return Err(Error::new(libc::ENODATA, "digest xattr disabled"));
        }
        let max_bytes = std::env::var("DTFS_DIGEST_XATTR_MAX_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DIGEST_XATTR_MAX_BYTES);
        if n.stat.size > max_bytes {
            return Err(Error::new(libc::ENODATA, "file exceeds digest xattr size cap"));
        }
        let layout = ReadLayout::from(n);
        let mut hasher = Sha256::new();
        let mut offset = 0u64;
        while offset < n.stat.size {
            let step = (n.stat.size - offset).min(CHUNK as u64) as usize;
            let data = Self::copy_read(&self.chunks, &layout, offset, step)?;
            hasher.update(&data);
            offset += step as u64;
        }
        Ok(hasher.finalize().to_vec())
    }

    pub fn xattr(&self, ino: u64, name: &str, id: &Identity) -> Result<Vec<u8>> {
        let n = self.inode(ino)?;
        if id.uid != n.stat.uid {
            n.acl.check(id, 4)?;
        }
        if let Some(val) = n.xattrs.get(name) {
            return Ok(val.clone());
        }
        if name == DIGEST_XATTR {
            return self.compute_lazy_sha256_digest(n);
        }
        Err(Error::new(libc::ENODATA, "attribute missing"))
    }

    /// Read an extended attribute, lazily computing and materializing the raw
    /// 32-byte `user.sha256` sidecar on first demand without altering
    /// `mtime`/`ctime`/`generation` (`prd/digest-xattr-and-hot-prefetch.md`).
    pub fn xattr_or_lazy_digest(&mut self, ino: u64, name: &str, id: &Identity) -> Result<Vec<u8>> {
        {
            let n = self.inode(ino)?;
            if id.uid != n.stat.uid {
                n.acl.check(id, 4)?;
            }
            if let Some(val) = n.xattrs.get(name) {
                return Ok(val.clone());
            }
        }
        if name != DIGEST_XATTR {
            return Err(Error::new(libc::ENODATA, "attribute missing"));
        }
        let digest = {
            let n = self.inode(ino)?;
            self.compute_lazy_sha256_digest(n)?
        };
        let m = self.mutable(ino)?;
        m.xattrs.insert(DIGEST_XATTR.to_owned(), digest.clone());
        self.changed();
        Ok(digest)
    }
    pub fn set_xattr(
        &mut self,
        ino: u64,
        name: &str,
        value: Option<Vec<u8>>,
        flags: i32,
        id: &Identity,
    ) -> Result<()> {
        let n = self.inode(ino)?;
        let is_acl = name == crate::acl::ACCESS || name == crate::acl::DEFAULT;
        if is_acl && n.stat.kind == Kind::Symlink {
            return Err(Error::new(libc::EOPNOTSUPP, "symlink ACL unsupported"));
        }
        if is_acl {
            if id.uid != 0 && id.uid != n.stat.uid {
                return Err(Error::new(libc::EPERM, "ACL owner required"));
            }
        } else {
            n.acl.check(id, 2)?;
        }
        if name == crate::acl::DEFAULT && n.stat.kind != Kind::Dir {
            return Err(Error::new(libc::EACCES, "default ACL requires directory"));
        }
        let parsed_acl = if is_acl {
            value
                .as_ref()
                .map(|v| crate::acl::decode(v, n.stat.uid, n.stat.gid, n.stat.mode))
                .transpose()?
        } else {
            None
        };
        if name.is_empty() || name.len() > 255 || !name.contains('.') || flags & !3 != 0 {
            return Err(Error::new(libc::EINVAL, "invalid attribute"));
        }
        if !is_acl && !name.starts_with("user.") && id.uid != 0 {
            return Err(Error::new(libc::EPERM, "privileged attribute"));
        }
        let exists = n.xattrs.contains_key(name);
        if flags & 1 != 0 && exists {
            return Err(Error::new(libc::EEXIST, "attribute exists"));
        }
        if flags & 2 != 0 && !exists {
            return Err(Error::new(libc::ENODATA, "attribute missing"));
        }
        if let Some(ref value) = value {
            let total = n
                .xattrs
                .iter()
                .filter(|(k, _)| k.as_str() != name)
                .map(|(k, v)| k.len() + v.len())
                .sum::<usize>()
                + value.len()
                + name.len();
            if total > 65536 {
                return Err(Error::new(libc::E2BIG, "attribute budget"));
            }
        } else if !exists {
            return Err(Error::new(libc::ENODATA, "attribute missing"));
        }
        let n = self.mutable(ino)?;
        if name == crate::acl::ACCESS {
            if let Some(acl) = parsed_acl {
                n.stat.mode = acl.mode;
                n.acl = acl;
            } else {
                n.acl.users.clear();
                n.acl.groups.clear();
                n.acl.group_permissions = None;
            }
        }
        let preserve_ctime = name == crate::model::DIGEST_XATTR && value.is_some();
        match value {
            Some(v) => {
                n.xattrs.insert(name.to_owned(), v);
            }
            None => {
                n.xattrs.remove(name);
            }
        }
        if !preserve_ctime {
            n.stat.ctime_ns = now_ns();
        }
        n.generation += 1;
        self.changed();
        Ok(())
    }
    fn checkpoint_nodes<'a>(
        tree: &'a Tree,
        snapshots: &'a BTreeMap<String, Snapshot>,
    ) -> impl Iterator<Item = &'a Inode> {
        tree.inodes
            .values()
            .chain(snapshots.values().flat_map(|s| s.tree.inodes.values()))
            .map(AsRef::as_ref)
    }
    /// Live chunk-hash set plus the schema bits the inode set implies. Runs
    /// on the live trees under the fs write lock (eager path) or on the
    /// frozen checkpoint clone inside persist (deferred path), so it takes
    /// the trees explicitly instead of reading `self`.
    fn live_chunk_set(
        tree: &Tree,
        snapshots: &BTreeMap<String, Snapshot>,
    ) -> Result<(BTreeSet<String>, u32)> {
        if tree.inodes.has_cold_pages()
            || snapshots.values().any(|s| s.tree.inodes.has_cold_pages())
        {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "legacy full-inode chunk walk unsupported with cold pages; use cold_safe_live_pack_digests",
            ));
        }
        if snapshots.is_empty() {
            let mut schema = CHECKPOINT_SCHEMA_BASE;
            let mut hashes = BTreeSet::new();
            for page in tree.inodes.pages() {
                for inode in page.values() {
                    visit_live_inode(inode, &mut schema, &mut hashes);
                }
            }
            return Ok((hashes, schema));
        }
        let mut trees = Vec::with_capacity(1 + snapshots.len());
        trees.push(tree);
        trees.extend(snapshots.values().map(|snapshot| snapshot.tree.as_ref()));
        Self::live_chunk_set_for_trees_parallel(&trees, 1)
    }
    /// Sharded live-set derivation across COW 4096-inode pages: workers each
    /// own a disjoint subset of page IDs without collecting flat inode keys
    /// into a `Vec`. Unchanged pages shared across the live tree and snapshots
    /// share the same `Arc<BTreeMap<..>>` pointer and are visited once with
    /// zero per-inode hashing; only diverged pages dedup per-inode pointers
    /// inside a bounded 4096-entry scratch set.
    fn live_chunk_set_parallel(
        tree: &Tree,
        snapshots: &BTreeMap<String, Snapshot>,
        _segment_inodes: usize,
        parallel: usize,
    ) -> Result<(BTreeSet<String>, u32)> {
        let mut trees = Vec::with_capacity(1 + snapshots.len());
        trees.push(tree);
        trees.extend(snapshots.values().map(|snapshot| snapshot.tree.as_ref()));
        Self::live_chunk_set_for_trees_parallel(&trees, parallel)
    }
    fn live_chunk_set_for_trees_parallel(
        trees: &[&Tree],
        parallel: usize,
    ) -> Result<(BTreeSet<String>, u32)> {
        if trees.iter().any(|t| t.inodes.has_cold_pages()) {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "legacy full-inode chunk walk unsupported with cold pages; use cold_safe_live_pack_digests",
            ));
        }
        if trees.is_empty() {
            return Ok((BTreeSet::new(), CHECKPOINT_SCHEMA_BASE));
        }
        let parallel = parallel.clamp(1, 32);
        if trees.len() == 1 {
            let pages: Vec<&Arc<BTreeMap<u64, Arc<Inode>>>> = trees[0].inodes.pages().collect();
            if parallel <= 1 || pages.len() < 4 {
                let mut schema = CHECKPOINT_SCHEMA_BASE;
                let mut hashes = BTreeSet::new();
                for page in pages {
                    for inode in page.values() {
                        visit_live_inode(inode, &mut schema, &mut hashes);
                    }
                }
                return Ok((hashes, schema));
            }
            let workers = parallel.min(pages.len());
            let shards: Vec<(BTreeSet<String>, u32)> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for worker in 0..workers {
                    let pages = &pages;
                    handles.push(scope.spawn(move || {
                        let mut hashes = BTreeSet::new();
                        let mut schema = CHECKPOINT_SCHEMA_BASE;
                        for index in (worker..pages.len()).step_by(workers) {
                            for inode in pages[index].values() {
                                visit_live_inode(inode, &mut schema, &mut hashes);
                            }
                        }
                        (hashes, schema)
                    }));
                }
                handles
                    .into_iter()
                    .map(|handle| {
                        handle
                            .join()
                            .unwrap_or_else(|_| (BTreeSet::new(), CHECKPOINT_SCHEMA_BASE))
                    })
                    .collect()
            });
            let mut hashes = BTreeSet::new();
            let mut schema = CHECKPOINT_SCHEMA_BASE;
            for (mut shard, shard_schema) in shards {
                hashes.append(&mut shard);
                schema = schema.max(shard_schema);
            }
            return Ok((hashes, schema));
        }

        let mut page_ids = Vec::with_capacity(trees[0].inodes.page_count());
        for tree in trees {
            page_ids.extend(tree.inodes.page_ids());
        }
        page_ids.sort_unstable();
        page_ids.dedup();
        fn visit_page_id<'a>(
            trees: &[&'a Tree],
            page_id: u64,
            distinct_pages: &mut Vec<&'a Arc<BTreeMap<u64, Arc<Inode>>>>,
            seen_inodes: &mut HashSet<usize>,
            schema: &mut u32,
            hashes: &mut BTreeSet<String>,
        ) {
            distinct_pages.clear();
            for tree in trees {
                if let Some(page) = tree.inodes.page(page_id) {
                    if !distinct_pages.iter().any(|existing| Arc::ptr_eq(existing, page)) {
                        distinct_pages.push(page);
                    }
                }
            }
            if distinct_pages.len() == 1 {
                for inode in distinct_pages[0].values() {
                    visit_live_inode(inode, schema, hashes);
                }
            } else if distinct_pages.len() > 1 {
                seen_inodes.clear();
                for page in distinct_pages.iter() {
                    for inode in page.values() {
                        if seen_inodes.insert(Arc::as_ptr(inode) as usize) {
                            visit_live_inode(inode, schema, hashes);
                        }
                    }
                }
            }
        }
        if parallel <= 1 || page_ids.len() < 4 {
            let mut hashes = BTreeSet::new();
            let mut schema = CHECKPOINT_SCHEMA_BASE;
            let mut distinct_pages = Vec::with_capacity(trees.len());
            let mut seen_inodes = HashSet::new();
            for page_id in page_ids {
                visit_page_id(
                    trees,
                    page_id,
                    &mut distinct_pages,
                    &mut seen_inodes,
                    &mut schema,
                    &mut hashes,
                );
            }
            return Ok((hashes, schema));
        }
        let workers = parallel.min(page_ids.len());
        let shards: Vec<(BTreeSet<String>, u32)> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for worker in 0..workers {
                let page_ids = &page_ids;
                handles.push(scope.spawn(move || {
                    let mut hashes = BTreeSet::new();
                    let mut schema = CHECKPOINT_SCHEMA_BASE;
                    let mut distinct_pages = Vec::with_capacity(trees.len());
                    let mut seen_inodes = HashSet::new();
                    for index in (worker..page_ids.len()).step_by(workers) {
                        visit_page_id(
                            trees,
                            page_ids[index],
                            &mut distinct_pages,
                            &mut seen_inodes,
                            &mut schema,
                            &mut hashes,
                        );
                    }
                    (hashes, schema)
                }));
            }
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .unwrap_or_else(|_| (BTreeSet::new(), CHECKPOINT_SCHEMA_BASE))
                })
                .collect()
        });
        let mut hashes = BTreeSet::new();
        let mut schema = CHECKPOINT_SCHEMA_BASE;
        for (mut shard, shard_schema) in shards {
            hashes.append(&mut shard);
            schema = schema.max(shard_schema);
        }
        Ok((hashes, schema))
    }
    fn checkpoint_chunks(&self) -> Result<(BTreeSet<String>, u32)> {
        Self::live_chunk_set(&self.tree, &self.snapshots)
    }

    /// Public guarded full-inode chunk walk; fails closed with `EOPNOTSUPP`
    /// whenever cold pages are present so callers cannot silently omit cold chunks.
    pub fn live_chunk_set_checked(&self) -> Result<(BTreeSet<String>, u32)> {
        Self::live_chunk_set(&self.tree, &self.snapshots)
    }

    /// Cold-safe live pack/chunk digest collector for Data GC: combines hot
    /// pages' chunks/inline packs with sharded `DTFSPR01` pack summaries
    /// (`metadata/pr/*`, local NVMe first) and legacy inline `ColdPageRef::pack_digests`
    /// WITHOUT loading any cold page (`metadata/pg/*`) from BOS or local NVMe.
    pub fn cold_safe_live_pack_digests(&self) -> Result<HashSet<String>> {
        let mut live = HashSet::new();
        let mut pr_shards: BTreeSet<(u64, String)> = BTreeSet::new();
        let mut collect_tree = |tree: &Tree| -> Result<()> {
            for page in tree.inodes.pages() {
                for inode in page.values() {
                    for (chunk_idx, chunk_hash) in inode.chunks.iter() {
                        if let Some(loc) = inode.packed_chunks.get(chunk_idx) {
                            live.insert(loc.pack.clone());
                        } else {
                            live.insert(chunk_hash.clone());
                            if let Some(loc) = self.chunks.pack_location(chunk_hash)? {
                                live.insert(loc.pack);
                            }
                        }
                    }
                    for ov in inode.overlays.values().chain(inode.overlay_groups.values()) {
                        live.insert(ov.clone());
                        if let Some(loc) = self.chunks.pack_location(ov)? {
                            live.insert(loc.pack);
                        }
                    }
                }
            }
            let cold_dir = tree.inodes.cold_directory();
            cold_dir.for_each_pack_digest(|d| {
                live.insert(d.to_owned());
            });
            if tree.inodes.has_cold_pages() {
                for pair in cold_dir.all_pack_shard_digests() {
                    pr_shards.insert(pair);
                }
            }
            Ok(())
        };
        collect_tree(&self.tree)?;
        for snap in self.snapshots.values() {
            collect_tree(&snap.tree)?;
        }
        for vtree in self.volatile_snapshot_trees.values() {
            collect_tree(vtree)?;
        }
        if !pr_shards.is_empty() {
            let parallel = match self.limits.checkpoint_segment_parallel as usize {
                0 => 8,
                configured => configured.min(16),
            };
            collect_pack_shard_digests_off_lock(&self.chunks, &pr_shards, parallel, &mut live)?;
        }
        let mut pins = BTreeSet::new();
        self.extend_live_pins(&mut pins);
        self.durable_chunks.extend_into(&mut pins);
        for d in pins {
            if let Some(loc) = self.chunks.pack_location(&d)? {
                live.insert(loc.pack);
            }
            live.insert(d);
        }
        Ok(live)
    }

    fn checkpoint_page_delta(&self, cache_frames: bool) -> Option<PreparedPageDelta> {
        if !self.limits.checkpoint_page_deltas {
            return None;
        }
        let head = self.durable_head.as_ref()?;
        let edits = self.page_edits.as_ref()?;
        if edits.is_empty() || head.next_ino != self.tree.next_ino {
            return None;
        }
        let frames = head
            .frames
            .as_ref()
            .filter(|frames| {
                cache_frames
                    && frames.pages + edits.len() <= checkpoint_delta::MAX_FOLD_CACHED_PAGES
            })
            .cloned();
        let fold = head.depth == checkpoint_delta::MAX_DEPTH;
        let (parent_delta_bytes, parent_logical_bound) = if fold {
            frames.as_ref()?;
            let chain_growth =
                head.delta_bytes + head.depth as usize * CHECKPOINT_DELTA_GROWTH_SLACK;
            (0, head.logical_bound.checked_sub(chain_growth)?)
        } else {
            (head.delta_bytes, head.logical_bound)
        };
        let limit = (self.limits.metadata_bytes as usize)
            .saturating_sub(parent_logical_bound)
            .saturating_sub(CHECKPOINT_DELTA_GROWTH_SLACK)
            .min(CHECKPOINT_DELTA_CHAIN_BYTES.saturating_sub(parent_delta_bytes))
            .min(head.full_stored_bytes.saturating_sub(1))
            .min(checkpoint_delta::MAX_BYTES);
        // Even without keys, timestamps or pack locators, each edit writes
        // one 64-byte digest. Skip allocating a draft that cannot fit.
        if edits.len() * 64 > limit {
            return None;
        }
        let mut inodes = BTreeMap::new();
        for (&(ino, key), &drop_group) in edits {
            let inode = self.tree.inodes.get(&ino)?;
            let digest = inode.overlay_groups.get(&key)?.clone();
            let update = inodes.entry(ino).or_insert_with(|| InodePages {
                generation: inode.generation,
                mtime_ns: inode.stat.mtime_ns,
                ctime_ns: inode.stat.ctime_ns,
                pages: BTreeMap::new(),
            });
            update.pages.insert(key, PageEdit { digest, drop_group });
        }
        Some(PreparedPageDelta {
            limit,
            sparse_capture: !fold
                && edits.len() <= CHECKPOINT_SPARSE_MAX_PAGES
                && checkpoint_delta::fits_sparse_capture(edits.len(), limit),
            fold,
            folded: None,
            frames,
            record: CheckpointDelta {
                schema: checkpoint_delta::SCHEMA,
                parent: head.digest.clone(),
                depth: if fold { 1 } else { head.depth + 1 },
                base_generation: self.durable_generation,
                generation: self.tree.generation,
                inodes,
                pack_locations: BTreeMap::new(),
            },
            parent_delta_bytes,
            parent_logical_bound,
            full_stored_bytes: head.full_stored_bytes,
        })
    }

    fn capture_deferred_pack_prune(&self) -> DeferredPackPrune {
        let cutoff_seq = self.chunks.current_pack_seq();
        let pending_capture_pins = self.pending_capture_pins.values().cloned().collect();
        let volatile_snapshot_trees = self.volatile_snapshot_trees.values().cloned().collect();
        let pinned_handle_inodes = if self.pinned_handle_views > 0 {
            self.handles
                .values()
                .filter_map(|h| h.view.as_ref().map(|(n, _)| n.clone()))
                .collect()
        } else {
            Vec::new()
        };
        let mut extra_digests = BTreeSet::new();
        if !self.group_write_pins.is_empty() {
            extra_digests.extend(
                self.group_write_pins
                    .iter()
                    .filter_map(Weak::upgrade)
                    .map(|pin| pin.hash.clone()),
            );
        }
        if !self.read_leases.is_empty() {
            for lease in self.read_leases.iter().filter_map(Weak::upgrade) {
                let layout = &lease.layout;
                extra_digests.extend(
                    layout
                        .bases
                        .values()
                        .chain(layout.overlays.values())
                        .chain(layout.groups.values())
                        .cloned(),
                );
            }
        }
        DeferredPackPrune {
            cutoff_seq,
            pending_capture_pins,
            volatile_snapshot_trees,
            pinned_handle_inodes,
            extra_digests,
        }
    }

    fn capture_full_checkpoint(&self) -> Result<PreparedFullCheckpoint> {
        let packed_locations = self.chunks.has_pack_locations()?;
        let volatile_writes =
            self.limits.volatile_packed_writes || self.limits.volatile_raw_extents;
        let needs_volatile_prune = volatile_writes && self.chunks.volatile_used()? > 0;
        // Only active volatile RAM writes need synchronous pruning before
        // releasing the fs write lock. Pack-location pruning (always true in
        // Direct-BOS!) is deferred off-lock into `persist_phases` using a
        // monotonic `pack_seq` cutoff so concurrent post-capture pack inserts
        // are never evicted and multi-million-inode live walks never stall
        // exclusive `fs.lock()`.
        let (live, schema, deferred_pack_prune) = if needs_volatile_prune {
            // The visit is a full-tree pointer walk; at millions of inodes it
            // was the largest single term of the capture window (measured
            // 341 ms of a 543 ms capture at 1M inodes empty-file shape). It
            // reads the frozen-in-place live tree only, so it shards exactly
            // like the deferred derivation does.
            let width = self.limits.checkpoint_segment_inodes.max(16) as usize;
            let parallel = match self.limits.checkpoint_segment_parallel as usize {
                0 => 8,
                configured => configured.min(32),
            };
            let (live, schema) =
                Self::live_chunk_set_parallel(&self.tree, &self.snapshots, width, parallel)?;
            let mut pins = BTreeSet::new();
            self.extend_live_pins(&mut pins);
            self.chunks
                .prune_volatile(|id| live.contains(id) || pins.contains(id))?;
            if packed_locations {
                self.chunks.retain_pack_locations(|id| {
                    live.contains(id) || pins.contains(id) || self.durable_chunks.contains(id)
                })?;
            }
            (Some(Arc::new(live)), schema, None)
        } else {
            let deferred = packed_locations.then(|| self.capture_deferred_pack_prune());
            (None, CHECKPOINT_SCHEMA_BASE, deferred)
        };
        let metadata = Arc::new(Checkpoint {
            schema,
            tree: self.tree.clone(),
            snapshots: self.snapshots.clone(),
            quotas: self.quotas.clone(),
            list_limits: self.list_limits.clone(),
            pack_locations: BTreeMap::new(),
        });
        Ok(PreparedFullCheckpoint {
            metadata,
            schema,
            live,
            range_gen: Arc::new(self.range_gen.clone()),
            deferred_pack_prune,
        })
    }

    fn capture_v3_checkpoint(&self) -> PreparedV3Checkpoint {
        let dirty_pages = self.tree.inodes.snapshot_dirty_pages();
        let deleted_pages = self.tree.inodes.deleted_page_ids();
        let mut affected_dirs: BTreeSet<u64> = BTreeSet::new();
        if self.published_v3_dirs.is_empty() {
            affected_dirs.extend(self.tree.inodes.all_dir_ids());
        }
        for &(pid, _, _) in &dirty_pages {
            affected_dirs.insert(ColdPageDirectory::dir_id_for_page(pid));
        }
        for &pid in &deleted_pages {
            affected_dirs.insert(ColdPageDirectory::dir_id_for_page(pid));
        }
        let mut affected_dir_existing = BTreeMap::new();
        let mut affected_dir_pack_shards = BTreeMap::new();
        for dir_id in affected_dirs {
            let cold_dir = self.tree.inodes.cold_directory();
            let pack_shards = cold_dir.dir_pack_shards(dir_id);
            let mut entries = cold_dir.dir_entries_lean(dir_id);
            self.tree
                .inodes
                .for_each_clean_hot_backing_in_dir(dir_id, |pid, backing| {
                    let shard_id = page_codec::pack_shard_id_for_page(pid);
                    if pack_shards.contains_key(&shard_id) && !backing.pack_digests.is_empty() {
                        let mut lean = backing.clone();
                        lean.pack_digests.clear();
                        entries.insert(pid, lean);
                    } else {
                        entries.insert(pid, backing.clone());
                    }
                });
            affected_dir_existing.insert(dir_id, entries);
            affected_dir_pack_shards.insert(dir_id, pack_shards);
        }
        PreparedV3Checkpoint {
            generation: self.tree.generation,
            next_ino: self.tree.next_ino,
            root: self.tree.root,
            total_inodes: self.tree.inodes.len() as u64,
            logical_file_bytes: self.logical_file_bytes,
            dirty_pages,
            deleted_pages,
            affected_dir_existing,
            affected_dir_pack_shards,
            existing_dir_blocks: self.published_v3_dirs.clone(),
            snapshots: self.snapshots.clone(),
            quotas: self.quotas.clone(),
            list_limits: self.list_limits.clone(),
            metadata_store_bytes: self.limits.metadata_store_bytes,
        }
    }

    pub fn prepare_checkpoint(&mut self) -> Result<Option<PreparedCheckpoint>> {
        if self.durable_generation == self.tree.generation {
            return Ok(None);
        }
        if self.checkpoint_dirty_since_ns.is_some() {
            return Err(Error::new(libc::EBUSY, "checkpoint already in progress"));
        }
        let incremental_breadcrumb = serde_json::to_vec(&serde_json::json!({
            "generation": self.tree.generation,
            "durable_generation": self.durable_generation,
            "inodes": self.tree.inodes.len(),
            "snapshots": self.snapshots.keys().collect::<Vec<_>>(),
        }))
        .ok()
        .map(|inc_bytes| {
            let inc_digest = crate::storage::digest(&inc_bytes);
            (inc_digest, inc_bytes)
        });
        let upload_headroom = self
            .limits
            .memory_bytes
            .saturating_sub(self.limits.hot_bytes)
            .saturating_sub(self.limits.inflight_bytes)
            .saturating_sub(self.limits.metadata_bytes);
        if self.limits.cold_mode() {
            let v3 = self.capture_v3_checkpoint();
            let v3_outcome = Arc::new(OnceLock::new());
            self.pending_checkpoint = Arc::default();
            self.pending_live = None;
            self.pending_frozen = None;
            self.pending_capture = CheckpointCapture::Full;
            self.page_edits = None;
            self.pending_head = None;
            self.pending_segments = None;
            self.pending_v3_outcome = Some(Arc::clone(&v3_outcome));
            self.checkpoint_dirty_since_ns = Some(0);
            self.pending_bytes.store(0, Ordering::Relaxed);
            let backend_name = self.chunks.backend().name();
            let max_upload_lanes =
                if backend_name == "sharded" || backend_name.starts_with("multi-bucket") {
                    SHARDED_CHECKPOINT_UPLOAD_LANES
                } else {
                    MAX_CHECKPOINT_UPLOAD_LANES
                };
            let upload_lanes = (upload_headroom / CHECKPOINT_UPLOAD_SCRATCH_BYTES)
                .clamp(1, max_upload_lanes as u64) as usize;
            let group_upload_lanes = (upload_headroom / GROUP_UPLOAD_SCRATCH_BYTES)
                .clamp(1, MAX_GROUP_UPLOAD_LANES as u64)
                as usize;
            let segment_parallel = {
                let configured = self.limits.checkpoint_segment_parallel as usize;
                if configured == 0 {
                    upload_lanes.min(8)
                } else {
                    configured
                }
            };
            return Ok(Some(PreparedCheckpoint {
                chunks: self.chunks.clone(),
                generation: self.tree.generation,
                next_ino: self.tree.next_ino,
                fence: self.fence.clone(),
                full: None,
                durable: self.durable_chunks.snapshot_for_checkpoint(),
                max_bytes: self.limits.metadata_bytes as usize,
                upload_lanes,
                group_upload_lanes,
                group_packs: self.limits.checkpoint_group_packs,
                short_base_packs: self.limits.volatile_raw_extents,
                compress_metadata: self.limits.checkpoint_compression,
                delta: None,
                published_head: None,
                live_slot: None,
                inflight_metadata: None,
                segmented: false,
                segment_inodes: self.limits.checkpoint_segment_inodes.max(1) as usize,
                segment_parallel,
                range_gen: Arc::new(BTreeMap::new()),
                published_segments: None,
                segments_outcome: None,
                pending_bytes: self.pending_bytes.clone(),
                incremental_breadcrumb,
                v3: Some(v3),
                v3_outcome: Some(v3_outcome),
            }));
        }
        let sparse_headroom = CHECKPOINT_DELTA_HEADROOM_BYTES
            + CHECKPOINT_DELTA_INDEX_BYTES
            + CHECKPOINT_UPLOAD_SCRATCH_BYTES;
        let mut delta = self.checkpoint_page_delta(upload_headroom >= sparse_headroom);
        if let Some(draft) = &mut delta {
            if draft.fold && self.sparse_folds < CHECKPOINT_MAX_SPARSE_FOLDS {
                let frames = draft.frames.as_ref().expect("fold needs captured frames");
                // Capture the surviving proof set for the same generation as
                // the draft. Only draft edits need to upload new data.
                let folded = match CheckpointDelta::fold_for_publish(&frames.records, &draft.record)
                {
                    Ok(folded) => folded,
                    Err(error) => {
                        self.page_edits = None;
                        return Err(error);
                    }
                };
                if let Some(folded) = folded {
                    if checkpoint_delta::fits_sparse_capture(folded.page_count(), draft.limit) {
                        draft.sparse_capture = true;
                        draft.folded = Some(folded);
                    }
                }
            }
        }
        let (full, pending, capture, live_slot) = match &delta {
            Some(draft) if draft.sparse_capture && upload_headroom >= sparse_headroom => {
                let record = draft.folded.as_ref().unwrap_or(&draft.record);
                let pages: BTreeSet<_> = record
                    .inodes
                    .values()
                    .flat_map(|inode| inode.pages.values())
                    .map(|page| page.digest.clone())
                    .collect();
                // The unchanged root is already durable. Keep its pack index
                // and pin only the new pages until the pointer PUT completes.
                if (self.limits.volatile_packed_writes || self.limits.volatile_raw_extents)
                    && self.chunks.volatile_used()? > 0
                {
                    let mut pins = BTreeSet::new();
                    self.extend_live_pins(&mut pins);
                    self.chunks.prune_volatile(|id| {
                        pages.contains(id) || pins.contains(id) || self.durable_chunks.contains(id)
                    })?;
                }
                let capture = if draft.folded.is_some() {
                    CheckpointCapture::SparseFold
                } else {
                    CheckpointCapture::Sparse
                };
                (None, Arc::new(pages), capture, None)
            }
            _ => {
                let full = self.capture_full_checkpoint()?;
                let live_slot = full.live.is_none().then(|| Arc::new(OnceLock::new()));
                let pending = full
                    .live
                    .clone()
                    .unwrap_or_else(|| Arc::new(BTreeSet::new()));
                (Some(full), pending, CheckpointCapture::Full, live_slot)
            }
        };
        self.pending_checkpoint = pending;
        self.pending_live = live_slot.clone();
        self.pending_frozen = match (&live_slot, &full) {
            (Some(_), Some(full)) => Some(full.metadata.clone()),
            _ => None,
        };
        self.pending_capture = capture;
        self.page_edits = Some(BTreeMap::new());
        self.pending_head = self
            .limits
            .checkpoint_page_deltas
            .then(|| Arc::new(OnceLock::new()));
        self.pending_segments = Some(Arc::new(OnceLock::new()));
        self.checkpoint_dirty_since_ns = Some(0);
        let delta_scratch = if delta.is_some() {
            CHECKPOINT_DELTA_HEADROOM_BYTES
        } else if self.limits.checkpoint_page_deltas {
            CHECKPOINT_DELTA_TRACKER_BYTES
        } else {
            0
        };
        let reserve_delta_index = capture != CheckpointCapture::Full
            || self.durable_chunks.has_recent()
            || delta.as_ref().is_some_and(|draft| draft.frames.is_some())
            || self.durable_head.as_ref().is_some_and(|head| {
                head.frames
                    .as_ref()
                    .is_some_and(|frames| !frames.records.is_empty())
            });
        let upload_headroom = upload_headroom
            .saturating_sub(delta_scratch)
            .saturating_sub(if reserve_delta_index {
                CHECKPOINT_DELTA_INDEX_BYTES
            } else {
                0
            });
        // Retain the serial path when the budget has no room for parallel uploads.
        let backend_name = self.chunks.backend().name();
        let max_upload_lanes =
            if backend_name == "sharded" || backend_name.starts_with("multi-bucket") {
                SHARDED_CHECKPOINT_UPLOAD_LANES
            } else {
                MAX_CHECKPOINT_UPLOAD_LANES
            };
        let upload_lanes = (upload_headroom / CHECKPOINT_UPLOAD_SCRATCH_BYTES)
            .clamp(1, max_upload_lanes as u64) as usize;
        let group_upload_lanes = (upload_headroom / GROUP_UPLOAD_SCRATCH_BYTES)
            .clamp(1, MAX_GROUP_UPLOAD_LANES as u64) as usize;
        let range_gen = full
            .as_ref()
            .map(|prepared| prepared.range_gen.clone())
            .unwrap_or_else(|| Arc::new(BTreeMap::new()));
        self.pending_bytes.store(0, Ordering::Relaxed);
        let published_segments = self.published_segments.clone();
        let segments_outcome = self.pending_segments.clone();
        Ok(Some(PreparedCheckpoint {
            chunks: self.chunks.clone(),
            generation: self.tree.generation,
            next_ino: self.tree.next_ino,
            fence: self.fence.clone(),
            full,
            durable: self.durable_chunks.snapshot_for_checkpoint(),
            max_bytes: self.limits.metadata_bytes as usize,
            upload_lanes,
            group_upload_lanes,
            group_packs: self.limits.checkpoint_group_packs,
            short_base_packs: self.limits.volatile_raw_extents,
            compress_metadata: self.limits.checkpoint_compression,
            delta,
            published_head: self.pending_head.clone(),
            live_slot,
            inflight_metadata: None,
            segmented: self.limits.checkpoint_segmented,
            segment_inodes: self.limits.checkpoint_segment_inodes.max(1) as usize,
            segment_parallel: {
                let configured = self.limits.checkpoint_segment_parallel as usize;
                if configured == 0 {
                    upload_lanes.min(8)
                } else {
                    configured
                }
            },
            range_gen,
            published_segments,
            segments_outcome,
            pending_bytes: self.pending_bytes.clone(),
            incremental_breadcrumb,
            v3: None,
            v3_outcome: None,
        }))
    }
    pub fn finish_checkpoint(&mut self, generation: u64, success: bool) {
        let _ = self.finish_checkpoint_defer_drop(generation, success);
    }

    /// Close a checkpoint window and return any large replaced in-memory sets
    /// (e.g. `pending_frozen`, replaced `published_segments`, previous
    /// `DurableChunks` full/frozen sets, `pending_live`) so the caller can drop
    /// them strictly after releasing the exclusive `Fs` write lock.
    pub fn finish_checkpoint_defer_drop(
        &mut self,
        generation: u64,
        success: bool,
    ) -> Option<Box<dyn std::any::Any + Send>> {
        let mut deferred: Vec<Box<dyn std::any::Any + Send>> = Vec::new();
        // Admission v2 tier 1: the persist is over (published or failed);
        // release the in-flight accounting before anything else so waiting
        // writers are admitted as soon as the capture is no longer pending.
        self.pending_bytes.store(0, Ordering::Relaxed);
        if let Some(frozen) = self.pending_frozen.take() {
            deferred.push(Box::new(frozen));
        }
        let pending_segments_slot = self.pending_segments.take();
        let segments_outcome = pending_segments_slot
            .as_ref()
            .and_then(|slot| slot.get().cloned());
        if let Some(slot) = pending_segments_slot {
            deferred.push(Box::new(slot));
        }
        let completed = std::mem::take(&mut self.pending_checkpoint);
        let mut deferred_missing = false;
        let completed = match self.pending_live.take() {
            Some(slot) => {
                let resolved = match slot.get() {
                    Some(live) => {
                        deferred.push(Box::new(completed));
                        live.clone()
                    }
                    None => {
                        // Only reachable when a caller reports success without
                        // persisting the deferred capture; keep the last durable
                        // set instead of replacing it with an empty one.
                        deferred_missing = true;
                        completed
                    }
                };
                deferred.push(Box::new(slot));
                resolved
            }
            None => completed,
        };
        let capture = std::mem::take(&mut self.pending_capture);
        let pending_v3_slot = self.pending_v3_outcome.take();
        let v3_outcome = pending_v3_slot
            .as_ref()
            .and_then(|slot| slot.get().cloned());
        if let Some(slot) = pending_v3_slot {
            deferred.push(Box::new(slot));
        }
        let pending_head_slot = self.pending_head.take();
        let head = pending_head_slot
            .as_ref()
            .and_then(|slot| slot.get().cloned());
        if let Some(slot) = pending_head_slot {
            deferred.push(Box::new(slot));
        }
        let remaining_since = self.checkpoint_dirty_since_ns.take().unwrap_or(0);
        if let Some(outcome) = v3_outcome {
            if success {
                for (page_id, expected_page_gen, cold_ref) in outcome.persisted_pages {
                    self.tree
                        .inodes
                        .mark_page_persisted(page_id, expected_page_gen, cold_ref);
                }
                self.tree
                    .inodes
                    .mark_deleted_pages_persisted(&outcome.deleted_pages);
                self.tree
                    .inodes
                    .apply_persisted_pack_shards(&outcome.pack_shards);
                self.published_v3_dirs = outcome.dir_blocks;
                self.note_retained_root(outcome.root_digest);
                let dropped = self.durable_chunks.record_checkpoint_durable(
                    outcome.dirty_digests,
                    generation,
                    now_ns(),
                );
                if !dropped.is_empty() {
                    deferred.push(Box::new(dropped));
                }
                self.durable_generation = self.durable_generation.max(generation);
                self.snapshot_local_only.retain(|name, mark| {
                    mark.generation > self.durable_generation
                        && self.snapshots.contains_key(name)
                });
                if self.durable_generation == self.tree.generation {
                    self.dirty_since_ns = 0;
                } else if remaining_since != 0 {
                    self.dirty_since_ns = remaining_since;
                }
                // Immediately reclaim excess clean hot pages down to hot_inode_pages_max
                // and defer dropping evicted 4096-inode maps until after fs.lock() releases.
                let evicted_pages = self.evict_cold_pages_deferred();
                if !evicted_pages.is_empty() {
                    deferred.push(Box::new(evicted_pages));
                }
            }
            deferred.push(Box::new(completed));
            if let Some(segments_outcome) = segments_outcome {
                deferred.push(Box::new(segments_outcome));
            }
            if let Some(head) = head {
                deferred.push(Box::new(head));
            }
            return if deferred.is_empty() {
                None
            } else {
                Some(Box::new(deferred))
            };
        }
        if success && (capture == CheckpointCapture::Full || head.is_some()) {
            if let Some(ref h) = head {
                self.note_retained_root(h.digest.clone());
            }
            if let Some(old_head) = std::mem::replace(&mut self.durable_head, head) {
                deferred.push(Box::new(old_head));
            }
            match segments_outcome {
                Some(SegmentsOutcome::Publish(published)) => {
                    if let Some(old_segments) = self.published_segments.replace(published) {
                        deferred.push(Box::new(old_segments));
                    }
                }
                Some(SegmentsOutcome::Reset) => {
                    if let Some(old_segments) = self.published_segments.take() {
                        deferred.push(Box::new(old_segments));
                    }
                }
                Some(SegmentsOutcome::Keep) | None => {}
            }
            match capture {
                CheckpointCapture::Full => {
                    if !deferred_missing {
                        if self.durable_chunks.is_bounded() {
                            let dropped = self.durable_chunks.record_checkpoint_durable(
                                completed.iter().cloned(),
                                generation,
                                now_ns(),
                            );
                            if !dropped.is_empty() {
                                deferred.push(Box::new(dropped));
                            }
                            deferred.push(Box::new(completed));
                        } else {
                            let old = self.durable_chunks.replace_full(completed, generation);
                            deferred.push(Box::new(old));
                        }
                        self.sparse_folds = 0;
                    } else {
                        deferred.push(Box::new(completed));
                    }
                }
                CheckpointCapture::Sparse => {
                    self.durable_chunks.append(completed);
                    let dropped = self
                        .durable_chunks
                        .prune_expired_direct(self.durable_generation.max(generation), now_ns());
                    if !dropped.is_empty() {
                        deferred.push(Box::new(dropped));
                    }
                }
                CheckpointCapture::SparseFold => {
                    let old_recent = self.durable_chunks.replace_recent(completed);
                    if !old_recent.is_empty() {
                        deferred.push(Box::new(old_recent));
                    }
                    let dropped = self
                        .durable_chunks
                        .prune_expired_direct(self.durable_generation.max(generation), now_ns());
                    if !dropped.is_empty() {
                        deferred.push(Box::new(dropped));
                    }
                    self.sparse_folds += 1;
                }
            }
            self.durable_generation = self.durable_generation.max(generation);
            // A05 P1: a snapshot kept LOCAL_ONLY is durable as soon as a
            // published generation covers its mark (or it was removed).
            self.snapshot_local_only.retain(|name, mark| {
                mark.generation > self.durable_generation
                    && self.snapshots.contains_key(name)
            });
            if self.durable_generation == self.tree.generation {
                self.dirty_since_ns = 0;
            } else if remaining_since != 0 {
                // Only mutations after the captured generation remain dirty.
                // Continuous writers must not inherit already durable data age.
                self.dirty_since_ns = remaining_since;
            }
        } else {
            // The failed capture and subsequent writes now share the last durable base.
            deferred.push(Box::new(completed));
            if let Some(old_edits) = self.page_edits.take() {
                deferred.push(Box::new(old_edits));
            }
            if let Some(segments_outcome) = segments_outcome {
                deferred.push(Box::new(segments_outcome));
            }
            if let Some(head) = head {
                deferred.push(Box::new(head));
            }
        }
        if deferred.is_empty() {
            None
        } else {
            Some(Box::new(deferred))
        }
    }
    /// Format of the last decoded checkpoint root: 0 unknown, 1 v1, 2 v2.
    pub fn checkpoint_read_format(&self) -> u64 {
        self.checkpoint_read_format.load(Ordering::Relaxed)
    }
    /// Pin the chunk digests of the current tree for an in-flight pending
    /// snapshot capture. Called under the fs write lock right after the
    /// capture, so the pinned set equals the frozen tree's digests.
    pub fn pin_pending_capture(&mut self, name: &str) -> Result<()> {
        let parallel = self.limits.checkpoint_segment_parallel as usize;
        let segment_inodes = self.limits.checkpoint_segment_inodes.max(16) as usize;
        let (pins, _schema) = Self::live_chunk_set_parallel(
            &self.tree,
            &self.snapshots,
            segment_inodes,
            if parallel == 0 { 8 } else { parallel },
        )?;
        self.pending_capture_pins
            .insert(name.to_string(), Arc::new(pins));
        Ok(())
    }
    pub fn unpin_pending_capture(&mut self, name: &str) {
        self.pending_capture_pins.remove(name);
    }
    pub fn pending_capture_pins(&self, name: &str) -> Option<Arc<BTreeSet<String>>> {
        self.pending_capture_pins.get(name).cloned()
    }
    /// Admission v2, three tiers from soft to hard:
    /// 1. in-flight persist bytes above `pending_bytes_limit` (the memory
    ///    budget's real protection — a full re-encode window no longer trips
    ///    the time gate alone);
    /// 2. the oldest un-durable generation: `admission_dirty_warn_ms` only
    ///    counts/logs (never rejects), `admission_dirty_age_ms` is the reject
    ///    bound (also the compat `admission.dirty_age_ms` alias);
    /// 3. memory admission (`used_bytes <= memory_bytes`) is untouched and
    ///    happens at reservation time, not here.
    pub fn admit_write(&self) -> Result<()> {
        let pending = self.pending_bytes.load(Ordering::Relaxed);
        if pending > self.pending_bytes_limit {
            self.pending_reject_total.fetch_add(1, Ordering::Relaxed);
            return Err(Error::new(
                libc::EAGAIN,
                "in-flight checkpoint bytes exceeded admission budget; new writes backpressured",
            ));
        }
        if self.dirty_since_ns == 0 {
            return Ok(());
        }
        let age_ns = now_ns().saturating_sub(self.dirty_since_ns);
        let max_lag_ns = self.limits.admission_dirty_age_ms.saturating_mul(1_000_000);
        if age_ns > max_lag_ns {
            self.dirty_reject_total.fetch_add(1, Ordering::Relaxed);
            return Err(Error::new(
                libc::EAGAIN,
                "durability lag exceeded; new writes backpressured",
            ));
        }
        if self.dirty_warn_crossed(age_ns) {
            self.note_dirty_warn(self.dirty_since_ns);
        }
        Ok(())
    }
    /// Warn-stage predicate: a warn episode is counted once the dirty age is
    /// strictly above the warn bound; exactly at the bound does not (the same
    /// `>` rule the gates use, stated on a pure age so the boundary is
    /// assertable without racing the wall clock).
    fn dirty_warn_crossed(&self, age_ns: u64) -> bool {
        let warn_ns = self
            .limits
            .admission_dirty_warn_ms
            .saturating_mul(1_000_000);
        warn_ns != 0 && age_ns > warn_ns
    }
    /// Count one warn episode per dirty period (not per write). A concurrent
    /// CAS race can only double-count by one across racing threads, which is
    /// acceptable for an observability counter.
    fn note_dirty_warn(&self, period: u64) {
        let mut last = self.dirty_warn_period.load(Ordering::Relaxed);
        while last != period {
            match self.dirty_warn_period.compare_exchange_weak(
                last,
                period,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.dirty_warn_total.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(observed) => last = observed,
            }
        }
    }
    /// Current admission v2 tier-1 gauge: bytes of the in-flight persist.
    pub fn pending_bytes(&self) -> u64 {
        self.pending_bytes.load(Ordering::Relaxed)
    }
    /// Effective tier-1 bound (`memory_bytes / 4` unless configured).
    pub fn pending_bytes_limit(&self) -> u64 {
        self.pending_bytes_limit
    }
    /// Age (ms) of the oldest un-durable generation; `None` when clean.
    pub fn dirty_age_ms(&self) -> Option<u64> {
        if self.dirty_since_ns == 0 {
            return None;
        }
        Some(now_ns().saturating_sub(self.dirty_since_ns) / 1_000_000)
    }
    pub fn dirty_warn_ms(&self) -> u64 {
        self.limits.admission_dirty_warn_ms
    }
    pub fn dirty_reject_ms(&self) -> u64 {
        self.limits.admission_dirty_age_ms
    }
    /// Warn episodes (one per dirty period crossing the warn bound).
    pub fn dirty_warn_total(&self) -> u64 {
        self.dirty_warn_total.load(Ordering::Relaxed)
    }
    /// Rejections at the tier-2 age bound.
    pub fn dirty_reject_total(&self) -> u64 {
        self.dirty_reject_total.load(Ordering::Relaxed)
    }
    /// Rejections at the tier-1 in-flight-persist bound.
    pub fn pending_reject_total(&self) -> u64 {
        self.pending_reject_total.load(Ordering::Relaxed)
    }
    /// Which tier currently rejects (for the throttled server log only).
    pub fn admission_reject_reason(&self) -> &'static str {
        if self.pending_bytes() > self.pending_bytes_limit {
            "in-flight-persist-bytes"
        } else {
            "dirty-age"
        }
    }
    pub fn sync(&mut self) -> Result<()> {
        if let Some(mut task) = self.prepare_checkpoint()? {
            let result = task.persist();
            self.finish_checkpoint(task.generation(), result.is_ok());
            result
        } else {
            Ok(())
        }
    }
    pub fn snapshot(&mut self, path: &str, name: &str, id: &Identity) -> Result<Snapshot> {
        let snapshot = self.snapshot_capture(path, name, id)?;
        self.adopt_snapshot(snapshot)
    }
    /// Capture + adopt without a synchronous checkpoint: the server runs a
    /// coalescing flush before acknowledging durable creation, so the
    /// publish window never serializes on the caller's fs lock.
    pub fn snapshot_deferred(&mut self, path: &str, name: &str, id: &Identity) -> Result<Snapshot> {
        let snapshot = self.snapshot_capture(path, name, id)?;
        self.adopt_snapshot_deferred(snapshot)
    }
    /// Validate permissions and freeze a directory view **without** publishing
    /// it into the durable snapshot table. The caller owns the returned
    /// snapshot: the pending/local-snapshot registry keeps it in server memory
    /// and calls `adopt_snapshot` once every referenced chunk is present.
    /// Crash semantics: an un-adopted capture is lost with the process, which
    /// is the documented contract for LOCAL_ONLY/UPLOADING snapshots.
    pub fn snapshot_capture(&mut self, path: &str, name: &str, id: &Identity) -> Result<Snapshot> {
        if name.is_empty() || name.len() > 128 || name.contains('/') {
            return Err(Error::new(libc::EINVAL, "invalid snapshot name"));
        }
        if self.snapshots.contains_key(name) {
            return Err(Error::new(libc::EEXIST, "snapshot exists"));
        }
        if self.snapshots.len() >= self.limits.max_snapshots {
            return Err(Error::new(libc::ENOSPC, "snapshot quota"));
        }
        let root = self.resolve(path, id)?;
        self.inode(root)?.acl.check(id, 4)?;
        Ok(Snapshot {
            name: name.into(),
            path: path.into(),
            created_ns: now_ns(),
            root,
            tree: Arc::new(self.tree.clone()),
        })
    }
    /// Publish a previously captured snapshot into the durable table. This is
    /// the commit half of the local-first flow: quota/budget checks run here,
    /// and a failed checkpoint rolls the table back exactly like `snapshot`.
    pub fn adopt_snapshot(&mut self, snapshot: Snapshot) -> Result<Snapshot> {
        self.adopt_snapshot_inner(snapshot, true)
    }
    /// Adopt without an immediate checkpoint: the snapshot enters the durable
    /// table and the tree is marked dirty; the periodic checkpoint persists it
    /// (the registry READY contract: cross-node clone immediately, persistence
    /// within the next checkpoint window). The synchronous variant serializes a
    /// full-tree checkpoint on every commit, which on a million-inode server
    /// queues commits behind ~30 s checkpoint passes.
    pub fn adopt_snapshot_deferred(&mut self, snapshot: Snapshot) -> Result<Snapshot> {
        self.adopt_snapshot_inner(snapshot, false)
    }
    fn adopt_snapshot_inner(&mut self, snapshot: Snapshot, persist_now: bool) -> Result<Snapshot> {
        let name = snapshot.name.clone();
        if self.snapshots.contains_key(&name) {
            return Err(Error::new(libc::EEXIST, "snapshot exists"));
        }
        if self.snapshots.len() >= self.limits.max_snapshots {
            return Err(Error::new(libc::ENOSPC, "snapshot quota"));
        }
        let groups = snapshot
            .tree
            .inodes
            .values()
            .map(|n| n.overlay_groups.len())
            .sum();
        if !self.group_budget_allows(groups) {
            return Err(Error::new(
                libc::ENOSPC,
                "snapshot overwrite group budget exceeded",
            ));
        }
        let snap_ref = serde_json::json!({
            "kind": "snapshot-ref-v1",
            "name": &snapshot.name,
            "path": &snapshot.path,
            "created_ns": snapshot.created_ns,
            "inodes": snapshot.tree.inodes.len(),
            "generation": self.tree.generation,
        });
        if let Ok(snap_bytes) = serde_json::to_vec(&snap_ref) {
            let snap_digest = crate::storage::digest(&snap_bytes);
            self.chunks.stage_metadata_blob(&snap_digest, &snap_bytes);
        }
        self.snapshots.insert(name.clone(), snapshot);
        // A freshly adopted snapshot carries no degradation mark (a prior
        // snapshot with the same name may have left one).
        self.snapshot_local_only.remove(&name);
        self.changed();
        if persist_now {
            if let Err(e) = self.sync() {
                self.snapshots.remove(&name);
                self.changed();
                return Err(e);
            }
        }
        self.group_entries += groups;
        Ok(self.snapshots.get(&name).cloned().expect("snapshot just inserted"))
    }
    /// Every content digest referenced by the captured tree (chunks, overlays
    /// and overlay groups). Commit verification probes each digest once.
    pub fn snapshot_chunk_hashes(snapshot: &Snapshot) -> BTreeSet<String> {
        snapshot
            .tree
            .inodes
            .values()
            .flat_map(|n| n.chunk_hashes().cloned())
            .collect()
    }
    /// Rebase client-supplied whole-chunk content into a captured (pending)
    /// snapshot tree. This is the commit-time half of the local-first flow:
    /// the client assembled each locally dirty 1 MiB chunk at capture time,
    /// uploaded it as an immutable chunk object, and names it here. Every
    /// finer-grained overwrite entry inside those chunks is superseded, so the
    /// resulting tree references exactly the captured bytes at chunk
    /// granularity (the documented granularity of `snapshot-local-clone.md`).
    /// Content presence is verified by the caller over the whole tree after
    /// all overlays are applied; this method only mutates the snapshot copy.
    pub fn apply_snapshot_overlay(
        &mut self,
        snapshot: &mut Snapshot,
        ino: u64,
        size: u64,
        chunks: &[(u64, String)],
    ) -> Result<()> {
        let node = snapshot
            .tree
            .inodes
            .get(&ino)
            .ok_or_else(|| Error::new(libc::ENOENT, "overlay inode missing in capture"))?;
        if node.stat.kind != Kind::File {
            return Err(Error::new(libc::EINVAL, "overlay target is not a file"));
        }
        let mut n = node.as_ref().clone();
        let mut map = (*n.chunks).clone();
        let mut packed = (*n.packed_chunks).clone();
        let mut overlays = (*n.overlays).clone();
        let mut groups = n.overlay_groups.clone();
        for (index, digest) in chunks {
            if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::new(libc::EINVAL, "invalid overlay chunk digest"));
            }
            map.insert(*index, digest.clone());
            packed.remove(index);
            overlays.remove(index);
            remove_groups(&mut groups, *index, *index);
        }
        n.chunks = Arc::new(map);
        n.packed_chunks = Arc::new(packed);
        n.overlays = Arc::new(overlays);
        n.overlay_groups = groups;
        n.stat.size = n.stat.size.max(size);
        n.touched();
        // The pending snapshot is the registry's own copy, so the tree is
        // normally unshared here; make_mut keeps later captures safe.
        Arc::make_mut(&mut snapshot.tree)
            .inodes
            .insert(ino, Arc::new(n));
        Ok(())
    }
    pub fn delete_snapshot(&mut self, name: &str, id: &Identity) -> Result<()> {
        let s = self.delete_snapshot_deferred(name, id)?;
        if let Err(e) = self.sync() {
            // Keep memory and the durable table aligned on failure.
            self.restore_snapshot(s);
            return Err(e);
        }
        Ok(())
    }
    /// Remove the snapshot from the live table and mark the tree dirty
    /// without serializing a checkpoint; the caller owns durability and can
    /// `restore_snapshot` when its coalescing flush fails.
    pub fn delete_snapshot_deferred(&mut self, name: &str, id: &Identity) -> Result<Snapshot> {
        let s = self
            .snapshots
            .get(name)
            .ok_or_else(|| Error::new(libc::ENOENT, "snapshot missing"))?;
        let root = s
            .tree
            .inodes
            .get(&s.root)
            .ok_or_else(|| Error::new(libc::EIO, "snapshot root"))?;
        if id.uid != 0 && id.uid != root.stat.uid {
            return Err(Error::new(libc::EPERM, "snapshot owner required"));
        }
        let s = self.snapshots.remove(name).unwrap();
        self.changed();
        self.group_entries -= s
            .tree
            .inodes
            .values()
            .map(|n| n.overlay_groups.len())
            .sum::<usize>();
        Ok(s)
    }
    /// Roll back `delete_snapshot_deferred` after a failed flush.
    pub fn restore_snapshot(&mut self, snapshot: Snapshot) {
        self.group_entries += snapshot
            .tree
            .inodes
            .values()
            .map(|n| n.overlay_groups.len())
            .sum::<usize>();
        self.snapshots.insert(snapshot.name.clone(), snapshot);
        self.changed();
    }
    /// Roll back `snapshot_deferred` after a failed flush.
    pub fn remove_snapshot_rollback(&mut self, name: &str) {
        self.snapshot_local_only.remove(name);
        if let Some(s) = self.snapshots.remove(name) {
            self.group_entries -= s
                .tree
                .inodes
                .values()
                .map(|n| n.overlay_groups.len())
                .sum::<usize>();
            self.changed();
        }
    }
    /// A05 P1: keep a captured snapshot visible as LOCAL_ONLY after its
    /// acknowledgement could not be made durable (transport-class checkpoint
    /// failure). The snapshot stays in the live table, so the next successful
    /// checkpoint publishes it and `finish_checkpoint` clears the mark. Crash
    /// before that publish loses it exactly like any other unpublished local
    /// state (the documented tmp-fs semantics; same as pending local-first
    /// captures). Returns false when `name` is not a live snapshot.
    pub fn mark_snapshot_local_only(&mut self, name: &str, reason: impl Into<String>) -> bool {
        if !self.snapshots.contains_key(name) {
            return false;
        }
        let generation = self.tree.generation;
        self.snapshot_local_only.insert(
            name.to_owned(),
            SnapshotLocalOnly {
                generation,
                reason: reason.into(),
            },
        );
        true
    }
    /// The LOCAL_ONLY mark for a snapshot whose adoption no published
    /// generation covers yet; `None` means the snapshot is durable (READY).
    pub fn snapshot_local_only_mark(&self, name: &str) -> Option<&SnapshotLocalOnly> {
        let mark = self.snapshot_local_only.get(name)?;
        (self.durable_generation < mark.generation).then_some(mark)
    }
    /// Number of currently degraded (kept-local) snapshots for status.
    pub fn snapshot_local_only_len(&self) -> usize {
        self.snapshot_local_only
            .keys()
            .filter(|name| self.snapshot_local_only_mark(name).is_some())
            .count()
    }
    pub fn clone_tree(&mut self, source: &str, target: &str, id: &Identity) -> Result<Stat> {
        if let Some(name) = source.strip_prefix("snapshot:") {
            let snapshot = self
                .snapshots
                .get(name)
                .ok_or_else(|| Error::new(libc::ENOENT, "snapshot missing"))?
                .clone();
            return self.clone_snapshot_tree(&snapshot, target, id);
        }
        let root = self.resolve(source, id)?;
        self.clone_from_tree_opt(None, root, target, id, None)
            .map(|(stat, _, _)| stat)
    }
    /// Clone from a captured (possibly not-yet-committed) snapshot tree. The
    /// pending-snapshot registry owns in-memory captures, so a same-node clone
    /// can run before the overlay bytes reached the server; the server-side
    /// namespace clone is exactly the durable path (A21 shared roots).
    pub fn clone_snapshot_tree(
        &mut self,
        snapshot: &Snapshot,
        target: &str,
        id: &Identity,
    ) -> Result<Stat> {
        self.clone_from_tree_opt(Some(&snapshot.tree), snapshot.root, target, id, None)
            .map(|(stat, _, _)| stat)
    }
    /// Same clone, additionally reporting source -> clone inode mappings for
    /// the requested source inodes. The local-first client uses it to bind its
    /// byte overlay (keyed by source inode) to the clone's inodes without any
    /// tree walk.
    pub fn clone_snapshot_tree_with_map(
        &mut self,
        snapshot: &Snapshot,
        target: &str,
        id: &Identity,
        wanted: &BTreeSet<u64>,
    ) -> Result<(Stat, BTreeMap<u64, u64>, u64)> {
        self.clone_from_tree_opt(Some(&snapshot.tree), snapshot.root, target, id, Some(wanted))
    }
    fn clone_from_tree_opt(
        &mut self,
        external_tree: Option<&Tree>,
        root: u64,
        target: &str,
        id: &Identity,
        wanted: Option<&BTreeSet<u64>>,
    ) -> Result<(Stat, BTreeMap<u64, u64>, u64)> {
        let (parent, name) = self.parent(target, id)?;
        if self.inode(parent)?.children.contains_key(&name) {
            return Err(Error::new(libc::EEXIST, "clone target exists"));
        }
        let (
            dense_min,
            dense_remap,
            sparse_remap,
            cloned_nodes,
            next,
            new_root,
            dir,
            extra,
            file_extra,
            group_extra,
        ) = {
            let source_tree = external_tree.unwrap_or(&self.tree);
            let min_key = source_tree.inodes.first_key_value().map(|(&k, _)| k).unwrap_or(0);
            let max_key = source_tree.inodes.last_key_value().map(|(&k, _)| k).unwrap_or(0);
            let key_span = max_key.saturating_sub(min_key);
            let use_bitset = !source_tree.inodes.is_empty() && key_span <= 16_777_216;
            let mut visited_bits = if use_bitset {
                vec![0u64; (key_span as usize / 64) + 1]
            } else {
                Vec::new()
            };
            let mut visited_set = std::collections::HashSet::new();
            let mut entries: Vec<(u64, &Arc<Inode>)> =
                Vec::with_capacity(source_tree.inodes.len().min(1_048_576));
            let mut todo = vec![root];
            let mut min_ino = u64::MAX;
            let mut max_ino = 0u64;
            let mut extra = 0u64;
            let mut file_extra = 0u64;
            let mut group_extra = 0usize;
            let mut any_hardlinks = false;

            while let Some(i) = todo.pop() {
                let first_visit = if use_bitset && i >= min_key && i <= max_key {
                    let rel = (i - min_key) as usize;
                    let word = &mut visited_bits[rel >> 6];
                    let mask = 1u64 << (rel & 63);
                    let fresh = (*word & mask) == 0;
                    *word |= mask;
                    fresh
                } else {
                    visited_set.insert(i)
                };
                if !first_visit {
                    continue;
                }
                let n = source_tree
                    .inodes
                    .get(&i)
                    .ok_or_else(|| Error::new(libc::EIO, "clone inode missing"))?;
                n.acl
                    .check(id, if n.stat.kind == Kind::Dir { 5 } else { 4 })?;
                entries.push((i, n));
                min_ino = min_ino.min(i);
                max_ino = max_ino.max(i);
                extra = extra
                    .checked_add(n.stat.size)
                    .ok_or_else(|| Error::new(libc::EDQUOT, "clone logical quota"))?;
                file_extra += Self::logical_size(n);
                group_extra += n.overlay_groups.len();
                if n.stat.kind != Kind::Dir && n.stat.nlink > 1 {
                    any_hardlinks = true;
                }
                if !n.children.is_empty() {
                    todo.extend(n.children.values().copied());
                }
            }

            if self.tree.inodes.len() + entries.len() > self.limits.max_inodes {
                return Err(Error::new(libc::ENOSPC, "clone inode quota"));
            }
            if !self.group_budget_allows(group_extra) {
                return Err(Error::new(
                    libc::ENOSPC,
                    "clone overwrite group budget exceeded",
                ));
            }
            if self
                .logical_used()
                .checked_add(extra)
                .is_none_or(|v| v > self.limits.logical_bytes)
            {
                return Err(Error::new(libc::EDQUOT, "clone logical quota"));
            }
            self.check_subtree_quota(parent, extra, "clone subtree quota")?;

            // Sort source inodes so allocated clone inodes preserve source order.
            entries.sort_unstable_by_key(|&(ino, _)| ino);
            let mut next = self.tree.next_ino;
            let span = max_ino.saturating_sub(min_ino);
            let use_dense = !entries.is_empty() && span <= (entries.len() as u64) * 8 + 4096;
            let mut dense_remap = if use_dense {
                vec![0u64; (span as usize) + 1]
            } else {
                Vec::new()
            };
            let mut sparse_remap = if use_dense {
                std::collections::HashMap::new()
            } else {
                std::collections::HashMap::with_capacity(entries.len())
            };
            for &(old, _) in &entries {
                if use_dense {
                    dense_remap[(old - min_ino) as usize] = next;
                } else {
                    sparse_remap.insert(old, next);
                }
                next = next
                    .checked_add(1)
                    .ok_or_else(|| Error::new(libc::ENOSPC, "inode exhausted"))?;
            }
            let lookup_remap = |old: u64| -> Option<u64> {
                if use_dense {
                    if old >= min_ino && old <= max_ino {
                        let mapped = dense_remap[(old - min_ino) as usize];
                        (mapped != 0).then_some(mapped)
                    } else {
                        None
                    }
                } else {
                    sparse_remap.get(&old).copied()
                }
            };

            let mut link_counts = std::collections::HashMap::<u64, u32>::new();
            if any_hardlinks {
                for &(_old, src_node) in &entries {
                    if !src_node.children.is_empty() {
                        for &child in src_node.children.values() {
                            if source_tree
                                .inodes
                                .get(&child)
                                .is_some_and(|cn| cn.stat.kind != Kind::Dir && cn.stat.nlink > 1)
                            {
                                *link_counts.entry(child).or_default() += 1;
                            }
                        }
                    }
                }
            }

            let build_one = |old: u64, src_arc: &Arc<Inode>| -> (u64, Arc<Inode>) {
                let src_ref = src_arc.as_ref();
                let mut n = src_ref.clone();
                let new_ino = lookup_remap(old).unwrap();
                n.stat.ino = new_ino;
                n.parent = if old == root {
                    parent
                } else {
                    lookup_remap(n.parent).unwrap_or(parent)
                };
                if old == root {
                    n.name = name.clone();
                }
                n.stat.nlink = if n.stat.kind == Kind::Dir {
                    if n.children.is_empty() {
                        2
                    } else {
                        src_ref.stat.nlink.max(2)
                    }
                } else if any_hardlinks && src_ref.stat.nlink > 1 {
                    link_counts.get(&old).copied().unwrap_or(1)
                } else {
                    1
                };
                if !n.children.is_empty() {
                    if n.children.len() >= 16_384 {
                        let cthreads = std::thread::available_parallelism()
                            .map(|p| p.get())
                            .unwrap_or(8)
                            .clamp(1, 16);
                        let refs: Vec<(&String, &u64)> = n.children.iter().collect();
                        let cchunk = refs.len().div_ceil(cthreads);
                        let lookup_ref = &lookup_remap;
                        let pairs = std::thread::scope(|cscope| {
                            let mut chandles = Vec::with_capacity(cthreads);
                            for cslice in refs.chunks(cchunk) {
                                chandles.push(cscope.spawn(move || {
                                    let mut out = Vec::with_capacity(cslice.len());
                                    for &(k, v) in cslice {
                                        out.push((k.clone(), lookup_ref(*v).unwrap()));
                                    }
                                    out
                                }));
                            }
                            let mut merged = Vec::with_capacity(refs.len());
                            for ch in chandles {
                                if let Ok(mut part) = ch.join() {
                                    merged.append(&mut part);
                                }
                            }
                            merged
                        });
                        n.children = Arc::new(BTreeMap::from_iter(pairs));
                    } else {
                        n.children = Arc::new(
                            n.children
                                .iter()
                                .map(|(k, v)| (k.clone(), lookup_remap(*v).unwrap()))
                                .collect(),
                        );
                    }
                }
                (new_ino, Arc::new(n))
            };

            let cloned_nodes = if entries.len() >= 16_384 {
                let threads = std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(8)
                    .clamp(1, 16);
                let chunk_len = entries.len().div_ceil(threads);
                std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(threads);
                    for slice in entries.chunks(chunk_len) {
                        handles.push(scope.spawn(move || {
                            let mut part = Vec::with_capacity(slice.len());
                            for &(old, src_arc) in slice {
                                part.push(build_one(old, src_arc));
                            }
                            part
                        }));
                    }
                    let mut all = Vec::with_capacity(entries.len());
                    for h in handles {
                        if let Ok(mut part) = h.join() {
                            all.append(&mut part);
                        }
                    }
                    all
                })
            } else {
                let mut all = Vec::with_capacity(entries.len());
                for &(old, src_arc) in &entries {
                    all.push(build_one(old, src_arc));
                }
                all
            };

            let new_root = lookup_remap(root).unwrap();
            let dir = source_tree.inodes[&root].stat.kind == Kind::Dir;
            drop(entries);
            if visited_bits.capacity() >= 8192 {
                std::thread::spawn(move || drop(visited_bits));
            }
            (
                min_ino,
                dense_remap,
                sparse_remap,
                cloned_nodes,
                next,
                new_root,
                dir,
                extra,
                file_extra,
                group_extra,
            )
        };

        // Stamp checkpoint segment ranges once per segment span instead of 1M calls.
        let seg_width = self.limits.checkpoint_segment_inodes.max(1) as u64;
        let mut last_seg = u64::MAX;
        for &(new_ino, _) in &cloned_nodes {
            let seg = new_ino / seg_width;
            if seg != last_seg {
                self.mark_range(new_ino);
                last_seg = seg;
            }
        }
        self.tree.inodes.extend(cloned_nodes);
        self.tree.next_ino = next;
        let p = self.mutable(parent)?;
        p.dirent_cookie_assign(&name)?;
        Arc::make_mut(&mut p.children).insert(name, new_root);
        if dir {
            p.stat.nlink += 1;
        }
        p.touched();
        self.logical_file_bytes += file_extra;
        self.group_entries += group_extra;
        self.charge_subtree_quota_growth(extra);
        self.last_clone_at = Some(Instant::now());
        self.changed();
        let map = wanted
            .map(|set| {
                set.iter()
                    .filter_map(|&old| {
                        let mapped = if !dense_remap.is_empty() {
                            if old >= dense_min && (old - dense_min) < dense_remap.len() as u64 {
                                let v = dense_remap[(old - dense_min) as usize];
                                (v != 0).then_some(v)
                            } else {
                                None
                            }
                        } else {
                            sparse_remap.get(&old).copied()
                        };
                        mapped.map(|new| (old, new))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if dense_remap.capacity() >= 65_536 || sparse_remap.capacity() >= 65_536 {
            std::thread::spawn(move || {
                drop(dense_remap);
                drop(sparse_remap);
            });
        }
        Ok((self.stat(new_root)?, map, parent))
    }
    pub fn quota_set(&mut self, path: &str, bytes: u64, id: &Identity) -> Result<()> {
        if id.uid != 0 {
            return Err(Error::new(
                libc::EPERM,
                "quota administration requires root identity",
            ));
        }
        let ino = self.resolve(path, id)?;
        let headroom = self
            .subtree_usage_and_contains(ino, None)?
            .0
            .and_then(|used| bytes.checked_sub(used))
            .filter(|_| bytes <= self.limits.logical_bytes)
            .ok_or_else(|| Error::new(libc::EDQUOT, "invalid quota capacity"))?;
        let previous = self.known_subtree_quota_headroom();
        self.quotas.insert(ino, bytes);
        *self.subtree_quota_headroom.get_mut() =
            previous.map_or(UNKNOWN_SUBTREE_QUOTA_HEADROOM, |previous| {
                previous
                    .min(headroom)
                    .min(UNKNOWN_SUBTREE_QUOTA_HEADROOM - 1)
            });
        self.changed();
        Ok(())
    }
    pub fn quota_get(&self, path: &str, id: &Identity) -> Result<(u64, u64)> {
        let ino = self.resolve(path, id)?;
        let used = self
            .subtree_usage_and_contains(ino, None)?
            .0
            .ok_or_else(|| Error::new(libc::EOVERFLOW, "subtree size overflow"))?;
        Ok((
            self.quotas
                .get(&ino)
                .copied()
                .unwrap_or(self.limits.logical_bytes),
            used,
        ))
    }
    /// Resolve `(root_ino, parent_ino, name)` for `remove_tree` / chunked
    /// `remove_tree_chunk` in a single read-only path lookup.
    pub fn resolve_remove_tree(&self, path: &str, id: &Identity) -> Result<(u64, u64, String)> {
        let ino = self.resolve(path, id)?;
        if ino == self.tree.root {
            return Err(Error::new(libc::EBUSY, "cannot remove namespace root"));
        }
        let (parent_ino, name) = self.parent(path, id)?;
        let child_ino = *self
            .inode(parent_ino)?
            .children
            .get(&name)
            .ok_or_else(|| Error::new(libc::ENOENT, "entry missing"))?;
        if child_ino != ino {
            return Err(Error::new(libc::ENOENT, "entry changed"));
        }
        self.sticky(parent_ino, child_ino, id)?;
        Ok((child_ino, parent_ino, name))
    }

    /// Remove up to `max_ops` leaves/empty directories from the subtree rooted
    /// at `(parent_ino, name) -> root_ino` using direct by-inode `unlink_at`
    /// calls (zero path formatting and zero per-entry `resolve()`). Callers
    /// holding `state.fs.lock()` can invoke this in bounded batches (e.g. 512)
    /// and release `fs.lock()` between chunks so large tree removals never
    /// stall concurrent metadata RPCs.
    pub fn remove_tree_chunk(
        &mut self,
        root_ino: u64,
        parent_ino: u64,
        name: &str,
        max_ops: usize,
        id: &Identity,
    ) -> Result<RemoveTreeProgress> {
        if root_ino == self.tree.root {
            return Err(Error::new(libc::EBUSY, "cannot remove namespace root"));
        }
        let budget = max_ops.max(1);
        let Some(parent_node) = self.tree.inodes.get_checked(&parent_ino)? else {
            return Ok(RemoveTreeProgress::Done { removed: 0 });
        };
        match parent_node.children.get(name).copied() {
            Some(cur) if cur == root_ino => {}
            None => return Ok(RemoveTreeProgress::Done { removed: 0 }),
            Some(_) => return Err(Error::new(libc::ENOENT, "remove_tree target replaced")),
        }
        self.validate_parent_dir_access(parent_ino, id, 3)?;
        self.sticky(parent_ino, root_ino, id)?;

        if self.inode(root_ino)?.stat.kind != Kind::Dir {
            self.unlink_at(parent_ino, name, false, id)?;
            return Ok(RemoveTreeProgress::Done { removed: 1 });
        }

        let mut removed = 0usize;
        let mut stack: Vec<(u64, Option<(u64, String)>)> = vec![(root_ino, None)];
        let mut leaves: Vec<String> = Vec::new();
        while removed < budget {
            let Some(&(cur_dir, _)) = stack.last() else {
                return Ok(RemoveTreeProgress::Done { removed });
            };
            let node = self.inode(cur_dir)?;
            node.acl.check(id, 3)?;
            if node.children.is_empty() {
                let (_, link_info) = stack.pop().expect("stack non-empty");
                match link_info {
                    Some((dir_parent, dir_name)) => {
                        self.unlink_at(dir_parent, &dir_name, true, id)?;
                        removed += 1;
                    }
                    None => {
                        self.unlink_at(parent_ino, name, true, id)?;
                        removed += 1;
                        return Ok(RemoveTreeProgress::Done { removed });
                    }
                }
                continue;
            }
            let remaining = budget - removed;
            leaves.clear();
            let mut next_subdir: Option<(u64, String)> = None;
            for (child_name, &child_ino) in node.children.iter() {
                let child = self.inode(child_ino)?;
                if child.stat.kind == Kind::Dir {
                    if leaves.is_empty() {
                        next_subdir = Some((child_ino, child_name.clone()));
                    }
                    break;
                }
                leaves.push(child_name.clone());
                if leaves.len() >= remaining {
                    break;
                }
            }
            if let Some((sub_ino, sub_name)) = next_subdir {
                if stack.len() > self.limits.max_inodes {
                    return Err(Error::new(libc::ELOOP, "directory cycle in remove_tree"));
                }
                stack.push((sub_ino, Some((cur_dir, sub_name))));
                continue;
            }
            for leaf_name in leaves.drain(..) {
                self.unlink_at(cur_dir, &leaf_name, false, id)?;
                removed += 1;
            }
        }
        Ok(RemoveTreeProgress::InProgress { removed })
    }

    pub fn remove_tree(&mut self, path: &str, id: &Identity) -> Result<()> {
        let (root_ino, parent_ino, name) = self.resolve_remove_tree(path, id)?;
        if id.uid != 0 {
            let ids = self.subtree(root_ino)?;
            for i in &ids {
                let n = self.inode(*i)?;
                if n.stat.kind == Kind::Dir {
                    n.acl.check(id, 3)?;
                }
            }
        }
        loop {
            match self.remove_tree_chunk(root_ino, parent_ino, &name, usize::MAX, id)? {
                RemoveTreeProgress::Done { .. } => return Ok(()),
                RemoveTreeProgress::InProgress { .. } => continue,
            }
        }
    }
    /// Pure `SEEK_DATA` / `SEEK_HOLE` evaluation on a resident or cold-decoded
    /// `Inode` so cold `lseek` RPCs do not promote 4,096-inode pages.
    pub fn lseek_inode(n: &Inode, offset: u64, whence: i32) -> Result<u64> {
        if offset >= n.stat.size {
            return Err(Error::new(libc::ENXIO, "seek past EOF"));
        }
        let idx = offset / CHUNK as u64;
        match whence {
            libc::SEEK_DATA => {
                if n.chunks.contains_key(&idx) {
                    Ok(offset)
                } else {
                    n.chunks
                        .range(idx..)
                        .next()
                        .map(|(i, _)| i * CHUNK as u64)
                        .filter(|p| *p < n.stat.size)
                        .ok_or_else(|| Error::new(libc::ENXIO, "no data"))
                }
            }
            libc::SEEK_HOLE => {
                if !n.chunks.contains_key(&idx) {
                    return Ok(offset);
                }
                let mut i = idx;
                while n.chunks.contains_key(&i) {
                    i += 1;
                }
                Ok((i * CHUNK as u64).min(n.stat.size))
            }
            _ => Err(Error::new(libc::EINVAL, "unsupported seek mode")),
        }
    }
    pub fn lseek(&self, ino: u64, offset: u64, whence: i32) -> Result<u64> {
        Self::lseek_inode(self.inode(ino)?, offset, whence)
    }
    pub fn fallocate(
        &mut self,
        ino: u64,
        offset: u64,
        length: u64,
        mode: i32,
        id: &Identity,
    ) -> Result<()> {
        self.fallocate_with_handle(ino, offset, length, mode, id, None)
    }
    pub fn fallocate_with_handle(
        &mut self,
        ino: u64,
        offset: u64,
        length: u64,
        mode: i32,
        id: &Identity,
        fh: Option<u64>,
    ) -> Result<()> {
        let end = offset
            .checked_add(length)
            .ok_or_else(|| Error::new(libc::EFBIG, "allocation overflow"))?;
        if length == 0 {
            return Err(Error::new(libc::EINVAL, "zero allocation length"));
        }
        if mode
            & !(libc::FALLOC_FL_KEEP_SIZE | libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_ZERO_RANGE)
            != 0
        {
            return Err(Error::new(libc::EOPNOTSUPP, "allocation mode"));
        }
        if mode & libc::FALLOC_FL_PUNCH_HOLE != 0 && mode & libc::FALLOC_FL_KEEP_SIZE == 0 {
            return Err(Error::new(libc::EINVAL, "punch requires keep-size"));
        }
        if let Some(fh) = fh {
            if self.handle_inode(fh, id, true)? != ino {
                return Err(Error::new(libc::EBADF, "fallocate handle mismatch"));
            }
        }
        let n = self.inode(ino)?;
        match n.stat.kind {
            Kind::File => {}
            Kind::Dir => return Err(Error::new(libc::EISDIR, "cannot fallocate directory")),
            _ => return Err(Error::new(libc::EINVAL, "fallocate requires regular file")),
        }
        if fh.is_none() {
            n.acl.check(id, 2)?;
        }
        let size = n.stat.size;
        if mode & (libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_ZERO_RANGE) == 0 {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "physical preallocation not implemented",
            ));
        }
        let mut map = (*n.chunks).clone();
        let mut packed = (*n.packed_chunks).clone();
        let mut valid_lens = (*n.chunk_valid_lens).clone();
        let mut overlays = (*n.overlays).clone();
        let mut groups = n.overlay_groups.clone();
        let mut removed = 0;
        let mut reclaimed = false;
        let stop = end.min(size);
        let first = offset / CHUNK as u64;
        let last = stop.div_ceil(CHUNK as u64);
        for idx in first..last {
            let start = idx * CHUNK as u64;
            let low = offset.saturating_sub(start).min(CHUNK as u64) as usize;
            let high = stop.saturating_sub(start).min(CHUNK as u64) as usize;
            if low == 0 && (high == CHUNK || start + high as u64 == size) {
                map.remove(&idx);
                packed.remove(&idx);
                valid_lens.remove(&idx);
                overlays.remove(&idx);
                removed += remove_groups(&mut groups, idx, idx);
            } else if map.contains_key(&idx)
                || overlays.contains_key(&idx)
                || has_group_overlay(n, idx, 0, CHUNK)
            {
                if self.metadata_only {
                    return Err(Error::new(
                        libc::EOPNOTSUPP,
                        "sub-chunk fallocate is unsupported in metadata_only mode",
                    ));
                }
                let mut block = self.extent_bytes(n, idx, CHUNK)?;
                let high = high.min(block.len());
                if low < high {
                    block[low..high].fill(0);
                    let hash = self.store_chunk(&block, &map, &mut reclaimed)?;
                    map.insert(idx, hash);
                    packed.remove(&idx);
                    valid_lens.remove(&idx);
                    overlays.remove(&idx);
                    removed += remove_groups(&mut groups, idx, idx);
                }
            }
        }
        let new_size = if mode & libc::FALLOC_FL_KEEP_SIZE != 0 {
            size
        } else {
            size.max(end)
        };
        let logical_file_bytes = self.logical_used_after_resize(ino, new_size)?;
        let n = self.mutable(ino)?;
        n.chunks = Arc::new(map);
        n.packed_chunks = Arc::new(packed);
        n.chunk_valid_lens = Arc::new(valid_lens);
        n.overlays = Arc::new(overlays);
        n.overlay_groups = groups;
        n.stat.size = new_size;
        n.touched();
        self.group_entries -= removed;
        self.logical_file_bytes = logical_file_bytes;
        self.charge_subtree_quota_growth(new_size - size);
        self.changed();
        Ok(())
    }
    pub fn gc(&self) -> Result<u64> {
        self.gc_with_staged(std::iter::empty())
    }
    /// Capture all liveness inputs needed for off-lock backend data GC and
    /// local cache GC in O(pages) (~50 us at 17M inodes) under `&self`.
    pub fn snapshot_live_data_inputs(&self) -> LiveDataSnapshot {
        let parallel = match self.limits.checkpoint_segment_parallel as usize {
            0 => 8,
            configured => configured.min(32),
        };
        let pinned_handle_inodes = if self.pinned_handle_views > 0 {
            self.handles
                .values()
                .filter_map(|h| h.view.as_ref().map(|(n, _)| Arc::clone(n)))
                .collect()
        } else {
            Vec::new()
        };
        let group_write_pins = if self.group_write_pins.is_empty() {
            Vec::new()
        } else {
            self.group_write_pins
                .iter()
                .filter_map(Weak::upgrade)
                .map(|pin| pin.hash.clone())
                .collect()
        };
        let read_leases = if self.read_leases.is_empty() {
            Vec::new()
        } else {
            self.read_leases.iter().filter_map(Weak::upgrade).collect()
        };
        LiveDataSnapshot {
            tree_generation: self.tree.generation,
            staged_chunks: Vec::new(),
            chunks: Arc::clone(&self.chunks),
            tree: self.tree.clone(),
            snapshots: self.snapshots.clone(),
            durable_chunks: self.durable_chunks.clone(),
            pending_checkpoint: Arc::clone(&self.pending_checkpoint),
            pending_capture_pins: self.pending_capture_pins.values().cloned().collect(),
            volatile_snapshot_trees: self.volatile_snapshot_trees.values().cloned().collect(),
            pending_live: self.pending_live.clone(),
            pending_frozen: self.pending_frozen.clone(),
            group_write_pins,
            pinned_handle_inodes,
            read_leases,
            parallel,
        }
    }
    /// Associated-function alias for [`derive_live_backend_data_keys_off_lock`].
    pub fn derive_live_backend_data_keys_off_lock(
        snap: &LiveDataSnapshot,
    ) -> Result<BTreeSet<String>> {
        derive_live_backend_data_keys_off_lock(snap)
    }
    /// Associated-function alias for [`gc_local_from_snapshot`].
    pub fn gc_local_from_snapshot(chunks: &Chunks, snap: &LiveDataSnapshot) -> Result<u64> {
        gc_local_from_snapshot(chunks, snap)
    }
    /// All backend data object keys (`chunks/<id>` and `group-packs/<pack>`)
    /// currently reachable from the live tree, snapshots, durable root,
    /// in-flight checkpoints, open handles, and read leases.
    pub fn live_backend_data_keys(&self) -> Result<BTreeSet<String>> {
        if self.has_cold_pages() || self.snapshots.values().any(|s| s.tree.inodes.has_cold_pages())
        {
            let mut keys = BTreeSet::new();
            for d in self.cold_safe_live_pack_digests()? {
                if d.starts_with("group-packs/") || d.starts_with("chunks/") {
                    keys.insert(d);
                } else {
                    keys.insert(format!("group-packs/{d}"));
                    keys.insert(format!("chunks/{d}"));
                }
            }
            return Ok(keys);
        }
        let mut digests = self.checkpoint_chunks()?.0;
        self.extend_live_pins(&mut digests);
        self.durable_chunks.extend_into(&mut digests);
        let mut keys = self.backend_data_keys_for_digests(&digests)?;
        for inode in Self::checkpoint_nodes(&self.tree, &self.snapshots) {
            for loc in inode.packed_chunks.values() {
                keys.insert(format!("group-packs/{}", loc.pack));
            }
        }
        Ok(keys)
    }
    /// Resolve an explicit set of chunk digests (such as live volatile kernel
    /// snapshots) into backend object keys (`chunks/<id>` and
    /// `group-packs/<pack>`).
    pub fn backend_data_keys_for_digests(
        &self,
        digests: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>> {
        if digests.is_empty() {
            return Ok(BTreeSet::new());
        }
        let packs = self.chunks.pack_locations(digests)?;
        let mut keys = BTreeSet::new();
        for id in digests {
            keys.insert(format!("chunks/{id}"));
        }
        for loc in packs.values() {
            keys.insert(format!("group-packs/{}", loc.pack));
        }
        Ok(keys)
    }
    fn store_short_base(
        &self,
        block: Vec<u8>,
        staged: &BTreeMap<u64, String>,
        reclaimed: &mut bool,
    ) -> Result<String> {
        let hash = digest(&block);
        let block = if self.durable_chunks.contains(&hash) {
            // The checkpoint skips already published digests. Keep those on
            // the durable reuse path instead of charging them as dirty again.
            block
        } else {
            match self.chunks.try_put_owned_volatile(block, hash.clone())? {
                VolatilePut::Stored(hash) => return Ok(hash),
                VolatilePut::Pressure(block) | VolatilePut::Disk(block) => block,
            }
        };
        self.store_chunk_hashed(&block, &hash, staged, reclaimed)
    }

    fn store_chunk(
        &self,
        bytes: &[u8],
        staged: &BTreeMap<u64, String>,
        reclaimed: &mut bool,
    ) -> Result<String> {
        self.store_chunk_hashed(bytes, &digest(bytes), staged, reclaimed)
    }

    fn store_chunk_hashed(
        &self,
        bytes: &[u8],
        hash: &str,
        staged: &BTreeMap<u64, String>,
        reclaimed: &mut bool,
    ) -> Result<String> {
        let result = self.chunks.put_for_write(bytes, hash, &self.durable_chunks);
        if !result
            .as_ref()
            .is_err_and(|error| error.code == libc::ENOSPC)
        {
            return result;
        }
        let reclaimed_orphans = !*reclaimed;
        if reclaimed_orphans {
            *reclaimed = true;
            self.gc_with_staged(staged.values())?;
        }
        // Orphan GC can make exactly one write fit. Restore the durable cache
        // watermark on the same pressure event to amortize subsequent writes.
        let evicted = self
            .chunks
            .evict_durable_for(bytes.len() as u64, &self.durable_chunks)?;
        if reclaimed_orphans || evicted {
            return self.chunks.put_for_write(bytes, hash, &self.durable_chunks);
        }
        result
    }
    fn gc_with_staged<'a>(&self, staged: impl Iterator<Item = &'a String>) -> Result<u64> {
        if !self.chunks.has_local_or_volatile_data() {
            return Ok(0);
        }
        let mut live = if self.has_cold_pages()
            || self.snapshots.values().any(|s| s.tree.inodes.has_cold_pages())
        {
            let mut set = BTreeSet::new();
            for page in self.tree.inodes.pages() {
                for inode in page.values() {
                    set.extend(inode.chunk_hashes().cloned());
                }
            }
            for d in self.cold_safe_live_pack_digests()? {
                set.insert(d);
            }
            set
        } else {
            self.checkpoint_chunks()?.0
        };
        self.extend_live_pins(&mut live);
        live.extend(staged.cloned());
        self.chunks.prune_volatile(|id| live.contains(id))?;
        self.chunks.gc_local(&live)
    }
    fn extend_live_pins(&self, live: &mut BTreeSet<String>) {
        live.extend(self.pending_checkpoint.iter().cloned());
        for pins in self.pending_capture_pins.values() {
            live.extend(pins.iter().cloned());
        }
        for tree in self.volatile_snapshot_trees.values() {
            for inode in tree.inodes.values() {
                live.extend(inode.chunk_hashes().cloned());
            }
        }
        if let Some(slot) = &self.pending_live {
            // Pressure GC during the staged window must keep the chunks the
            // capture still owes persist; derive them from the frozen trees
            // once and cache in the slot persist reads later.
            if slot.get().is_none() {
                if let Some(frozen) = &self.pending_frozen {
                    if let Ok((set, _schema)) = Fs::live_chunk_set(&frozen.tree, &frozen.snapshots)
                    {
                        let _ = slot.set(Arc::new(set));
                    }
                }
            }
            if let Some(set) = slot.get() {
                live.extend(set.iter().cloned());
            }
        }
        live.extend(
            self.group_write_pins
                .iter()
                .filter_map(Weak::upgrade)
                .map(|pin| pin.hash.clone()),
        );
        if self.pinned_handle_views > 0 {
            for h in self.handles.values() {
                if let Some((n, _)) = &h.view {
                    live.extend(n.chunk_hashes().cloned());
                }
            }
        }
        for lease in self.read_leases.iter().filter_map(Weak::upgrade) {
            let layout = &lease.layout;
            live.extend(
                layout
                    .bases
                    .values()
                    .chain(layout.overlays.values())
                    .chain(layout.groups.values())
                    .cloned(),
            );
        }
    }
    pub fn list_limit_set(&mut self, path: &str, entries: usize, id: &Identity) -> Result<()> {
        if id.uid != 0 {
            return Err(Error::new(libc::EPERM, "admin required"));
        }
        if entries == 0 || entries > self.limits.list_entries {
            return Err(Error::new(
                libc::EINVAL,
                "list limit outside server envelope",
            ));
        }
        let ino = self.resolve(path, id)?;
        self.list_limits.insert(ino, entries);
        self.changed();
        Ok(())
    }
    pub fn ioctl(
        &mut self,
        ino: u64,
        cmd: u32,
        data: &[u8],
        out_size: usize,
        id: &Identity,
    ) -> Result<Vec<u8>> {
        let n = self.inode(ino)?;
        n.acl.check(id, 4)?;
        match cmd {
            0x80086601 | 0x80046601 => {
                let bytes = n.flags.to_ne_bytes();
                if out_size < 4 {
                    return Err(Error::new(libc::EINVAL, "ioctl output size"));
                }
                let mut out = vec![0; out_size.min(8)];
                out[..4].copy_from_slice(&bytes);
                Ok(out)
            }
            0x80087601 | 0x80047601 => {
                let bytes = n.version.to_ne_bytes();
                if out_size < 4 {
                    return Err(Error::new(libc::EINVAL, "ioctl output size"));
                }
                let mut out = vec![0; out_size.min(8)];
                out[..4].copy_from_slice(&bytes);
                Ok(out)
            }
            0x40087602 | 0x40047602 => {
                if id.uid != 0 && id.uid != n.stat.uid {
                    return Err(Error::new(libc::EPERM, "version owner"));
                }
                if data.len() < 4 {
                    return Err(Error::new(libc::EINVAL, "ioctl input size"));
                }
                let version = u32::from_ne_bytes(
                    data[..4]
                        .try_into()
                        .map_err(|_| Error::new(libc::EINVAL, "version"))?,
                );
                self.mutable(ino)?.version = version;
                self.changed();
                Ok(vec![])
            }
            0x40086602 | 0x40046602 => {
                if id.uid != 0 && id.uid != n.stat.uid {
                    return Err(Error::new(libc::EPERM, "flags owner"));
                }
                if data.len() < 4 {
                    return Err(Error::new(libc::EINVAL, "ioctl input size"));
                }
                let flags = u32::from_ne_bytes(
                    data[..4]
                        .try_into()
                        .map_err(|_| Error::new(libc::EINVAL, "flags"))?,
                );
                if flags & !0x40 != 0 {
                    return Err(Error::new(
                        libc::EOPNOTSUPP,
                        "only nodump flag is implemented",
                    ));
                }
                self.mutable(ino)?.flags = flags;
                self.changed();
                Ok(vec![])
            }
            _ => Err(Error::new(libc::ENOTTY, "unsupported ioctl")),
        }
    }
    pub fn durable_generation(&self) -> u64 {
        self.durable_generation
    }
    /// Replace the publication-fencing configuration (server startup wiring).
    /// Must run before the capability probe or any publication.
    pub fn configure_fencing(&mut self, config: fencing::Config) -> Result<()> {
        config.validate()?;
        self.fence.set_config(config)
    }
    /// Probe the backend's conditional-write capability once (cached) and
    /// refuse startup when `fencing.require_conditional` cannot be honored.
    pub fn probe_fencing(&self) -> Result<&'static str> {
        Ok(self.fence.probe()?.as_str())
    }
    /// A08 publication-fencing state (capability + counters) for status and
    /// `/metrics` output.
    pub fn fencing(&self) -> &fencing::RootFencer {
        &self.fence
    }
}

#[cfg(test)]
mod checkpoint_lag_tests {
    use super::*;
    use crate::storage::{Backend, FileBackend};

    // The fold and lane tests check checkpoint logic. Their Chunks cache still
    // uses the test filesystem, while object PUTs need no nested filesystem sync.
    #[derive(Default)]
    struct CheckpointTestBackend(Mutex<CheckpointTestObjects>);

    #[derive(Default)]
    struct CheckpointTestObjects {
        values: BTreeMap<String, Box<[u8]>>,
        bytes: usize,
        fail_root_after: Option<Duration>,
    }

    impl Backend for CheckpointTestBackend {
        fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
            let objects = self.0.lock().unwrap();
            let value = objects
                .values
                .get(key)
                .ok_or_else(|| Error::new(libc::ENOENT, "test object missing"))?;
            if value.len() > max {
                return Err(Error::new(libc::EFBIG, "test object exceeds read bound"));
            }
            Ok(value.to_vec())
        }

        fn put(&self, key: &str, value: &[u8]) -> Result<()> {
            const MAX_OBJECTS: usize = 256;
            const MAX_BYTES: usize = 4 * CHUNK;
            if key.len() > 128 || value.len() > CHUNK {
                return Err(Error::new(libc::EFBIG, "test object exceeds size bound"));
            }
            let mut objects = self.0.lock().unwrap();
            if key.starts_with("metadata/") && key != "metadata/current" {
                if let Some(delay) = objects.fail_root_after.take() {
                    drop(objects);
                    std::thread::sleep(delay);
                    return Err(Error::new(
                        libc::EIO,
                        "injected checkpoint root PUT failure",
                    ));
                }
            }
            let replaced = objects.values.get(key).map(|value| value.len());
            let bytes = objects.bytes - replaced.unwrap_or(0) + value.len();
            if bytes > MAX_BYTES || (replaced.is_none() && objects.values.len() == MAX_OBJECTS) {
                return Err(Error::new(libc::ENOSPC, "test object budget exhausted"));
            }
            objects.values.insert(key.to_owned(), value.into());
            objects.bytes = bytes;
            Ok(())
        }

        fn name(&self) -> &str {
            "checkpoint-test-memory"
        }
    }

    #[test]
    fn checkpoint_phase_timing_reports_failed_root_without_publishing_pointer() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-checkpoint-timing-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits {
            checkpoint_compression: true,
            ..Limits::default()
        };
        let backend = Arc::new(CheckpointTestBackend::default());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        fs.sync().unwrap();
        let old_pointer = backend.get("metadata/current", 64).unwrap();
        let root = Identity::root();
        let ino = fs
            .create("/new", Kind::File, 0o600, &root, None)
            .unwrap()
            .ino;
        fs.write(ino, 0, b"checkpoint phase timing", &root, None)
            .unwrap();

        let delay = Duration::from_millis(2);
        backend.0.lock().unwrap().fail_root_after = Some(delay);
        let mut checkpoint = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, timings) = checkpoint.persist_timed();
        assert_eq!(result.unwrap_err().code, libc::EIO);
        assert!(timings.root_put >= delay);
        assert_eq!(timings.pointer_put, Duration::ZERO);
        assert_eq!(backend.get("metadata/current", 64).unwrap(), old_pointer);
        fs.finish_checkpoint(checkpoint.generation(), false);

        fs.sync().unwrap();
        assert_ne!(backend.get("metadata/current", 64).unwrap(), old_pointer);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sparse_folds_rebase_live_proofs_and_periodically_reconcile_pack_locations() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-checkpoint-fold-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits {
            memory_bytes: 512 << 20,
            hot_bytes: 128 << 20,
            inflight_bytes: 168 << 20,
            metadata_bytes: 192 << 20,
            packed_overwrites: true,
            grouped_overwrites: true,
            page_overwrites: true,
            checkpoint_group_packs: true,
            checkpoint_page_deltas: true,
            ..Limits::default()
        };
        let backend = Arc::new(CheckpointTestBackend::default());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        let root = Identity::root();
        let ino = fs
            .create("/data", Kind::File, 0o600, &root, None)
            .unwrap()
            .ino;
        for i in 0..8 {
            fs.create(&format!("/anchor-{i}"), Kind::File, 0o600, &root, None)
                .unwrap();
        }
        fs.write(ino, 0, &vec![1; CHUNK], &root, None).unwrap();
        fs.sync().unwrap();

        let surviving = [2; OVERLAY_PAGE];
        let surviving_hash = digest(&surviving);
        let superseded_hash = digest(&[3; OVERLAY_PAGE]);
        for epoch in 1..=41 {
            let (offset, bytes) = if epoch == 1 {
                (OVERLAY_PAGE as u64, surviving)
            } else {
                (0, [epoch as u8 + 1; OVERLAY_PAGE])
            };
            fs.write(ino, offset, &bytes, &root, None).unwrap();
            let mut checkpoint = fs.prepare_checkpoint().unwrap().unwrap();
            let expected = match epoch {
                9 | 17 | 25 | 41 => CheckpointCapture::SparseFold,
                33 => CheckpointCapture::Full,
                _ => CheckpointCapture::Sparse,
            };
            assert!(fs.pending_capture == expected, "capture at epoch {epoch}");
            assert_eq!(checkpoint.full.is_some(), epoch == 33);
            if epoch == 9 {
                assert!(fs.durable_chunks.contains(&superseded_hash));
                assert!(fs.pending_checkpoint.contains(&surviving_hash));
            }
            checkpoint.persist().unwrap();
            fs.finish_checkpoint(checkpoint.generation(), true);
            assert_eq!(
                fs.durable_head.as_ref().unwrap().depth as usize,
                (epoch - 1) % 8 + 1
            );
            assert!(fs.durable_chunks.contains(&surviving_hash));
            if epoch >= 9 {
                assert!(!fs.durable_chunks.contains(&superseded_hash));
            }
            if epoch == 9 || epoch == 33 {
                assert_eq!(
                    fs.chunks.has_pack_location(&superseded_hash).unwrap(),
                    epoch == 9
                );
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn oversized_page_delta_uses_full_checkpoint_upload_budget() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-checkpoint-lanes-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits {
            memory_bytes: 512 << 20,
            hot_bytes: 128 << 20,
            inflight_bytes: 168 << 20,
            metadata_bytes: 192 << 20,
            packed_overwrites: true,
            grouped_overwrites: true,
            page_overwrites: true,
            checkpoint_group_packs: true,
            checkpoint_compression: true,
            checkpoint_page_deltas: true,
            ..Limits::default()
        };
        let backend = Arc::new(CheckpointTestBackend::default());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        let root = Identity::root();
        let ino = fs
            .create("/data", Kind::File, 0o600, &root, None)
            .unwrap()
            .ino;
        fs.write(ino, 0, &vec![1; CHUNK], &root, None).unwrap();
        fs.sync().unwrap();
        assert!(fs.durable_head.as_ref().unwrap().full_stored_bytes < 32 * 64);

        for (page, value) in (2..=33).enumerate() {
            fs.write(
                ino,
                (page * OVERLAY_PAGE) as u64,
                &[value; OVERLAY_PAGE],
                &root,
                None,
            )
            .unwrap();
        }
        let mut full = fs.prepare_checkpoint().unwrap().unwrap();
        assert!(full.delta.is_none());
        assert!(full.full.is_some());
        assert_eq!((full.upload_lanes, full.group_upload_lanes), (7, 46));
        full.persist().unwrap();
        fs.finish_checkpoint(full.generation(), true);
        drop(full);

        fs.write(ino, 0, &[34; OVERLAY_PAGE], &root, None).unwrap();
        let mut delta = fs.prepare_checkpoint().unwrap().unwrap();
        assert!(delta.delta.is_some());
        assert!(delta.full.is_none());
        assert_eq!((delta.upload_lanes, delta.group_upload_lanes), (2, 12));
        delta.persist().unwrap();
        fs.finish_checkpoint(delta.generation(), true);
        assert_eq!(fs.durable_head.as_ref().unwrap().depth, 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn segmented_segment_put_failure_keeps_pointer() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-seg-fail-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits {
            checkpoint_segmented: true,
            checkpoint_segment_inodes: 64,
            ..Limits::default()
        };
        let backend = Arc::new(CheckpointTestBackend::default());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        let ino = fs
            .create("/a", Kind::File, 0o600, &root, None)
            .unwrap()
            .ino;
        fs.write(ino, 0, b"segmented failure case", &root, None)
            .unwrap();
        // The first metadata PUT after priming the injection is a segment.
        backend.0.lock().unwrap().fail_root_after = Some(Duration::from_millis(1));
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, timings) = task.persist_timed();
        assert!(result.is_err());
        assert_eq!(timings.segments_put, 0);
        assert!(backend.get("metadata/current", 64).is_err());
        fs.finish_checkpoint(task.generation(), false);
        let cold_chunks = Arc::new(
            Chunks::new(
                dir.join("cold"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut cold = Fs::new(cold_chunks, limits).unwrap();
        assert!(!cold.recover().unwrap());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn segmented_manifest_put_failure_keeps_old_generation() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-seg-manifest-fail-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits {
            checkpoint_segmented: true,
            checkpoint_segment_inodes: 64,
            ..Limits::default()
        };
        let backend = Arc::new(CheckpointTestBackend::default());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let root = Identity::root();
        let ino = fs
            .create("/a", Kind::File, 0o600, &root, None)
            .unwrap()
            .ino;
        fs.write(ino, 0, b"old generation", &root, None).unwrap();
        fs.sync().unwrap();
        let old_pointer = backend.get("metadata/current", 64).unwrap();
        // A bare generation bump leaves every segment unchanged (dedup skip),
        // so the next metadata PUT is the manifest itself.
        fs.changed();
        backend.0.lock().unwrap().fail_root_after = Some(Duration::from_millis(1));
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, _) = task.persist_timed();
        assert!(result.is_err());
        assert_eq!(backend.get("metadata/current", 64).unwrap(), old_pointer);
        fs.finish_checkpoint(task.generation(), false);
        let cold_chunks = Arc::new(
            Chunks::new(
                dir.join("cold"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut cold = Fs::new(cold_chunks, limits).unwrap();
        assert!(cold.recover().unwrap());
        assert_eq!(
            cold.read(ino, 0, 14, &root, false).unwrap(),
            b"old generation"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn segmented_inline_snapshot_manifests_stay_readable() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-seg-inline-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits::default();
        let backend = Arc::new(CheckpointTestBackend::default());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        // A v2.1 (minor 0) manifest with its snapshot inlined.
        let root = Identity::root();
        let root_inode = Inode::new(1, Kind::Dir, 0o755, &root);
        let segment = crate::checkpoint_segments::TreeSegment {
            v: crate::checkpoint_segments::VERSION,
            minor: 0,
            first_ino: 1,
            inodes: BTreeMap::from([(1u64, Arc::new(root_inode.clone()))]),
        };
        let segment_bytes = crate::checkpoint_codec::encode_v2(&segment, 1 << 20).unwrap();
        let segment_digest = digest(&segment_bytes);
        backend
            .put(
                &crate::checkpoint_segments::segment_key(&segment_digest),
                &segment_bytes,
            )
            .unwrap();
        let snapshot = Snapshot {
            name: "s1".into(),
            path: "/".into(),
            created_ns: 1,
            root: 1,
            tree: Arc::new(Tree {
                root: 1,
                next_ino: 2,
                generation: 1,
                inodes: InodeMap::from([(1u64, Arc::new(root_inode))]),
            }),
        };
        let manifest = crate::checkpoint_segments::CheckpointManifest {
            v: crate::checkpoint_segments::VERSION,
            minor: 0,
            schema: CHECKPOINT_SCHEMA_BASE,
            generation: 1,
            next_ino: 2,
            root: 1,
            inodes: vec![crate::checkpoint_segments::SegmentRef {
                first_ino: 1,
                count: 1,
                digest: segment_digest,
                bytes: segment_bytes.len() as u64,
            }],
            snapshots: BTreeMap::from([(
                "s1".to_string(),
                crate::checkpoint_segments::SnapshotManifest::Inline(snapshot),
            )]),
            quotas: BTreeMap::new(),
            list_limits: BTreeMap::new(),
            pack_locations: BTreeMap::new(),
            dialect: None,
        };
        let bytes = crate::checkpoint_codec::encode_v2(&manifest, 1 << 20).unwrap();
        let hash = digest(&bytes);
        backend.put(&format!("metadata/{hash}"), &bytes).unwrap();
        backend.put("metadata/current", hash.as_bytes()).unwrap();
        let mut cold = Fs::new(chunks, limits).unwrap();
        assert!(cold.recover().unwrap());
        assert!(cold.snapshots.contains_key("s1"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn segmented_manifest_minor_requires_upgrade() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-seg-minor-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits::default();
        let backend = Arc::new(CheckpointTestBackend::default());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let manifest = crate::checkpoint_segments::CheckpointManifest {
            v: crate::checkpoint_segments::VERSION,
            minor: crate::checkpoint_segments::SUPPORTED_MINOR + 1,
            schema: CHECKPOINT_SCHEMA_BASE,
            generation: 1,
            next_ino: 2,
            root: 1,
            inodes: Vec::new(),
            snapshots: BTreeMap::new(),
            quotas: BTreeMap::new(),
            list_limits: BTreeMap::new(),
            pack_locations: BTreeMap::new(),
            dialect: None,
        };
        let bytes = crate::checkpoint_codec::encode_v2(&manifest, 1 << 20).unwrap();
        let hash = digest(&bytes);
        backend.put(&format!("metadata/{hash}"), &bytes).unwrap();
        backend
            .put("metadata/current", hash.as_bytes())
            .unwrap();
        let mut cold = Fs::new(chunks, limits).unwrap();
        let error = cold.recover().unwrap_err();
        assert_eq!(error.code, libc::EOPNOTSUPP);
        assert!(error.message.contains("upgrade"), "{}", error.message);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn admission_dirty_age_threshold_follows_configured_limits() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-admission-age-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits {
            admission_dirty_age_ms: 120_000,
            ..Limits::default()
        };
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        fs.changed();
        // 31 s exceeds the historical hard-coded 30 s but stays inside the
        // configured 120 s bound; the configured value must drive the gate.
        fs.dirty_since_ns = now_ns() - 31_000_000_000;
        assert!(fs.admit_write().is_ok());
        fs.dirty_since_ns = now_ns() - 121_000_000_000;
        assert_eq!(fs.admit_write().unwrap_err().code, libc::EAGAIN);
        std::fs::remove_dir_all(dir).ok();
        // Defaults keep the 30 s compatibility bound and reject out-of-range
        // configuration instead of silently clamping.
        assert_eq!(Limits::default().admission_dirty_age_ms, 30_000);
        let mut limits = Limits::default();
        limits.admission_dirty_age_ms = 0;
        assert!(limits.validate().is_err());
    }

    #[test]
    fn progressing_checkpoint_advances_oldest_dirty_age_but_failure_does_not() {
        let dir =
            std::env::temp_dir().join(format!("dtfs-lag-{}-{}", std::process::id(), now_ns()));
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        fs.changed();
        fs.dirty_since_ns = now_ns() - 31_000_000_000;
        assert_eq!(fs.admit_write().unwrap_err().code, libc::EAGAIN);
        let checkpoint = fs.prepare_checkpoint().unwrap().unwrap();
        // Even an empty data set must serialize checkpoints.
        assert!(fs.prepare_checkpoint().is_err());
        fs.changed();
        fs.finish_checkpoint(checkpoint.generation(), true);
        assert!(fs.admit_write().is_ok());
        assert!(fs.dirty_since_ns > 0);
        fs.dirty_since_ns = now_ns() - 31_000_000_000;
        let checkpoint = fs.prepare_checkpoint().unwrap().unwrap();
        fs.changed();
        fs.finish_checkpoint(checkpoint.generation(), false);
        assert_eq!(fs.admit_write().unwrap_err().code, libc::EAGAIN);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pending_bytes_gate_boundary_and_auto_limit() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-admission-pending-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let fs = Fs::new(chunks, limits.clone()).unwrap();
        // Unset limit resolves to memory_bytes/4 (the PRD default).
        let limit = fs.pending_bytes_limit();
        assert_eq!(limit, limits.memory_bytes / 4);
        // Exactly at the bound is admitted (strictly greater rejects).
        fs.pending_bytes.store(limit, Ordering::Relaxed);
        assert!(fs.admit_write().is_ok());
        assert_eq!(fs.pending_reject_total(), 0);
        fs.pending_bytes.store(limit + 1, Ordering::Relaxed);
        assert_eq!(fs.admit_write().unwrap_err().code, libc::EAGAIN);
        assert_eq!(fs.pending_reject_total(), 1);
        // Releasing the in-flight bytes (finish_checkpoint's job) reopens the
        // gate.
        fs.pending_bytes.store(0, Ordering::Relaxed);
        assert!(fs.admit_write().is_ok());
        // A configured bound wins over the auto resolution and must fit the
        // memory budget.
        let mut configured = Limits::default();
        configured.admission_pending_bytes = 1234;
        assert_eq!(
            Fs::new(
                Arc::new(
                    Chunks::new(
                        dir.join("cache2"),
                        Arc::new(FileBackend::new(dir.join("objects2")).unwrap()),
                        configured.hot_bytes,
                        configured.disk_bytes,
                    )
                    .unwrap(),
                ),
                configured,
            )
            .unwrap()
            .pending_bytes_limit(),
            1234
        );
        let mut too_large = Limits::default();
        too_large.admission_pending_bytes = too_large.memory_bytes + 1;
        assert!(too_large.validate().is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn admission_v2_age_tiers_warn_never_rejects() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-admission-warn-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits {
            admission_dirty_warn_ms: 30_000,
            admission_dirty_age_ms: 120_000,
            ..Limits::default()
        };
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        fs.changed();
        // Inside the warn stage: admitted, counted once per dirty period.
        fs.dirty_since_ns = now_ns() - 31_000_000_000;
        assert!(fs.admit_write().is_ok());
        assert_eq!(fs.dirty_warn_total(), 1);
        assert_eq!(fs.dirty_reject_total(), 0);
        // Repeated admissions in the same dirty period do not re-count.
        assert!(fs.admit_write().is_ok());
        assert_eq!(fs.dirty_warn_total(), 1);
        // A new dirty period (different dirty_since_ns) counts again.
        fs.dirty_since_ns = now_ns() - 32_000_000_000;
        assert!(fs.admit_write().is_ok());
        assert_eq!(fs.dirty_warn_total(), 2);
        // Beyond the reject bound the gate rejects instead of warning.
        fs.dirty_since_ns = now_ns() - 121_000_000_000;
        assert_eq!(fs.admit_write().unwrap_err().code, libc::EAGAIN);
        assert_eq!(fs.dirty_reject_total(), 1);
        assert_eq!(fs.dirty_warn_total(), 2);
        // A clean tree never warns or rejects.
        fs.dirty_since_ns = 0;
        assert!(fs.admit_write().is_ok());
        assert_eq!(fs.dirty_warn_total(), 2);
        // Core defaults keep the historical 30 s bound for both stages, so a
        // bare core consumer behaves exactly like the old single gate; the
        // server resolves the v2 defaults (warn 30 s / reject 120 s).
        let defaults = Limits::default();
        assert_eq!(defaults.admission_dirty_warn_ms, 30_000);
        assert_eq!(defaults.admission_dirty_age_ms, 30_000);
        let mut bad = Limits::default();
        bad.admission_dirty_warn_ms = 0;
        assert!(bad.validate().is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn dirty_warn_boundary_counts_only_strictly_above_the_threshold() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-admission-warn-edge-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits {
            admission_dirty_warn_ms: 30_000,
            admission_dirty_age_ms: 120_000,
            ..Limits::default()
        };
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        let warn_ns = 30_000u64 * 1_000_000;
        // Exactly at the warn bound does not count; one nanosecond above does
        // (the same strict `>` rule as the reject stage).
        assert!(!fs.dirty_warn_crossed(warn_ns));
        assert!(!fs.dirty_warn_crossed(warn_ns - 1));
        assert!(fs.dirty_warn_crossed(warn_ns + 1));
        // An observed age still below the bound leaves the counter untouched.
        fs.dirty_since_ns = now_ns() - 29_000_000_000;
        assert!(fs.admit_write().is_ok());
        assert_eq!(fs.dirty_warn_total(), 0);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn checkpoint_persist_bytes_feed_the_pending_gate_and_finish_releases_them() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-admission-persist-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits {
            checkpoint_segmented: true,
            checkpoint_segment_inodes: 64,
            // Far below any encoded segment so the gate is observable.
            admission_pending_bytes: 64,
            ..Limits::default()
        };
        let backend = Arc::new(CheckpointTestBackend::default());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let root = Identity::root();
        let mut fs = Fs::new(chunks, limits).unwrap();
        for index in 0..40 {
            let ino = fs
                .create(&format!("/pending{index}"), Kind::File, 0o600, &root, None)
                .unwrap()
                .ino;
            fs.write(ino, 0, format!("payload-{index}").as_bytes(), &root, None)
                .unwrap();
        }
        assert_eq!(fs.pending_bytes(), 0);
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        // Capture resets the accounting; encode fills it with changed-segment
        // bytes.
        assert_eq!(fs.pending_bytes(), 0);
        let (result, _timings) = task.persist_timed();
        result.unwrap();
        assert!(
            fs.pending_bytes() > fs.pending_bytes_limit(),
            "changed-segment bytes must count toward tier 1: {} <= {}",
            fs.pending_bytes(),
            fs.pending_bytes_limit()
        );
        assert_eq!(fs.admit_write().unwrap_err().code, libc::EAGAIN);
        assert_eq!(fs.pending_reject_total(), 1);
        assert_eq!(fs.admission_reject_reason(), "in-flight-persist-bytes");
        // Publishing makes the bytes durable: finish releases the gate.
        fs.finish_checkpoint(task.generation(), true);
        assert_eq!(fs.pending_bytes(), 0);
        assert_eq!(fs.admission_reject_reason(), "dirty-age");
        assert!(fs.admit_write().is_ok());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn v1_checkpoint_root_bytes_feed_the_pending_gate() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-admission-v1-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits::default();
        let backend = Arc::new(CheckpointTestBackend::default());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let root = Identity::root();
        let mut fs = Fs::new(chunks, limits).unwrap();
        for index in 0..8 {
            fs.create(&format!("/v1-{index}"), Kind::File, 0o600, &root, None)
                .unwrap();
        }
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, _timings) = task.persist_timed();
        result.unwrap();
        assert!(fs.pending_bytes() > 0, "v1 root bytes are pending bytes");
        fs.finish_checkpoint(task.generation(), true);
        assert_eq!(fs.pending_bytes(), 0);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn page_delta_frame_bytes_feed_the_pending_gate() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-admission-delta-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits {
            memory_bytes: 512 << 20,
            hot_bytes: 128 << 20,
            inflight_bytes: 168 << 20,
            metadata_bytes: 192 << 20,
            packed_overwrites: true,
            grouped_overwrites: true,
            page_overwrites: true,
            checkpoint_group_packs: true,
            checkpoint_page_deltas: true,
            // Far below one encoded delta frame so tier 1 is observable.
            admission_pending_bytes: 1,
            ..Limits::default()
        };
        let backend = Arc::new(CheckpointTestBackend::default());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let root = Identity::root();
        let mut fs = Fs::new(chunks, limits).unwrap();
        let ino = fs
            .create("/data", Kind::File, 0o600, &root, None)
            .unwrap()
            .ino;
        fs.write(ino, 0, &vec![1; CHUNK], &root, None).unwrap();
        // Prime the durable head with a full (v1 root) publish.
        fs.sync().unwrap();
        assert_eq!(fs.pending_bytes(), 0);
        assert!(fs.durable_head.is_some());
        // A page overwrite inside an existing chunk is expressible as a
        // sparse page-delta frame — neither the segmented nor the v1 root
        // encoding path.
        fs.write(ino, 0, &[7; OVERLAY_PAGE], &root, None).unwrap();
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        assert!(task.delta.is_some(), "page-delta capture expected");
        assert!(task.full.is_none(), "sparse delta frame, no root copy");
        assert_eq!(fs.pending_bytes(), 0, "capture resets the accounting");
        let (result, _timings) = task.persist_timed();
        result.unwrap();
        assert!(
            fs.pending_bytes() > fs.pending_bytes_limit(),
            "the encoded delta frame must count toward tier 1: {} <= {}",
            fs.pending_bytes(),
            fs.pending_bytes_limit()
        );
        assert_eq!(fs.admit_write().unwrap_err().code, libc::EAGAIN);
        assert_eq!(fs.admission_reject_reason(), "in-flight-persist-bytes");
        // The publish finishes the window: the frame bytes are durable and
        // the gate reopens.
        fs.finish_checkpoint(task.generation(), true);
        assert_eq!(fs.pending_bytes(), 0);
        assert!(fs.admit_write().is_ok());
        std::fs::remove_dir_all(dir).ok();
    }


    fn segmented_reuse_fixture() -> (std::path::PathBuf, Limits, Arc<CheckpointTestBackend>, Fs) {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-seg-reuse-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits {
            checkpoint_segmented: true,
            checkpoint_segment_inodes: 64,
            ..Limits::default()
        };
        let backend = Arc::new(CheckpointTestBackend::default());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let fs = Fs::new(chunks, limits.clone()).unwrap();
        (dir, limits, backend, fs)
    }

    /// A05 P2: a checkpoint backend whose per-segment existence probe (and
    /// optionally its PUTs) fails with a chosen transport code while armed.
    #[derive(Default)]
    struct ProbeFailureBackend {
        inner: CheckpointTestBackend,
        armed_code: Mutex<Option<i32>>,
        segment_puts: std::sync::atomic::AtomicU64,
        probe_calls: std::sync::atomic::AtomicU64,
    }

    impl ProbeFailureBackend {
        fn arm(&self, code: Option<i32>) {
            *self.armed_code.lock().unwrap() = code;
        }

        fn arm_for(&self, key: &str) -> Option<i32> {
            key.starts_with("metadata/seg/")
                .then(|| *self.armed_code.lock().unwrap())
                .flatten()
        }
    }

    impl Backend for ProbeFailureBackend {
        fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
            self.inner.get(key, max)
        }

        fn put(&self, key: &str, value: &[u8]) -> Result<()> {
            if key.starts_with("metadata/seg/") {
                self.segment_puts
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            self.inner.put(key, value)
        }

        fn exists(&self, key: &str) -> Result<bool> {
            self.probe_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Some(code) = self.arm_for(key) {
                return Err(Error::new(code, "injected transport failure"));
            }
            self.inner.exists(key)
        }

        fn name(&self) -> &str {
            "probe-failure-test"
        }
    }

    #[test]
    fn dedup_probe_transport_failures_propagate_instead_of_absent() {
        use std::sync::atomic::Ordering;
        for code in [
            libc::EHOSTUNREACH,
            libc::ETIMEDOUT,
            libc::ECONNREFUSED,
        ] {
            let dir = std::env::temp_dir().join(format!(
                "dtfs-probe-transport-{}-{}-{}",
                std::process::id(),
                now_ns(),
                code
            ));
            let limits = Limits {
                checkpoint_segmented: true,
                checkpoint_segment_inodes: 16,
                ..Limits::default()
            };
            let backend = Arc::new(ProbeFailureBackend::default());
            let chunks = Arc::new(
                Chunks::new(
                    dir.join("cache"),
                    backend.clone(),
                    limits.hot_bytes,
                    limits.disk_bytes,
                )
                .unwrap(),
            );
            let mut fs = Fs::new(chunks, limits.clone()).unwrap();
            let root = Identity::root();
            let ino = fs
                .create("/f", Kind::File, 0o600, &root, None)
                .unwrap()
                .ino;
            fs.write(ino, 0, b"transport payload", &root, None).unwrap();

            backend.arm(Some(code));
            let puts_before = backend.segment_puts.load(Ordering::Relaxed);
            let probes_before = backend.probe_calls.load(Ordering::Relaxed);
            let mut task = fs.prepare_checkpoint().unwrap().unwrap();
            let (result, timings) = task.persist_timed();
            let error = result.unwrap_err();
            assert_eq!(error.code, code, "probe code must reach the caller");
            assert!(
                error.message.contains("segment dedup probe"),
                "message must name the probe: {}",
                error.message
            );
            assert!(backend.probe_calls.load(Ordering::Relaxed) > probes_before);
            assert_eq!(
                backend.segment_puts.load(Ordering::Relaxed),
                puts_before,
                "a failed probe must not be followed by a doomed duplicate PUT"
            );
            assert_eq!(timings.pointer_put, Duration::ZERO);
            fs.finish_checkpoint(task.generation(), false);

            // Recovery: the probe succeeds again and the same tree publishes.
            backend.arm(None);
            let durable_before = fs.durable_generation();
            fs.sync().unwrap();
            assert!(fs.durable_generation() > durable_before);
            assert!(backend.segment_puts.load(Ordering::Relaxed) > puts_before);
            std::fs::remove_dir_all(dir).ok();
        }
    }

    #[test]
    fn incremental_segmented_reuse_across_ranges() {
        let root = Identity::root();
        let (dir, limits, backend, mut fs) = segmented_reuse_fixture();
        let mut inos = Vec::new();
        for index in 0..200 {
            let ino = fs
                .create(&format!("/f{index}"), Kind::File, 0o600, &root, None)
                .unwrap()
                .ino;
            fs.write(ino, 0, format!("payload-{index}").as_bytes(), &root, None)
                .unwrap();
            inos.push(ino);
        }
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, first) = task.persist_timed();
        result.unwrap();
        fs.finish_checkpoint(task.generation(), true);
        assert!(first.segments_put >= 4, "first publish encodes every range");
        assert_eq!(first.segments_reused, 0);

        // One write touches exactly the range of `inos[0]`; every other range
        // must be carried over from the last publish without re-encoding.
        fs.write(inos[0], 0, b"changed-payload", &root, None).unwrap();
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, second) = task.persist_timed();
        result.unwrap();
        fs.finish_checkpoint(task.generation(), true);
        assert_eq!(second.segments_put, 1, "only the dirty range re-encodes");
        assert_eq!(
            second.segments_reused,
            first.segments_put - 1,
            "clean ranges are reused"
        );

        // A bare generation bump changes no range: everything is reused.
        fs.changed();
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, third) = task.persist_timed();
        result.unwrap();
        fs.finish_checkpoint(task.generation(), true);
        assert_eq!(third.segments_put, 0);
        assert_eq!(third.segments_reused, first.segments_put);

        // A delete empties that inode from its range; the published root still
        // recovers to exactly the surviving files.
        fs.unlink(&format!("/f{}", 0), false, &root).unwrap();
        fs.sync().unwrap();
        let cold_chunks = Arc::new(
            Chunks::new(
                dir.join("cold"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut cold = Fs::new(cold_chunks, limits).unwrap();
        assert!(cold.recover().unwrap());
        assert_eq!(
            cold.read(inos[0], 0, 15, &root, false).unwrap_err().code,
            libc::ENOENT
        );
        assert_eq!(
            cold.read(inos[199], 0, 16, &root, false).unwrap(),
            b"payload-199"
        );
        assert_eq!(cold.tree.inodes.len(), 200);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn incremental_segmented_snapshot_reuse() {
        let root = Identity::root();
        let (dir, limits, backend, mut fs) = segmented_reuse_fixture();
        for index in 0..200 {
            let ino = fs
                .create(&format!("/f{index}"), Kind::File, 0o600, &root, None)
                .unwrap()
                .ino;
            fs.write(ino, 0, format!("payload-{index}").as_bytes(), &root, None)
                .unwrap();
        }
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, first) = task.persist_timed();
        result.unwrap();
        fs.finish_checkpoint(task.generation(), true);

        // Adding a snapshot leaves the live tree untouched: every live range
        // is reused, and the snapshot's identical segments dedupe on PUT.
        fs.snapshot_deferred("/", "s1", &root).unwrap();
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, snap) = task.persist_timed();
        result.unwrap();
        fs.finish_checkpoint(task.generation(), true);
        assert_eq!(snap.segments_reused, first.segments_put);
        assert!(snap.segments_put >= 4);
        assert_eq!(snap.segments_put, snap.segments_dedup);

        // Deleting the snapshot drops its refs; live ranges stay reused.
        fs.delete_snapshot_deferred("s1", &root).unwrap();
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, gone) = task.persist_timed();
        result.unwrap();
        fs.finish_checkpoint(task.generation(), true);
        assert_eq!(gone.segments_put, 0);
        assert_eq!(gone.segments_reused, first.segments_put);

        let cold_chunks = Arc::new(
            Chunks::new(
                dir.join("cold"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut cold = Fs::new(cold_chunks, limits).unwrap();
        assert!(cold.recover().unwrap());
        assert!(cold.snapshots.is_empty());
        assert_eq!(cold.tree.inodes.len(), 201);
        std::fs::remove_dir_all(dir).ok();
    }

    // D11-A incremental persist decomposition at scale. Run with:
    //   D11_INODES=1120000 cargo test -p dtfs-core --release \
    //     scale_incremental_persist_decomposition -- --ignored --nocapture
    #[test]
    #[ignore = "scale bench: D11-A incremental persist decomposition"]
    fn scale_incremental_persist_decomposition() {
        let inodes: u64 = std::env::var("D11_INODES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1_120_000);
        let dir = std::env::temp_dir().join(format!(
            "dtfs-scale-incr-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits {
            checkpoint_segmented: true,
            checkpoint_segment_inodes: 262_144,
            checkpoint_segment_parallel: 8,
            memory_bytes: 24 << 30,
            hot_bytes: 4 << 30,
            inflight_bytes: 2 << 30,
            metadata_bytes: 8 << 30,
            ..Limits::default()
        };
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        let root = Identity::root();
        let build_started = Instant::now();
        let shared = fs.chunks.put(&[7u8; 4096]).unwrap();
        for ino in 2..=inodes {
            let mut inode = Inode::new(ino, Kind::File, 0o644, &root);
            inode.parent = 1;
            inode.name = format!("f{ino}");
            inode.stat.size = 4096;
            inode.chunks = Arc::new(BTreeMap::from([(0u64, shared.clone())]));
            fs.tree.inodes.insert(ino, Arc::new(inode));
        }
        fs.tree.next_ino = inodes + 1;
        fs.tree.generation += 1;
        println!("fixture build: {:?} ({inodes} inodes)", build_started.elapsed());

        fn persist_report(fs: &mut Fs, label: &str) {
            let capture_started = Instant::now();
            let mut task = fs.prepare_checkpoint().unwrap().unwrap();
            let capture_wall = capture_started.elapsed();
            let mut timings = CheckpointTimings::default();
            let wall = Instant::now();
            let pending = task.encode_timed(&mut timings).unwrap().unwrap();
            let encode_wall = wall.elapsed();
            let publish_started = Instant::now();
            task.publish(pending, &mut timings).unwrap();
            let publish_window = publish_started.elapsed();
            fs.finish_checkpoint(task.generation(), true);
            println!(
                "{label} capture={capture_wall:?} encode_wall={encode_wall:?} \
                 publish_window={publish_window:?} data={:?} pack_map={:?} \
                 seg_encode_sum={:?} seg_put_sum={:?} segments_put={} \
                 dedup={} reused={} live={:?} manifest_put={:?} root_put={:?}",
                timings.data,
                timings.pack_map,
                timings.segment_encode,
                timings.segment_put,
                timings.segments_put,
                timings.segments_dedup,
                timings.segments_reused,
                timings.live,
                timings.encode,
                timings.root_put
            );
        }

        fs.changed();
        persist_report(&mut fs, "baseline-full");

        // Steady state: eight small writes over three spread-out ranges.
        let targets = [10u64, 11, inodes / 2, inodes / 2 + 1, inodes - 2, inodes - 1];
        for &ino in &targets {
            fs.write(ino, 0, b"incremental", &root, None).unwrap();
        }
        persist_report(&mut fs, "steady-8writes");
        for &ino in &targets {
            fs.write(ino, 0, b"incremental2", &root, None).unwrap();
        }
        persist_report(&mut fs, "steady-8writes-again");
        // Ideal case: every write lands in the same range.
        for ino in 10u64..18 {
            fs.write(ino, 0, b"one-range", &root, None).unwrap();
        }
        persist_report(&mut fs, "steady-1range");
        fs.snapshot_deferred("/", "s0", &root).unwrap();
        persist_report(&mut fs, "snapshot-only");
        let cold = std::fs::remove_dir_all(&dir);
        cold.ok();
    }

    #[test]
    fn incremental_segmented_stamps_survive_restart() {
        let root = Identity::root();
        let (dir, limits, backend, mut fs) = segmented_reuse_fixture();
        for index in 0..200 {
            let ino = fs
                .create(&format!("/f{index}"), Kind::File, 0o600, &root, None)
                .unwrap()
                .ino;
            fs.write(ino, 0, format!("payload-{index}").as_bytes(), &root, None)
                .unwrap();
        }
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, _) = task.persist_timed();
        result.unwrap();
        fs.finish_checkpoint(task.generation(), true);
        drop(fs);

        // Restart: a fresh Fs recovers the tree with EMPTY range stamps and no
        // published reuse state.
        let chunks = Arc::new(
            Chunks::new(
                dir.join("restart"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        assert!(fs.recover().unwrap());
        let low = fs.resolve("/f0", &root).unwrap();
        fs.write(low, 0, b"after-restart", &root, None).unwrap();
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, post_restart) = task.persist_timed();
        result.unwrap();
        fs.finish_checkpoint(task.generation(), true);
        assert_eq!(
            post_restart.segments_reused, 0,
            "first post-restart publish is a full encode"
        );

        // C7: one small write then an incremental publish — the high ranges
        // this process never stamped must be REUSED, not dropped.
        let low = fs.resolve("/f0", &root).unwrap();
        fs.write(low, 0, b"again", &root, None).unwrap();
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, incr) = task.persist_timed();
        result.unwrap();
        fs.finish_checkpoint(task.generation(), true);
        assert!(incr.segments_reused >= 3, "untouched high ranges are reused");

        let cold_chunks = Arc::new(
            Chunks::new(
                dir.join("cold"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut cold = Fs::new(cold_chunks, limits).unwrap();
        assert!(cold.recover().unwrap());
        assert_eq!(cold.tree.inodes.len(), 201, "no range may be dropped");
        let high = cold.resolve("/f199", &root).unwrap();
        assert_eq!(
            cold.read(high, 0, 16, &root, false).unwrap(),
            b"payload-199"
        );
        let low = cold.resolve("/f0", &root).unwrap();
        assert!(cold.read(low, 0, 16, &root, false).unwrap().starts_with(b"again"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn incremental_segmented_clone_marks_ranges() {
        let root = Identity::root();
        let (dir, limits, backend, mut fs) = segmented_reuse_fixture();
        for index in 0..300 {
            fs.create(&format!("/f{index}"), Kind::File, 0o600, &root, None)
                .unwrap();
        }
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, _) = task.persist_timed();
        result.unwrap();
        fs.finish_checkpoint(task.generation(), true);

        // C8: the batch clone allocates inodes in ranges this process never
        // stamped; without marking, the incremental publish drops the subtree.
        let snapshot = fs.snapshot_deferred("/", "s1", &root).unwrap();
        fs.clone_snapshot_tree(&snapshot, "/copy", &root).unwrap();
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (result, incr) = task.persist_timed();
        result.unwrap();
        fs.finish_checkpoint(task.generation(), true);
        assert!(incr.segments_put > 0, "cloned ranges must re-encode");
        assert!(incr.segments_reused > 0, "untouched middle ranges are reused");

        let cold_chunks = Arc::new(
            Chunks::new(
                dir.join("cold"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut cold = Fs::new(cold_chunks, limits).unwrap();
        assert!(cold.recover().unwrap());
        assert_eq!(cold.tree.inodes.len(), 602, "clone inodes must survive");
        let cloned = cold.resolve("/copy/f299", &root).unwrap();
        assert_eq!(cold.inode(cloned).unwrap().stat.size, 0);
        std::fs::remove_dir_all(dir).ok();
    }

    // CHK-GC lock-window measurement: decompose prepare_checkpoint() capture
    // at the acceptance fixture shape (1.12M inodes, 3 snapshots) before
    // splitting the capture. Ignored by default; run with:
    //   cargo test -p dtfs-core --release scale_capture_decomposition \
    //     -- --ignored --nocapture
    // Segmented v2 decomposition at fixture scale: v1 encode/PUT versus v2
    // segment workers, plus a second v2 pass that must mostly dedupe.
    //   cargo test -p dtfs-core --release scale_segmented_decomposition \
    //     -- --ignored --nocapture
    #[test]
    #[ignore = "scale bench: segmented persist decomposition at 1.12M inodes"]
    fn scale_segmented_decomposition() {
        const INODES: u64 = 1_120_000;
        let dir = std::env::temp_dir().join(format!(
            "dtfs-scale-seg-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits {
            checkpoint_segment_inodes: 262_144,
            checkpoint_segment_parallel: 8,
            memory_bytes: 24 << 30,
            hot_bytes: 4 << 30,
            inflight_bytes: 2 << 30,
            metadata_bytes: 8 << 30,
            ..Limits::default()
        };
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        let root = Identity::root();
        let build_started = Instant::now();
        // One shared resident chunk keeps the inode maps realistic without
        // materializing 1.12M distinct payloads.
        let shared = fs.chunks.put(&[7u8; 4096]).unwrap();
        for ino in 2..=INODES {
            let mut inode = Inode::new(ino, Kind::File, 0o644, &root);
            inode.parent = 1;
            inode.name = format!("f{ino}");
            inode.stat.size = 4096;
            inode.chunks = Arc::new(BTreeMap::from([(0u64, shared.clone())]));
            fs.tree.inodes.insert(ino, Arc::new(inode));
        }
        fs.tree.next_ino = INODES + 1;
        fs.tree.generation += 1;
        println!("fixture build: {:?}", build_started.elapsed());

        fs.changed();
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let mut timings = CheckpointTimings::default();
        let wall = Instant::now();
        let pending = task.encode_timed(&mut timings).unwrap().unwrap();
        let encode_wall = wall.elapsed();
        let publish_wall_start = Instant::now();
        task.publish(pending, &mut timings).unwrap();
        let publish_window = publish_wall_start.elapsed();
        fs.finish_checkpoint(task.generation(), true);
        println!(
            "v1 whole-object encode_wall={encode_wall:?} publish_window={publish_window:?} \
             encode={:?} root_put={:?}",
            timings.encode, timings.root_put
        );

        fs.limits.checkpoint_segmented = true;
        fs.changed();
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let mut timings = CheckpointTimings::default();
        let wall = Instant::now();
        let pending = task.encode_timed(&mut timings).unwrap().unwrap();
        let encode_wall = wall.elapsed();
        let publish_wall_start = Instant::now();
        task.publish(pending, &mut timings).unwrap();
        let publish_window = publish_wall_start.elapsed();
        fs.finish_checkpoint(task.generation(), true);
        println!(
            "v2 first pass encode_wall={encode_wall:?} publish_window={publish_window:?} \
             seg_encode_sum={:?} seg_put_sum={:?} manifest_encode={:?} root_put={:?} \
             segments={} dedup={} live={:?}",
            timings.segment_encode,
            timings.segment_put,
            timings.encode,
            timings.root_put,
            timings.segments_put,
            timings.segments_dedup,
            timings.live
        );

        fs.changed();
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let mut timings = CheckpointTimings::default();
        let wall = Instant::now();
        let pending = task.encode_timed(&mut timings).unwrap().unwrap();
        let encode_wall = wall.elapsed();
        let publish_wall_start = Instant::now();
        task.publish(pending, &mut timings).unwrap();
        let publish_window = publish_wall_start.elapsed();
        fs.finish_checkpoint(task.generation(), true);
        println!(
            "v2 second pass encode_wall={encode_wall:?} publish_window={publish_window:?} \
             seg_encode_sum={:?} seg_put_sum={:?} manifest_encode={:?} root_put={:?} \
             segments={} dedup={} live={:?}",
            timings.segment_encode,
            timings.segment_put,
            timings.encode,
            timings.root_put,
            timings.segments_put,
            timings.segments_dedup,
            timings.live
        );

        // v2.2: three snapshots of the same tree are segmented (and dedupe
        // against the live segments) instead of being inlined in the manifest.
        for index in 0..3 {
            fs.snapshot_deferred("/", &format!("s{index}"), &root)
                .unwrap();
        }
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let mut timings = CheckpointTimings::default();
        let wall = Instant::now();
        let pending = task.encode_timed(&mut timings).unwrap().unwrap();
        let encode_wall = wall.elapsed();
        let publish_wall_start = Instant::now();
        task.publish(pending, &mut timings).unwrap();
        let publish_window = publish_wall_start.elapsed();
        fs.finish_checkpoint(task.generation(), true);
        println!(
            "v2.2 snapshots x3 encode_wall={encode_wall:?} publish_window={publish_window:?} \
             seg_encode_sum={:?} seg_put_sum={:?} manifest_encode={:?} root_put={:?} \
             segments={} dedup={} live={:?}",
            timings.segment_encode,
            timings.segment_put,
            timings.encode,
            timings.root_put,
            timings.segments_put,
            timings.segments_dedup,
            timings.live
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    #[ignore = "scale bench: capture decomposition at 1.12M inodes"]
    fn scale_capture_decomposition() {
        const INODES: u64 = 1_120_000;
        const SNAPS: usize = 3;
        let dir = std::env::temp_dir().join(format!(
            "dtfs-scale-capture-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        let root = Identity::root();
        let build_started = Instant::now();
        // Small-file fixture shape: one chunk per inode, unique digest so the
        // live-hash set sees realistic cardinality.
        for ino in 2..=INODES {
            let mut inode = Inode::new(ino, Kind::File, 0o644, &root);
            inode.parent = 1;
            inode.name = format!("f{ino}");
            inode.chunks = Arc::new(BTreeMap::from([(0u64, format!("{ino:064x}"))]));
            fs.tree.inodes.insert(ino, Arc::new(inode));
        }
        fs.tree.next_ino = INODES + 1;
        fs.tree.generation += 1;
        for s in 0..SNAPS {
            let snapshot = Snapshot {
                name: format!("snap{s}"),
                path: "/".to_owned(),
                created_ns: now_ns(),
                root: 1,
                tree: Arc::new(fs.tree.clone()),
            };
            fs.snapshots.insert(snapshot.name.clone(), snapshot);
        }
        println!("fixture build: {:?}", build_started.elapsed());

        let started = Instant::now();
        let (live, schema) = fs.checkpoint_chunks().unwrap();
        println!(
            "checkpoint_chunks: {:?} live={} schema={}",
            started.elapsed(),
            live.len(),
            schema
        );

        let started = Instant::now();
        let tree = fs.tree.clone();
        println!(
            "tree.clone: {:?} inodes={}",
            started.elapsed(),
            tree.inodes.len()
        );
        drop(tree);

        let started = Instant::now();
        let snapshots = fs.snapshots.clone();
        println!(
            "snapshots.clone: {:?} trees={}",
            started.elapsed(),
            snapshots.len()
        );
        drop(snapshots);

        let started = Instant::now();
        let prepared = fs.prepare_checkpoint().unwrap().unwrap();
        println!(
            "prepare_checkpoint (full capture window): {:?}",
            started.elapsed()
        );
        fs.finish_checkpoint(prepared.generation(), false);
        drop(prepared);
        std::fs::remove_dir_all(dir).ok();
    }
}

#[cfg(test)]
mod direct_v02_tests {
    use super::*;
    use crate::bos::{route::BucketRole, BucketEntry, MultiBucketBackend};
    use crate::direct::{
        DirectMtimeMode, DirectPackCommit, DirectPackMember, DirectWriteCommit,
    };
    use crate::storage::{Backend, FileBackend};

    struct TestDir(std::path::PathBuf);
    impl TestDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "dtfs-v02-{label}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn test_fs(dir: &std::path::Path, limits: Limits) -> (Fs, Arc<FileBackend>) {
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        (Fs::new(chunks, limits).unwrap(), backend)
    }

    #[test]
    fn direct_check_durable_digests_bounds_dedup_and_validation() {
        let dir = TestDir::new("check-digests");
        let (mut fs, backend) = test_fs(&dir.0, Limits::default());
        let root = Identity::root();
        let file = fs.create("/a", Kind::File, 0o644, &root, None).unwrap();

        // Exceeding DIRECT_MAX_CHECK_DIGESTS returns EFBIG.
        let too_many = vec!["a".repeat(64); DIRECT_MAX_CHECK_DIGESTS + 1];
        assert_eq!(
            fs.check_durable_digests(&too_many).unwrap_err().code,
            libc::EFBIG
        );

        let payload = vec![0x12u8; 4096];
        let d_durable = digest(&payload);
        let d_missing = "b".repeat(64);
        backend
            .put(&format!("chunks/{d_durable}"), &payload)
            .unwrap();

        let reply = fs
            .commit_data_batch(
                &DirectCommitBatchRequest {
                    mount_id: 1,
                    claim_epoch: 0,
                    lease_id: None,
                    packs: vec![],
                    standalone_digests: vec![d_durable.clone()],
                    writes: vec![DirectWriteCommit {
                        ino: file.ino,
                        chunk_index: 0,
                        chunk_len: payload.len() as u32,
                        file_size: payload.len() as u64,
                        exact_size: false,
                        digest: d_durable.clone(),
                        mtime_mode: DirectMtimeMode::Now,
                        mtime_ns: 0,
                    }],
                },
                &root,
            )
            .unwrap();
        assert_eq!(reply.durable_marked, 1);
        assert_eq!(reply.committed, 1);

        // Dedupes repeated digests, skips non-durable and invalid 64-hex entries.
        let found = fs
            .check_durable_digests(&[
                d_durable.clone(),
                d_missing,
                "not-hex".to_string(),
                "A".repeat(64),
                d_durable.clone(),
            ])
            .unwrap();
        assert_eq!(found, vec![d_durable]);
    }

    #[test]
    fn direct_commit_data_batch_multi_mib_pack_zero_checkpoint_data_and_recovery() {
        let dir = TestDir::new("commit-batch");
        let limits = Limits::default();
        let (mut fs, backend) = test_fs(&dir.0, limits.clone());
        let root = Identity::root();
        let non_root = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![],
        };

        let f_ok = fs.create("/ok.bin", Kind::File, 0o644, &root, None).unwrap();
        let f_dir = fs.create("/dir", Kind::Dir, 0o755, &root, None).unwrap();
        let f_ro = fs.create("/ro.bin", Kind::File, 0o444, &root, None).unwrap();
        let orig_mtime = fs.inode(f_ok.ino).unwrap().stat.mtime_ns;

        // Build a 3 MiB pack (3 x 1 MiB chunks) uploaded directly to BOS.
        let c0 = vec![0x31u8; CHUNK];
        let c1 = vec![0x32u8; CHUNK];
        let c2 = vec![0x33u8; CHUNK];
        let d0 = digest(&c0);
        let d1 = digest(&c1);
        let d2 = digest(&c2);
        let mut pack_bytes = Vec::with_capacity(3 * CHUNK);
        pack_bytes.extend_from_slice(&c0);
        pack_bytes.extend_from_slice(&c1);
        pack_bytes.extend_from_slice(&c2);
        let pack_hash = digest(&pack_bytes);
        let pack_key = format!("group-packs/{pack_hash}");
        backend.put(&pack_key, &pack_bytes).unwrap();

        let standalone = vec![0x44u8; 8192];
        let d_standalone = digest(&standalone);
        let standalone_key = format!("chunks/{d_standalone}");
        backend.put(&standalone_key, &standalone).unwrap();

        let custom_mtime: u64 = 1_700_000_000_000_000_000;
        let reply = fs
            .commit_data_batch(
                &DirectCommitBatchRequest {
                    mount_id: 7,
                    claim_epoch: 1,
                    lease_id: None,
                    packs: vec![DirectPackCommit {
                        pack: pack_hash.clone(),
                        members: vec![
                            DirectPackMember {
                                id: d0.clone(),
                                offset: 0,
                                len: CHUNK as u32,
                            },
                            DirectPackMember {
                                id: d1.clone(),
                                offset: CHUNK as u32,
                                len: CHUNK as u32,
                            },
                            DirectPackMember {
                                id: d2.clone(),
                                offset: (2 * CHUNK) as u32,
                                len: CHUNK as u32,
                            },
                        ],
                    }],
                    standalone_digests: vec![d_standalone.clone()],
                    writes: vec![
                        // Chunk 0 with Preserve mtime
                        DirectWriteCommit {
                            ino: f_ok.ino,
                            chunk_index: 0,
                            chunk_len: CHUNK as u32,
                            file_size: CHUNK as u64,
                            exact_size: false,
                            digest: d0.clone(),
                            mtime_mode: DirectMtimeMode::Preserve,
                            mtime_ns: 0,
                        },
                        // Unlinked/missing inode fails per-item with ENOENT without aborting batch
                        DirectWriteCommit {
                            ino: 999_999,
                            chunk_index: 0,
                            chunk_len: 1024,
                            file_size: 1024,
                            exact_size: false,
                            digest: d_standalone.clone(),
                            mtime_mode: DirectMtimeMode::Now,
                            mtime_ns: 0,
                        },
                        // Directory target fails per-item with EISDIR
                        DirectWriteCommit {
                            ino: f_dir.ino,
                            chunk_index: 0,
                            chunk_len: 1024,
                            file_size: 1024,
                            exact_size: false,
                            digest: d_standalone.clone(),
                            mtime_mode: DirectMtimeMode::Now,
                            mtime_ns: 0,
                        },
                        // Chunk 1 & Chunk 2 with explicit Set mtime
                        DirectWriteCommit {
                            ino: f_ok.ino,
                            chunk_index: 1,
                            chunk_len: CHUNK as u32,
                            file_size: (2 * CHUNK) as u64,
                            exact_size: false,
                            digest: d1.clone(),
                            mtime_mode: DirectMtimeMode::Preserve,
                            mtime_ns: 0,
                        },
                        DirectWriteCommit {
                            ino: f_ok.ino,
                            chunk_index: 2,
                            chunk_len: CHUNK as u32,
                            file_size: (3 * CHUNK) as u64,
                            exact_size: false,
                            digest: d2.clone(),
                            mtime_mode: DirectMtimeMode::Set,
                            mtime_ns: custom_mtime,
                        },
                    ],
                },
                &root,
            )
            .unwrap();

        assert_eq!(reply.packs_registered, 1);
        assert_eq!(reply.durable_marked, 4);
        assert_eq!(reply.committed, 3);
        assert_eq!(reply.failed, 2);
        assert_eq!(reply.results.len(), 5);
        assert_eq!(reply.results[0].errno, 0);
        assert_eq!(reply.results[1].errno, libc::ENOENT);
        assert_eq!(reply.results[2].errno, libc::EISDIR);
        assert_eq!(reply.results[3].errno, 0);
        assert_eq!(reply.results[4].errno, 0);
        assert_eq!(reply.results[4].file_size, (3 * CHUNK) as u64);
        assert_eq!(fs.inode(f_ok.ino).unwrap().stat.mtime_ns, custom_mtime);
        assert_ne!(orig_mtime, custom_mtime);
        assert_eq!(fs.logical_file_bytes, (3 * CHUNK) as u64);

        // Non-root write to 0444 file fails per-item with EACCES.
        let denied = fs
            .commit_data_batch(
                &DirectCommitBatchRequest {
                    mount_id: 7,
                    claim_epoch: 1,
                    lease_id: None,
                    packs: vec![],
                    standalone_digests: vec![],
                    writes: vec![DirectWriteCommit {
                        ino: f_ro.ino,
                        chunk_index: 0,
                        chunk_len: 8192,
                        file_size: 8192,
                        exact_size: false,
                        digest: d_standalone.clone(),
                        mtime_mode: DirectMtimeMode::Now,
                        mtime_ns: 0,
                    }],
                },
                &non_root,
            )
            .unwrap();
        assert_eq!(denied.committed, 0);
        assert_eq!(denied.failed, 1);
        assert_eq!(denied.results[0].errno, libc::EACCES);

        // live_backend_data_keys protects the direct pack and standalone object from GC.
        let live_keys = fs.live_backend_data_keys().unwrap();
        assert!(live_keys.contains(&pack_key));
        assert!(live_keys.contains(&standalone_key));

        // Checkpoint uploads 0 data bytes (data_ms ~ 0, persisted_chunks == 0)!
        let persisted_chunks_before = fs.chunks.persisted_chunks.load(Ordering::Relaxed);
        let persisted_bytes_before = fs.chunks.persisted_bytes.load(Ordering::Relaxed);
        let mut prepared = fs.prepare_checkpoint().unwrap().unwrap();
        let (res, _timings) = prepared.persist_timed();
        res.unwrap();
        fs.finish_checkpoint(prepared.generation(), true);
        assert_eq!(
            fs.chunks.persisted_chunks.load(Ordering::Relaxed) - persisted_chunks_before,
            0,
            "direct-committed chunks must not be re-uploaded during checkpoint"
        );
        assert_eq!(
            fs.chunks.persisted_bytes.load(Ordering::Relaxed) - persisted_bytes_before,
            0
        );

        // Cold Fs recovers the published checkpoint including 3 MiB pack locations and reads chunk 2!
        let cold_chunks = Arc::new(
            Chunks::new(
                dir.0.join("cold-cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut cold = Fs::new(cold_chunks, limits).unwrap();
        assert!(cold.recover().unwrap());
        assert_eq!(cold.inode(f_ok.ino).unwrap().stat.size, (3 * CHUNK) as u64);
        assert_eq!(
            cold.read(f_ok.ino, (2 * CHUNK) as u64, CHUNK, &root, false)
                .unwrap(),
            c2
        );

        // exact_size shrinks file and trims chunks strictly past new_size.div_ceil(CHUNK).
        let shrink_reply = fs
            .commit_data_batch(
                &DirectCommitBatchRequest {
                    mount_id: 7,
                    claim_epoch: 1,
                    lease_id: None,
                    packs: vec![],
                    standalone_digests: vec![d_standalone.clone()],
                    writes: vec![DirectWriteCommit {
                        ino: f_ok.ino,
                        chunk_index: 0,
                        chunk_len: 8192,
                        file_size: 8192,
                        exact_size: true,
                        digest: d_standalone,
                        mtime_mode: DirectMtimeMode::Preserve,
                        mtime_ns: 0,
                    }],
                },
                &root,
            )
            .unwrap();
        assert_eq!(shrink_reply.committed, 1);
        let shrunk = fs.inode(f_ok.ino).unwrap();
        assert_eq!(shrunk.stat.size, 8192);
        assert_eq!(shrunk.chunks.len(), 1);
        assert!(shrunk.chunks.contains_key(&0));
        assert_eq!(fs.logical_file_bytes, 8192);
    }

    #[test]
    fn direct_commit_data_batch_survives_concurrent_inflight_checkpoint() {
        let dir = TestDir::new("concurrent-ckpt");
        let (mut fs, backend) = test_fs(&dir.0, Limits::default());
        let root = Identity::root();
        let f1 = fs.create("/f1", Kind::File, 0o644, &root, None).unwrap();
        let f2 = fs.create("/f2", Kind::File, 0o644, &root, None).unwrap();

        let b1 = vec![0x51u8; 4096];
        let d1 = digest(&b1);
        backend.put(&format!("chunks/{d1}"), &b1).unwrap();
        fs.commit_data_batch(
            &DirectCommitBatchRequest {
                mount_id: 1,
                claim_epoch: 0,
                lease_id: None,
                packs: vec![],
                standalone_digests: vec![d1.clone()],
                writes: vec![DirectWriteCommit {
                    ino: f1.ino,
                    chunk_index: 0,
                    chunk_len: 4096,
                    file_size: 4096,
                    exact_size: false,
                    digest: d1.clone(),
                    mtime_mode: DirectMtimeMode::Now,
                    mtime_ns: 0,
                }],
            },
            &root,
        )
        .unwrap();

        // Start checkpoint G1, then commit f2 while G1 is still in flight!
        let mut ckpt1 = fs.prepare_checkpoint().unwrap().unwrap();

        let b2 = vec![0x52u8; 4096];
        let d2 = digest(&b2);
        backend.put(&format!("chunks/{d2}"), &b2).unwrap();
        fs.commit_data_batch(
            &DirectCommitBatchRequest {
                mount_id: 1,
                claim_epoch: 0,
                lease_id: None,
                packs: vec![],
                standalone_digests: vec![d2.clone()],
                writes: vec![DirectWriteCommit {
                    ino: f2.ino,
                    chunk_index: 0,
                    chunk_len: 4096,
                    file_size: 4096,
                    exact_size: false,
                    digest: d2.clone(),
                    mtime_mode: DirectMtimeMode::Now,
                    mtime_ns: 0,
                }],
            },
            &root,
        )
        .unwrap();

        // Finish G1 — d2 (committed at G2 > G1) must remain durable!
        ckpt1.persist().unwrap();
        fs.finish_checkpoint(ckpt1.generation(), true);
        assert_eq!(
            fs.check_durable_digests(&[d1.clone(), d2.clone()]).unwrap(),
            vec![d1, d2.clone()]
        );

        // Next checkpoint G2 must upload 0 data bytes for d2!
        let persisted_before = fs.chunks.persisted_chunks.load(Ordering::Relaxed);
        let mut ckpt2 = fs.prepare_checkpoint().unwrap().unwrap();
        ckpt2.persist().unwrap();
        fs.finish_checkpoint(ckpt2.generation(), true);
        assert_eq!(
            fs.chunks.persisted_chunks.load(Ordering::Relaxed) - persisted_before,
            0
        );
        assert_eq!(fs.check_durable_digests(&[d2.clone()]).unwrap(), vec![d2]);
    }

    #[test]
    fn direct_read_plan_batch_covers_packed_whole_hole_legacy_overlays_and_errors() {
        let dir = TestDir::new("read-plan");
        let mut limits = Limits::default();
        limits.packed_overwrites = true;
        limits.grouped_overwrites = true;
        limits.page_overwrites = true;
        let (mut fs, backend) = test_fs(&dir.0, limits);
        let root = Identity::root();
        let other = Identity {
            uid: 2000,
            gid: 2000,
            groups: vec![],
        };

        // 1. Multi-chunk file with chunk 0 packed, chunk 1 hole, chunk 2 standalone.
        let f_multi = fs
            .create("/multi", Kind::File, 0o600, &root, None)
            .unwrap();
        let f_dir = fs.create("/adir", Kind::Dir, 0o755, &root, None).unwrap();

        let c0 = vec![0x10u8; CHUNK];
        let c2 = vec![0x20u8; 4096];
        let d0 = digest(&c0);
        let d2 = digest(&c2);
        let pack_bytes = [&vec![0u8; CHUNK][..], &c0[..]].concat();
        let pack_hash = digest(&pack_bytes);
        backend
            .put(&format!("group-packs/{pack_hash}"), &pack_bytes)
            .unwrap();
        backend.put(&format!("chunks/{d2}"), &c2).unwrap();

        fs.commit_data_batch(
            &DirectCommitBatchRequest {
                mount_id: 1,
                claim_epoch: 0,
                lease_id: None,
                packs: vec![DirectPackCommit {
                    pack: pack_hash.clone(),
                    members: vec![DirectPackMember {
                        id: d0.clone(),
                        offset: CHUNK as u32,
                        len: CHUNK as u32,
                    }],
                }],
                standalone_digests: vec![d2.clone()],
                writes: vec![
                    DirectWriteCommit {
                        ino: f_multi.ino,
                        chunk_index: 0,
                        chunk_len: CHUNK as u32,
                        file_size: CHUNK as u64,
                        exact_size: false,
                        digest: d0.clone(),
                        mtime_mode: DirectMtimeMode::Now,
                        mtime_ns: 0,
                    },
                    DirectWriteCommit {
                        ino: f_multi.ino,
                        chunk_index: 2,
                        chunk_len: 4096,
                        file_size: (2 * CHUNK + 4096) as u64,
                        exact_size: false,
                        digest: d2.clone(),
                        mtime_mode: DirectMtimeMode::Now,
                        mtime_ns: 0,
                    },
                ],
            },
            &root,
        )
        .unwrap();

        // 2. Legacy file with 4 KiB page overlay in overlay_groups and a legacy full-chunk overlay.
        let f_legacy = fs
            .create("/legacy", Kind::File, 0o644, &root, None)
            .unwrap();
        let base_bytes = vec![0xAAu8; 16 * 1024];
        fs.write(f_legacy.ino, 0, &base_bytes, &root, None).unwrap();
        let page_bytes = vec![0xBBu8; OVERLAY_PAGE];
        fs.write(f_legacy.ino, OVERLAY_PAGE as u64, &page_bytes, &root, None)
            .unwrap();
        let page_digest = digest(&page_bytes);
        assert!(fs
            .inode(f_legacy.ino)
            .unwrap()
            .overlay_groups
            .contains_key(&page_key(OVERLAY_PAGE as u64)));

        // Request across packed + hole + standalone + legacy + ENOENT + EISDIR + EOF.
        let plans = fs
            .get_direct_read_plan_batch(
                &[
                    DirectReadPlanItem {
                        ino: f_multi.ino,
                        offset: (CHUNK - 4096) as u64,
                        size: CHUNK + 8192,
                    },
                    DirectReadPlanItem {
                        ino: f_legacy.ino,
                        offset: 0,
                        size: 16 * 1024,
                    },
                    DirectReadPlanItem {
                        ino: 888_888,
                        offset: 0,
                        size: 4096,
                    },
                    DirectReadPlanItem {
                        ino: f_dir.ino,
                        offset: 0,
                        size: 4096,
                    },
                    DirectReadPlanItem {
                        ino: f_multi.ino,
                        offset: (10 * CHUNK) as u64,
                        size: 4096,
                    },
                ],
                &root,
            )
            .unwrap();

        assert_eq!(plans.len(), 5);

        // Plan 0: spans end of chunk 0 (packed), all of chunk 1 (hole), start of chunk 2 (whole).
        assert_eq!(plans[0].errno, 0);
        assert_eq!(plans[0].read_size, CHUNK + 8192);
        assert_eq!(plans[0].extents.len(), 3);
        assert_eq!(plans[0].extents[0].chunk_index, 0);
        assert_eq!(plans[0].extents[0].inside_offset, CHUNK - 4096);
        assert_eq!(plans[0].extents[0].len, 4096);
        assert_eq!(plans[0].extents[0].extent_size, CHUNK);
        assert_eq!(
            plans[0].extents[0].base,
            Some(DirectObjectLoc::Packed {
                digest: d0,
                pack: pack_hash,
                pack_offset: CHUNK as u32,
                pack_len: CHUNK as u32,
            })
        );
        assert_eq!(plans[0].extents[1].chunk_index, 1);
        assert_eq!(plans[0].extents[1].base, None);
        assert_eq!(plans[0].extents[1].len, CHUNK);
        assert_eq!(plans[0].extents[2].chunk_index, 2);
        assert_eq!(plans[0].extents[2].extent_size, 4096);
        assert_eq!(
            plans[0].extents[2].base,
            Some(DirectObjectLoc::Chunk { digest: d2 })
        );

        // Plan 1: legacy file returns base + 4 KiB page overlay at page_in_chunk == 1.
        assert_eq!(plans[1].errno, 0);
        assert_eq!(plans[1].extents.len(), 1);
        assert_eq!(plans[1].extents[0].overlay_pages.len(), 1);
        assert_eq!(plans[1].extents[0].overlay_pages[0].page_in_chunk, 1);
        assert_eq!(
            plans[1].extents[0].overlay_pages[0].loc,
            DirectObjectLoc::Chunk {
                digest: page_digest
            }
        );

        // Plan 2 & 3: per-item errors do not abort the batch.
        assert_eq!(plans[2].errno, libc::ENOENT);
        assert_eq!(plans[3].errno, libc::EISDIR);

        // Plan 4: past EOF succeeds with 0 bytes and empty extents.
        assert_eq!(plans[4].errno, 0);
        assert_eq!(plans[4].read_size, 0);
        assert!(plans[4].extents.is_empty());

        // Permission check for non-owner on 0600 file returns EACCES per-item.
        let denied = fs
            .get_direct_read_plan_batch(
                &[DirectReadPlanItem {
                    ino: f_multi.ino,
                    offset: 0,
                    size: 4096,
                }],
                &other,
            )
            .unwrap();
        assert_eq!(denied[0].errno, libc::EACCES);

        // Batch item cap returns EFBIG.
        let oversized = vec![
            DirectReadPlanItem {
                ino: f_multi.ino,
                offset: 0,
                size: 4096,
            };
            DIRECT_MAX_READ_PLAN_ITEMS + 1
        ];
        assert_eq!(
            fs.get_direct_read_plan_batch(&oversized, &root)
                .unwrap_err()
                .code,
            libc::EFBIG
        );
    }

    #[test]
    fn direct_clone_file_handle_cow_and_wire_errno_contract() {
        let dir = TestDir::new("clone-fh");
        let (mut fs, _backend) = test_fs(&dir.0, Limits::default());
        let root = Identity::root();

        let src = fs.create("/src", Kind::File, 0o644, &root, None).unwrap();
        let dst = fs.create("/dst", Kind::File, 0o644, &root, None).unwrap();
        let empty_src = fs
            .create("/empty-src", Kind::File, 0o644, &root, None)
            .unwrap();
        let empty_dst = fs
            .create("/empty-dst", Kind::File, 0o644, &root, None)
            .unwrap();
        let nonempty_dst = fs
            .create("/nonempty-dst", Kind::File, 0o644, &root, None)
            .unwrap();
        let subdir = fs.create("/sub", Kind::Dir, 0o755, &root, None).unwrap();
        let link = fs
            .create("/lnk", Kind::Symlink, 0o777, &root, Some("/src"))
            .unwrap();

        let payload = vec![0x77u8; 65536];
        fs.write(src.ino, 0, &payload, &root, None).unwrap();
        fs.write(nonempty_dst.ino, 0, b"occupied", &root, None)
            .unwrap();

        let src_ro = fs.open(src.ino, libc::O_RDONLY, &root).unwrap();
        let src_wo = fs.open(src.ino, libc::O_WRONLY, &root).unwrap();
        let dst_ro = fs.open(dst.ino, libc::O_RDONLY, &root).unwrap();
        let dst_wo = fs.open(dst.ino, libc::O_WRONLY, &root).unwrap();

        // WIRE.md errno contract:
        // 1. Self-clone and zero inode -> EINVAL
        assert_eq!(
            fs.clone_file_handle(src.ino, Some(src_ro), src.ino, Some(dst_wo), &root)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        assert_eq!(
            fs.clone_file_handle(0, None, dst.ino, None, &root)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        // 2. Non-writable dst_fh (O_RDONLY), write-only src_fh, or mismatched handle -> EBADF
        assert_eq!(
            fs.clone_file_handle(src.ino, Some(src_ro), dst.ino, Some(dst_ro), &root)
                .unwrap_err()
                .code,
            libc::EBADF
        );
        assert_eq!(
            fs.clone_file_handle(src.ino, Some(src_wo), dst.ino, Some(dst_wo), &root)
                .unwrap_err()
                .code,
            libc::EBADF
        );
        assert_eq!(
            fs.clone_file_handle(src.ino, Some(dst_ro), dst.ino, Some(dst_wo), &root)
                .unwrap_err()
                .code,
            libc::EBADF
        );
        // 3. Dir -> EISDIR, Symlink -> EINVAL
        assert_eq!(
            fs.clone_file_handle(subdir.ino, None, dst.ino, None, &root)
                .unwrap_err()
                .code,
            libc::EISDIR
        );
        assert_eq!(
            fs.clone_file_handle(link.ino, None, dst.ino, None, &root)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        // 4. Non-empty destination (even from empty source) -> EBUSY
        assert_eq!(
            fs.clone_file_handle(empty_src.ino, None, nonempty_dst.ino, None, &root)
                .unwrap_err()
                .code,
            libc::EBUSY
        );
        // 5. Missing inode -> ENOENT
        assert_eq!(
            fs.clone_file_handle(777_777, None, dst.ino, None, &root)
                .unwrap_err()
                .code,
            libc::ENOENT
        );

        // Empty source into empty destination succeeds.
        fs.clone_file_handle(empty_src.ino, None, empty_dst.ino, None, &root)
            .unwrap();
        assert_eq!(fs.inode(empty_dst.ino).unwrap().stat.size, 0);

        // O(1) COW reflink with O_RDONLY src_fh and O_WRONLY dst_fh succeeds and shares Arc.
        let logical_before = fs.logical_file_bytes;
        fs.clone_file_handle(src.ino, Some(src_ro), dst.ino, Some(dst_wo), &root)
            .unwrap();
        assert_eq!(fs.logical_file_bytes, logical_before + payload.len() as u64);
        assert!(Arc::ptr_eq(
            &fs.inode(src.ino).unwrap().chunks,
            &fs.inode(dst.ino).unwrap().chunks
        ));
        assert_eq!(
            fs.read(dst.ino, 0, payload.len(), &root, false).unwrap(),
            payload
        );

        // Mutating dst triggers COW without altering src.
        fs.write(dst.ino, 0, b"mutated!", &root, None).unwrap();
        assert!(!Arc::ptr_eq(
            &fs.inode(src.ino).unwrap().chunks,
            &fs.inode(dst.ino).unwrap().chunks
        ));
        assert_eq!(fs.read(src.ino, 0, 8, &root, false).unwrap(), vec![0x77u8; 8]);
        assert_eq!(fs.read(dst.ino, 0, 8, &root, false).unwrap(), b"mutated!");
    }

    #[test]
    fn direct_multi_bucket_backend_unlocks_sharded_checkpoint_upload_lanes() {
        let dir = TestDir::new("mb-lanes");
        let mb = MultiBucketBackend::new(vec![
            BucketEntry {
                role: BucketRole::Metadata,
                prefix: "dtfs/m".into(),
                backend: Arc::new(FileBackend::new(dir.0.join("b0")).unwrap()),
            },
            BucketEntry {
                role: BucketRole::Data,
                prefix: "dtfs/d1".into(),
                backend: Arc::new(FileBackend::new(dir.0.join("b1")).unwrap()),
            },
            BucketEntry {
                role: BucketRole::Data,
                prefix: "dtfs/d2".into(),
                backend: Arc::new(FileBackend::new(dir.0.join("b2")).unwrap()),
            },
        ])
        .unwrap();
        let mut limits = Limits::default();
        limits.memory_bytes = 512 << 20;
        limits.hot_bytes = 64 << 20;
        limits.inflight_bytes = 32 << 20;
        limits.metadata_bytes = 64 << 20;
        let chunks = Arc::new(
            Chunks::new(
                dir.0.join("cache"),
                Arc::new(mb),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits).unwrap();
        fs.create("/x", Kind::File, 0o644, &Identity::root(), None)
            .unwrap();
        let prepared = fs.prepare_checkpoint().unwrap().unwrap();
        assert_eq!(prepared.upload_lanes, SHARDED_CHECKPOINT_UPLOAD_LANES);
        fs.finish_checkpoint(prepared.generation(), false);
    }

    #[test]
    fn direct_commit_rejects_non_durable_or_gced_digest_with_estale() {
        let dir = TestDir::new("direct-estale");
        let (mut fs, _backend) = test_fs(&dir.0, Limits::default());
        let root = Identity::root();
        let f = fs.create("/f", Kind::File, 0o644, &root, None).unwrap();

        let unknown_digest = digest(b"never-uploaded-or-gced-by-data-gc");
        let reply = fs
            .commit_data_batch(
                &DirectCommitBatchRequest {
                    mount_id: 1,
                    claim_epoch: 0,
                    lease_id: None,
                    packs: vec![],
                    standalone_digests: vec![],
                    writes: vec![DirectWriteCommit {
                        ino: f.ino,
                        chunk_index: 0,
                        chunk_len: 32,
                        file_size: 32,
                        exact_size: false,
                        digest: unknown_digest.clone(),
                        mtime_mode: DirectMtimeMode::Now,
                        mtime_ns: 0,
                    }],
                },
                &root,
            )
            .unwrap();
        assert_eq!(reply.committed, 0);
        assert_eq!(reply.failed, 1);
        assert_eq!(reply.results[0].errno, libc::ESTALE);
        assert_eq!(fs.inode(f.ino).unwrap().stat.size, 0);
        assert!(!fs.durable_chunks.contains(&unknown_digest));
    }

    #[test]
    fn g3_and_p1_1_metadata_invariants() {
        let dir = TestDir::new("g3-p1-1");
        let (mut fs, _backend) = test_fs(&dir.0, Limits::default());
        let root = Identity::root();
        let d1 = fs.create("/d1", Kind::Dir, 0o755, &root, None).unwrap();
        let d2 = fs.create("/d2", Kind::Dir, 0o755, &root, None).unwrap();

        // 1. publish_stage sets parent and name
        let (st_ino, st_fh) = fs.create_stage("/d1/staged.txt", &root).unwrap();
        let st = fs.publish_stage(st_ino, "/d1/staged.txt", &root).unwrap();
        fs.close(st_fh, &root).unwrap();
        let node = fs.inode(st.ino).unwrap();
        assert_eq!(node.parent, d1.ino);
        assert_eq!(node.name, "staged.txt");
        assert_eq!(node.stat.nlink, 1);

        // 2. touched_with_mtime clears user.s3-checksum-* on Kind::File but preserves other s3 xattrs
        fs.set_xattr(st.ino, "user.s3-checksum-crc32", Some(b"AAAA".to_vec()), 0, &root)
            .unwrap();
        fs.set_xattr(
            st.ino,
            "user.s3-checksum-sha256",
            Some(b"BBBB".to_vec()),
            0,
            &root,
        )
        .unwrap();
        fs.set_xattr(
            st.ino,
            "user.s3-content-type",
            Some(b"text/plain".to_vec()),
            0,
            &root,
        )
        .unwrap();
        fs.write(st.ino, 0, b"hello", &root, None).unwrap();
        let node = fs.inode(st.ino).unwrap();
        assert!(!node.xattrs.contains_key("user.s3-checksum-crc32"));
        assert!(!node.xattrs.contains_key("user.s3-checksum-sha256"));
        assert_eq!(
            node.xattrs.get("user.s3-content-type").map(Vec::as_slice),
            Some(b"text/plain".as_slice())
        );

        // 3. rename updates parent/name for regular files AND both swapped files on RENAME_EXCHANGE
        fs.rename("/d1/staged.txt", "/d2/moved.txt", 0, &root)
            .unwrap();
        let moved = fs.inode(st.ino).unwrap();
        assert_eq!(moved.parent, d2.ino);
        assert_eq!(moved.name, "moved.txt");

        let other = fs
            .create("/d1/other.txt", Kind::File, 0o644, &root, None)
            .unwrap();
        fs.rename("/d1/other.txt", "/d2/moved.txt", 2 /* RENAME_EXCHANGE */, &root)
            .unwrap();
        assert_eq!(fs.inode(other.ino).unwrap().parent, d2.ino);
        assert_eq!(fs.inode(other.ino).unwrap().name, "moved.txt");
        assert_eq!(fs.inode(st.ino).unwrap().parent, d1.ino);
        assert_eq!(fs.inode(st.ino).unwrap().name, "other.txt");

        // Also test journal_rename_at with RENAME_EXCHANGE on regular files
        fs.journal_rename_at(
            d1.ino,
            d2.ino,
            st.ino,
            other.ino,
            2,
            "other.txt",
            "moved.txt",
            true,
        )
        .unwrap();
        assert_eq!(fs.inode(st.ino).unwrap().parent, d2.ino);
        assert_eq!(fs.inode(st.ino).unwrap().name, "moved.txt");
        assert_eq!(fs.inode(other.ino).unwrap().parent, d1.ino);
        assert_eq!(fs.inode(other.ino).unwrap().name, "other.txt");

        // 4. setattr bumps generation on mode/uid/gid/mtime, NOT on atime-only
        let g0 = fs.inode(st.ino).unwrap().generation;
        fs.setattr(st.ino, None, None, None, Some(123_456_789), None, &root)
            .unwrap();
        assert_eq!(
            fs.inode(st.ino).unwrap().generation,
            g0,
            "atime-only setattr must not bump generation"
        );
        fs.setattr(st.ino, Some(0o600), None, None, None, None, &root)
            .unwrap();
        let g1 = fs.inode(st.ino).unwrap().generation;
        assert_eq!(g1, g0 + 1);
        fs.setattr(st.ino, None, None, None, None, Some(987_654_321), &root)
            .unwrap();
        assert_eq!(fs.inode(st.ino).unwrap().generation, g1 + 1);
    }

    #[test]
    fn direct_s3_publish_cas_estale_single_quota_debit_and_stage() {
        use crate::direct::{
            DirectPackCommit, DirectPackMember, DirectS3ChunkRef, DirectS3Conditions,
            DirectS3PublishObjectRequest, DirectS3StageAppendRequest, DirectS3StagePublishRequest,
        };
        let dir = TestDir::new("direct-s3-pub");
        let (mut fs, _backend) = test_fs(&dir.0, Limits::default());
        let root = Identity::root();
        let b = fs.create("/bucket", Kind::Dir, 0o755, &root, None).unwrap();
        // Set subtree quota to 100 bytes on /bucket
        fs.quota_set("/bucket", 100, &root).unwrap();

        let d1 = digest(b"chunk-1");
        let pack_sha = digest(b"pack-1");

        // ESTALE when digest not durable — must leave ZERO partial dirs/inodes!
        let inodes_before = fs.tree().inodes.len();
        let err = fs
            .publish_direct_object(
                &DirectS3PublishObjectRequest {
                    path: "/bucket/sub/a.bin".into(),
                    total_size: 60,
                    chunks: vec![DirectS3ChunkRef {
                        chunk_index: 0,
                        chunk_len: 60,
                        digest: d1.clone(),
                    }],
                    packs: vec![],
                    standalone_digests: vec![],
                    lease_ids: vec![],
                    xattrs: BTreeMap::new(),
                    conditions: DirectS3Conditions::default(),
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap_err();
        assert_eq!(err.code, libc::ESTALE);
        assert_eq!(fs.tree().inodes.len(), inodes_before);
        assert!(fs.resolve("/bucket/sub", &root).is_err());

        // Publish 60 bytes with pack + If-None-Match: *
        let out = fs
            .publish_direct_object(
                &DirectS3PublishObjectRequest {
                    path: "/bucket/sub/a.bin".into(),
                    total_size: 60,
                    chunks: vec![DirectS3ChunkRef {
                        chunk_index: 0,
                        chunk_len: 60,
                        digest: d1.clone(),
                    }],
                    packs: vec![DirectPackCommit {
                        pack: pack_sha.clone(),
                        members: vec![DirectPackMember {
                            id: d1.clone(),
                            offset: 0,
                            len: 60,
                        }],
                    }],
                    standalone_digests: vec![],
                    lease_ids: vec![],
                    xattrs: BTreeMap::from([(
                        "user.s3-content-type".into(),
                        "application/octet-stream".into(),
                    )]),
                    conditions: DirectS3Conditions {
                        if_none_match: Some("*".into()),
                        ..Default::default()
                    },
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap();
        assert_eq!(out.precondition_status, 0);
        let stat1 = out.stat.unwrap();
        let etag1 = out.etag.unwrap();
        assert_eq!(stat1.size, 60);
        assert_eq!(fs.inode(stat1.ino).unwrap().name, "a.bin");
        // Verify single quota debit: headroom must be 40, NOT 0!
        assert_eq!(fs.known_subtree_quota_headroom(), Some(40));

        // Second publish with If-None-Match: * must return 412 without mutating
        let cas_fail = fs
            .publish_direct_object(
                &DirectS3PublishObjectRequest {
                    path: "/bucket/sub/a.bin".into(),
                    total_size: 10,
                    chunks: vec![DirectS3ChunkRef {
                        chunk_index: 0,
                        chunk_len: 10,
                        digest: d1.clone(),
                    }],
                    packs: vec![],
                    standalone_digests: vec![],
                    lease_ids: vec![],
                    xattrs: BTreeMap::new(),
                    conditions: DirectS3Conditions {
                        if_none_match: Some("*".into()),
                        ..Default::default()
                    },
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap();
        assert_eq!(cas_fail.precondition_status, 412);
        assert_eq!(fs.resolve("/bucket/sub/a.bin", &root).unwrap(), stat1.ino);

        // Publish 40 bytes to b.bin (uses exact remaining 40 bytes of quota!)
        // Reuses durable digest `d1` from previous commit!
        let out2 = fs
            .publish_direct_object(
                &DirectS3PublishObjectRequest {
                    path: "/bucket/sub/b.bin".into(),
                    total_size: 40,
                    chunks: vec![DirectS3ChunkRef {
                        chunk_index: 0,
                        chunk_len: 40,
                        digest: d1.clone(),
                    }],
                    packs: vec![],
                    standalone_digests: vec![],
                    lease_ids: vec![],
                    xattrs: BTreeMap::new(),
                    conditions: DirectS3Conditions::default(),
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap();
        assert_eq!(out2.precondition_status, 0);
        assert_eq!(fs.known_subtree_quota_headroom(), Some(0));

        // Over-quota 1-byte publish must fail EDQUOT
        let d2 = digest(b"chunk-2");
        let qerr = fs
            .publish_direct_object(
                &DirectS3PublishObjectRequest {
                    path: "/bucket/sub/c.bin".into(),
                    total_size: 1,
                    chunks: vec![DirectS3ChunkRef {
                        chunk_index: 0,
                        chunk_len: 1,
                        digest: d2.clone(),
                    }],
                    packs: vec![],
                    standalone_digests: vec![d2.clone()],
                    lease_ids: vec![],
                    xattrs: BTreeMap::new(),
                    conditions: DirectS3Conditions::default(),
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap_err();
        assert_eq!(qerr.code, libc::EDQUOT);

        // Increase quota and verify multi-batch stage_begin/append/publish + If-Match (unquoted!)
        fs.quota_set("/bucket", 1024 * 1024 * 10, &root).unwrap();
        let (s_ino, s_fh) = fs.stage_begin_direct("/bucket/sub/a.bin", &root).unwrap();
        let (appended, packs_reg) = fs
            .stage_append_direct(
                &DirectS3StageAppendRequest {
                    ino: s_ino,
                    fh: s_fh,
                    chunks: vec![DirectS3ChunkRef {
                        chunk_index: 0,
                        chunk_len: 32,
                        digest: d2.clone(),
                    }],
                    packs: vec![],
                    standalone_digests: vec![d2],
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap();
        assert_eq!((appended, packs_reg), (1, 0));
        let unquoted_etag1 = etag1.trim_matches('"').to_owned();
        let staged_out = fs
            .stage_publish_direct(
                &DirectS3StagePublishRequest {
                    ino: s_ino,
                    fh: s_fh,
                    path: "/bucket/sub/a.bin".into(),
                    total_size: 32,
                    lease_ids: vec![],
                    xattrs: BTreeMap::from([("user.s3-meta.k".into(), "v".into())]),
                    conditions: DirectS3Conditions {
                        if_match: Some(unquoted_etag1),
                        ..Default::default()
                    },
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap();
        assert_eq!(staged_out.precondition_status, 0);
        assert_eq!(staged_out.replaced_ino, Some(stat1.ino));
        let stat_after = fs.resolve_s3_stat("/bucket/sub/a.bin", true, &root).unwrap();
        assert!(stat_after.exists);
        assert_eq!(stat_after.xattrs.get("user.s3-meta.k").map(String::as_str), Some("v"));
        assert_eq!(fs.inode(b.ino).unwrap().stat.kind, Kind::Dir);
    }

    #[test]
    fn direct_s3_copy_o1_cow_and_self_copy() {
        use crate::direct::{
            DirectS3ChunkRef, DirectS3Conditions, DirectS3CopyObjectRequest,
            DirectS3PublishObjectRequest,
        };
        let dir = TestDir::new("direct-s3-copy");
        let (mut fs, _backend) = test_fs(&dir.0, Limits::default());
        let root = Identity::root();
        fs.create("/b", Kind::Dir, 0o755, &root, None).unwrap();
        let d0 = digest(b"cow-chunk-0");
        let pub_out = fs
            .publish_direct_object(
                &DirectS3PublishObjectRequest {
                    path: "/b/src.bin".into(),
                    total_size: 128,
                    chunks: vec![DirectS3ChunkRef {
                        chunk_index: 0,
                        chunk_len: 128,
                        digest: d0.clone(),
                    }],
                    packs: vec![],
                    standalone_digests: vec![d0],
                    lease_ids: vec![],
                    xattrs: BTreeMap::from([
                        ("user.s3-content-type".into(), "text/plain".into()),
                        ("user.s3-meta.ver".into(), "1".into()),
                    ]),
                    conditions: DirectS3Conditions::default(),
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap();
        let src_ino = pub_out.stat.unwrap().ino;

        // Self-copy with COPY directive must fail with EINVAL (400 InvalidRequest)
        let err = fs
            .copy_direct_object(
                &DirectS3CopyObjectRequest {
                    source_path: "/b/src.bin".into(),
                    target_path: "/b/src.bin".into(),
                    metadata_directive: "COPY".into(),
                    xattrs: BTreeMap::new(),
                    source_conditions: DirectS3Conditions::default(),
                    target_conditions: DirectS3Conditions::default(),
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap_err();
        assert_eq!(err.code, libc::EINVAL);

        // O(1) COW copy to /b/dst.bin shares exact Arc<chunks> pointer!
        let copy_out = fs
            .copy_direct_object(
                &DirectS3CopyObjectRequest {
                    source_path: "/b/src.bin".into(),
                    target_path: "/b/dst.bin".into(),
                    metadata_directive: "COPY".into(),
                    xattrs: BTreeMap::new(),
                    source_conditions: DirectS3Conditions::default(),
                    target_conditions: DirectS3Conditions::default(),
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap();
        let dst_ino = copy_out.stat.unwrap().ino;
        assert!(Arc::ptr_eq(
            &fs.inode(src_ino).unwrap().chunks,
            &fs.inode(dst_ino).unwrap().chunks
        ));
        let dst_stat = fs.resolve_s3_stat("/b/dst.bin", true, &root).unwrap();
        assert_eq!(
            dst_stat.xattrs.get("user.s3-meta.ver").map(String::as_str),
            Some("1")
        );

        // Self-copy with REPLACE atomically replaces inode and updates metadata
        let self_out = fs
            .copy_direct_object(
                &DirectS3CopyObjectRequest {
                    source_path: "/b/src.bin".into(),
                    target_path: "/b/src.bin".into(),
                    metadata_directive: "REPLACE".into(),
                    xattrs: BTreeMap::from([("user.s3-meta.ver".into(), "2".into())]),
                    source_conditions: DirectS3Conditions::default(),
                    target_conditions: DirectS3Conditions::default(),
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap();
        let new_src_ino = self_out.stat.unwrap().ino;
        assert_ne!(new_src_ino, src_ino);
        assert_eq!(self_out.replaced_ino, Some(src_ino));
        assert!(Arc::ptr_eq(
            &fs.inode(new_src_ino).unwrap().chunks,
            &fs.inode(dst_ino).unwrap().chunks
        ));
        let replaced_stat = fs.resolve_s3_stat("/b/src.bin", true, &root).unwrap();
        assert_eq!(
            replaced_stat
                .xattrs
                .get("user.s3-meta.ver")
                .map(String::as_str),
            Some("2")
        );
        assert!(!replaced_stat.xattrs.contains_key("user.s3-content-type"));
    }

    #[test]
    fn direct_s3_list_utf8_order_and_pagination_p0_5() {
        use crate::direct::{DirectS3ListObjectsRequest, DirectS3MakeDirRequest};
        let dir = TestDir::new("direct-s3-list");
        let (mut fs, _backend) = test_fs(&dir.0, Limits::default());
        let root = Identity::root();
        fs.create("/b", Kind::Dir, 0o755, &root, None).unwrap();
        // Create keys whose POSIX name order ("foo" < "foo-1" < "foo.txt") DIFFERS from
        // S3 effective key order ("foo-1" < "foo.txt" < "foo/")!
        fs.create("/b/foo", Kind::Dir, 0o755, &root, None).unwrap();
        fs.create("/b/foo/inside.txt", Kind::File, 0o644, &root, None)
            .unwrap();
        fs.create("/b/foo-1", Kind::File, 0o644, &root, None)
            .unwrap();
        fs.create("/b/foo.txt", Kind::File, 0o644, &root, None)
            .unwrap();
        // Empty dir without marker must be omitted; empty dir WITH marker must be included;
        // non-regular symlink must be skipped.
        fs.create("/b/empty_plain", Kind::Dir, 0o755, &root, None)
            .unwrap();
        fs.make_dir_s3(
            &DirectS3MakeDirRequest {
                path: "/b/empty_marker".into(),
                dir_marker: true,
                xattrs: BTreeMap::new(),
                mount_id: 0,
                act_as: None,
            },
            &root,
        )
        .unwrap();
        fs.create("/b/foo-link", Kind::Symlink, 0o777, &root, Some("foo-1"))
            .unwrap();

        // Delimiter "/" with prefix "foo" must yield exact UTF-8 byte order:
        // "foo-1" (0x2d) < "foo.txt" (0x2e) < "foo/" (0x2f)
        let (items, trunc, next) = fs
            .list_s3_prefix(
                &DirectS3ListObjectsRequest {
                    root_path: "/b".into(),
                    prefix: "foo".into(),
                    delimiter: "/".into(),
                    after: String::new(),
                    max_keys: 10,
                    fetch_owner: false,
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap();
        assert!(!trunc);
        assert!(next.is_none());
        let keys: Vec<(String, bool)> = items.into_iter().map(|i| (i.key, i.is_prefix)).collect();
        assert_eq!(
            keys,
            vec![
                ("foo-1".to_owned(), false),
                ("foo.txt".to_owned(), false),
                ("foo/".to_owned(), true),
            ]
        );

        // Paginate with max_keys=1 across ALL keys under /b with delimiter "/" — zero skips!
        let mut collected = Vec::new();
        let mut cursor = String::new();
        loop {
            let (page, is_trunc, next_after) = fs
                .list_s3_prefix(
                    &DirectS3ListObjectsRequest {
                        root_path: "/b".into(),
                        prefix: String::new(),
                        delimiter: "/".into(),
                        after: cursor.clone(),
                        max_keys: 1,
                        fetch_owner: false,
                        mount_id: 0,
                        act_as: None,
                    },
                    &root,
                )
                .unwrap();
            collected.extend(page.into_iter().map(|i| (i.key, i.is_prefix)));
            if !is_trunc {
                break;
            }
            cursor = next_after.unwrap();
        }
        assert_eq!(
            collected,
            vec![
                ("empty_marker/".to_owned(), true),
                ("foo-1".to_owned(), false),
                ("foo.txt".to_owned(), false),
                ("foo/".to_owned(), true),
            ]
        );

        // Listing inside prefix="empty_marker/" with delimiter="/" emits dir marker itself as object
        let (marker_items, _, _) = fs
            .list_s3_prefix(
                &DirectS3ListObjectsRequest {
                    root_path: "/b".into(),
                    prefix: "empty_marker/".into(),
                    delimiter: "/".into(),
                    after: String::new(),
                    max_keys: 10,
                    fetch_owner: false,
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap();
        assert_eq!(marker_items.len(), 1);
        assert_eq!(marker_items[0].key, "empty_marker/");
        assert!(!marker_items[0].is_prefix);
        assert_eq!(marker_items[0].size, 0);

        // Recursive (delimiter="") lists empty_marker/, foo-1, foo.txt, foo/inside.txt in exact UTF-8 order
        let (all_items, _, _) = fs
            .list_s3_prefix(
                &DirectS3ListObjectsRequest {
                    root_path: "/b".into(),
                    prefix: String::new(),
                    delimiter: String::new(),
                    after: String::new(),
                    max_keys: 100,
                    fetch_owner: false,
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap();
        let all_keys: Vec<String> = all_items.into_iter().map(|i| i.key).collect();
        assert_eq!(
            all_keys,
            vec!["empty_marker/", "foo-1", "foo.txt", "foo/inside.txt"]
        );
    }

    #[test]
    fn pure_metadata_truncate_shrink_and_extend_zero_fills_and_prunes_implicit_s3_dirs() {
        use crate::direct::{
            DirectObjectLoc, DirectReadPlanItem, DirectS3ChunkRef, DirectS3Conditions,
            DirectS3PublishObjectRequest,
        };
        let root = Identity::root();
        let dir = TestDir::new("pure-meta-truncate");
        let (mut fs, backend) = test_fs(&dir.0, Limits::default());

        // 1. Seed a durable 200 KiB chunk directly in backend (zero server write path).
        let payload = vec![0xABu8; 200_000];
        let digest = crate::storage::digest(&payload);
        backend.put(&format!("chunks/{digest}"), &payload).unwrap();
        let dir_req = DirectS3PublishObjectRequest {
            path: "/bkt/implicit_a/implicit_b/file.bin".into(),
            total_size: payload.len() as u64,
            chunks: vec![DirectS3ChunkRef {
                chunk_index: 0,
                chunk_len: payload.len() as u32,
                digest: digest.clone(),
            }],
            packs: Vec::new(),
            standalone_digests: vec![digest.clone()],
            lease_ids: Vec::new(),
            xattrs: BTreeMap::new(),
            conditions: DirectS3Conditions::default(),
            mount_id: 0,
            act_as: None,
        };
        fs.create("/bkt", Kind::Dir, 0o755, &root, None).unwrap();
        let pub_out = fs.publish_direct_object(&dir_req, &root).unwrap();
        let ino = pub_out.stat.unwrap().ino;

        // 2. Non-1MiB-aligned shrink (200,000 -> 4,096): must keep durable chunk digest
        // without touching backend or staging an unpublished local tail chunk.
        let hot_before = fs.chunks.hot_used();
        fs.truncate(ino, 4096, &root).unwrap();
        assert_eq!(
            fs.chunks.hot_used(),
            hot_before,
            "pure-metadata shrink must stage 0 chunk bytes in server RAM"
        );
        let plan = &fs
            .get_direct_read_plan_batch(
                &[DirectReadPlanItem {
                    ino,
                    offset: 0,
                    size: 64 * CHUNK,
                }],
                &root,
            )
            .unwrap()[0];
        assert_eq!(plan.errno, 0);
        assert_eq!(plan.file_size, 4096);
        assert_eq!(plan.extents[0].extent_size, 4096);
        assert_eq!(
            plan.extents[0].base,
            Some(DirectObjectLoc::Chunk {
                digest: digest.clone()
            })
        );

        // 3. Subsequent extend (4,096 -> 16,384) must zero-fill [4096..16384)!
        fs.truncate(ino, 16_384, &root).unwrap();
        let ext_plan = &fs
            .get_direct_read_plan_batch(
                &[DirectReadPlanItem {
                    ino,
                    offset: 0,
                    size: 16_384,
                }],
                &root,
            )
            .unwrap()[0];
        assert_eq!(ext_plan.file_size, 16_384);
        assert_eq!(ext_plan.extents[0].extent_size, 4096);
        let read_back = fs.read(ino, 0, 16_384, &root, false).unwrap();
        assert_eq!(&read_back[..4096], &vec![0xABu8; 4096][..]);
        assert_eq!(&read_back[4096..], &vec![0u8; 16_384 - 4096][..]);

        // 4. Deleting the S3 object auto-prunes empty implicit S3 parent dirs so
        // DeleteBucket succeeds, while never pruning explicit POSIX directories.
        fs.create("/bkt/posix_dir", Kind::Dir, 0o755, &root, None)
            .unwrap();
        let (deleted, ..) = fs
            .delete_s3_object("/bkt/implicit_a/implicit_b/file.bin", false, &root)
            .unwrap();
        assert!(deleted);
        assert!(fs.resolve("/bkt/implicit_a", &root).is_err());
        assert!(fs.resolve("/bkt/posix_dir", &root).is_ok());
        fs.unlink("/bkt/posix_dir", true, &root).unwrap();
        fs.unlink("/bkt", true, &root).unwrap();
    }

    #[test]
    fn s_p0_2_chunk_valid_lens_peer_read_and_fallocate_hardening() {
        use crate::direct::{DirectS3ChunkRef, DirectS3Conditions, DirectS3PublishObjectRequest};
        let root = Identity::root();
        let user = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![],
        };
        let dir = TestDir::new("s-p0-2-hardening");
        let limits = Limits {
            packed_overwrites: true,
            grouped_overwrites: true,
            page_overwrites: true,
            ..Limits::default()
        };
        let (mut fs, backend) = test_fs(&dir.0, limits);

        // Seed a durable 1 MiB chunk filled with 0xCC in BOS.
        let payload = vec![0xCCu8; CHUNK];
        let hash = crate::storage::digest(&payload);
        backend.put(&format!("chunks/{hash}"), &payload).unwrap();
        fs.create("/bkt", Kind::Dir, 0o777, &root, None).unwrap();
        let ino = fs
            .publish_direct_object(
                &DirectS3PublishObjectRequest {
                    path: "/bkt/f.bin".into(),
                    total_size: CHUNK as u64,
                    chunks: vec![DirectS3ChunkRef {
                        chunk_index: 0,
                        chunk_len: CHUNK as u32,
                        digest: hash.clone(),
                    }],
                    packs: vec![],
                    standalone_digests: vec![hash.clone()],
                    lease_ids: vec![],
                    xattrs: BTreeMap::new(),
                    conditions: DirectS3Conditions::default(),
                    mount_id: 0,
                    act_as: None,
                },
                &root,
            )
            .unwrap()
            .stat
            .unwrap()
            .ino;

        // 1. Pure-metadata shrink to 4096 sets chunk_valid_lens[0]=4096, then extend to 16 KiB.
        fs.truncate(ino, 4096, &root).unwrap();
        fs.truncate(ino, 16_384, &root).unwrap();
        assert_eq!(fs.inode(ino).unwrap().chunk_valid_lens.get(&0), Some(&4096));

        // 2. plan_peer_read_with_pages must split at base_valid_len (4096):
        // extent 0 is the 4096-byte base prefix, extent 1 is a 12288-byte zero hole.
        let plan = fs
            .plan_peer_read_with_pages(ino, 0, 16_384, &root, None, true)
            .unwrap()
            .expect("pure base peer plan");
        assert_eq!(plan.extents.len(), 2);
        assert_eq!(plan.extents[0].extent_size, 4096);
        assert_eq!(plan.extents[0].size, 4096);
        assert!(plan.extents[1].base.is_none());
        assert_eq!(plan.extents[1].size, 12_288);
        let peer_bytes = read_peer_extent_body(&fs.chunks, &plan.extents[0]).unwrap();
        let peer_slice: &[u8] = match &peer_bytes {
            PeerReadBody::Shared(s) => &s.bytes[s.offset..s.offset + s.size],
            PeerReadBody::Owned(v) => v.as_slice(),
        };
        assert_eq!(peer_slice.len(), 4096);
        assert!(peer_slice.iter().all(|&b| b == 0xCC));

        // 3. Packed/page overwrite on chunk 0 must NOT leak stale pre-truncate bytes [4096..16384)!
        fs.write(ino, 0, b"HEAD", &root, None).unwrap();
        let after_ovl = fs.read(ino, 0, 16_384, &root, false).unwrap();
        assert_eq!(&after_ovl[..4], b"HEAD");
        assert!(after_ovl[4..4096].iter().all(|&b| b == 0xCC));
        assert!(
            after_ovl[4096..16_384].iter().all(|&b| b == 0),
            "copy_legacy_extent must zero beyond chunk_valid_lens"
        );

        // 4. Full-extent overwrite via publish_full_extent clears chunk_valid_lens.
        let full_new = vec![0x77u8; CHUNK];
        let full_hash = crate::storage::digest(&full_new);
        fs.chunks.put(&full_new).unwrap();
        let next_logical = fs.logical_used_after_resize(ino, CHUNK as u64).unwrap();
        let written = fs
            .publish_full_extent(ino, 0, CHUNK as u64, next_logical, full_hash)
            .unwrap();
        assert_eq!(written, CHUNK);
        assert!(
            !fs.inode(ino).unwrap().chunk_valid_lens.contains_key(&0),
            "publish_full_extent must clear stale chunk_valid_lens"
        );

        // 5. fallocate hardening: rejects Dir (EISDIR) & Symlink (EINVAL), clears chunk_valid_lens,
        // allows writable handle on mode 0444 file, and rejects sub-chunk in metadata_only (EOPNOTSUPP).
        let dir_ino = fs.resolve("/bkt", &root).unwrap();
        assert_eq!(
            fs.fallocate(
                dir_ino,
                0,
                4096,
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                &root
            )
            .unwrap_err()
            .code,
            libc::EISDIR
        );
        let sym_ino = fs
            .create("/bkt/sym", Kind::Symlink, 0o777, &root, Some("/bkt/f.bin"))
            .unwrap()
            .ino;
        assert_eq!(
            fs.fallocate(
                sym_ino,
                0,
                4096,
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                &root
            )
            .unwrap_err()
            .code,
            libc::EINVAL
        );

        // Writable open handle on mode 0444 file bypasses path ACL check (matching write/truncate).
        let f_user = fs
            .create("/bkt/ufile", Kind::File, 0o644, &user, None)
            .unwrap()
            .ino;
        fs.write(f_user, 0, &vec![0x55u8; 8192], &user, None)
            .unwrap();
        let wr_fh = fs.open(f_user, libc::O_RDWR, &user).unwrap();
        fs.setattr(f_user, Some(0o444), None, None, None, None, &user)
            .unwrap();
        assert_eq!(
            fs.fallocate(
                f_user,
                0,
                4096,
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                &user
            )
            .unwrap_err()
            .code,
            libc::EACCES
        );
        fs.fallocate_with_handle(
            f_user,
            0,
            4096,
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            &user,
            Some(wr_fh),
        )
        .unwrap();
        fs.close(wr_fh, &user).unwrap();

        // metadata_only rejects sub-chunk punch/zero with EOPNOTSUPP while allowing chunk-aligned punch.
        fs.truncate(ino, 4096, &root).unwrap();
        fs.truncate(ino, CHUNK as u64, &root).unwrap();
        fs.set_metadata_only(true);
        assert_eq!(
            fs.fallocate(
                ino,
                0,
                4096,
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                &root
            )
            .unwrap_err()
            .code,
            libc::EOPNOTSUPP
        );
        fs.fallocate(
            ino,
            0,
            CHUNK as u64,
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            &root,
        )
        .unwrap();
        assert!(!fs.inode(ino).unwrap().chunks.contains_key(&0));
        assert!(!fs.inode(ino).unwrap().chunk_valid_lens.contains_key(&0));
    }

    #[test]
    fn s_p0_3_o_tmpfile_link_binds_canonical_parent_and_name() {
        let root = Identity::root();
        let dir = TestDir::new("s-p0-3-tmpfile-link");
        let (mut fs, _backend) = test_fs(&dir.0, Limits::default());
        let parent_ino = fs.create("/work", Kind::Dir, 0o755, &root, None).unwrap().ino;
        let (tmp_ino, fh) = fs.create_stage("/work/.tmp", &root).unwrap();
        assert_eq!(fs.inode(tmp_ino).unwrap().parent, 0);
        assert!(fs.inode(tmp_ino).unwrap().name.is_empty());

        fs.link(tmp_ino, "/work/linked.dat", &root).unwrap();
        let node = fs.inode(tmp_ino).unwrap();
        assert_eq!(node.parent, parent_ino);
        assert_eq!(node.name, "linked.dat");
        assert_eq!(node.stat.nlink, 1);

        // Second hard link keeps canonical parent/name unchanged.
        fs.link(tmp_ino, "/work/alias.dat", &root).unwrap();
        let node = fs.inode(tmp_ino).unwrap();
        assert_eq!(node.parent, parent_ino);
        assert_eq!(node.name, "linked.dat");
        assert_eq!(node.stat.nlink, 2);
        fs.close(fh, &root).unwrap();
    }

    #[test]
    fn s_p0_5_recover_handles_dense_direct_packs_within_budget() {
        use crate::direct::{DirectPackCommit, DirectPackMember};
        let root = Identity::root();
        let dir = TestDir::new("s-p0-5-dense-packs");
        let limits = Limits {
            memory_bytes: 64 << 20,
            hot_bytes: 8 << 20,
            inflight_bytes: 8 << 20,
            metadata_bytes: 256 * 1024,
            ..Limits::default()
        };
        let backend = Arc::new(FileBackend::new(dir.0.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.0.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks, limits.clone()).unwrap();
        let ino = fs.create("/packed", Kind::File, 0o644, &root, None).unwrap().ino;

        // Register 400 direct pack members (< 256 KiB / 512 = 512 budget) and commit them.
        let mut members = Vec::new();
        let mut pack_bytes = Vec::new();
        let mut writes = Vec::new();
        for i in 0..400u64 {
            let mut b = vec![0u8; 64];
            b[..8].copy_from_slice(&i.to_le_bytes());
            let d = crate::storage::digest(&b);
            members.push(DirectPackMember {
                id: d.clone(),
                offset: pack_bytes.len() as u32,
                len: b.len() as u32,
            });
            pack_bytes.extend_from_slice(&b);
            writes.push(crate::direct::DirectWriteCommit {
                ino,
                chunk_index: i,
                chunk_len: b.len() as u32,
                file_size: (i + 1) * CHUNK as u64,
                exact_size: false,
                digest: d,
                mtime_mode: crate::direct::DirectMtimeMode::Now,
                mtime_ns: 0,
            });
        }
        let pack_id = crate::storage::digest(&pack_bytes);
        backend
            .put(&format!("group-packs/{pack_id}"), &pack_bytes)
            .unwrap();
        fs.commit_data_batch(
            &crate::direct::DirectCommitBatchRequest {
                mount_id: 0,
                claim_epoch: 0,
                lease_id: None,
                packs: vec![DirectPackCommit {
                    pack: pack_id,
                    members,
                }],
                standalone_digests: vec![],
                writes,
            },
            &root,
        )
        .unwrap();
        fs.sync().unwrap();

        // Fresh recovery with identical limits must succeed without OOM boot loop.
        let chunks2 = Arc::new(
            Chunks::new(
                dir.0.join("cache2"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs2 = Fs::new(chunks2, limits).unwrap();
        assert!(fs2.recover().unwrap());
        assert_eq!(fs2.inode(ino).unwrap().chunks.len(), 400);
    }

    #[test]
    fn s_p0_6_ino_lease_bounds_min_base_and_sparse_range_gen_avoids_oom() {
        let dir = TestDir::new("s-p0-6-ino-lease");
        let (mut fs, _backend) = test_fs(&dir.0, Limits::default());
        // Abusive remote min_base jump (> MAX_INO_LEASE_MIN_BASE_JUMP) is rejected with EINVAL.
        assert_eq!(
            fs.lease_inodes_from(4096, u64::MAX - 10).unwrap_err().code,
            libc::EINVAL
        );
        assert_eq!(
            fs.lease_inodes_from(4096, MAX_INO_LEASE_MIN_BASE_JUMP + 10_000)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        // Valid high min_base succeeds and sparse `range_gen` does not allocate millions of entries.
        let (base, count) = fs.lease_inodes_from(4096, 100_000_000).unwrap();
        assert_eq!(base, 100_000_000);
        assert_eq!(count, 4096);
        fs.mark_range(base);
        assert!(
            fs.range_gen.len() <= 4,
            "sparse range_gen should stay tiny, got {}",
            fs.range_gen.len()
        );
    }

    #[test]
    fn s_p1_3_s3_core_overwrite_quota_implicit_dir_self_copy_and_stage_ttl() {
        use crate::direct::{
            DirectS3ChunkRef, DirectS3Conditions, DirectS3CopyObjectRequest,
            DirectS3PublishObjectRequest,
        };
        let root = Identity::root();
        let dir = TestDir::new("s-p1-3-s3-core");
        let limits = Limits {
            logical_bytes: 1024,
            ..Limits::default()
        };
        let (mut fs, backend) = test_fs(&dir.0, limits);
        fs.create("/b", Kind::Dir, 0o755, &root, None).unwrap();
        fs.quota_set("/b", 1024, &root).unwrap();

        let data1 = vec![0x11u8; 900];
        let d1 = crate::storage::digest(&data1);
        backend.put(&format!("chunks/{d1}"), &data1).unwrap();
        let data2 = vec![0x22u8; 950];
        let d2 = crate::storage::digest(&data2);
        backend.put(&format!("chunks/{d2}"), &data2).unwrap();

        // 1. Initial publish uses 900 / 1024 bytes under implicit dir `/b/pre`.
        fs.publish_direct_object(
            &DirectS3PublishObjectRequest {
                path: "/b/pre/obj.bin".into(),
                total_size: 900,
                chunks: vec![DirectS3ChunkRef {
                    chunk_index: 0,
                    chunk_len: 900,
                    digest: d1.clone(),
                }],
                packs: vec![],
                standalone_digests: vec![d1.clone()],
                lease_ids: vec![],
                xattrs: BTreeMap::from([
                    ("user.s3-content-type".into(), "application/octet-stream".into()),
                    ("user.s3-checksum-sha256".into(), "abc123==".into()),
                    ("user.s3-part-sizes".into(), "900".into()),
                ]),
                conditions: DirectS3Conditions::default(),
                mount_id: 0,
                act_as: None,
            },
            &root,
        )
        .unwrap();

        // 2. Overwrite at 950 / 1024 bytes must NOT double-charge quota (900 + 950 > 1024).
        fs.publish_direct_object(
            &DirectS3PublishObjectRequest {
                path: "/b/pre/obj.bin".into(),
                total_size: 950,
                chunks: vec![DirectS3ChunkRef {
                    chunk_index: 0,
                    chunk_len: 950,
                    digest: d2.clone(),
                }],
                packs: vec![],
                standalone_digests: vec![d2],
                lease_ids: vec![],
                xattrs: BTreeMap::from([
                    ("user.s3-content-type".into(), "application/octet-stream".into()),
                    ("user.s3-checksum-sha256".into(), "def456==".into()),
                    ("user.s3-part-sizes".into(), "450,500".into()),
                ]),
                conditions: DirectS3Conditions::default(),
                mount_id: 0,
                act_as: None,
            },
            &root,
        )
        .unwrap();
        assert_eq!(fs.logical_used(), 950);

        // 3. Self-copy with COPY + user.s3-storage-class succeeds without quota double-charge.
        fs.copy_direct_object(
            &DirectS3CopyObjectRequest {
                source_path: "/b/pre/obj.bin".into(),
                target_path: "/b/pre/obj.bin".into(),
                metadata_directive: "COPY".into(),
                xattrs: BTreeMap::from([("user.s3-storage-class".into(), "STANDARD_IA".into())]),
                source_conditions: DirectS3Conditions::default(),
                target_conditions: DirectS3Conditions::default(),
                mount_id: 0,
                act_as: None,
            },
            &root,
        )
        .unwrap();
        let st_sc = fs.resolve_s3_stat("/b/pre/obj.bin", true, &root).unwrap();
        assert_eq!(
            st_sc.xattrs.get("user.s3-storage-class").map(String::as_str),
            Some("STANDARD_IA")
        );

        // 4. Self-copy with REPLACE preserves user.s3-checksum-* and user.s3-part-sizes!
        fs.copy_direct_object(
            &DirectS3CopyObjectRequest {
                source_path: "/b/pre/obj.bin".into(),
                target_path: "/b/pre/obj.bin".into(),
                metadata_directive: "REPLACE".into(),
                xattrs: BTreeMap::from([("user.s3-content-type".into(), "text/plain".into())]),
                source_conditions: DirectS3Conditions::default(),
                target_conditions: DirectS3Conditions::default(),
                mount_id: 0,
                act_as: None,
            },
            &root,
        )
        .unwrap();
        let st_rep = fs.resolve_s3_stat("/b/pre/obj.bin", true, &root).unwrap();
        assert_eq!(
            st_rep.xattrs.get("user.s3-content-type").map(String::as_str),
            Some("text/plain")
        );
        assert_eq!(
            st_rep.xattrs.get("user.s3-checksum-sha256").map(String::as_str),
            Some("def456==")
        );
        assert_eq!(
            st_rep.xattrs.get("user.s3-part-sizes").map(String::as_str),
            Some("450,500")
        );

        // 5. Deleting bare implicit S3 dir key `/b/pre` returns idempotent (false, ...) instead of EISDIR.
        let (deleted, ..) = fs.delete_s3_object("/b/pre", false, &root).unwrap();
        assert!(!deleted);
        assert!(fs.resolve("/b/pre/obj.bin", &root).is_ok());

        // 6. Staging TTL GC reaps abandoned direct staging handles after TTL expires.
        let (stage_ino, stage_fh) = fs.stage_begin_direct("/b/pre/abandoned.bin", &root).unwrap();
        assert!(fs.has_staging_handles());
        assert_eq!(fs.reap_expired_stages_at(now_ns(), S3_STAGE_TTL_NS), 0);
        let reaped = fs.reap_expired_stages_at(
            now_ns().saturating_add(S3_STAGE_TTL_NS).saturating_add(1),
            S3_STAGE_TTL_NS,
        );
        assert_eq!(reaped, 1);
        assert!(!fs.has_staging_handles());
        assert!(fs.inode(stage_ino).is_err());
        assert!(fs.close(stage_fh, &root).is_err());
    }

    #[test]
    fn capture_full_checkpoint_defers_live_and_pack_prune_off_lock_and_preserves_concurrent_packs()
    {
        for volatile_flags in [false, true] {
            let dir = TestDir::new(&format!("defer-pack-prune-{volatile_flags}"));
            let mut limits = Limits::default();
            if volatile_flags {
                limits.packed_overwrites = true;
                limits.volatile_packed_writes = true;
                limits.volatile_raw_extents = true;
            }
            let (mut fs, backend) = test_fs(&dir.0, limits);
            let root = Identity::root();

            let f_keep = fs.create("/keep", Kind::File, 0o644, &root, None).unwrap();
            let f_pinned = fs
                .create("/pinned", Kind::File, 0o644, &root, None)
                .unwrap();
            let f_concurrent = fs
                .create("/concurrent", Kind::File, 0o644, &root, None)
                .unwrap();

            // 1. Register a live packed chunk for `/keep` and a pinned packed chunk for `/pinned`.
            let b_keep = vec![0x11u8; 4096];
            let b_pinned = vec![0x22u8; 4096];
            let d_keep = digest(&b_keep);
            let d_pinned = digest(&b_pinned);
            let mut pack_bytes = Vec::new();
            pack_bytes.extend_from_slice(&b_keep);
            pack_bytes.extend_from_slice(&b_pinned);
            let pack_id = digest(&pack_bytes);
            backend
                .put(&format!("group-packs/{pack_id}"), &pack_bytes)
                .unwrap();

            fs.commit_data_batch(
                &DirectCommitBatchRequest {
                    mount_id: 1,
                    claim_epoch: 0,
                    lease_id: None,
                    packs: vec![DirectPackCommit {
                        pack: pack_id.clone(),
                        members: vec![
                            DirectPackMember {
                                id: d_keep.clone(),
                                offset: 0,
                                len: 4096,
                            },
                            DirectPackMember {
                                id: d_pinned.clone(),
                                offset: 4096,
                                len: 4096,
                            },
                        ],
                    }],
                    standalone_digests: vec![],
                    writes: vec![
                        DirectWriteCommit {
                            ino: f_keep.ino,
                            chunk_index: 0,
                            chunk_len: 4096,
                            file_size: 4096,
                            exact_size: true,
                            digest: d_keep.clone(),
                            mtime_mode: DirectMtimeMode::Now,
                            mtime_ns: 0,
                        },
                        DirectWriteCommit {
                            ino: f_pinned.ino,
                            chunk_index: 0,
                            chunk_len: 4096,
                            file_size: 4096,
                            exact_size: true,
                            digest: d_pinned.clone(),
                            mtime_mode: DirectMtimeMode::Now,
                            mtime_ns: 0,
                        },
                    ],
                },
                &root,
            )
            .unwrap();

            // Pin a volatile snapshot tree referencing `/pinned`, then unlink `/pinned`.
            let pinned_tree = Arc::new(fs.tree.clone());
            fs.pin_volatile_snapshot("ksnap-pin", pinned_tree);
            fs.unlink("/pinned", false, &root).unwrap();

            // Register a stale orphan pack entry directly in `pack_index` (not in live tree,
            // not in durable_chunks, not in any pin) — simulates a dead pre-cutoff entry.
            let b_dead = vec![0x33u8; 4096];
            let d_dead = digest(&b_dead);
            let dead_pack_id = digest(b"dead-orphan-pack");
            fs.chunks
                .register_direct_pack(&DirectPackCommit {
                    pack: dead_pack_id,
                    members: vec![DirectPackMember {
                        id: d_dead.clone(),
                        offset: 0,
                        len: 4096,
                    }],
                })
                .unwrap();

            assert_eq!(fs.chunks.volatile_used().unwrap(), 0);
            assert!(fs.chunks.has_pack_location(&d_dead).unwrap());

            // 2. `prepare_checkpoint()` MUST defer BOTH `live` derivation AND pack pruning!
            let mut ckpt = fs.prepare_checkpoint().unwrap().unwrap();
            {
                let full = ckpt.full.as_ref().expect("full checkpoint");
                assert!(
                    full.live.is_none(),
                    "live set derivation must be deferred out of fs.lock() when volatile_used == 0"
                );
                assert!(
                    full.deferred_pack_prune.is_some(),
                    "pack pruning must be deferred off-lock with cutoff_seq"
                );
            }
            assert!(
                fs.chunks.has_pack_location(&d_dead).unwrap(),
                "dead pack entry must not be synchronously pruned under fs.lock()"
            );

            // 3. Concurrently register a new pack AFTER `prepare_checkpoint()` released `fs.lock()`
            //    and BEFORE `ckpt.persist()` runs the deferred prune!
            let b_conc = vec![0x44u8; 4096];
            let d_conc = digest(&b_conc);
            let conc_pack_id = digest(&b_conc);
            backend
                .put(&format!("group-packs/{conc_pack_id}"), &b_conc)
                .unwrap();
            fs.commit_data_batch(
                &DirectCommitBatchRequest {
                    mount_id: 1,
                    claim_epoch: 0,
                    lease_id: None,
                    packs: vec![DirectPackCommit {
                        pack: conc_pack_id,
                        members: vec![DirectPackMember {
                            id: d_conc.clone(),
                            offset: 0,
                            len: 4096,
                        }],
                    }],
                    standalone_digests: vec![],
                    writes: vec![DirectWriteCommit {
                        ino: f_concurrent.ino,
                        chunk_index: 0,
                        chunk_len: 4096,
                        file_size: 4096,
                        exact_size: true,
                        digest: d_conc.clone(),
                        mtime_mode: DirectMtimeMode::Now,
                        mtime_ns: 0,
                    }],
                },
                &root,
            )
            .unwrap();

            // 4. Run `persist()` off-lock and finish checkpoint.
            ckpt.persist().unwrap();
            fs.finish_checkpoint(ckpt.generation(), true);

            assert!(
                !fs.chunks.has_pack_location(&d_dead).unwrap(),
                "stale pre-cutoff dead pack entry must be pruned off-lock during persist_phases"
            );
            assert!(
                fs.chunks.has_pack_location(&d_keep).unwrap(),
                "live chunk pack location must be preserved"
            );
            assert!(
                fs.chunks.has_pack_location(&d_pinned).unwrap(),
                "volatile-snapshot-pinned pack location must be preserved"
            );
            assert!(
                fs.chunks.has_pack_location(&d_conc).unwrap(),
                "post-cutoff concurrently registered pack location must NEVER be evicted"
            );
            assert!(fs.durable_chunks.contains(&d_conc));
        }
    }

    #[test]
    fn direct_by_inode_create_node_at_and_create_open_at_ino_parity_and_semantics() {
        let dir = TestDir::new("wave3-create-at");
        let (mut fs, _backend) = test_fs(&dir.0, Limits::default());
        let root = Identity::root();
        let alice = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
        };
        let bob = Identity {
            uid: 2000,
            gid: 2000,
            groups: vec![2000],
        };

        // 1. create_node_at creates dir, file, symlink, fifo, socket, char with owner_override atomically.
        let gen0 = fs.tree_generation();
        let d_stat = fs
            .create_node_at(
                1,
                "work",
                Kind::Dir,
                0o755,
                0,
                None,
                &root,
                Some((1000, 1000)),
            )
            .unwrap();
        assert_eq!(fs.tree_generation(), gen0 + 1, "single atomic mutation");
        assert_eq!((d_stat.uid, d_stat.gid, d_stat.mode), (1000, 1000, 0o755));
        assert_eq!(fs.inode(d_stat.ino).unwrap().generation, 1);

        let sym = fs
            .create_node_at(
                d_stat.ino,
                "lnk",
                Kind::Symlink,
                0o777,
                0,
                Some("/target/path"),
                &root,
                Some((1001, 2001)),
            )
            .unwrap();
        assert_eq!((sym.uid, sym.gid, sym.size), (1001, 2001, 12));
        assert_eq!(fs.inode(sym.ino).unwrap().target, "/target/path");

        let fifo = fs
            .create_node_at(d_stat.ino, "p", Kind::Fifo, 0o640, 0, None, &alice, None)
            .unwrap();
        assert_eq!((fifo.kind, fifo.uid, fifo.gid), (Kind::Fifo, 1000, 1000));

        let dev = fs
            .create_node_at(
                d_stat.ino,
                "chr",
                Kind::Char,
                0o600,
                0x0103,
                None,
                &root,
                None,
            )
            .unwrap();
        assert_eq!((dev.kind, dev.rdev), (Kind::Char, 0x0103));
        assert_eq!(
            fs.create_node_at(
                d_stat.ino,
                "bad-dev",
                Kind::Char,
                0o600,
                u64::from(u32::MAX) + 1,
                None,
                &root,
                None,
            )
            .unwrap_err()
            .code,
            libc::EOVERFLOW
        );
        assert_eq!(
            fs.create_node_at(d_stat.ino, "bad-rdev", Kind::File, 0o644, 1, None, &root, None)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        assert_eq!(
            fs.create_node_at(d_stat.ino, "a/b", Kind::File, 0o644, 0, None, &root, None)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        // Non-owner without write permission gets EACCES.
        assert_eq!(
            fs.create_node_at(d_stat.ino, "denied", Kind::File, 0o644, 0, None, &bob, None)
                .unwrap_err()
                .code,
            libc::EACCES
        );

        // 2. SGID + Default ACL inheritance combined with owner_override.
        let sgid_dir = fs
            .create_node_at(1, "sgid", Kind::Dir, 0o2775, 0, None, &root, Some((0, 3333)))
            .unwrap();
        let default_acl = crate::acl::encode(&Acl {
            group_permissions: Some(7),
            owner: 0,
            group: 3333,
            mode: 0o770,
            users: BTreeMap::from([(2000, 5)]),
            groups: BTreeMap::new(),
        });
        fs.set_xattr(
            sgid_dir.ino,
            crate::acl::DEFAULT,
            Some(default_acl),
            0,
            &root,
        )
        .unwrap();
        let sub_dir = fs
            .create_node_at(
                sgid_dir.ino,
                "sub",
                Kind::Dir,
                0o777,
                0,
                None,
                &root,
                Some((1005, 9999)),
            )
            .unwrap();
        assert_eq!(sub_dir.uid, 1005);
        assert_eq!(sub_dir.gid, 3333, "SGID must override requested gid");
        assert_ne!(sub_dir.mode & 0o2000, 0, "SGID bit propagates to child dir");
        assert!(fs.inode(sub_dir.ino).unwrap().xattrs.contains_key(crate::acl::ACCESS));
        assert!(fs.inode(sub_dir.ino).unwrap().xattrs.contains_key(crate::acl::DEFAULT));
        assert_eq!(fs.inode(sub_dir.ino).unwrap().acl.owner, 1005);
        assert_eq!(fs.inode(sub_dir.ino).unwrap().acl.group, 3333);

        // 3. create_open_at_ino: fresh create with owner_override, O_EXCL, O_TRUNC, O_APPEND, 0o444 POSIX create-open.
        let (f_stat, fh1, created1) = fs
            .create_open_at_ino(
                sgid_dir.ino,
                "data.bin",
                0o666,
                (libc::O_CREAT | libc::O_RDWR) as u32,
                &root,
                Some((1000, 9999)),
            )
            .unwrap();
        assert!(created1);
        assert_eq!((f_stat.uid, f_stat.gid), (1000, 3333));
        assert!(fs.inode(f_stat.ino).unwrap().xattrs.contains_key(crate::acl::ACCESS));
        fs.write(f_stat.ino, 0, b"hello", &root, Some(fh1)).unwrap();
        fs.close(fh1, &root).unwrap();

        // O_CREAT | O_EXCL must fail with EEXIST on existing entry.
        assert_eq!(
            fs.create_open_at_ino(
                sgid_dir.ino,
                "data.bin",
                0o644,
                (libc::O_CREAT | libc::O_EXCL | libc::O_RDWR) as u32,
                &root,
                None,
            )
            .unwrap_err()
            .code,
            libc::EEXIST
        );

        // Re-open existing without O_TRUNC keeps data; O_APPEND appends to EOF.
        let (f_stat2, fh2, created2) = fs
            .create_open_at_ino(
                sgid_dir.ino,
                "data.bin",
                0o644,
                (libc::O_CREAT | libc::O_WRONLY | libc::O_APPEND) as u32,
                &root,
                None,
            )
            .unwrap();
        assert!(!created2);
        assert_eq!(f_stat2.ino, f_stat.ino);
        assert_eq!(f_stat2.size, 5);
        fs.write(f_stat2.ino, 0, b"-world", &root, Some(fh2)).unwrap();
        fs.close(fh2, &root).unwrap();
        assert_eq!(
            fs.read(f_stat.ino, 0, 64, &root, false).unwrap(),
            b"hello-world"
        );

        // O_RDONLY | O_TRUNC must NOT truncate.
        let (f_stat_ro, fh_ro, created_ro) = fs
            .create_open_at_ino(
                sgid_dir.ino,
                "data.bin",
                0o644,
                (libc::O_CREAT | libc::O_RDONLY | libc::O_TRUNC) as u32,
                &root,
                None,
            )
            .unwrap();
        assert!(!created_ro);
        assert_eq!(f_stat_ro.size, 11);
        fs.close(fh_ro, &root).unwrap();

        // O_RDWR | O_TRUNC MUST truncate to 0.
        let (f_stat_tr, fh_tr, created_tr) = fs
            .create_open_at_ino(
                sgid_dir.ino,
                "data.bin",
                0o644,
                (libc::O_CREAT | libc::O_RDWR | libc::O_TRUNC) as u32,
                &root,
                None,
            )
            .unwrap();
        assert!(!created_tr);
        assert_eq!(f_stat_tr.size, 0);
        fs.close(fh_tr, &root).unwrap();

        // Opening an existing directory returns EISDIR.
        assert_eq!(
            fs.create_open_at_ino(
                sgid_dir.ino,
                "sub",
                0o644,
                (libc::O_CREAT | libc::O_RDWR) as u32,
                &root,
                None,
            )
            .unwrap_err()
            .code,
            libc::EISDIR
        );

        // Non-root creating mode 0o444 file with O_CREAT|O_RDWR succeeds & can write through fh.
        let (ro_new, ro_fh, created_ro_new) = fs
            .create_open_at_ino(
                d_stat.ino,
                "ro-created",
                0o444,
                (libc::O_CREAT | libc::O_RDWR) as u32,
                &alice,
                Some((0, 0)), // non-root owner_override must NOT escalate to root
            )
            .unwrap();
        assert!(created_ro_new);
        assert_eq!((ro_new.uid, ro_new.gid, ro_new.mode), (1000, 1000, 0o444));
        fs.write(ro_new.ino, 0, b"ok", &alice, Some(ro_fh)).unwrap();
        fs.close(ro_fh, &alice).unwrap();

        // Opening existing file inside a 0o555 read-only dir with O_CREAT|O_RDONLY succeeds.
        fs.setattr(d_stat.ino, Some(0o555), None, None, None, None, &root)
            .unwrap();
        let (opened_ro, fh_in_ro_dir, created_in_ro_dir) = fs
            .create_open_at_ino(
                d_stat.ino,
                "ro-created",
                0o644,
                (libc::O_CREAT | libc::O_RDONLY) as u32,
                &alice,
                None,
            )
            .unwrap();
        assert!(!created_in_ro_dir);
        assert_eq!(opened_ro.ino, ro_new.ino);
        fs.close(fh_in_ro_dir, &alice).unwrap();
        // Creating a brand-new file inside 0o555 dir fails with EACCES.
        assert_eq!(
            fs.create_open_at_ino(
                d_stat.ino,
                "new-in-ro-dir",
                0o644,
                (libc::O_CREAT | libc::O_RDWR) as u32,
                &alice,
                None,
            )
            .unwrap_err()
            .code,
            libc::EACCES
        );
    }

    #[test]
    fn direct_by_inode_unlink_rename_link_parity_sticky_cycles_and_exchange() {
        let dir = TestDir::new("wave3-mut-at");
        let (mut fs, _backend) = test_fs(&dir.0, Limits::default());
        let root = Identity::root();
        let alice = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
        };
        let bob = Identity {
            uid: 2000,
            gid: 2000,
            groups: vec![2000],
        };

        // Sticky directory /tmp (mode 0o1777).
        let tmp = fs
            .create_node_at(1, "tmp", Kind::Dir, 0o1777, 0, None, &root, None)
            .unwrap();
        let a_file = fs
            .create_node_at(tmp.ino, "a", Kind::File, 0o644, 0, None, &alice, None)
            .unwrap();
        let b_file = fs
            .create_node_at(tmp.ino, "b", Kind::File, 0o644, 0, None, &bob, None)
            .unwrap();

        // Bob cannot unlink or rename Alice's file in sticky dir.
        assert_eq!(
            fs.unlink_at(tmp.ino, "a", false, &bob).unwrap_err().code,
            libc::EPERM
        );
        assert_eq!(
            fs.rename_at(tmp.ino, "a", tmp.ino, "a2", 0, &bob)
                .unwrap_err()
                .code,
            libc::EPERM
        );
        // Bob cannot rename-over Alice's file in sticky dir.
        assert_eq!(
            fs.rename_at(tmp.ino, "b", tmp.ino, "a", 0, &bob)
                .unwrap_err()
                .code,
            libc::EPERM
        );

        // Hardlink via link_at.
        let linked = fs.link_at(a_file.ino, tmp.ino, "a_link", &alice).unwrap();
        assert_eq!(linked.ino, a_file.ino);
        assert_eq!(linked.nlink, 2);
        assert_eq!(
            fs.link_at(tmp.ino, 1, "tmp_link", &root).unwrap_err().code,
            libc::EPERM
        );
        assert_eq!(
            fs.link_at(a_file.ino, tmp.ino, "a_link", &alice)
                .unwrap_err()
                .code,
            libc::EEXIST
        );

        // Unlink original link keeps inode alive with nlink == 1.
        fs.unlink_at(tmp.ino, "a", false, &alice).unwrap();
        assert_eq!(fs.stat(a_file.ino).unwrap().nlink, 1);

        // RENAME_NOREPLACE fails with EEXIST when target exists.
        assert_eq!(
            fs.rename_at(tmp.ino, "a_link", tmp.ino, "b", 1, &root)
                .unwrap_err()
                .code,
            libc::EEXIST
        );

        // RENAME_EXCHANGE swaps a_link and b atomically.
        fs.rename_at(tmp.ino, "a_link", tmp.ino, "b", 2, &root)
            .unwrap();
        assert_eq!(fs.lookup_child(tmp.ino, "a_link", &root).unwrap().ino, b_file.ino);
        assert_eq!(fs.lookup_child(tmp.ino, "b", &root).unwrap().ino, a_file.ino);
        assert_eq!(fs.inode(a_file.ino).unwrap().name, "b");
        assert_eq!(fs.inode(b_file.ino).unwrap().name, "a_link");

        // RENAME_WHITEOUT leaves a Char 0:0 whiteout at old_name.
        fs.rename_at(tmp.ino, "b", tmp.ino, "b_moved", 4, &root)
            .unwrap();
        let wh = fs.lookup_child(tmp.ino, "b", &root).unwrap();
        assert_eq!((wh.kind, wh.rdev), (Kind::Char, 0));
        assert_eq!(
            fs.lookup_child(tmp.ino, "b_moved", &root).unwrap().ino,
            a_file.ino
        );

        // Directory cycle check on rename_at and RENAME_EXCHANGE, plus rmdir non-empty / empty.
        let d1 = fs
            .create_node_at(1, "d1", Kind::Dir, 0o755, 0, None, &root, None)
            .unwrap();
        let d2 = fs
            .create_node_at(d1.ino, "d2", Kind::Dir, 0o755, 0, None, &root, None)
            .unwrap();
        assert_eq!(
            fs.rename_at(1, "d1", d2.ino, "loop", 0, &root)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        assert_eq!(
            fs.unlink_at(1, "d1", true, &root).unwrap_err().code,
            libc::ENOTEMPTY
        );
        assert_eq!(
            fs.unlink_at(d1.ino, "d2", false, &root).unwrap_err().code,
            libc::EISDIR
        );
        fs.unlink_at(d1.ino, "d2", true, &root).unwrap();
        // Operations inside unlinked (detached) directory fail with ENOENT/ESTALE.
        assert!(fs
            .create_node_at(d2.ino, "ghost", Kind::File, 0o644, 0, None, &root, None)
            .is_err());
        fs.unlink_at(1, "d1", true, &root).unwrap();
        assert!(fs.inode(d1.ino).is_err());
    }

    #[test]
    fn direct_by_inode_ops_survive_v1_and_v2_segmented_checkpoint_recovery() {
        for segmented in [false, true] {
            let dir = TestDir::new(&format!("wave3-recover-seg-{segmented}"));
            let mut limits = Limits::default();
            limits.checkpoint_segmented = segmented;
            limits.checkpoint_segment_inodes = 16;
            let (mut fs, backend) = test_fs(&dir.0, limits.clone());
            let root = Identity::root();

            let d_a = fs
                .create_node_at(1, "a", Kind::Dir, 0o755, 0, None, &root, Some((1000, 1000)))
                .unwrap();
            let d_b = fs
                .create_node_at(1, "b", Kind::Dir, 0o755, 0, None, &root, None)
                .unwrap();
            let (f1, fh1, created) = fs
                .create_open_at_ino(
                    d_a.ino,
                    "f1",
                    0o640,
                    (libc::O_CREAT | libc::O_RDWR) as u32,
                    &root,
                    Some((1001, 2002)),
                )
                .unwrap();
            assert!(created);
            fs.write(f1.ino, 0, b"wave3-payload", &root, Some(fh1))
                .unwrap();
            fs.close(fh1, &root).unwrap();
            fs.link_at(f1.ino, d_b.ino, "f1_hard", &root).unwrap();
            let f2 = fs
                .create_node_at(d_a.ino, "f2", Kind::File, 0o644, 0, None, &root, None)
                .unwrap();
            fs.rename_at(d_a.ino, "f2", d_b.ino, "f2_moved", 4, &root)
                .unwrap();
            let f_tmp = fs
                .create_node_at(d_a.ino, "gone", Kind::File, 0o644, 0, None, &root, None)
                .unwrap();
            fs.unlink_at(d_a.ino, "gone", false, &root).unwrap();

            // Persist initial checkpoint, then apply a second batch of direct-by-inode ops
            // to exercise incremental D11-A range stamps on v2 segmented publish.
            let mut ckpt1 = fs.prepare_checkpoint().unwrap().unwrap();
            ckpt1.persist().unwrap();
            fs.finish_checkpoint(ckpt1.generation(), true);

            fs.rename_at(d_b.ino, "f2_moved", d_a.ino, "f2_back", 0, &root)
                .unwrap();
            let sym = fs
                .create_node_at(
                    d_b.ino,
                    "sym",
                    Kind::Symlink,
                    0o777,
                    0,
                    Some("../a/f1"),
                    &root,
                    Some((1002, 1002)),
                )
                .unwrap();

            let mut ckpt2 = fs.prepare_checkpoint().unwrap().unwrap();
            ckpt2.persist().unwrap();
            fs.finish_checkpoint(ckpt2.generation(), true);

            // Recover into a fresh Fs instance backed by the same object store.
            let chunks2 = Arc::new(
                Chunks::new(
                    dir.0.join("cache-recover"),
                    backend,
                    limits.hot_bytes,
                    limits.disk_bytes,
                )
                .unwrap(),
            );
            let mut recovered = Fs::new(chunks2, limits).unwrap();
            assert!(recovered.recover().unwrap());

            let rf1 = recovered.resolve("/a/f1", &root).unwrap();
            assert_eq!(rf1, f1.ino);
            assert_eq!(recovered.resolve("/b/f1_hard", &root).unwrap(), f1.ino);
            let st1 = recovered.stat(rf1).unwrap();
            assert_eq!((st1.uid, st1.gid, st1.mode, st1.nlink), (1001, 2002, 0o640, 2));
            assert_eq!(
                recovered.read(rf1, 0, 64, &root, false).unwrap(),
                b"wave3-payload"
            );
            assert_eq!(recovered.resolve("/a/f2_back", &root).unwrap(), f2.ino);
            assert_eq!(recovered.lookup_child(d_a.ino, "f2", &root).unwrap().kind, Kind::Char);
            assert!(recovered.inode(f_tmp.ino).is_err());
            let rsym = recovered.resolve("/b/sym", &root).unwrap();
            assert_eq!(rsym, sym.ino);
            assert_eq!(recovered.inode(rsym).unwrap().target, "../a/f1");
            assert_eq!(recovered.stat(rsym).unwrap().uid, 1002);
        }
    }

    #[test]
    fn list_cookie_page_with_meta_empty_dir_fast_path_and_xattr_hint() {
        let dir = TestDir::new("wave3-cookie-meta");
        let (mut fs, backend) = test_fs(&dir.0, Limits::default());
        let root = Identity::root();
        let other = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
        };

        // 1. Empty dir: returns Ok(Some([])) under &self, no dir_cookies allocated, no generation bump!
        let empty_dir = fs
            .create_node_at(1, "empty", Kind::Dir, 0o700, 0, None, &root, None)
            .unwrap();
        let gen_before = fs.tree_generation();
        let page = fs
            .list_cookie_page_with_meta(empty_dir.ino, 0, 64, &root)
            .unwrap();
        assert_eq!(page, Some(Vec::new()));
        assert!(fs.inode(empty_dir.ino).unwrap().dir_cookies.is_none());
        assert_eq!(
            fs.tree_generation(),
            gen_before,
            "empty dir fast path must not mutate or dirty tree"
        );
        // Permission denied for non-owner on 0o700 dir.
        assert_eq!(
            fs.list_cookie_page_with_meta(empty_dir.ino, 0, 64, &other)
                .unwrap_err()
                .code,
            libc::EACCES
        );

        // 2. xattr_hint_for_ino: 0 missing, 1 empty, 2 non-empty.
        assert_eq!(fs.xattr_hint_for_ino(999_999), 0);
        let f_plain = fs
            .create_node_at(empty_dir.ino, "plain", Kind::File, 0o644, 0, None, &root, None)
            .unwrap();
        let f_xattr = fs
            .create_node_at(empty_dir.ino, "tagged", Kind::File, 0o644, 0, None, &root, None)
            .unwrap();
        assert_eq!(fs.xattr_hint_for_ino(f_plain.ino), 1);
        assert_eq!(fs.xattr_hint_for_ino(f_xattr.ino), 1);
        fs.set_xattr(f_xattr.ino, "user.k", Some(b"v".to_vec()), 0, &root)
            .unwrap();
        assert_eq!(fs.xattr_hint_for_ino(f_xattr.ino), 2);
        // Non-dir returns ENOTDIR.
        assert_eq!(
            fs.list_cookie_page_with_meta(f_plain.ino, 0, 64, &root)
                .unwrap_err()
                .code,
            libc::ENOTDIR
        );

        // 3. Wave 4 single-page fast path: non-empty dir without dir_cookies
        //    serves `cookie == 0 && children.len() < max_entries` directly under `&self`
        //    without allocating `dir_cookies` or bumping `tree_generation`, while
        //    multi-page (`max_entries <= children.len()`) and `cookie > 0` return `Ok(None)`.
        let gen_before_single = fs.tree_generation();
        let single_page = fs
            .list_cookie_page_with_meta(empty_dir.ino, 0, 64, &root)
            .unwrap()
            .expect("single-page unindexed dir must serve directly under &self");
        assert_eq!(single_page.len(), 2);
        assert_eq!(single_page[0].0, "plain");
        assert_eq!(single_page[0].3, 1);
        assert_eq!(single_page[0].4, 1);
        assert_eq!(single_page[1].0, "tagged");
        assert_eq!(single_page[1].3, 2);
        assert_eq!(single_page[1].4, 2);
        assert!(fs.inode(empty_dir.ino).unwrap().dir_cookies.is_none());
        assert_eq!(fs.tree_generation(), gen_before_single);
        assert!(
            fs.list_cookie_page_with_meta(empty_dir.ino, 0, 2, &root)
                .unwrap()
                .is_none(),
            "multi-page unindexed dir (children.len() >= max_entries) must return Ok(None)"
        );
        assert!(
            fs.list_cookie_page_with_meta(empty_dir.ino, 1, 64, &root)
                .unwrap()
                .is_none(),
            "cookie > 0 on unindexed dir must return Ok(None)"
        );
        fs.ensure_cookie_index(empty_dir.ino).unwrap();

        let p1 = fs
            .list_cookie_page_with_meta(empty_dir.ino, 0, 1, &root)
            .unwrap()
            .unwrap();
        assert_eq!(p1.len(), 1);
        let p2 = fs
            .list_cookie_page_with_meta(empty_dir.ino, p1[0].4, 10, &root)
            .unwrap()
            .unwrap();
        assert_eq!(p2.len(), 1);
        let all: Vec<_> = p1.into_iter().chain(p2).collect();
        assert_eq!(all.len(), 2);
        for (name, st, gen, hint, cookie) in &all {
            assert!(*cookie > 0);
            assert_eq!(*gen, fs.inode(st.ino).unwrap().generation);
            if name == "plain" {
                assert_eq!(*hint, 1);
            } else if name == "tagged" {
                assert_eq!(*hint, 2);
            } else {
                panic!("unexpected entry {name}");
            }
        }

        // 4. After checkpoint restore, dir_cookies is Some with ordered == false -> must return Ok(None) until rebuilt!
        let mut ckpt = fs.prepare_checkpoint().unwrap().unwrap();
        ckpt.persist().unwrap();
        fs.finish_checkpoint(ckpt.generation(), true);
        let chunks2 = Arc::new(
            Chunks::new(
                dir.0.join("cache-recover"),
                backend,
                Limits::default().hot_bytes,
                Limits::default().disk_bytes,
            )
            .unwrap(),
        );
        let mut recovered = Fs::new(chunks2, Limits::default()).unwrap();
        assert!(recovered.recover().unwrap());
        assert!(recovered
            .list_cookie_page_with_meta(empty_dir.ino, 0, 64, &root)
            .unwrap()
            .is_none());
        let gen_before_rebuild = recovered.tree_generation();
        recovered.ensure_cookie_index(empty_dir.ino).unwrap();
        assert_eq!(
            recovered.tree_generation(),
            gen_before_rebuild,
            "rebuilding derived by_cookie after restart must not dirty tree_generation"
        );
        let after_recover = recovered
            .list_cookie_page_with_meta(empty_dir.ino, 0, 64, &root)
            .unwrap()
            .unwrap();
        assert_eq!(after_recover.len(), 2);
        // Removing xattr flips hint back to 1.
        recovered
            .set_xattr(f_xattr.ino, "user.k", None, 0, &root)
            .unwrap();
        assert_eq!(recovered.xattr_hint_for_ino(f_xattr.ino), 1);
    }

    #[test]
    fn off_lock_live_data_snapshot_matches_live_backend_data_keys_across_pages_and_pins() {
        let dir = TestDir::new("wave3-offlock-gc");
        let mut limits = Limits::default();
        limits.max_inodes = 64_000;
        let (mut fs, backend) = test_fs(&dir.0, limits);
        let root = Identity::root();

        // Populate files across 6 distinct COW 4096-inode pages so parallel page sharding runs.
        let mut live_files = Vec::new();
        for page in 0..6u64 {
            let ino = (page * 4096) + 10;
            fs.tree.next_ino = fs.tree.next_ino.max(ino);
            let f = fs
                .create_node_at(
                    1,
                    &format!("p{page}.bin"),
                    Kind::File,
                    0o644,
                    0,
                    None,
                    &root,
                    None,
                )
                .unwrap();
            let payload = vec![(page as u8).wrapping_add(1); 4096];
            fs.write(f.ino, 0, &payload, &root, None).unwrap();
            live_files.push(f.ino);
        }
        assert!(fs.tree.inodes.page_count() >= 6);

        // Take a durable snapshot, then overwrite p0 and unlink p1 so snapshot pins distinct chunks.
        fs.snapshot("/", "snap1", &root).unwrap();
        fs.write(live_files[0], 0, &vec![0xAAu8; 4096], &root, None)
            .unwrap();
        fs.unlink_at(1, "p1.bin", false, &root).unwrap();

        // Register a Direct-BOS packed chunk on p2 so group-packs/<pack> is also covered.
        let pack_payload = vec![0x55u8; 4096];
        let pack_digest = digest(&pack_payload);
        let pack_id = digest(b"offlock-gc-pack");
        backend
            .put(&format!("group-packs/{pack_id}"), &pack_payload)
            .unwrap();
        fs.commit_data_batch(
            &DirectCommitBatchRequest {
                mount_id: 1,
                claim_epoch: 0,
                lease_id: None,
                packs: vec![DirectPackCommit {
                    pack: pack_id.clone(),
                    members: vec![DirectPackMember {
                        id: pack_digest.clone(),
                        offset: 0,
                        len: 4096,
                    }],
                }],
                standalone_digests: vec![],
                writes: vec![DirectWriteCommit {
                    ino: live_files[2],
                    chunk_index: 0,
                    chunk_len: 4096,
                    file_size: 4096,
                    exact_size: true,
                    digest: pack_digest.clone(),
                    mtime_mode: DirectMtimeMode::Now,
                    mtime_ns: 0,
                }],
            },
            &root,
        )
        .unwrap();

        // Pin a volatile snapshot tree and a read lease + pin_read view.
        let vol_tree = Arc::new(fs.tree.clone());
        fs.pin_volatile_snapshot("vsnap", vol_tree);
        let (pin_fh, _view) = fs.pin_read(live_files[3], &root).unwrap();
        let lease = fs.prepare_read(live_files[4], 0, 4096, &root, None).unwrap();

        // Stage a deferred checkpoint (`pending_frozen` populated, `pending_live` unset).
        let ckpt = fs.prepare_checkpoint().unwrap().unwrap();
        // Mutate live tree after checkpoint capture so frozen & live differ!
        fs.write(live_files[5], 0, &vec![0xEEu8; 4096], &root, None)
            .unwrap();

        // Snapshot inputs under `&self`, then compare off-lock derivation against `live_backend_data_keys()`.
        let snap = fs.snapshot_live_data_inputs();
        assert_eq!(snap.tree_generation, fs.tree_generation());
        let off_lock_keys = derive_live_backend_data_keys_off_lock(&snap).unwrap();
        let on_lock_keys = fs.live_backend_data_keys().unwrap();
        assert_eq!(off_lock_keys, on_lock_keys);
        assert!(off_lock_keys.contains(&format!("group-packs/{pack_id}")));
        assert!(off_lock_keys.contains(&format!("chunks/{pack_digest}")));

        // Mutating Fs AFTER taking `snap` bumps `tree_generation()` and does NOT mutate `snap`.
        let gen_at_snap = snap.tree_generation;
        fs.unlink_at(1, "p5.bin", false, &root).unwrap();
        assert_ne!(fs.tree_generation(), gen_at_snap);
        assert_eq!(
            derive_live_backend_data_keys_off_lock(&snap).unwrap(),
            on_lock_keys
        );

        // Extra staged_chunks on `snap` are included in off-lock keys.
        let mut snap_with_staged = snap;
        let extra = digest(b"extra-staged-chunk");
        snap_with_staged.staged_chunks.push(extra.clone());
        let with_staged = derive_live_backend_data_keys_off_lock(&snap_with_staged).unwrap();
        assert!(with_staged.contains(&format!("chunks/{extra}")));

        drop(lease);
        fs.close(pin_fh, &root).unwrap();
        fs.finish_checkpoint(ckpt.generation(), false);
    }

    #[test]
    fn gc_local_from_snapshot_and_has_local_or_volatile_data_fast_path() {
        let dir = TestDir::new("wave3-gc-local-snap");
        let (mut fs, _backend) = test_fs(&dir.0, Limits::default());
        let root = Identity::root();
        fs.set_metadata_only(true);
        assert!(fs.chunks.is_metadata_only());
        assert!(
            !fs.chunks.has_local_or_volatile_data(),
            "fresh metadata_only Chunks has no local or volatile data"
        );

        let snap_empty = fs.snapshot_live_data_inputs();
        assert_eq!(
            gc_local_from_snapshot(&fs.chunks, &snap_empty).unwrap(),
            0
        );

        // Write two local chunks, then unlink one so it becomes an orphan.
        let f_keep = fs
            .create_node_at(1, "keep", Kind::File, 0o644, 0, None, &root, None)
            .unwrap();
        let f_drop = fs
            .create_node_at(1, "drop", Kind::File, 0o644, 0, None, &root, None)
            .unwrap();
        let keep_bytes = vec![0x11u8; 8192];
        let drop_bytes = vec![0x22u8; 16_384];
        fs.write(f_keep.ino, 0, &keep_bytes, &root, None).unwrap();
        fs.write(f_drop.ino, 0, &drop_bytes, &root, None).unwrap();
        assert!(fs.chunks.has_local_or_volatile_data());

        let drop_digest = digest(&drop_bytes);
        fs.unlink_at(1, "drop", false, &root).unwrap();

        // Pinning via `staged_chunks` preserves the orphan during gc_local_from_snapshot.
        let mut snap_pinned = fs.snapshot_live_data_inputs();
        snap_pinned.staged_chunks.push(drop_digest.clone());
        assert_eq!(
            gc_local_from_snapshot(&fs.chunks, &snap_pinned).unwrap(),
            0
        );

        // Without the staged pin, gc_local_from_snapshot reclaims the exact 16 KiB orphan off-lock.
        let snap_gc = fs.snapshot_live_data_inputs();
        let reclaimed = gc_local_from_snapshot(&fs.chunks, &snap_gc).unwrap();
        assert_eq!(reclaimed, 16_384);
        assert_eq!(
            fs.read(f_keep.ino, 0, 16_384, &root, false).unwrap(),
            keep_bytes
        );

        // Unlink the remaining file and GC again -> disk_used drops to 0 and has_local_or_volatile_data() becomes false.
        fs.unlink_at(1, "keep", false, &root).unwrap();
        let snap_final = fs.snapshot_live_data_inputs();
        assert_eq!(
            gc_local_from_snapshot(&fs.chunks, &snap_final).unwrap(),
            8192
        );
        assert_eq!(fs.chunks.disk_used(), 0);
        assert!(!fs.chunks.has_local_or_volatile_data());
    }

    #[test]
    fn wave4_prepare_checkpoint_offloads_breadcrumb_staging_and_recovers() {
        struct S3NamedBackend(FileBackend);
        impl crate::storage::Backend for S3NamedBackend {
            fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
                self.0.get(key, max)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
                self.0.get_range(key, offset, len)
            }
            fn put(&self, key: &str, value: &[u8]) -> Result<()> {
                self.0.put(key, value)
            }
            fn name(&self) -> &str {
                "s3"
            }
            fn exists(&self, key: &str) -> Result<bool> {
                self.0.exists(key)
            }
            fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
                self.0.list_prefix(prefix)
            }
        }

        let dir = TestDir::new("wave4-breadcrumb-offlock");
        let cache_dir = dir.0.join("cache");
        let backend: Arc<dyn crate::storage::Backend> =
            Arc::new(S3NamedBackend(FileBackend::new(dir.0.join("backend")).unwrap()));
        let limits = Limits::default();
        let chunks = Arc::new(
            Chunks::new(
                cache_dir.clone(),
                Arc::clone(&backend),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(Arc::clone(&chunks), limits.clone()).unwrap();
        let root = Identity::root();
        let f = fs
            .create_node_at(1, "hello.txt", Kind::File, 0o644, 0, None, &root, None)
            .unwrap();
        fs.write(f.ino, 0, b"breadcrumb-recovery-payload", &root, None)
            .unwrap();

        // 1. `prepare_checkpoint()` returns the breadcrumb in `PreparedCheckpoint`
        //    WITHOUT calling `stage_metadata_blob()` under `fs.lock()`.
        let mut task = fs.prepare_checkpoint().unwrap().unwrap();
        let (inc_digest, inc_bytes) = task
            .incremental_breadcrumb()
            .expect("prepare_checkpoint must capture incremental breadcrumb");
        let inc_digest = inc_digest.to_owned();
        let inc_bytes = inc_bytes.to_vec();
        assert_eq!(inc_digest, digest(&inc_bytes));
        let parsed: serde_json::Value = serde_json::from_slice(&inc_bytes).unwrap();
        assert_eq!(parsed["generation"].as_u64(), Some(task.generation()));
        assert_eq!(parsed["durable_generation"].as_u64(), Some(0));
        let staged_path = cache_dir.join("metadata").join(&inc_digest);
        assert!(
            !staged_path.exists(),
            "prepare_checkpoint must NOT stage breadcrumb synchronously under fs.lock()"
        );

        // 2. `encode_timed()` runs off-lock and stages the breadcrumb BEFORE
        //    manifest publication, then `publish()` + `finish_checkpoint_defer_drop`
        //    produces a 100% recoverable checkpoint.
        let mut timings = CheckpointTimings::default();
        let pending = task.encode_timed(&mut timings).unwrap().unwrap();
        assert!(
            task.incremental_breadcrumb().is_none(),
            "encode_timed must consume the incremental breadcrumb"
        );
        assert_eq!(
            std::fs::read(&staged_path).unwrap(),
            inc_bytes,
            "encode_timed must stage the exact incremental breadcrumb on local disk"
        );
        task.publish(pending, &mut timings).unwrap();
        let _deferred = fs.finish_checkpoint_defer_drop(task.generation(), true);
        drop(_deferred);

        let chunks2 = Arc::new(
            Chunks::new(
                dir.0.join("cache-recover"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut recovered = Fs::new(chunks2, limits).unwrap();
        assert!(recovered.recover().unwrap());
        let r_ino = recovered.resolve("/hello.txt", &root).unwrap();
        assert_eq!(
            recovered.read(r_ino, 0, 64, &root, false).unwrap(),
            b"breadcrumb-recovery-payload"
        );
    }

    #[test]
    fn wave4_finish_checkpoint_defer_drop_holds_published_segments_and_pending_frozen() {
        let dir = TestDir::new("wave4-defer-drop");
        let mut limits = Limits::default();
        limits.checkpoint_segmented = true;
        limits.checkpoint_segment_inodes = 16;
        let (mut fs, _backend) = test_fs(&dir.0, limits);
        let root = Identity::root();

        // Checkpoint 1 establishes `published_segments`.
        for i in 0..32 {
            let f = fs
                .create_node_at(1, &format!("a{i:03}"), Kind::File, 0o644, 0, None, &root, None)
                .unwrap();
            fs.write(f.ino, 0, format!("v1-{i}").as_bytes(), &root, None)
                .unwrap();
        }
        let mut ckpt1 = fs.prepare_checkpoint().unwrap().unwrap();
        ckpt1.persist().unwrap();
        let d1 = fs.finish_checkpoint_defer_drop(ckpt1.generation(), true);
        drop(d1);
        drop(ckpt1);

        let old_seg_weak = Arc::downgrade(
            fs.published_segments
                .as_ref()
                .expect("segmented publish must install published_segments"),
        );

        // Checkpoint 2 replaces `published_segments` and drops `pending_frozen`.
        let f2 = fs
            .create_node_at(1, "b001", Kind::File, 0o644, 0, None, &root, None)
            .unwrap();
        fs.write(f2.ino, 0, b"v2-payload", &root, None).unwrap();
        let mut ckpt2 = fs.prepare_checkpoint().unwrap().unwrap();
        let frozen_weak = Arc::downgrade(
            fs.pending_frozen
                .as_ref()
                .expect("deferred full checkpoint must populate pending_frozen"),
        );
        let mut timings = CheckpointTimings::default();
        let pending2 = ckpt2.encode_timed(&mut timings).unwrap().unwrap();
        ckpt2.publish(pending2, &mut timings).unwrap();
        let gen2 = ckpt2.generation();
        // Drop `ckpt2` before finishing so `fs.pending_frozen` and
        // `fs.published_segments` hold the sole remaining `Arc` references.
        drop(ckpt2);
        assert_eq!(old_seg_weak.strong_count(), 1);
        assert_eq!(frozen_weak.strong_count(), 1);

        let deferred = fs
            .finish_checkpoint_defer_drop(gen2, true)
            .expect("finish_checkpoint_defer_drop must return deferred drops");
        assert!(
            old_seg_weak.strong_count() >= 1,
            "replaced published_segments must stay alive inside deferred_drop until dropped off-lock"
        );
        assert!(
            frozen_weak.strong_count() >= 1,
            "pending_frozen must stay alive inside deferred_drop until dropped off-lock"
        );
        drop(deferred);
        assert_eq!(
            old_seg_weak.strong_count(),
            0,
            "old published_segments must drop once deferred_drop is dropped"
        );
        assert_eq!(
            frozen_weak.strong_count(),
            0,
            "pending_frozen must drop once deferred_drop is dropped"
        );

        // Failure path must ALSO defer dropping `pending_frozen` outside `fs.lock()`.
        let _f3 = fs
            .create_node_at(1, "c001", Kind::File, 0o644, 0, None, &root, None)
            .unwrap();
        let ckpt3 = fs.prepare_checkpoint().unwrap().unwrap();
        let gen3 = ckpt3.generation();
        let frozen3_weak = Arc::downgrade(fs.pending_frozen.as_ref().unwrap());
        drop(ckpt3);
        assert_eq!(frozen3_weak.strong_count(), 1);
        let deferred_fail = fs
            .finish_checkpoint_defer_drop(gen3, false)
            .expect("failed finish_checkpoint_defer_drop must defer pending_frozen drop");
        assert_eq!(frozen3_weak.strong_count(), 1);
        drop(deferred_fail);
        assert_eq!(frozen3_weak.strong_count(), 0);
    }

    #[test]
    fn wave4_remove_tree_chunk_2000_files_nested_posix_parity() {
        let dir = TestDir::new("wave4-remove-tree-chunk");
        let mut limits = Limits::default();
        limits.max_inodes = 16_000;
        let (mut fs, _backend) = test_fs(&dir.0, limits);
        let root = Identity::root();

        let tree_root = fs
            .create_node_at(1, "bigtree", Kind::Dir, 0o755, 0, None, &root, None)
            .unwrap();
        let ext_file = fs
            .create_node_at(1, "external.txt", Kind::File, 0o644, 0, None, &root, None)
            .unwrap();
        fs.write(ext_file.ino, 0, b"survive-unlink", &root, None)
            .unwrap();
        // Hardlink inside tree pointing to external file (nlink=2 -> 1 after remove_tree).
        fs.link_at(ext_file.ino, tree_root.ino, "hardlink_ext", &root)
            .unwrap();
        // Symlink inside tree (must unlink the symlink, never follow target).
        fs.create_node_at(
            tree_root.ino,
            "sym_ext",
            Kind::Symlink,
            0o777,
            0,
            Some("/external.txt"),
            &root,
            None,
        )
        .unwrap();
        // 40 subdirs x 50 files = 2,000 regular files + nested empty dir.
        let mut expected_entries = 1 /* tree_root */ + 1 /* hardlink */ + 1 /* symlink */;
        for d in 0..40 {
            let sub = fs
                .create_node_at(
                    tree_root.ino,
                    &format!("sub_{d:02}"),
                    Kind::Dir,
                    0o755,
                    0,
                    None,
                    &root,
                    None,
                )
                .unwrap();
            expected_entries += 1;
            if d == 0 {
                let _empty = fs
                    .create_node_at(sub.ino, "empty_nested", Kind::Dir, 0o755, 0, None, &root, None)
                    .unwrap();
                expected_entries += 1;
            }
            for f in 0..50 {
                let _file = fs
                    .create_node_at(
                        sub.ino,
                        &format!("f_{f:03}"),
                        Kind::File,
                        0o644,
                        0,
                        None,
                        &root,
                        None,
                    )
                    .unwrap();
                expected_entries += 1;
            }
        }

        let (root_ino, parent_ino, name) = fs.resolve_remove_tree("/bigtree", &root).unwrap();
        assert_eq!(root_ino, tree_root.ino);
        assert_eq!(parent_ino, 1);
        assert_eq!(name, "bigtree");

        let mut chunks = 0usize;
        let mut total_removed = 0usize;
        loop {
            chunks += 1;
            match fs
                .remove_tree_chunk(root_ino, parent_ino, &name, 256, &root)
                .unwrap()
            {
                RemoveTreeProgress::InProgress { removed } => {
                    assert!(removed > 0 && removed <= 256);
                    total_removed += removed;
                }
                RemoveTreeProgress::Done { removed } => {
                    assert!(removed > 0 && removed <= 256);
                    total_removed += removed;
                    break;
                }
            }
        }
        assert!(
            chunks >= 8,
            "2,044 entries at max_ops=256 must span >= 8 chunks (got {chunks})"
        );
        assert_eq!(total_removed, expected_entries);
        assert_eq!(
            fs.resolve("/bigtree", &root).unwrap_err().code,
            libc::ENOENT
        );
        // External file survived with nlink decremented back to 1.
        let ext_stat = fs.stat(ext_file.ino).unwrap();
        assert_eq!(ext_stat.nlink, 1);
        assert_eq!(
            fs.read(ext_file.ino, 0, 64, &root, false).unwrap(),
            b"survive-unlink"
        );
        // Root removal stays rejected with EBUSY.
        assert_eq!(fs.remove_tree("/", &root).unwrap_err().code, libc::EBUSY);
        // Non-root cannot remove a subtree containing an unwritable subdir.
        let user = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
        };
        let udir = fs
            .create_node_at(1, "u", Kind::Dir, 0o777, 0, None, &root, None)
            .unwrap();
        let locked_sub = fs
            .create_node_at(udir.ino, "locked", Kind::Dir, 0o700, 0, None, &root, None)
            .unwrap();
        fs.create_node_at(locked_sub.ino, "secret", Kind::File, 0o600, 0, None, &root, None)
            .unwrap();
        assert_eq!(
            fs.remove_tree("/u/locked", &user).unwrap_err().code,
            libc::EACCES
        );
        fs.remove_tree("/u", &root).unwrap();
        assert_eq!(fs.resolve("/u", &root).unwrap_err().code, libc::ENOENT);
    }

    #[test]
    fn wave4_writable_handles_by_ino_balanced_and_commit_data_batch_prevalidated() {
        use crate::direct::{DirectCommitBatchRequest, DirectMtimeMode, DirectWriteCommit};

        let dir = TestDir::new("wave4-writable-handles");
        let (mut fs, _backend) = test_fs(&dir.0, Limits::default());
        let root = Identity::root();
        let u1 = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
        };
        let u2 = Identity {
            uid: 2000,
            gid: 2000,
            groups: vec![2000],
        };
        let pub_dir = fs
            .create_node_at(1, "pub", Kind::Dir, 0o777, 0, None, &root, None)
            .unwrap();

        // 1. create_open_at_ino (O_RDWR on 0o444 file) increments counter to 1.
        let (st, fh_rw, created) = fs
            .create_open_at_ino(
                pub_dir.ino,
                "ro_file",
                0o444,
                (libc::O_CREAT | libc::O_RDWR) as u32,
                &u1,
                None,
            )
            .unwrap();
        assert!(created);
        assert_eq!(fs.writable_handle_count(st.ino, u1.uid), 1);
        assert_eq!(fs.writable_handle_count(st.ino, u2.uid), 0);

        // 2. O_RDONLY open does NOT increment writable counter; dup_handle(O_WRONLY) DOES.
        let fh_ro = fs.open(st.ino, libc::O_RDONLY, &u1).unwrap();
        assert_eq!(fs.writable_handle_count(st.ino, u1.uid), 1);
        let fh_dup_w = fs.dup_handle(fh_rw, libc::O_WRONLY, &u1).unwrap();
        assert_eq!(fs.writable_handle_count(st.ino, u1.uid), 2);
        let fh_dup_r = fs.dup_handle(fh_rw, libc::O_RDONLY, &u1).unwrap();
        assert_eq!(fs.writable_handle_count(st.ino, u1.uid), 2);

        // 3. `commit_data_batch_prevalidated` honors O(1) per-UID writable handle on 0o444 file
        //    (with mount_id=0 so owner shortcut is inactive).
        let payload_digest = digest(b"direct-payload-u1");
        let req = DirectCommitBatchRequest {
            mount_id: 0,
            claim_epoch: 0,
            lease_id: None,
            packs: Vec::new(),
            standalone_digests: vec![payload_digest.clone()],
            writes: vec![DirectWriteCommit {
                ino: st.ino,
                chunk_index: 0,
                chunk_len: 17,
                file_size: 17,
                exact_size: true,
                digest: payload_digest.clone(),
                mtime_mode: DirectMtimeMode::Now,
                mtime_ns: 0,
            }],
        };
        Fs::validate_direct_commit_batch(&req).unwrap();
        // u2 has NO writable handle -> must fail with EACCES!
        let rep_u2 = fs.commit_data_batch_prevalidated(&req, &u2).unwrap();
        assert_eq!(rep_u2.committed, 0);
        assert_eq!(rep_u2.results[0].errno, libc::EACCES);
        // u1 HAS writable handles -> must succeed!
        let rep_u1 = fs.commit_data_batch_prevalidated(&req, &u1).unwrap();
        assert_eq!(rep_u1.committed, 1);
        assert_eq!(rep_u1.results[0].errno, 0);

        // 4. Closing handles decrements counter cleanly back to 0 and removes entry.
        fs.close_native(fh_dup_r, &u1).unwrap();
        assert_eq!(fs.writable_handle_count(st.ino, u1.uid), 2);
        fs.close(fh_dup_w, &u1).unwrap();
        assert_eq!(fs.writable_handle_count(st.ino, u1.uid), 1);
        fs.close(fh_ro, &u1).unwrap();
        assert_eq!(fs.writable_handle_count(st.ino, u1.uid), 1);
        fs.close(fh_rw, &u1).unwrap();
        assert_eq!(fs.writable_handle_count(st.ino, u1.uid), 0);
        assert!(!fs.writable_handles_by_ino.contains_key(&(st.ino, u1.uid)));

        // After closing all writable handles, u1 with mount_id=0 can no longer write to 0o444.
        let rep_u1_after = fs.commit_data_batch_prevalidated(&req, &u1).unwrap();
        assert_eq!(rep_u1_after.committed, 0);
        assert_eq!(rep_u1_after.results[0].errno, libc::EACCES);

        // 5. `restrict_creation_handle` (O_RDWR -> O_RDONLY) and `reap_expired_stages_at`
        //    keep `writable_handles_by_ino` balanced.
        let (stage_ino, stage_fh) = fs.create_stage("/pub/staged_a", &u1).unwrap();
        assert_eq!(fs.writable_handle_count(stage_ino, u1.uid), 1);
        fs.restrict_creation_handle(stage_fh, libc::O_RDONLY, &u1)
            .unwrap();
        assert_eq!(fs.writable_handle_count(stage_ino, u1.uid), 0);
        fs.close(stage_fh, &u1).unwrap();
        assert_eq!(fs.writable_handle_count(stage_ino, u1.uid), 0);

        let (stage2_ino, _stage2_fh) = fs.stage_begin_direct("/pub/staged_b", &u1).unwrap();
        assert_eq!(fs.writable_handle_count(stage2_ino, u1.uid), 1);
        assert_eq!(fs.reap_expired_stages_at(u64::MAX, 1), 1);
        assert_eq!(fs.writable_handle_count(stage2_ino, u1.uid), 0);
        assert!(fs.writable_handles_by_ino.is_empty());
    }
}
