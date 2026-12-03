//! Namespace operations are serialized at the metadata boundary; immutable data blocks
//! are replaced only after complete validation. This is a single namespace authority.
use crate::{
    budget::{Budget, Reservation},
    checkpoint_codec,
    checkpoint_delta::{self, CheckpointDelta, InodePages, PageEdit},
    fencing,
    hot::HotCounts,
    model::*,
    now_ns,
    overlay_keys::{
        is_page, page_key, page_range, page_start, GROUP_BYTES as OVERLAY_GROUP,
        PAGE_BYTES as OVERLAY_PAGE, PAGE_TAG,
    },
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
    overlays: Arc<BTreeMap<u64, String>>,
    groups: Arc<BTreeMap<u64, String>>,
}
impl From<&Inode> for ReadLayout {
    fn from(inode: &Inode) -> Self {
        Self {
            file_size: inode.stat.size,
            bases: inode.chunks.clone(),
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
        if extent.offset + extent.size <= bytes.len() {
            return Ok(PeerReadBody::Shared(PeerReadSlice {
                bytes,
                offset: extent.offset,
                size: extent.size,
            }));
        }
        let mut output = zeroed_read_buffer(extent.size)?;
        copy_base_prefix(&bytes, extent.offset, &mut output);
        return Ok(PeerReadBody::Owned(output));
    }
    let mut output = zeroed_read_buffer(extent.size)?;
    copy_extent(
        chunks,
        extent.base.as_deref(),
        extent.overlay.as_deref(),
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

fn copy_extent(
    chunks: &Chunks,
    base: Option<&str>,
    overlay: Option<&str>,
    extent_size: usize,
    offset: usize,
    output: &mut [u8],
) -> Result<()> {
    let single_page = offset / OVERLAY_PAGE == (offset + output.len() - 1) / OVERLAY_PAGE;
    if let Some(hash) = overlay.filter(|_| single_page) {
        let bytes = chunks.get(hash)?;
        if PackedPages::decode(&bytes, extent_size)?.apply(offset, output) == output.len() {
            return Ok(());
        }
    }
    if let Some(hash) = base {
        // Performance policy reads only the requested base slice from local
        // disk; verify mode/remote materialization keeps the whole verified read.
        let slice = chunks.get_slice(hash, offset, output.len())?;
        output[..slice.len()].copy_from_slice(&slice);
    }
    if let Some(hash) = overlay.filter(|_| !single_page) {
        let bytes = chunks.get(hash)?;
        PackedPages::decode(&bytes, extent_size)?.apply(offset, output);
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
    range_gen: Arc<Vec<u64>>,
    published_segments: Option<Arc<PublishedSegments>>,
    segments_outcome: Option<Arc<OnceLock<SegmentsOutcome>>>,
    /// Admission v2 tier 1: shared with the owning `Fs`; encode phases add
    /// the changed-segment bytes they materialize here.
    pending_bytes: Arc<AtomicU64>,
    /// H9: metadata keys this publish is about to reference. Registered
    /// *before* each object PUT so the metadata GC can protect in-flight
    /// segments that are not yet reachable from `metadata/current`.
    inflight_metadata: Option<std::sync::Arc<std::sync::Mutex<BTreeSet<String>>>>,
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
    range_gen: Vec<u64>,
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

struct PreparedFullCheckpoint {
    /// Shared with `Fs::pending_frozen` while a deferred capture is staged so
    /// pressure GC can derive the same live set without another tree copy.
    metadata: Arc<Checkpoint>,
    /// Schema bits to encode; raised when the deferred derivation runs.
    schema: u32,
    /// `None` until the deferred derivation in `persist_phases` fills it.
    live: Option<Arc<BTreeSet<String>>>,
    /// D11-A: per-inode-range change stamps captured with `metadata`.
    range_gen: Arc<Vec<u64>>,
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

    /// Run every lock-free phase (data, pack map, segments, encode) and
    /// return the publication payload; `None` when the capture turned out to
    /// be a no-op (e.g. a delta fell through to nothing).
    pub fn encode_timed(
        &mut self,
        timings: &mut CheckpointTimings,
    ) -> Result<Option<PendingPublish>> {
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
            timings,
        )
    }

    fn persist_phases(&mut self, timings: &mut CheckpointTimings) -> Result<Option<PendingPublish>> {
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
            );
            timings.live += started.elapsed();
            full.schema = full.schema.max(schema);
            let live = Arc::new(live);
            if let Some(slot) = &self.live_slot {
                let _ = slot.set(live.clone());
            }
            full.live = Some(live);
        }
        if let Some(draft) = &self.delta {
            time_checkpoint_phase(&mut timings.data, || {
                self.persist_delta_pages(&draft.record)
            })?;
            if let Some(pending) = self.persist_page_delta(draft, timings)? {
                return Ok(Some(pending));
            }
        }
        let full = self.full.as_ref().ok_or_else(|| {
            Error::new(
                libc::EFBIG,
                "sparse checkpoint exceeded reserved encoding bound",
            )
        })?;
        if self.delta.is_none() {
            time_checkpoint_phase(&mut timings.data, || self.persist_chunks(full))?;
        }
        let live = full
            .live
            .as_ref()
            .ok_or_else(|| Error::new(libc::EIO, "deferred live set missing"))?;
        let pack_locations = time_checkpoint_phase(&mut timings.pack_map, || {
            self.chunks.pack_locations(live)
        })?;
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
            let (manifest, segments_logical, segments_stored, published_segments) =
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
            let logical_bound = checkpoint_codec::logical_size(&bytes)? + segments_logical;
            let full_stored_bytes = bytes.len() + segments_stored;
            if logical_bound > self.max_bytes {
                return Err(Error::new(
                    libc::EFBIG,
                    "checkpoint aggregate (manifest + segments) exceeds metadata budget",
                ));
            }
            return Ok(Some(PendingPublish {
                bytes,
                depth: 0,
                delta_bytes: 0,
                logical_bound,
                full_stored_bytes,
                frames: self.published_head.as_ref().map(|_| Arc::default()),
                segments: Some(SegmentsOutcome::Publish(Arc::new(published_segments))),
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
        let mut slices: Vec<(usize, &BTreeMap<u64, Arc<Inode>>, u64)> = Vec::new();
        // Encode one inode range, bisecting at the median inode whenever the
        // per-segment budget rejects the piece (ENOMEM/EFBIG). The manifest
        // format already allows arbitrary `(first_ino, count)` refs — the
        // reader only checks each ref against its own segment — so a split
        // range is recovery-compatible without a format change. A single
        // inode that alone exceeds the budget cannot be split further; its
        // original error propagates (the server retry gate memos it as a
        // deterministic failure).
        fn encode_range(
            map: &BTreeMap<u64, Arc<Inode>>,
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
            slices: &mut Vec<(usize, &'a BTreeMap<u64, Arc<Inode>>, u64)>,
            tree: usize,
            map: &'a BTreeMap<u64, Arc<Inode>>,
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
                let mut published_groups: BTreeSet<usize> = BTreeSet::new();
                for (start, (segment, logical)) in &published.live {
                    let index = (*start / width) as usize;
                    published_groups.insert(index);
                    let current = full.range_gen.get(index).copied().unwrap_or(0);
                    let durable = published.range_gen.get(index).copied().unwrap_or(0);
                    if current == durable {
                        reused_live.insert(*start, (segment.clone(), *logical));
                        reused_ranges += 1;
                        continue;
                    }
                    let group_start = index as u64 * width;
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
                for (index, &current) in full.range_gen.iter().enumerate() {
                    if published_groups.contains(&index) {
                        continue;
                    }
                    let start = index as u64 * width;
                    let durable = published.range_gen.get(index).copied().unwrap_or(0);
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
        // Rebuild the stamp vector to cover every live range: the captured
        // stamps are sparse after a restart, and the next publish must
        // classify each range explicitly instead of trusting vector length
        // (the C7 companion guard).
        let mut stamps = full.range_gen.as_ref().clone();
        if let Some(&max_start) = live_refs.keys().max() {
            let needed = (max_start / width) as usize + 1;
            if stamps.len() < needed {
                stamps.resize(needed, 0);
            }
        }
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
        }))
    }

    fn publish_metadata(
        &self,
        bytes: Vec<u8>,
        depth: u8,
        delta_bytes: usize,
        logical_bound: usize,
        full_stored_bytes: usize,
        frames: Option<Arc<CheckpointFrames>>,
        segments: Option<SegmentsOutcome>,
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
    /// D11-A incremental persist: mono epoch and per-inode-range stamp
    /// (`range_gen[ino / segment_inodes] = range_epoch` at the last touch).
    range_epoch: u64,
    range_gen: Vec<u64>,
    /// Reuse state from the last successful full segmented publish.
    published_segments: Option<Arc<PublishedSegments>>,
    /// Outcome slot for the in-flight publication; consumed by
    /// `finish_checkpoint`.
    pending_segments: Option<Arc<OnceLock<SegmentsOutcome>>>,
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
    zombies: BTreeMap<u64, Instant>,
    zombie_grace: Duration,
    zombie_created: u64,
    zombie_graced_opens: u64,
    zombie_reaped: u64,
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
            read_leases: Vec::new(),
            group_write_pins: Vec::new(),
            next_handle: first_handle,
            external_close_seq: Arc::new(AtomicU64::new(0)),
            quotas: BTreeMap::new(),
            subtree_quota_headroom: AtomicU64::new(UNKNOWN_SUBTREE_QUOTA_HEADROOM),
            list_limits: BTreeMap::new(),
            durable_generation: 0,
            fence,
            durable_chunks: DurableChunks::default(),
            active_write_mtime: crate::model::WriteMtime::Now,
            range_epoch: 0,
            range_gen: Vec::new(),
            published_segments: None,
            pending_segments: None,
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
            zombie_grace,
            zombie_created: 0,
            zombie_graced_opens: 0,
            zombie_reaped: 0,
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
        out
    }
    /// Install the bounded hot-file counter (server configuration).
    pub fn set_hot_counts(&mut self, hot: Arc<HotCounts>) {
        self.hot = Some(hot);
    }
    pub fn hot_counts(&self) -> Option<&Arc<HotCounts>> {
        self.hot.as_ref()
    }
    fn note_data_read(&self, ino: u64) {
        if let Some(hot) = &self.hot {
            hot.note_read(ino);
        }
    }
    pub fn tree(&self) -> &Tree {
        &self.tree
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
        let (mut checkpoint, head) = self.load_checkpoint(key)?;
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
                > self.limits.metadata_bytes as usize / PACK_LOCATION_BYTES
            {
                return Err(Error::new(
                    libc::ENOMEM,
                    "checkpoint pack index exceeds budget",
                ));
            }
            if checkpoint.pack_locations.iter().any(|(id, location)| {
                !reachable.contains(id) || location.len as usize > MAX_GROUP_OBJECT_BYTES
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
        self.durable_generation = self.tree.generation;
        // Seed the A08 fence with the pointer just read: the first
        // publication must prove this root has not moved underneath it.
        self.fence.note_recovered(key, self.tree.generation);
        self.note_retained_root(key.to_string());
        self.durable_chunks = DurableChunks::from_full(Arc::new(self.checkpoint_chunks().0));
        self.sparse_folds = 0;
        // Legacy roots may omit directory backlinks that increase the size of
        // the next full serialization. Establish a new full size baseline.
        self.durable_head = (!normalized_backlinks).then_some(head);
        self.page_edits = Some(BTreeMap::new());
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
        let mut inodes = BTreeMap::new();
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
            if logical > self.limits.metadata_bytes as usize {
                return Err(Error::new(
                    libc::ENOMEM,
                    "checkpoint segments exceed metadata budget while assembling",
                ));
            }
            for (ino, inode) in segment.inodes {
                inodes.insert(ino, inode);
            }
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
            let mut inodes = BTreeMap::new();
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
                if logical > self.limits.metadata_bytes as usize {
                    return Err(Error::new(
                        libc::ENOMEM,
                        "checkpoint snapshot segments exceed metadata budget while assembling",
                    ));
                }
                for (ino, inode) in segment.inodes {
                    inodes.insert(ino, inode);
                }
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
    fn load_checkpoint(&self, tip: &str) -> Result<(Checkpoint, CheckpointHead)> {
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
            let bytes = self
                .chunks
                .backend()
                .get(&format!("metadata/{key}"), limit)?;
            if digest(&bytes) != key {
                return Err(Error::new(libc::EIO, "checkpoint checksum mismatch"));
            }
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
                    let (tree, segments_logical, segments_stored) =
                        self.assemble_segmented(&manifest)?;
                    let (snapshots, snapshot_logical, snapshot_stored) =
                        self.assemble_snapshot_trees(&manifest)?;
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
                        checkpoint_codec::logical_size(&bytes)?
                            + segments_logical
                            + snapshot_logical,
                        bytes.len() + segments_stored + snapshot_stored,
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
            .get(&ino)
            .map(AsRef::as_ref)
            .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))
    }
    fn mutable(&mut self, ino: u64) -> Result<&mut Inode> {
        self.mark_range(ino);
        self.tree
            .inodes
            .get_mut(&ino)
            .map(Arc::make_mut)
            .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))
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
        let p = self.mutable(ino)?;
        let index = Arc::make_mut(
            p.dir_cookies
                .get_or_insert_with(|| Arc::new(DirCookies::default())),
        );
        index.by_name.retain(|name, _| children.contains_key(name));
        let mut next = index.next.max(1);
        for cookie in index.by_name.values() {
            next = next.max(cookie.saturating_add(1));
        }
        for name in children.keys() {
            if !index.by_name.contains_key(name) {
                index.by_name.insert(name.clone(), next);
                next = next
                    .checked_add(1)
                    .ok_or_else(|| Error::new(libc::EOVERFLOW, "readdir cookie space exhausted"))?;
            }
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
        // The cookie assignment is durable state: schedule it for the next
        // checkpoint like any other metadata mutation (a crash before that
        // checkpoint rebuilds the assignment, the same window the kernel
        // server's in-memory cookies have across a module reload).
        self.changed();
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
        let index = usize::try_from(ino / width).unwrap_or(usize::MAX);
        self.range_epoch = self.range_epoch.wrapping_add(1).max(1);
        if self.range_gen.len() <= index {
            self.range_gen.resize(index + 1, 0);
        }
        self.range_gen[index] = self.range_epoch;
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
        if self.inode(parent)?.children.contains_key(&name) {
            return Err(Error::new(libc::EEXIST, "entry exists"));
        }
        if self.tree.inodes.len() >= self.limits.max_inodes {
            return Err(Error::new(libc::ENOSPC, "inode quota exceeded"));
        }
        let ino = self.tree.next_ino;
        let next = ino
            .checked_add(1)
            .ok_or_else(|| Error::new(libc::ENOSPC, "inode space exhausted"))?;
        let mut inode = Inode::new(ino, kind.clone(), mode, id);
        inode.stat.rdev = rdev;
        inode.parent = parent;
        inode.name = name.clone();
        let p = self.inode(parent)?;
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
        self.tree.next_ino = next;
        self.tree.inodes.insert(ino, Arc::new(inode));
        self.mark_range(ino);
        let p = self.mutable(parent)?;
        p.dirent_cookie_assign(&name)?;
        Arc::make_mut(&mut p.children).insert(name, ino);
        if kind == Kind::Dir {
            p.stat.nlink += 1;
        }
        p.touched();
        self.logical_file_bytes = logical_file_bytes;
        self.changed();
        Ok(stat)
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
        if self.tree.inodes.contains_key(&ino) {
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
        self.tree.inodes.insert(ino, Arc::new(inode));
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
        if flags & 4 != 0
            && (self.tree.inodes.len() >= self.limits.max_inodes
                || self.tree.next_ino.checked_add(1).is_none())
        {
            return Err(Error::new(libc::ENOSPC, "inode quota exceeded"));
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
        if is_dir {
            let n = self.mutable(ino)?;
            n.parent = new_dir;
            n.name = new_name.to_owned();
        }
        if flags & 2 != 0 {
            let d = nde.unwrap();
            let d_dir = self.inode(d)?.stat.kind == Kind::Dir;
            if d_dir {
                let n = self.mutable(d)?;
                n.parent = old_dir;
                n.name = old_name.to_owned();
            }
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
                self.tree.inodes.insert(wino, Arc::new(whiteout));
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
        m.stat.ctime_ns = now_ns();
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
        self.handles
            .get_mut(&fh)
            .ok_or_else(|| Error::new(libc::EBADF, "creation handle missing"))?
            .flags = flags & !(libc::O_CREAT | libc::O_EXCL | libc::O_TRUNC);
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
    fn insert_handle(&mut self, fh: u64, handle: Handle) {
        *self.handle_counts.entry(handle.ino).or_insert(0) += 1;
        self.handles.insert(fh, handle);
    }
    fn remove_handle(&mut self, fh: u64) -> Option<Handle> {
        let removed = self.handles.remove(&fh)?;
        if let Some(count) = self.handle_counts.get_mut(&removed.ino) {
            if *count <= 1 {
                self.handle_counts.remove(&removed.ino);
            } else {
                *count -= 1;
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
        if let Some(since) = self.zombies.get(&ino).copied() {
            if since.elapsed() >= self.zombie_grace {
                self.zombies.remove(&ino);
                self.remove_inode(ino);
                self.zombie_reaped = self.zombie_reaped.saturating_add(1);
            }
            return;
        }
        // Rename-over/unlink target: keep it openable by inode for the grace
        // window (overlay copy-up reopens the replaced inode by ino).
        self.zombies.insert(ino, Instant::now());
        self.zombie_created = self.zombie_created.saturating_add(1);
    }
    fn remove_inode(&mut self, ino: u64) {
        let Some(removed) = self.tree.inodes.remove(&ino) else {
            return;
        };
        self.mark_range(ino);
        self.logical_file_bytes = self
            .logical_file_bytes
            .checked_sub(Self::logical_size(&removed))
            .expect("logical bytes account for every live file");
        self.group_entries -= removed.overlay_groups.len();
        self.quotas.remove(&ino);
        self.changed();
    }
    /// Drop zombies whose grace elapsed and which have no open handles. Called
    /// by the server's periodic sweeper; also prunes entries for inodes that
    /// were relinked (nlink > 0) in the meantime.
    pub fn reap_expired_zombies(&mut self, now: Instant) -> usize {
        // Drop bookkeeping for inodes that were relinked (nlink > 0) or
        // vanished before their grace expired.
        let stale: Vec<u64> = self
            .zombies
            .iter()
            .filter(|(ino, _)| self.tree.inodes.get(ino).is_none_or(|n| n.stat.nlink > 0))
            .map(|(ino, _)| *ino)
            .collect();
        for ino in stale {
            self.zombies.remove(&ino);
        }
        let expired: Vec<u64> = self
            .zombies
            .iter()
            .filter(|(ino, since)| {
                now.saturating_duration_since(**since) >= self.zombie_grace
                    && self.tree.inodes.get(ino).is_some_and(|n| n.stat.nlink == 0)
                    && !self.inode_has_handles(**ino)
            })
            .map(|(ino, _)| *ino)
            .collect();
        for ino in &expired {
            self.zombies.remove(ino);
            self.remove_inode(*ino);
            self.zombie_reaped = self.zombie_reaped.saturating_add(1);
        }
        expired.len()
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
            .get(&ino)
            .cloned()
            .ok_or_else(|| Error::new(libc::ENOENT, "inode missing"))?;
        view.acl.check(id, 4)?;
        let reservation = self.reserve_group_pin(view.overlay_groups.len())?;
        let fh = self.open(ino, libc::O_RDONLY, id)?;
        self.handles
            .get_mut(&fh)
            .ok_or_else(|| Error::new(libc::EBADF, "pin handle"))?
            .view = Some((view.clone(), reservation));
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
        self.tree.next_ino = ino
            .checked_add(1)
            .ok_or_else(|| Error::new(libc::ENOSPC, "inode overflow"))?;
        let mut n = Inode::new(ino, Kind::File, 0o600, id);
        if let Some(gid) = inherited_gid {
            n.stat.gid = gid;
            n.acl.group = gid;
        }
        n.stat.nlink = 0;
        self.tree.inodes.insert(ino, Arc::new(n));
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
        self.check_subtree_quota(parent, extra, "upload target quota")?;
        let old = self.inode(parent)?.children.get(&name).copied();
        if let Some(old) = old {
            self.sticky(parent, old, id)?;
            if self.inode(old)?.stat.kind == Kind::Dir {
                return Err(Error::new(libc::EISDIR, "target directory"));
            }
        }
        let parent_node = self.mutable(parent)?;
        if old.is_some() {
            // O_TMPFILE publication over an existing name is a dirent
            // replace: the old cookie dies with the old dirent.
            parent_node.dirent_cookie_forget(&name);
        }
        parent_node.dirent_cookie_assign(&name)?;
        Arc::make_mut(&mut parent_node.children).insert(name, ino);
        self.mutable(parent)?.touched();
        self.mutable(ino)?.stat.nlink = 1;
        if let Some(old) = old {
            self.mutable(old)?.stat.nlink -= 1;
            self.reap(old);
        }
        self.charge_subtree_quota_growth(extra);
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
            extents.push(PeerReadExtent {
                offset: inside,
                size: take,
                extent_size: Self::extent_size(inode.stat.size, index),
                base: base.cloned(),
                overlay: overlay.cloned(),
                page: None,
            });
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
            .get(&ino)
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
        let extent_size = Self::extent_size(layout.file_size, index);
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
                copy_extent(chunks, base, None, extent_size, offset, output)?;
                pack.apply(inside, output);
                return Ok(());
            }
        }
        copy_extent(
            chunks,
            base,
            layout.overlays.get(&index).map(String::as_str),
            extent_size,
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
            let base = chunks.get(hash)?;
            let bytes = &base[..base.len().min(limit)];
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
                    let mut live = self.checkpoint_chunks().0;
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
                Arc::make_mut(&mut inode.chunks).insert(offset / CHUNK as u64, base);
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
        let layout = ReadLayout {
            file_size: inode.stat.size,
            bases: Arc::new(BTreeMap::from([(extent, base.clone())])),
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
        let shrinking = size < n.stat.size;
        if shrinking {
            map.retain(|idx, _| *idx * (CHUNK as u64) < size);
            if size % CHUNK as u64 != 0 {
                let index = size / CHUNK as u64;
                if let Some(hash) = map.get(&index) {
                    let tail = size as usize % CHUNK;
                    let mut reclaimed = false;
                    if n.overlays.contains_key(&index) || has_group_overlay(n, index, 0, CHUNK) {
                        let bytes = self.extent_bytes(n, index, tail)?;
                        let hash = self.store_chunk(&bytes, &map, &mut reclaimed)?;
                        map.insert(index, hash);
                    } else {
                        let bytes = self.chunks.get(hash)?;
                        if tail < bytes.len() {
                            let hash = self.store_chunk(&bytes[..tail], &map, &mut reclaimed)?;
                            map.insert(index, hash);
                        }
                    }
                }
            }
        }
        let n = self.mutable(ino)?;
        n.stat.size = size;
        n.chunks = Arc::new(map);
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
    pub fn unlink(&mut self, path: &str, directory: bool, id: &Identity) -> Result<()> {
        let (parent, name) = self.parent(path, id)?;
        let ino = *self
            .inode(parent)?
            .children
            .get(&name)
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
        p.dirent_cookie_forget(&name);
        Arc::make_mut(&mut p.children).remove(&name);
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
    pub fn link(&mut self, source: u64, target: &str, id: &Identity) -> Result<Stat> {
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
        let (p, name) = self.parent(target, id)?;
        if self.inode(p)?.children.contains_key(&name) {
            return Err(Error::new(libc::EEXIST, "target exists"));
        }
        let link_size = self.inode(source)?.stat.size;
        if link_size != 0 && self.dir_has_ancestor_quota(p)? {
            self.debit_or_invalidate_subtree_quota_headroom(link_size);
        }
        let parent_node = self.mutable(p)?;
        parent_node.dirent_cookie_assign(&name)?;
        Arc::make_mut(&mut parent_node.children).insert(name, source);
        self.mutable(source)?.stat.nlink += 1;
        self.mutable(p)?.touched();
        self.changed();
        self.stat(source)
    }
    pub fn rename(&mut self, source: &str, target: &str, flags: u32, id: &Identity) -> Result<()> {
        // flags: 1 RENAME_NOREPLACE, 2 RENAME_EXCHANGE, 4 RENAME_WHITEOUT.
        // Exchange and whiteout cannot be requested together.
        if flags & !7 != 0 || flags == 3 || flags & 6 == 6 {
            return Err(Error::new(libc::EINVAL, "unsupported rename flags"));
        }
        // The whiteout inode is created in the source directory after the
        // move; refuse up front instead of leaving a half-applied rename.
        if flags & 4 != 0
            && (self.tree.inodes.len() >= self.limits.max_inodes
                || self.tree.next_ino.checked_add(1).is_none())
        {
            return Err(Error::new(libc::ENOSPC, "inode quota exceeded"));
        }
        let (sp, sn) = self.parent(source, id)?;
        let (tp, tn) = self.parent(target, id)?;
        let ino = *self
            .inode(sp)?
            .children
            .get(&sn)
            .ok_or_else(|| Error::new(libc::ENOENT, "source missing"))?;
        let dest = self.inode(tp)?.children.get(&tn).copied();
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
        // Update directory backlinks alongside the atomic dentry mutation.
        if is_dir {
            let n = self.mutable(ino)?;
            n.parent = tp;
            n.name = tn.clone();
        }
        if flags & 2 != 0 {
            let d = dest.unwrap();
            if self.inode(d)?.stat.kind == Kind::Dir {
                let n = self.mutable(d)?;
                n.parent = sp;
                n.name = sn.clone();
            }
            let d_dir = self.inode(d)?.stat.kind == Kind::Dir;
            Arc::make_mut(&mut self.mutable(sp)?.children).insert(sn, d);
            Arc::make_mut(&mut self.mutable(tp)?.children).insert(tn, ino);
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
                source_parent.dirent_cookie_forget(&sn);
                Arc::make_mut(&mut source_parent.children).remove(&sn);
            }
            let target_parent = self.mutable(tp)?;
            if dest.is_some() {
                // Rename-over deletes the replaced dirent and creates a new
                // one, exactly like the kernel server: the destination name
                // receives a fresh cookie.
                target_parent.dirent_cookie_forget(&tn);
            }
            target_parent.dirent_cookie_assign(&tn)?;
            Arc::make_mut(&mut target_parent.children).insert(tn, ino);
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
                whiteout.name = sn.clone();
                self.tree.inodes.insert(wino, Arc::new(whiteout));
                self.mark_range(wino);
                let source_parent = self.mutable(sp)?;
                source_parent.dirent_cookie_assign(&sn)?;
                Arc::make_mut(&mut source_parent.children).insert(sn.clone(), wino);
            }
        }
        self.mutable(sp)?.touched();
        self.mutable(tp)?.touched();
        self.mutable(ino)?.stat.ctime_ns = now_ns();
        self.changed();
        Ok(())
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
    ) -> (BTreeSet<String>, u32) {
        let mut schema = CHECKPOINT_SCHEMA_BASE;
        let mut hashes = BTreeSet::new();
        let visit = |inode: &Inode, schema: &mut u32, hashes: &mut BTreeSet<String>| {
            visit_live_inode(inode, schema, hashes);
        };
        // Snapshot trees share `Arc<Inode>` with the live tree and each other,
        // so the same allocation can be reached once per snapshot. Visiting
        // by pointer keeps the live-hash set build at one pass instead of
        // one per snapshot. Unchanged shared inodes hash identically, so
        // skipping repeats cannot drop a live chunk.
        if snapshots.is_empty() {
            for inode in tree.inodes.values() {
                visit(inode, &mut schema, &mut hashes);
            }
        } else {
            let mut seen = HashSet::new();
            let trees = std::iter::once(tree)
                .chain(snapshots.values().map(|snapshot| snapshot.tree.as_ref()));
            for tree in trees {
                for inode in tree.inodes.values() {
                    if seen.insert(Arc::as_ptr(inode) as usize) {
                        visit(inode, &mut schema, &mut hashes);
                    }
                }
            }
        }
        (hashes, schema)
    }
    /// Sharded live-set derivation for the lock-free persist path: workers
    /// each own an inode-range slice and visit the live tree plus every
    /// snapshot over that slice. `Inode` keys are the same `ino` in every
    /// tree, so an allocation shared between live and snapshot trees always
    /// falls in one shard and the per-shard pointer set still dedupes it
    /// exactly once. Falls back to the serial pass for small trees.
    fn live_chunk_set_parallel(
        tree: &Tree,
        snapshots: &BTreeMap<String, Snapshot>,
        segment_inodes: usize,
        parallel: usize,
    ) -> (BTreeSet<String>, u32) {
        let parallel = parallel.clamp(1, 32);
        if parallel <= 1 || tree.inodes.len() < segment_inodes.saturating_mul(2) {
            return Self::live_chunk_set(tree, snapshots);
        }
        let boundaries: Vec<u64> = tree
            .inodes
            .keys()
            .enumerate()
            .filter(|(index, _)| index % segment_inodes == 0)
            .map(|(_, &ino)| ino)
            .collect();
        if boundaries.len() < 2 {
            return Self::live_chunk_set(tree, snapshots);
        }
        let shards: Vec<(BTreeSet<String>, u32)> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for worker in 0..parallel.min(boundaries.len()) {
                let boundaries = &boundaries;
                handles.push(scope.spawn(move || {
                    let mut hashes = BTreeSet::new();
                    let mut schema = CHECKPOINT_SCHEMA_BASE;
                    let mut seen: HashSet<u64> = HashSet::new();
                    for index in (worker..boundaries.len()).step_by(parallel) {
                        let start = boundaries[index];
                        let end = boundaries.get(index + 1).copied();
                        Self::visit_live_range(
                            tree,
                            snapshots,
                            start,
                            end,
                            &mut seen,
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
        (hashes, schema)
    }
    fn visit_live_range(
        tree: &Tree,
        snapshots: &BTreeMap<String, Snapshot>,
        start: u64,
        end: Option<u64>,
        seen: &mut HashSet<u64>,
        schema: &mut u32,
        hashes: &mut BTreeSet<String>,
    ) {
        let mut visit_tree = |map: &BTreeMap<u64, Arc<Inode>>| {
            let iter = match end {
                Some(end) => map.range(start..end),
                None => map.range(start..),
            };
            for inode in iter.map(|(_, inode)| inode) {
                if seen.insert(Arc::as_ptr(inode) as u64) {
                    visit_live_inode(inode, schema, hashes);
                }
            }
        };
        visit_tree(&tree.inodes);
        for snapshot in snapshots.values() {
            visit_tree(&snapshot.tree.inodes);
        }
    }
    fn checkpoint_chunks(&self) -> (BTreeSet<String>, u32) {
        Self::live_chunk_set(&self.tree, &self.snapshots)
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

    fn capture_full_checkpoint(&self) -> Result<PreparedFullCheckpoint> {
        let packed_locations = self.chunks.has_pack_locations()?;
        let volatile_writes =
            self.limits.volatile_packed_writes || self.limits.volatile_raw_extents;
        // Only the volatile/pack pruning below needs the live set before
        // publication. Without volatile or pack state the set (plus the
        // schema bits it reveals) is derived from the frozen clone inside
        // persist instead, where the fs write lock is already released; at
        // millions of inodes that visit is most of the capture window.
        let (live, schema) = if volatile_writes || packed_locations {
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
                Self::live_chunk_set_parallel(&self.tree, &self.snapshots, width, parallel);
            let mut pins = BTreeSet::new();
            self.extend_live_pins(&mut pins);
            if volatile_writes {
                self.chunks
                    .prune_volatile(|id| live.contains(id) || pins.contains(id))?;
            }
            if packed_locations {
                self.chunks.retain_pack_locations(|id| {
                    live.contains(id) || pins.contains(id) || self.durable_chunks.contains(id)
                })?;
            }
            (Some(Arc::new(live)), schema)
        } else {
            (None, CHECKPOINT_SCHEMA_BASE)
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
        })
    }

    pub fn prepare_checkpoint(&mut self) -> Result<Option<PreparedCheckpoint>> {
        if self.durable_generation == self.tree.generation {
            return Ok(None);
        }
        if self.checkpoint_dirty_since_ns.is_some() {
            return Err(Error::new(libc::EBUSY, "checkpoint already in progress"));
        }
        if let Ok(inc_bytes) = serde_json::to_vec(&serde_json::json!({
            "generation": self.tree.generation,
            "durable_generation": self.durable_generation,
            "inodes": self.tree.inodes.len(),
            "snapshots": self.snapshots.keys().collect::<Vec<_>>(),
        })) {
            let inc_digest = crate::storage::digest(&inc_bytes);
            self.chunks.stage_metadata_blob(&inc_digest, &inc_bytes);
        }
        let upload_headroom = self
            .limits
            .memory_bytes
            .saturating_sub(self.limits.hot_bytes)
            .saturating_sub(self.limits.inflight_bytes)
            .saturating_sub(self.limits.metadata_bytes);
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
                if self.limits.volatile_packed_writes || self.limits.volatile_raw_extents {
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
        let max_upload_lanes = if self.chunks.backend().name() == "sharded" {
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
            .unwrap_or_else(|| Arc::new(Vec::new()));
        self.pending_bytes.store(0, Ordering::Relaxed);
        let published_segments = self.published_segments.clone();
        let segments_outcome = self.pending_segments.clone();
        Ok(Some(PreparedCheckpoint {
            chunks: self.chunks.clone(),
            generation: self.tree.generation,
            next_ino: self.tree.next_ino,
            fence: self.fence.clone(),
            full,
            durable: self.durable_chunks.clone(),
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
        }))
    }
    pub fn finish_checkpoint(&mut self, generation: u64, success: bool) {
        let _ = self.finish_checkpoint_defer_drop(generation, success);
    }

    /// Close a checkpoint window and return any large replaced in-memory sets
    /// (e.g. the previous `DurableChunks` full set) so the caller can drop them
    /// after releasing the exclusive `Fs` write lock.
    pub fn finish_checkpoint_defer_drop(
        &mut self,
        generation: u64,
        success: bool,
    ) -> Option<Box<dyn std::any::Any + Send>> {
        let mut deferred_drop: Option<Box<dyn std::any::Any + Send>> = None;
        // Admission v2 tier 1: the persist is over (published or failed);
        // release the in-flight accounting before anything else so waiting
        // writers are admitted as soon as the capture is no longer pending.
        self.pending_bytes.store(0, Ordering::Relaxed);
        self.pending_frozen = None;
        let segments_outcome = self
            .pending_segments
            .take()
            .and_then(|slot| slot.get().cloned());
        let completed = std::mem::take(&mut self.pending_checkpoint);
        let mut deferred_missing = false;
        let completed = match self.pending_live.take() {
            Some(slot) => match slot.get() {
                Some(live) => live.clone(),
                None => {
                    // Only reachable when a caller reports success without
                    // persisting the deferred capture; keep the last durable
                    // set instead of replacing it with an empty one.
                    deferred_missing = true;
                    completed
                }
            },
            None => completed,
        };
        let capture = std::mem::take(&mut self.pending_capture);
        let head = self
            .pending_head
            .take()
            .and_then(|head| head.get().cloned());
        let remaining_since = self.checkpoint_dirty_since_ns.take().unwrap_or(0);
        if success && (capture == CheckpointCapture::Full || head.is_some()) {
            if let Some(ref h) = head {
                self.note_retained_root(h.digest.clone());
            }
            self.durable_head = head;
            match segments_outcome {
                Some(SegmentsOutcome::Publish(published)) => {
                    self.published_segments = Some(published);
                }
                Some(SegmentsOutcome::Reset) => self.published_segments = None,
                Some(SegmentsOutcome::Keep) | None => {}
            }
            match capture {
                CheckpointCapture::Full => {
                    if !deferred_missing {
                        let old = std::mem::replace(
                            &mut self.durable_chunks,
                            DurableChunks::from_full(completed),
                        );
                        deferred_drop = Some(Box::new(old));
                        self.sparse_folds = 0;
                    }
                }
                CheckpointCapture::Sparse => self.durable_chunks.append(completed),
                CheckpointCapture::SparseFold => {
                    self.durable_chunks.replace_recent(completed);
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
            self.page_edits = None;
        }
        deferred_drop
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
        );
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
        let mut overlays = (*n.overlays).clone();
        let mut groups = n.overlay_groups.clone();
        for (index, digest) in chunks {
            if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::new(libc::EINVAL, "invalid overlay chunk digest"));
            }
            map.insert(*index, digest.clone());
            overlays.remove(index);
            remove_groups(&mut groups, *index, *index);
        }
        n.chunks = Arc::new(map);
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
        if self.tree.inodes.last_key_value().is_none_or(|(&last_k, _)| {
            cloned_nodes
                .first()
                .is_none_or(|&(first_k, _)| last_k < first_k)
        }) {
            let mut tail = BTreeMap::from_iter(cloned_nodes);
            self.tree.inodes.append(&mut tail);
        } else {
            self.tree.inodes.extend(cloned_nodes);
        }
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
    pub fn remove_tree(&mut self, path: &str, id: &Identity) -> Result<()> {
        let ino = self.resolve(path, id)?;
        if ino == self.tree.root {
            return Err(Error::new(libc::EBUSY, "cannot remove namespace root"));
        }
        let ids = self.subtree(ino)?;
        for i in &ids {
            self.inode(*i)?.acl.check(id, 3)?;
        }
        let mut paths = vec![path.to_owned()];
        let mut order = vec![];
        while let Some(p) = paths.pop() {
            let i = self.resolve(&p, id)?;
            let n = self.inode(i)?;
            if n.stat.kind == Kind::Dir {
                paths.extend(
                    n.children
                        .keys()
                        .map(|name| format!("{}/{name}", p.trim_end_matches('/'))),
                );
            }
            order.push((p, n.stat.kind == Kind::Dir));
        }
        for (p, dir) in order.into_iter().rev() {
            self.unlink(&p, dir, id)?;
        }
        Ok(())
    }
    pub fn lseek(&self, ino: u64, offset: u64, whence: i32) -> Result<u64> {
        let n = self.inode(ino)?;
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
    pub fn fallocate(
        &mut self,
        ino: u64,
        offset: u64,
        length: u64,
        mode: i32,
        id: &Identity,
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
        let n = self.inode(ino)?;
        n.acl.check(id, 2)?;
        let size = n.stat.size;
        if mode & (libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_ZERO_RANGE) == 0 {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "physical preallocation not implemented",
            ));
        }
        let mut map = (*n.chunks).clone();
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
            if low == 0 && high == CHUNK {
                map.remove(&idx);
                overlays.remove(&idx);
                removed += remove_groups(&mut groups, idx, idx);
            } else if map.contains_key(&idx) {
                let mut block = self.extent_bytes(n, idx, CHUNK)?;
                let high = high.min(block.len());
                if low < high {
                    block[low..high].fill(0);
                    let hash = self.store_chunk(&block, &map, &mut reclaimed)?;
                    map.insert(idx, hash);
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
    /// All backend data object keys (`chunks/<id>` and `group-packs/<pack>`)
    /// currently reachable from the live tree, snapshots, durable root,
    /// in-flight checkpoints, open handles, and read leases.
    pub fn live_backend_data_keys(&self) -> Result<BTreeSet<String>> {
        let mut digests = self.checkpoint_chunks().0;
        self.extend_live_pins(&mut digests);
        self.durable_chunks.extend_into(&mut digests);
        let packs = self.chunks.pack_locations(&digests)?;
        let mut keys = BTreeSet::new();
        for id in &digests {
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
        let mut live = self.checkpoint_chunks().0;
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
        if let Some(slot) = &self.pending_live {
            // Pressure GC during the staged window must keep the chunks the
            // capture still owes persist; derive them from the frozen trees
            // once and cache in the slot persist reads later.
            if slot.get().is_none() {
                if let Some(frozen) = &self.pending_frozen {
                    let (set, _schema) = Fs::live_chunk_set(&frozen.tree, &frozen.snapshots);
                    let _ = slot.set(Arc::new(set));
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
        for h in self.handles.values() {
            if let Some((n, _)) = &h.view {
                live.extend(n.chunk_hashes().cloned());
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
                inodes: BTreeMap::from([(1u64, Arc::new(root_inode))]),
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
        let (live, schema) = fs.checkpoint_chunks();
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
