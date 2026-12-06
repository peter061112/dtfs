//! Two-level L1->L0 compact cold page directory and cold metadata stats.
//!
//! At 10 billion (10^10) inodes (`2,441,407` L0 pages of 4096 inodes each):
//! - Each L1 directory block covers `PAGES_PER_L1_DIR = 4096` L0 pages
//!   (`16,777,216` inodes per L1 block -> `596`–`597` L1 blocks for 10B inodes).
//! - Dense L1 blocks store a flat `Box<[CompactColdEntry; 4096]>` at exactly
//!   `48 bytes/entry` (`192 KiB` per L1 block, **~117 MiB total** for 10B inodes),
//!   with zero per-entry heap allocations and O(log L1) + O(1) lookup (~25 ns).
//! - Sparse L1 blocks use a `BTreeMap<u16, CompactColdEntry>` and automatically
//!   promote to dense once `len >= 1024` (demoting back below `256`).
//! - Copy-on-write via `Arc<L1DirSlot>` keeps `ColdPageDirectory::clone()` O(L1 blocks)
//!   (~5 µs at 10B inodes).

pub use crate::checkpoint_segments::{CheckpointManifestV3, DirBlockRef, L1DirBlock, VERSION_V3};
use crate::model::INODE_PAGE_SHIFT;
use crate::page_codec::{pack_shard_id_for_page, ColdPageRef, PACK_SHARD_PAGES, PACK_SHARD_SHIFT};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Log2 number of L0 pages per L1 directory block (4096 L0 pages/L1 block).
pub const L1_DIR_SHIFT: u32 = 12;
/// Number of L0 pages covered by one L1 directory block (4096).
pub const PAGES_PER_L1_DIR: u64 = 1 << L1_DIR_SHIFT;
/// Number of inodes covered by one L1 directory block (4096 * 4096 = 16,777,216).
pub const INODES_PER_L1_DIR: u64 = PAGES_PER_L1_DIR << INODE_PAGE_SHIFT;
/// Log2 number of pack-summary shards per L1 directory block (64 shards/L1 block).
const SHARDS_PER_L1_SHIFT: u32 = L1_DIR_SHIFT - PACK_SHARD_SHIFT;
const _: () = assert!(L1_DIR_SHIFT >= PACK_SHARD_SHIFT);

const DENSE_PROMOTE_THRESHOLD: usize = 1024;
const DENSE_DEMOTE_THRESHOLD: usize = 256;
const FLAG_PRESENT: u16 = 1 << 0;
const FLAG_HAS_PACKS: u16 = 1 << 1;

/// Live hot/cold metadata observability snapshot returned by [`crate::fs::Fs::cold_meta_stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdMetaStats {
    pub hot_pages: usize,
    pub cold_pages: u64,
    pub dirty_pages: usize,
    pub total_inodes: u64,
    pub evictions_total: u64,
    pub faults_installed_total: u64,
    pub l1_dir_blocks: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
struct CompactColdEntry {
    digest: [u8; 32],
    logical_bytes: u64,
    compressed_len: u32,
    inode_count: u16,
    flags: u16,
}

const _: () = assert!(std::mem::size_of::<CompactColdEntry>() == 48);

impl CompactColdEntry {
    #[inline]
    fn is_present(&self) -> bool {
        (self.flags & FLAG_PRESENT) != 0
    }

    #[inline]
    fn has_packs(&self) -> bool {
        (self.flags & FLAG_HAS_PACKS) != 0
    }

    #[inline]
    fn digest_hex(&self) -> String {
        hex::encode(self.digest)
    }
}

fn parse_digest_32(hex_str: &str) -> Option<[u8; 32]> {
    if hex_str.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_str.as_bytes(), &mut out).ok()?;
    Some(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CompactPacks {
    /// Standard 64-hex SHA-256 digests stored as contiguous 32-byte arrays (zero String allocs).
    Binary(Box<[[u8; 32]]>),
    /// Fallback for non-64-hex digests (e.g. prefixed keys or synthetic test strings).
    Strings(Vec<String>),
}

impl CompactPacks {
    fn from_vec(packs: Vec<String>) -> Option<Self> {
        if packs.is_empty() {
            return None;
        }
        let mut raw = Vec::with_capacity(packs.len());
        for p in &packs {
            if let Some(bytes) = parse_digest_32(p) {
                raw.push(bytes);
            } else {
                return Some(Self::Strings(packs));
            }
        }
        Some(Self::Binary(raw.into_boxed_slice()))
    }

    fn to_vec(&self) -> Vec<String> {
        match self {
            Self::Binary(items) => items.iter().map(hex::encode).collect(),
            Self::Strings(items) => items.clone(),
        }
    }

    fn for_each(&self, f: &mut impl FnMut(&str)) {
        match self {
            Self::Binary(items) => {
                let mut buf = [0u8; 64];
                for raw in items.iter() {
                    if hex::encode_to_slice(raw, &mut buf).is_ok() {
                        if let Ok(s) = std::str::from_utf8(&buf) {
                            f(s);
                        }
                    }
                }
            }
            Self::Strings(items) => {
                for s in items {
                    f(s.as_str());
                }
            }
        }
    }

    fn estimated_heap_bytes(&self) -> usize {
        match self {
            Self::Binary(items) => items.len() * 32,
            Self::Strings(items) => {
                items.capacity() * std::mem::size_of::<String>()
                    + items.iter().map(|s| s.capacity()).sum::<usize>()
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum L1Storage {
    Sparse(BTreeMap<u16, CompactColdEntry>),
    Dense {
        entries: Box<[CompactColdEntry; PAGES_PER_L1_DIR as usize]>,
        len: u16,
    },
}

impl Default for L1Storage {
    fn default() -> Self {
        Self::Sparse(BTreeMap::new())
    }
}

impl L1Storage {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Sparse(map) => map.len(),
            Self::Dense { len, .. } => usize::from(*len),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    fn get(&self, offset: u16) -> Option<&CompactColdEntry> {
        match self {
            Self::Sparse(map) => map.get(&offset),
            Self::Dense { entries, .. } => {
                let entry = &entries[usize::from(offset)];
                entry.is_present().then_some(entry)
            }
        }
    }

    fn insert(&mut self, offset: u16, entry: CompactColdEntry) -> Option<CompactColdEntry> {
        match self {
            Self::Sparse(map) => {
                let prev = map.insert(offset, entry);
                if map.len() >= DENSE_PROMOTE_THRESHOLD {
                    let mut dense = vec![CompactColdEntry::default(); PAGES_PER_L1_DIR as usize]
                        .into_boxed_slice();
                    let len = map.len() as u16;
                    for (&idx, &e) in map.iter() {
                        dense[usize::from(idx)] = e;
                    }
                    let entries: Box<[CompactColdEntry; PAGES_PER_L1_DIR as usize]> = dense
                        .try_into()
                        .unwrap_or_else(|_| unreachable!("exact 4096-element slice"));
                    *self = Self::Dense { entries, len };
                }
                prev
            }
            Self::Dense { entries, len } => {
                let slot = &mut entries[usize::from(offset)];
                if slot.is_present() {
                    let prev = *slot;
                    *slot = entry;
                    Some(prev)
                } else {
                    *slot = entry;
                    *len += 1;
                    None
                }
            }
        }
    }

    fn remove(&mut self, offset: u16) -> Option<CompactColdEntry> {
        match self {
            Self::Sparse(map) => map.remove(&offset),
            Self::Dense { entries, len } => {
                let slot = &mut entries[usize::from(offset)];
                if !slot.is_present() {
                    return None;
                }
                let prev = *slot;
                *slot = CompactColdEntry::default();
                *len -= 1;
                if usize::from(*len) < DENSE_DEMOTE_THRESHOLD {
                    let mut map = BTreeMap::new();
                    for (idx, e) in entries.iter().enumerate() {
                        if e.is_present() {
                            map.insert(idx as u16, *e);
                        }
                    }
                    *self = Self::Sparse(map);
                }
                Some(prev)
            }
        }
    }

    fn for_each(&self, mut f: impl FnMut(u16, &CompactColdEntry)) {
        match self {
            Self::Sparse(map) => {
                for (&off, entry) in map {
                    f(off, entry);
                }
            }
            Self::Dense { entries, .. } => {
                for (idx, entry) in entries.iter().enumerate() {
                    if entry.is_present() {
                        f(idx as u16, entry);
                    }
                }
            }
        }
    }

    fn clear_has_packs(&mut self, offset: u16) {
        match self {
            Self::Sparse(map) => {
                if let Some(entry) = map.get_mut(&offset) {
                    entry.flags &= !FLAG_HAS_PACKS;
                }
            }
            Self::Dense { entries, .. } => {
                let slot = &mut entries[usize::from(offset)];
                if slot.is_present() {
                    slot.flags &= !FLAG_HAS_PACKS;
                }
            }
        }
    }

    fn estimated_heap_bytes(&self) -> usize {
        match self {
            Self::Sparse(map) => {
                // BTreeMap node overhead ~1.35x (u16 + CompactColdEntry)
                map.len() * (std::mem::size_of::<CompactColdEntry>() + 16)
            }
            Self::Dense { .. } => {
                PAGES_PER_L1_DIR as usize * std::mem::size_of::<CompactColdEntry>()
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct L1DirSlot {
    storage: L1Storage,
    /// Optional legacy inline pack summaries indexed by `page_offset = (page_id & 0xFFF) as u16`.
    /// Empty for every shard covered by `pack_shards`, keeping RAM O(L1 blocks) at 10B scale.
    pack_refs: BTreeMap<u16, CompactPacks>,
    /// Sharded compact binary pack summaries (`shard_id = page_id >> 6` -> `metadata/pr/<sha256>`),
    /// at most 64 entries per L1 block (~4 KiB/L1 block = ~2.4 MiB total at 10B inodes).
    pack_shards: BTreeMap<u64, String>,
    /// Rare fallback for non-64-hex digests (e.g. synthetic test strings).
    raw_digests: BTreeMap<u16, String>,
    inode_count: u64,
    logical_bytes: u64,
}

impl L1DirSlot {
    fn digest_for(&self, offset: u16, entry: &CompactColdEntry) -> String {
        if let Some(raw) = self.raw_digests.get(&offset) {
            raw.clone()
        } else {
            entry.digest_hex()
        }
    }

    fn cold_ref_for(&self, offset: u16, entry: &CompactColdEntry) -> ColdPageRef {
        let pack_digests = if entry.has_packs() {
            self.pack_refs
                .get(&offset)
                .map(CompactPacks::to_vec)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        ColdPageRef {
            digest: self.digest_for(offset, entry),
            compressed_len: entry.compressed_len,
            inode_count: entry.inode_count,
            logical_bytes: entry.logical_bytes,
            pack_digests,
        }
    }

    fn insert(&mut self, offset: u16, cold_ref: ColdPageRef) -> Option<ColdPageRef> {
        let (digest, raw_override) = match parse_digest_32(&cold_ref.digest) {
            Some(bytes) => (bytes, None),
            None => ([0u8; 32], Some(cold_ref.digest)),
        };
        let packs = CompactPacks::from_vec(cold_ref.pack_digests);
        let flags = FLAG_PRESENT | if packs.is_some() { FLAG_HAS_PACKS } else { 0 };
        let entry = CompactColdEntry {
            digest,
            logical_bytes: cold_ref.logical_bytes,
            compressed_len: cold_ref.compressed_len,
            inode_count: cold_ref.inode_count,
            flags,
        };
        let prev_ref = self
            .storage
            .get(offset)
            .copied()
            .map(|old| self.cold_ref_for(offset, &old));
        if let Some(old) = self.storage.insert(offset, entry) {
            self.inode_count -= u64::from(old.inode_count);
            self.logical_bytes -= old.logical_bytes;
        }
        self.inode_count += u64::from(entry.inode_count);
        self.logical_bytes += entry.logical_bytes;
        match packs {
            Some(p) => {
                self.pack_refs.insert(offset, p);
            }
            None => {
                self.pack_refs.remove(&offset);
            }
        }
        match raw_override {
            Some(raw) => {
                self.raw_digests.insert(offset, raw);
            }
            None => {
                self.raw_digests.remove(&offset);
            }
        }
        prev_ref
    }

    fn remove(&mut self, offset: u16) -> Option<ColdPageRef> {
        let old = self.storage.get(offset).copied()?;
        let prev = self.cold_ref_for(offset, &old);
        self.storage.remove(offset);
        self.pack_refs.remove(&offset);
        self.raw_digests.remove(&offset);
        self.inode_count -= u64::from(old.inode_count);
        self.logical_bytes -= old.logical_bytes;
        Some(prev)
    }

    fn clear_shard_inline_packs(&mut self, shard_id: u64) {
        let local_shard = (shard_id & ((1u64 << SHARDS_PER_L1_SHIFT) - 1)) as u16;
        let start_off = local_shard << PACK_SHARD_SHIFT;
        let end_off = start_off + (PACK_SHARD_PAGES as u16);
        let to_clear: Vec<u16> = self
            .pack_refs
            .range(start_off..end_off)
            .map(|(&off, _)| off)
            .collect();
        for off in to_clear {
            self.pack_refs.remove(&off);
            self.storage.clear_has_packs(off);
        }
    }

    fn estimated_memory_bytes(&self) -> usize {
        let packs_bytes: usize = self
            .pack_refs
            .values()
            .map(|p| p.estimated_heap_bytes() + std::mem::size_of::<CompactPacks>() + 16)
            .sum();
        let shards_bytes: usize = self
            .pack_shards
            .values()
            .map(|s| s.capacity() + std::mem::size_of::<u64>() + std::mem::size_of::<String>() + 24)
            .sum();
        let raw_bytes: usize = self
            .raw_digests
            .values()
            .map(|s| s.capacity() + std::mem::size_of::<String>() + 16)
            .sum();
        std::mem::size_of::<Self>()
            + self.storage.estimated_heap_bytes()
            + packs_bytes
            + shards_bytes
            + raw_bytes
    }
}

/// 2-level L1->L0 compact directory of all currently evicted cold inode pages.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ColdPageDirectory {
    dirs: BTreeMap<u64, Arc<L1DirSlot>>,
    total_pages: u64,
    total_inodes: u64,
    total_logical_bytes: u64,
}

impl ColdPageDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn dir_id_for_page(page_id: u64) -> u64 {
        page_id >> L1_DIR_SHIFT
    }

    #[inline]
    pub fn dir_id_for_shard(shard_id: u64) -> u64 {
        shard_id >> SHARDS_PER_L1_SHIFT
    }

    #[inline]
    pub fn offset_for_page(page_id: u64) -> u16 {
        (page_id & (PAGES_PER_L1_DIR - 1)) as u16
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.total_pages == 0
    }

    #[inline]
    pub fn page_count(&self) -> u64 {
        self.total_pages
    }

    #[inline]
    pub fn total_inodes(&self) -> u64 {
        self.total_inodes
    }

    #[inline]
    pub fn total_logical_bytes(&self) -> u64 {
        self.total_logical_bytes
    }

    #[inline]
    pub fn l1_block_count(&self) -> usize {
        self.dirs.len()
    }

    #[inline]
    pub fn contains_page(&self, page_id: u64) -> bool {
        let dir_id = Self::dir_id_for_page(page_id);
        let offset = Self::offset_for_page(page_id);
        self.dirs
            .get(&dir_id)
            .is_some_and(|slot| slot.storage.get(offset).is_some())
    }

    #[inline]
    pub fn page_digest(&self, page_id: u64) -> Option<String> {
        if self.total_pages == 0 {
            return None;
        }
        let dir_id = Self::dir_id_for_page(page_id);
        let offset = Self::offset_for_page(page_id);
        let slot = self.dirs.get(&dir_id)?;
        let entry = slot.storage.get(offset)?;
        Some(slot.digest_for(offset, entry))
    }

    pub fn get(&self, page_id: u64) -> Option<ColdPageRef> {
        let dir_id = Self::dir_id_for_page(page_id);
        let offset = Self::offset_for_page(page_id);
        let slot = self.dirs.get(&dir_id)?;
        let entry = slot.storage.get(offset)?;
        Some(slot.cold_ref_for(offset, entry))
    }

    pub fn insert(&mut self, page_id: u64, cold_ref: ColdPageRef) -> Option<ColdPageRef> {
        let dir_id = Self::dir_id_for_page(page_id);
        let offset = Self::offset_for_page(page_id);
        let new_inodes = u64::from(cold_ref.inode_count);
        let new_logical = cold_ref.logical_bytes;
        let slot_arc = self
            .dirs
            .entry(dir_id)
            .or_insert_with(|| Arc::new(L1DirSlot::default()));
        let slot = Arc::make_mut(slot_arc);
        let prev = slot.insert(offset, cold_ref);
        if let Some(ref old) = prev {
            self.total_inodes -= u64::from(old.inode_count);
            self.total_logical_bytes -= old.logical_bytes;
        } else {
            self.total_pages += 1;
        }
        self.total_inodes += new_inodes;
        self.total_logical_bytes += new_logical;
        prev
    }

    /// Fast bulk insert of a dense L0 entry with pre-decoded 32-byte digest and
    /// empty `pack_digests`, avoiding hex encode/decode overhead at 10B-inode scale.
    pub fn insert_compact_no_packs(
        &mut self,
        page_id: u64,
        digest: [u8; 32],
        compressed_len: u32,
        inode_count: u16,
        logical_bytes: u64,
    ) {
        let dir_id = Self::dir_id_for_page(page_id);
        let offset = Self::offset_for_page(page_id);
        let slot_arc = self
            .dirs
            .entry(dir_id)
            .or_insert_with(|| Arc::new(L1DirSlot::default()));
        let slot = Arc::make_mut(slot_arc);
        let entry = CompactColdEntry {
            digest,
            logical_bytes,
            compressed_len,
            inode_count,
            flags: FLAG_PRESENT,
        };
        if let Some(old) = slot.storage.insert(offset, entry) {
            slot.inode_count -= u64::from(old.inode_count);
            slot.logical_bytes -= old.logical_bytes;
            self.total_inodes -= u64::from(old.inode_count);
            self.total_logical_bytes -= old.logical_bytes;
        } else {
            self.total_pages += 1;
        }
        slot.pack_refs.remove(&offset);
        slot.raw_digests.remove(&offset);
        slot.inode_count += u64::from(inode_count);
        slot.logical_bytes += logical_bytes;
        self.total_inodes += u64::from(inode_count);
        self.total_logical_bytes += logical_bytes;
    }

    pub fn remove(&mut self, page_id: u64) -> Option<ColdPageRef> {
        let dir_id = Self::dir_id_for_page(page_id);
        let offset = Self::offset_for_page(page_id);
        let slot_arc = self.dirs.get_mut(&dir_id)?;
        let slot = Arc::make_mut(slot_arc);
        let prev = slot.remove(offset)?;
        self.total_pages -= 1;
        self.total_inodes -= u64::from(prev.inode_count);
        self.total_logical_bytes -= prev.logical_bytes;
        if slot.storage.is_empty() && slot.pack_shards.is_empty() {
            self.dirs.remove(&dir_id);
        }
        Some(prev)
    }

    pub fn clear(&mut self) {
        self.dirs.clear();
        self.total_pages = 0;
        self.total_inodes = 0;
        self.total_logical_bytes = 0;
    }

    pub fn dir_ids(&self) -> Vec<u64> {
        self.dirs.keys().copied().collect()
    }

    /// Materialize all cold page descriptors inside one L1 directory block.
    pub fn dir_entries(&self, dir_id: u64) -> BTreeMap<u64, ColdPageRef> {
        let mut out = BTreeMap::new();
        let Some(slot) = self.dirs.get(&dir_id) else {
            return out;
        };
        let base_page_id = dir_id << L1_DIR_SHIFT;
        slot.storage.for_each(|offset, entry| {
            out.insert(base_page_id + u64::from(offset), slot.cold_ref_for(offset, entry));
        });
        out
    }

    /// Materialize all cold page descriptors inside one L1 directory block with
    /// empty `pack_digests` for every page covered by `slot.pack_shards`, while
    /// preserving legacy inline `pack_digests` for any untouched legacy shard.
    pub fn dir_entries_lean(&self, dir_id: u64) -> BTreeMap<u64, ColdPageRef> {
        let mut out = BTreeMap::new();
        let Some(slot) = self.dirs.get(&dir_id) else {
            return out;
        };
        let base_page_id = dir_id << L1_DIR_SHIFT;
        slot.storage.for_each(|offset, entry| {
            let page_id = base_page_id + u64::from(offset);
            let shard_id = pack_shard_id_for_page(page_id);
            let cold_ref = if slot.pack_shards.contains_key(&shard_id) {
                ColdPageRef {
                    digest: slot.digest_for(offset, entry),
                    compressed_len: entry.compressed_len,
                    inode_count: entry.inode_count,
                    logical_bytes: entry.logical_bytes,
                    pack_digests: Vec::new(),
                }
            } else {
                slot.cold_ref_for(offset, entry)
            };
            out.insert(page_id, cold_ref);
        });
        out
    }

    /// Lookup the current `DTFSPR01` pack-summary shard digest for `shard_id`.
    pub fn pack_shard_digest(&self, shard_id: u64) -> Option<String> {
        let dir_id = Self::dir_id_for_shard(shard_id);
        self.dirs.get(&dir_id)?.pack_shards.get(&shard_id).cloned()
    }

    /// Return all `DTFSPR01` pack-summary shard refs (`shard_id -> pr_digest`) for `dir_id`.
    pub fn dir_pack_shards(&self, dir_id: u64) -> BTreeMap<u64, String> {
        self.dirs
            .get(&dir_id)
            .map(|slot| slot.pack_shards.clone())
            .unwrap_or_default()
    }

    /// Copy-on-write update of one `DTFSPR01` pack-summary shard ref. Also drops
    /// any legacy inline `pack_refs` in that shard so RAM stays strictly bounded.
    pub fn set_pack_shard(&mut self, shard_id: u64, digest: Option<String>) {
        let dir_id = Self::dir_id_for_shard(shard_id);
        match digest {
            Some(pr_digest) => {
                let slot_arc = self
                    .dirs
                    .entry(dir_id)
                    .or_insert_with(|| Arc::new(L1DirSlot::default()));
                let slot = Arc::make_mut(slot_arc);
                slot.pack_shards.insert(shard_id, pr_digest);
                slot.clear_shard_inline_packs(shard_id);
            }
            None => {
                if let Some(slot_arc) = self.dirs.get_mut(&dir_id) {
                    let slot = Arc::make_mut(slot_arc);
                    slot.pack_shards.remove(&shard_id);
                    slot.clear_shard_inline_packs(shard_id);
                    if slot.storage.is_empty() && slot.pack_shards.is_empty() {
                        self.dirs.remove(&dir_id);
                    }
                }
            }
        }
    }

    /// Return all live `(shard_id, pr_digest)` pack-summary shards across all L1 blocks
    /// (for `data-gc` and `metadata-gc`).
    pub fn all_pack_shard_digests(&self) -> Vec<(u64, String)> {
        let mut out = Vec::new();
        for slot in self.dirs.values() {
            for (&shard_id, digest) in &slot.pack_shards {
                out.push((shard_id, digest.clone()));
            }
        }
        out
    }

    /// Number of cold pages still holding legacy inline `pack_refs` in RAM.
    pub fn inline_pack_ref_count(&self) -> usize {
        self.dirs.values().map(|slot| slot.pack_refs.len()).sum()
    }

    /// Populate entries from a decoded `L1DirBlock` (during `DTFSC003` recovery).
    pub fn insert_l1_block(&mut self, block: &L1DirBlock) -> Result<()> {
        if block.v != VERSION_V3 {
            return Err(Error::new(
                libc::EIO,
                format!("unsupported L1 directory block version v{}", block.v),
            ));
        }
        for (&shard_id, pr_digest) in &block.pack_shards {
            if Self::dir_id_for_shard(shard_id) != block.dir_id {
                return Err(Error::new(
                    libc::EIO,
                    format!(
                        "pack shard {shard_id} does not belong to L1 dir block {}",
                        block.dir_id
                    ),
                ));
            }
            self.set_pack_shard(shard_id, Some(pr_digest.clone()));
        }
        for (&page_id, cold_ref) in &block.pages {
            if Self::dir_id_for_page(page_id) != block.dir_id {
                return Err(Error::new(
                    libc::EIO,
                    format!(
                        "page {page_id} does not belong to L1 dir block {}",
                        block.dir_id
                    ),
                ));
            }
            let shard_id = pack_shard_id_for_page(page_id);
            if block.pack_shards.contains_key(&shard_id) && !cold_ref.pack_digests.is_empty() {
                let mut lean = cold_ref.clone();
                lean.pack_digests.clear();
                self.insert(page_id, lean);
            } else {
                self.insert(page_id, cold_ref.clone());
            }
        }
        Ok(())
    }

    /// Visit every pack/chunk digest referenced by any cold page in this directory
    /// without touching BOS or local NVMe.
    pub fn for_each_pack_digest(&self, mut f: impl FnMut(&str)) {
        for slot in self.dirs.values() {
            for packs in slot.pack_refs.values() {
                packs.for_each(&mut f);
            }
        }
    }

    /// Visit every `(page_id, page_digest)` currently tracked as cold.
    pub fn for_each_page_digest(&self, mut f: impl FnMut(u64, String)) {
        for (&dir_id, slot) in &self.dirs {
            let base = dir_id << L1_DIR_SHIFT;
            slot.storage.for_each(|offset, entry| {
                f(base + u64::from(offset), slot.digest_for(offset, entry));
            });
        }
    }

    /// Estimated total memory footprint (inline + heap) of this directory in bytes.
    pub fn estimated_memory_bytes(&self) -> usize {
        let outer = std::mem::size_of::<Self>()
            + self.dirs.len() * (std::mem::size_of::<u64>() + std::mem::size_of::<Arc<L1DirSlot>>() + 24);
        let slots: usize = self
            .dirs
            .values()
            .map(|slot| slot.estimated_memory_bytes())
            .sum();
        outer + slots
    }
}
