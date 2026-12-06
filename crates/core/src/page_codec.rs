//! Compact cold inode page codec (`DTFSPG02` zstd for BOS, `DTFSLZ02` LZ4 for local NVMe),
//! with full backward-compatible decode support for legacy JSON `DTFSPG01` / `DTFSLZ01`.
//!
//! Each 4096-inode L0 page is encoded deterministically so identical page content
//! produces an identical SHA-256 content address (`metadata/pg/<digest>`).
//!
//! `DTFSPG02` (and legacy `DTFSPG01`) layout:
//! - `[0..8]`   magic `b"DTFSPG02"` (binary body) or legacy `b"DTFSPG01"` (JSON body)
//! - `[8..16]`  `page_id: u64` (LE)
//! - `[16..20]` `header_json_len: u32` (LE)
//! - `[20..24]` `uncompressed_len: u32` (LE)
//! - `[24..24+header_json_len]` JSON-encoded [`PageHeader`] (includes `pack_digests`
//!   so cold Data GC / tooling can inspect pack references without decompressing body)
//! - `[24+header_json_len..]` zstd level 3 compressed binary (`DTFSPG02`) or canonical
//!   JSON (`DTFSPG01`) `BTreeMap<u64, Arc<Inode>>`
//!
//! `DTFSLZ02` (and legacy `DTFSLZ01`) layout (local NVMe fast page cache):
//! - `[0..8]`   magic `b"DTFSLZ02"` (binary body) or legacy `b"DTFSLZ01"` (JSON body)
//! - `[8..16]`  `page_id: u64` (LE)
//! - `[16..24]` `xxh3_64` checksum over `[24..]` (LE)
//! - `[24..28]` `uncompressed_len: u32` (LE)
//! - `[28..]`   LZ4 block compressed binary (`DTFSLZ02`) or canonical JSON (`DTFSLZ01`)
//!   `BTreeMap<u64, Arc<Inode>>`

use crate::model::{
    Acl, DirCookies, Inode, Kind, PackedLocation, Stat, INODE_PAGE_MASK, INODE_PAGE_SHIFT,
    INODE_PAGE_SIZE,
};
use crate::storage::digest as sha256_hex;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;
use xxhash_rust::xxh3::xxh3_64;

/// Legacy V1 zstd cold page magic (JSON body, read-only backward compatibility).
pub const PAGE_MAGIC_V1: &[u8; 8] = b"DTFSPG01";
/// Current V2 zstd cold page magic (compact LE binary body).
pub const PAGE_MAGIC_V2: &[u8; 8] = b"DTFSPG02";
/// Legacy V1 local NVMe LZ4 page magic (JSON body, read-only backward compatibility).
pub const PAGE_LZ4_MAGIC_V1: &[u8; 8] = b"DTFSLZ01";
/// Current V2 local NVMe LZ4 page magic (compact LE binary body).
pub const PAGE_LZ4_MAGIC_V2: &[u8; 8] = b"DTFSLZ02";
/// Active write magic for zstd BOS cold pages (`DTFSPG02`).
pub const PAGE_ZSTD_MAGIC: &[u8; 8] = PAGE_MAGIC_V2;
/// Active write magic for local NVMe LZ4 cold pages (`DTFSLZ02`).
pub const PAGE_LZ4_MAGIC: &[u8; 8] = PAGE_LZ4_MAGIC_V2;
/// Log2 number of L0 pages per pack-summary shard (64 L0 pages = 262,144 inodes/shard;
/// 64 shards per 4,096-page L1 directory block).
pub const PACK_SHARD_SHIFT: u32 = 6;
/// Number of L0 pages covered by one pack-summary shard (64).
pub const PACK_SHARD_PAGES: u64 = 1u64 << PACK_SHARD_SHIFT;
/// Magic header for compact zstd binary pack-summary shard objects (`metadata/pr/<sha256>`).
pub const PACK_SHARD_MAGIC: &[u8; 8] = b"DTFSPR01";
const PACK_SHARD_BODY_VERSION: u8 = 1;
const PACK_SHARD_FIXED_HEADER_BYTES: usize = 20;
pub const PAGE_HEADER_VERSION: u8 = 1;
pub const PAGE_ZSTD_LEVEL: i32 = 3;
/// Hard safety cap on a single decompressed 4096-inode page payload (64 MiB).
pub const PAGE_DECODE_MAX_BYTES: usize = 64 << 20;
const ZSTD_FIXED_HEADER_BYTES: usize = 24;
const LZ4_FIXED_HEADER_BYTES: usize = 28;

const BIN_CODEC_VERSION_V1: u8 = 1;
const BIN_CODEC_VERSION_V2: u8 = 2;
const BIN_CODEC_VERSION: u8 = BIN_CODEC_VERSION_V2;
const BIN_HEADER_BYTES: usize = 5; // 1B version + 4B inode_count
const BIN_V2_INDEX_ENTRY_BYTES: usize = 6; // 2B ino_offset + 4B rel_byte_off
const MAX_INODES_PER_PAGE: usize = INODE_PAGE_SIZE as usize;
/// Fixed core bytes per encoded inode:
/// `mask(2) + kind(1) + 7*u64(56) + 4*u32(16) = 75`.
const MIN_INODE_BIN_BYTES: usize = 75;

const F_KEY_DIFFERS: u16 = 1 << 0;
const F_CUSTOM_ACL: u16 = 1 << 1;
const F_CHUNKS: u16 = 1 << 2;
const F_PACKED_CHUNKS: u16 = 1 << 3;
const F_CHUNK_VALID_LENS: u16 = 1 << 4;
const F_OVERLAYS: u16 = 1 << 5;
const F_OVERLAY_GROUPS: u16 = 1 << 6;
const F_CHILDREN: u16 = 1 << 7;
const F_DIR_COOKIES: u16 = 1 << 8;
const F_TARGET: u16 = 1 << 9;
const F_NAME: u16 = 1 << 10;
const F_XATTRS: u16 = 1 << 11;
const F_NONZERO_RDEV: u16 = 1 << 12;
const F_NONZERO_FLAGS: u16 = 1 << 13;
const F_NONDEFAULT_VERSION: u16 = 1 << 14;
const F_KNOWN_MASK: u16 = (1 << 15) - 1;

#[inline]
fn kind_to_u8(kind: &Kind) -> u8 {
    match kind {
        Kind::File => 0,
        Kind::Dir => 1,
        Kind::Symlink => 2,
        Kind::Fifo => 3,
        Kind::Socket => 4,
        Kind::Char => 5,
        Kind::Block => 6,
    }
}

#[inline]
fn u8_to_kind(tag: u8) -> Result<Kind> {
    match tag {
        0 => Ok(Kind::File),
        1 => Ok(Kind::Dir),
        2 => Ok(Kind::Symlink),
        3 => Ok(Kind::Fifo),
        4 => Ok(Kind::Socket),
        5 => Ok(Kind::Char),
        6 => Ok(Kind::Block),
        _ => Err(Error::new(
            libc::EIO,
            format!("invalid inode kind tag {tag} in binary cold page"),
        )),
    }
}

#[inline]
fn write_u32_len(out: &mut Vec<u8>, len: usize) -> Result<()> {
    let v = u32::try_from(len)
        .map_err(|_| Error::new(libc::EFBIG, "binary cold page length exceeds u32"))?;
    out.extend_from_slice(&v.to_le_bytes());
    Ok(())
}

#[inline]
fn write_str(out: &mut Vec<u8>, s: &str) -> Result<()> {
    write_u32_len(out, s.len())?;
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

#[inline]
fn write_u64_str_map(out: &mut Vec<u8>, map: &BTreeMap<u64, String>) -> Result<()> {
    write_u32_len(out, map.len())?;
    for (&k, v) in map {
        out.extend_from_slice(&k.to_le_bytes());
        write_str(out, v)?;
    }
    Ok(())
}

/// Encode one `(key, inode)` record into `out` in the compact Little-Endian
/// binary record format shared by `BIN_CODEC_VERSION` 1 and 2.
fn encode_one_inode_bin(out: &mut Vec<u8>, key: u64, inode: &Inode) -> Result<()> {
    let Inode {
        stat,
        acl,
        chunks,
        packed_chunks,
        chunk_valid_lens,
        overlays,
        overlay_groups,
        children,
        dir_cookies,
        target,
        parent,
        name,
        xattrs,
        generation,
        flags,
        version,
    } = inode;

    let Stat {
        ino,
        kind,
        size,
        mode,
        uid,
        gid,
        nlink,
        atime_ns,
        mtime_ns,
        ctime_ns,
        rdev,
    } = stat;

    let Acl {
        group_permissions,
        owner,
        group,
        mode: acl_mode,
        users,
        groups,
    } = acl;

    let custom_acl = group_permissions.is_some()
        || *owner != *uid
        || *group != *gid
        || *acl_mode != *mode
        || !users.is_empty()
        || !groups.is_empty();

    let mut mask: u16 = 0;
    if key != *ino {
        mask |= F_KEY_DIFFERS;
    }
    if custom_acl {
        mask |= F_CUSTOM_ACL;
    }
    if !chunks.is_empty() {
        mask |= F_CHUNKS;
    }
    if !packed_chunks.is_empty() {
        mask |= F_PACKED_CHUNKS;
    }
    if !chunk_valid_lens.is_empty() {
        mask |= F_CHUNK_VALID_LENS;
    }
    if !overlays.is_empty() {
        mask |= F_OVERLAYS;
    }
    if !overlay_groups.is_empty() {
        mask |= F_OVERLAY_GROUPS;
    }
    if !children.is_empty() {
        mask |= F_CHILDREN;
    }
    if dir_cookies.is_some() {
        mask |= F_DIR_COOKIES;
    }
    if !target.is_empty() {
        mask |= F_TARGET;
    }
    if !name.is_empty() {
        mask |= F_NAME;
    }
    if !xattrs.is_empty() {
        mask |= F_XATTRS;
    }
    if *rdev != 0 {
        mask |= F_NONZERO_RDEV;
    }
    if *flags != 0 {
        mask |= F_NONZERO_FLAGS;
    }
    if *version != 1 {
        mask |= F_NONDEFAULT_VERSION;
    }

    // Fixed core (MIN_INODE_BIN_BYTES = 75 bytes).
    out.extend_from_slice(&mask.to_le_bytes());
    out.push(kind_to_u8(kind));
    out.extend_from_slice(&ino.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&mode.to_le_bytes());
    out.extend_from_slice(&uid.to_le_bytes());
    out.extend_from_slice(&gid.to_le_bytes());
    out.extend_from_slice(&nlink.to_le_bytes());
    out.extend_from_slice(&atime_ns.to_le_bytes());
    out.extend_from_slice(&mtime_ns.to_le_bytes());
    out.extend_from_slice(&ctime_ns.to_le_bytes());
    out.extend_from_slice(&parent.to_le_bytes());
    out.extend_from_slice(&generation.to_le_bytes());

    if (mask & F_KEY_DIFFERS) != 0 {
        out.extend_from_slice(&key.to_le_bytes());
    }
    if (mask & F_NONZERO_RDEV) != 0 {
        out.extend_from_slice(&rdev.to_le_bytes());
    }
    if (mask & F_NONZERO_FLAGS) != 0 {
        out.extend_from_slice(&flags.to_le_bytes());
    }
    if (mask & F_NONDEFAULT_VERSION) != 0 {
        out.extend_from_slice(&version.to_le_bytes());
    }
    if (mask & F_CUSTOM_ACL) != 0 {
        match group_permissions {
            None => out.push(0),
            Some(gp) => {
                out.push(1);
                out.push(*gp);
            }
        }
        out.extend_from_slice(&owner.to_le_bytes());
        out.extend_from_slice(&group.to_le_bytes());
        out.extend_from_slice(&acl_mode.to_le_bytes());
        write_u32_len(out, users.len())?;
        for (&u, &perm) in users {
            out.extend_from_slice(&u.to_le_bytes());
            out.push(perm);
        }
        write_u32_len(out, groups.len())?;
        for (&g, &perm) in groups {
            out.extend_from_slice(&g.to_le_bytes());
            out.push(perm);
        }
    }
    if (mask & F_CHUNKS) != 0 {
        write_u64_str_map(out, chunks)?;
    }
    if (mask & F_PACKED_CHUNKS) != 0 {
        write_u32_len(out, packed_chunks.len())?;
        for (&chunk_idx, loc) in packed_chunks.iter() {
            let PackedLocation { pack, offset, len } = loc;
            out.extend_from_slice(&chunk_idx.to_le_bytes());
            write_str(out, pack)?;
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
        }
    }
    if (mask & F_CHUNK_VALID_LENS) != 0 {
        write_u32_len(out, chunk_valid_lens.len())?;
        for (&chunk_idx, &valid_len) in chunk_valid_lens.iter() {
            out.extend_from_slice(&chunk_idx.to_le_bytes());
            out.extend_from_slice(&valid_len.to_le_bytes());
        }
    }
    if (mask & F_OVERLAYS) != 0 {
        write_u64_str_map(out, overlays)?;
    }
    if (mask & F_OVERLAY_GROUPS) != 0 {
        write_u64_str_map(out, overlay_groups)?;
    }
    if (mask & F_CHILDREN) != 0 {
        write_u32_len(out, children.len())?;
        for (child_name, &child_ino) in children.iter() {
            write_str(out, child_name)?;
            out.extend_from_slice(&child_ino.to_le_bytes());
        }
    }
    if let Some(dc) = dir_cookies.as_ref() {
        let DirCookies {
            next,
            by_name,
            by_cookie: _,
            ordered: _,
        } = dc.as_ref();
        out.extend_from_slice(&next.to_le_bytes());
        write_u32_len(out, by_name.len())?;
        for (entry_name, &cookie) in by_name {
            write_str(out, entry_name)?;
            out.extend_from_slice(&cookie.to_le_bytes());
        }
    }
    if (mask & F_TARGET) != 0 {
        write_str(out, target)?;
    }
    if (mask & F_NAME) != 0 {
        write_str(out, name)?;
    }
    if (mask & F_XATTRS) != 0 {
        write_u32_len(out, xattrs.len())?;
        for (xk, xv) in xattrs {
            write_str(out, xk)?;
            write_u32_len(out, xv.len())?;
            out.extend_from_slice(xv);
        }
    }
    Ok(())
}

/// Deterministic, lossless indexed Little-Endian binary encoding (`BIN_CODEC_VERSION = 2`)
/// of a 4096-inode page map.
///
/// Layout:
/// - `[0]` `version: u8 = 2`
/// - `[1..5]` `inode_count: u32` (LE, `0..=4096`)
/// - `[5 .. 5 + inode_count * 6]` sorted offset index table: `inode_count` entries of
///   `(ino_offset: u16 LE, rel_byte_off: u32 LE)`, sorted strictly ascending by
///   `ino_offset = (key & INODE_PAGE_MASK) as u16`, with `rel_byte_off` relative to
///   `data_start = 5 + inode_count * 6`
/// - `[data_start ..]` compact LE binary inode records
pub(crate) fn encode_inodes_bin(inodes: &BTreeMap<u64, Arc<Inode>>) -> Result<Vec<u8>> {
    let count = inodes.len();
    if count > MAX_INODES_PER_PAGE {
        return Err(Error::new(
            libc::EINVAL,
            format!("inode page entry count {count} exceeds {MAX_INODES_PER_PAGE}"),
        ));
    }
    let index_bytes = count * BIN_V2_INDEX_ENTRY_BYTES;
    let data_start = BIN_HEADER_BYTES + index_bytes;
    let est = data_start
        .saturating_add(count.saturating_mul(256))
        .min(PAGE_DECODE_MAX_BYTES)
        .max(data_start);
    let mut out = Vec::with_capacity(est);
    out.push(BIN_CODEC_VERSION);
    write_u32_len(&mut out, count)?;
    out.resize(data_start, 0);

    let mut expected_page_id: Option<u64> = None;
    for (idx, (&key, inode)) in inodes.iter().enumerate() {
        let page_id = key >> INODE_PAGE_SHIFT;
        if let Some(prev) = expected_page_id {
            if prev != page_id {
                return Err(Error::new(
                    libc::EINVAL,
                    format!("inode {key} crosses page boundary ({page_id} != {prev})"),
                ));
            }
        } else {
            expected_page_id = Some(page_id);
        }
        let ino_off = (key & INODE_PAGE_MASK) as u16;
        let rel_off = u32::try_from(out.len() - data_start)
            .map_err(|_| Error::new(libc::EFBIG, "binary cold page offset exceeds u32"))?;
        let slot = BIN_HEADER_BYTES + idx * BIN_V2_INDEX_ENTRY_BYTES;
        out[slot..slot + 2].copy_from_slice(&ino_off.to_le_bytes());
        out[slot + 2..slot + 6].copy_from_slice(&rel_off.to_le_bytes());

        encode_one_inode_bin(&mut out, key, inode.as_ref())?;
        if out.len() > PAGE_DECODE_MAX_BYTES {
            return Err(Error::new(
                libc::EFBIG,
                "cold page binary payload exceeds page decode limit",
            ));
        }
    }
    Ok(out)
}

struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    #[inline]
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    #[inline]
    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        if len > self.remaining() {
            return Err(Error::new(libc::EIO, "truncated binary cold page"));
        }
        let start = self.pos;
        self.pos += len;
        Ok(&self.buf[start..self.pos])
    }

    #[inline]
    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    #[inline]
    fn read_u16(&mut self) -> Result<u16> {
        let s = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    #[inline]
    fn read_u32(&mut self) -> Result<u32> {
        let s = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    #[inline]
    fn read_u64(&mut self) -> Result<u64> {
        let s = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    #[inline]
    fn read_count(&mut self, min_entry_bytes: usize) -> Result<usize> {
        let n = self.read_u32()? as usize;
        if n > PAGE_DECODE_MAX_BYTES || (min_entry_bytes > 0 && n > self.remaining() / min_entry_bytes) {
            return Err(Error::new(
                libc::EIO,
                "corrupt binary cold page: collection count exceeds payload bounds",
            ));
        }
        Ok(n)
    }

    #[inline]
    fn read_string(&mut self) -> Result<String> {
        let len = self.read_u32()? as usize;
        if len > PAGE_DECODE_MAX_BYTES {
            return Err(Error::new(
                libc::EIO,
                "corrupt binary cold page: string length exceeds limit",
            ));
        }
        let raw = self.read_bytes(len)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|e| Error::new(libc::EIO, format!("invalid utf8 in binary cold page: {e}")))
    }

    #[inline]
    fn read_vec_u8(&mut self) -> Result<Vec<u8>> {
        let len = self.read_u32()? as usize;
        if len > PAGE_DECODE_MAX_BYTES {
            return Err(Error::new(
                libc::EIO,
                "corrupt binary cold page: byte slice length exceeds limit",
            ));
        }
        Ok(self.read_bytes(len)?.to_vec())
    }

    fn read_u64_str_map(&mut self) -> Result<BTreeMap<u64, String>> {
        let count = self.read_count(12)?;
        let mut map = BTreeMap::new();
        for _ in 0..count {
            let k = self.read_u64()?;
            let v = self.read_string()?;
            if map.insert(k, v).is_some() {
                return Err(Error::new(
                    libc::EIO,
                    "corrupt binary cold page: duplicate u64 map key",
                ));
            }
        }
        Ok(map)
    }
}

/// Per-decode shared empty `Arc<BTreeMap<...>>` handles so decoded inodes
/// avoid redundant empty heap allocations with zero global atomic contention.
#[derive(Default)]
struct EmptyArcs {
    u64_str: Arc<BTreeMap<u64, String>>,
    packed: Arc<BTreeMap<u64, PackedLocation>>,
    valid_lens: Arc<BTreeMap<u64, u32>>,
    children: Arc<BTreeMap<String, u64>>,
}

fn decode_one_inode_bin(r: &mut BinReader<'_>, empty: &EmptyArcs) -> Result<(u64, Arc<Inode>)> {
    let mask = r.read_u16()?;
    if (mask & !F_KNOWN_MASK) != 0 {
        return Err(Error::new(
            libc::EIO,
            format!("unknown flag bit in binary cold page inode mask 0x{mask:04x}"),
        ));
    }
    let kind = u8_to_kind(r.read_u8()?)?;
    let ino = r.read_u64()?;
    let size = r.read_u64()?;
    let mode = r.read_u32()?;
    let uid = r.read_u32()?;
    let gid = r.read_u32()?;
    let nlink = r.read_u32()?;
    let atime_ns = r.read_u64()?;
    let mtime_ns = r.read_u64()?;
    let ctime_ns = r.read_u64()?;
    let parent = r.read_u64()?;
    let generation = r.read_u64()?;

    let key = if (mask & F_KEY_DIFFERS) != 0 {
        r.read_u64()?
    } else {
        ino
    };
    let rdev = if (mask & F_NONZERO_RDEV) != 0 {
        r.read_u32()?
    } else {
        0
    };
    let flags = if (mask & F_NONZERO_FLAGS) != 0 {
        r.read_u32()?
    } else {
        0
    };
    let version = if (mask & F_NONDEFAULT_VERSION) != 0 {
        r.read_u32()?
    } else {
        1
    };

    let acl = if (mask & F_CUSTOM_ACL) != 0 {
        let group_permissions = match r.read_u8()? {
            0 => None,
            1 => Some(r.read_u8()?),
            tag => {
                return Err(Error::new(
                    libc::EIO,
                    format!("invalid acl group_permissions tag {tag}"),
                ));
            }
        };
        let owner = r.read_u32()?;
        let group = r.read_u32()?;
        let acl_mode = r.read_u32()?;
        let users_len = r.read_count(5)?;
        let mut users = BTreeMap::new();
        for _ in 0..users_len {
            let u = r.read_u32()?;
            let perm = r.read_u8()?;
            if users.insert(u, perm).is_some() {
                return Err(Error::new(
                    libc::EIO,
                    "corrupt binary cold page: duplicate acl user key",
                ));
            }
        }
        let groups_len = r.read_count(5)?;
        let mut groups = BTreeMap::new();
        for _ in 0..groups_len {
            let g = r.read_u32()?;
            let perm = r.read_u8()?;
            if groups.insert(g, perm).is_some() {
                return Err(Error::new(
                    libc::EIO,
                    "corrupt binary cold page: duplicate acl group key",
                ));
            }
        }
        Acl {
            group_permissions,
            owner,
            group,
            mode: acl_mode,
            users,
            groups,
        }
    } else {
        Acl {
            group_permissions: None,
            owner: uid,
            group: gid,
            mode,
            users: BTreeMap::new(),
            groups: BTreeMap::new(),
        }
    };

    let chunks = if (mask & F_CHUNKS) != 0 {
        Arc::new(r.read_u64_str_map()?)
    } else {
        Arc::clone(&empty.u64_str)
    };

    let packed_chunks = if (mask & F_PACKED_CHUNKS) != 0 {
        let n = r.read_count(20)?;
        let mut map = BTreeMap::new();
        for _ in 0..n {
            let chunk_idx = r.read_u64()?;
            let pack = r.read_string()?;
            let offset = r.read_u32()?;
            let len = r.read_u32()?;
            if map
                .insert(chunk_idx, PackedLocation { pack, offset, len })
                .is_some()
            {
                return Err(Error::new(
                    libc::EIO,
                    "corrupt binary cold page: duplicate packed_chunks key",
                ));
            }
        }
        Arc::new(map)
    } else {
        Arc::clone(&empty.packed)
    };

    let chunk_valid_lens = if (mask & F_CHUNK_VALID_LENS) != 0 {
        let n = r.read_count(12)?;
        let mut map = BTreeMap::new();
        for _ in 0..n {
            let chunk_idx = r.read_u64()?;
            let valid_len = r.read_u32()?;
            if map.insert(chunk_idx, valid_len).is_some() {
                return Err(Error::new(
                    libc::EIO,
                    "corrupt binary cold page: duplicate chunk_valid_lens key",
                ));
            }
        }
        Arc::new(map)
    } else {
        Arc::clone(&empty.valid_lens)
    };

    let overlays = if (mask & F_OVERLAYS) != 0 {
        Arc::new(r.read_u64_str_map()?)
    } else {
        Arc::clone(&empty.u64_str)
    };

    let overlay_groups = if (mask & F_OVERLAY_GROUPS) != 0 {
        Arc::new(r.read_u64_str_map()?)
    } else {
        Arc::clone(&empty.u64_str)
    };

    let children = if (mask & F_CHILDREN) != 0 {
        let n = r.read_count(12)?;
        let mut map = BTreeMap::new();
        for _ in 0..n {
            let child_name = r.read_string()?;
            let child_ino = r.read_u64()?;
            if map.insert(child_name, child_ino).is_some() {
                return Err(Error::new(
                    libc::EIO,
                    "corrupt binary cold page: duplicate child name",
                ));
            }
        }
        Arc::new(map)
    } else {
        Arc::clone(&empty.children)
    };

    let dir_cookies = if (mask & F_DIR_COOKIES) != 0 {
        let next = r.read_u64()?;
        let n = r.read_count(12)?;
        let mut by_name = BTreeMap::new();
        for _ in 0..n {
            let entry_name = r.read_string()?;
            let cookie = r.read_u64()?;
            if by_name.insert(entry_name, cookie).is_some() {
                return Err(Error::new(
                    libc::EIO,
                    "corrupt binary cold page: duplicate dir_cookies name",
                ));
            }
        }
        Some(Arc::new(DirCookies {
            next,
            by_name,
            by_cookie: BTreeMap::new(),
            ordered: false,
        }))
    } else {
        None
    };

    let target = if (mask & F_TARGET) != 0 {
        r.read_string()?
    } else {
        String::new()
    };

    let name = if (mask & F_NAME) != 0 {
        r.read_string()?
    } else {
        String::new()
    };

    let xattrs = if (mask & F_XATTRS) != 0 {
        let n = r.read_count(8)?;
        let mut map = BTreeMap::new();
        for _ in 0..n {
            let xk = r.read_string()?;
            let xv = r.read_vec_u8()?;
            if map.insert(xk, xv).is_some() {
                return Err(Error::new(
                    libc::EIO,
                    "corrupt binary cold page: duplicate xattr key",
                ));
            }
        }
        map
    } else {
        BTreeMap::new()
    };

    let inode = Inode {
        stat: Stat {
            ino,
            kind,
            size,
            mode,
            uid,
            gid,
            nlink,
            atime_ns,
            mtime_ns,
            ctime_ns,
            rdev,
        },
        acl,
        chunks,
        packed_chunks,
        chunk_valid_lens,
        overlays,
        overlay_groups,
        children,
        dir_cookies,
        target,
        parent,
        name,
        xattrs,
        generation,
        flags,
        version,
    };
    Ok((key, Arc::new(inode)))
}

fn parse_v2_header(buf: &[u8]) -> Result<(usize, usize)> {
    if buf.len() > PAGE_DECODE_MAX_BYTES {
        return Err(Error::new(
            libc::EIO,
            "binary cold page payload exceeds decode limit",
        ));
    }
    if buf.len() < BIN_HEADER_BYTES {
        return Err(Error::new(libc::EIO, "truncated binary cold page"));
    }
    if buf[0] != BIN_CODEC_VERSION_V2 {
        return Err(Error::new(
            libc::EIO,
            format!("unsupported binary v2 cold page codec version {}", buf[0]),
        ));
    }
    let count = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if count > MAX_INODES_PER_PAGE {
        return Err(Error::new(
            libc::EIO,
            format!(
                "corrupt binary v2 cold page: inode count {count} exceeds {MAX_INODES_PER_PAGE}"
            ),
        ));
    }
    let data_start = BIN_HEADER_BYTES + count * BIN_V2_INDEX_ENTRY_BYTES;
    if data_start > buf.len() {
        return Err(Error::new(
            libc::EIO,
            "truncated binary v2 cold page index table",
        ));
    }
    let data_len = buf.len() - data_start;
    if count == 0 {
        if data_len != 0 {
            return Err(Error::new(
                libc::EIO,
                "trailing bytes in empty binary cold page",
            ));
        }
        return Ok((0, data_start));
    }
    if count > data_len / MIN_INODE_BIN_BYTES {
        return Err(Error::new(
            libc::EIO,
            "corrupt binary cold page: collection count exceeds payload bounds",
        ));
    }
    Ok((count, data_start))
}

#[inline]
fn read_v2_index_entry(buf: &[u8], idx: usize) -> (u16, usize) {
    let p = BIN_HEADER_BYTES + idx * BIN_V2_INDEX_ENTRY_BYTES;
    let ino_off = u16::from_le_bytes([buf[p], buf[p + 1]]);
    let rel_off = u32::from_le_bytes([buf[p + 2], buf[p + 3], buf[p + 4], buf[p + 5]]) as usize;
    (ino_off, rel_off)
}

fn validate_v2_index(buf: &[u8]) -> Result<(usize, usize)> {
    let (count, data_start) = parse_v2_header(buf)?;
    if count == 0 {
        return Ok((0, data_start));
    }
    let data_len = buf.len() - data_start;
    let mut prev_ino_off: Option<u16> = None;
    let mut prev_rel_off = 0usize;
    for idx in 0..count {
        let (ino_off, rel_off) = read_v2_index_entry(buf, idx);
        if usize::from(ino_off) >= MAX_INODES_PER_PAGE {
            return Err(Error::new(
                libc::EIO,
                format!("corrupt binary v2 index: ino_offset {ino_off} out of range"),
            ));
        }
        if rel_off > data_len {
            return Err(Error::new(
                libc::EIO,
                "corrupt binary v2 index: record offset out of bounds",
            ));
        }
        if let Some(prev) = prev_ino_off {
            if ino_off <= prev {
                return Err(Error::new(
                    libc::EIO,
                    "corrupt binary v2 index: non-ascending ino_offset",
                ));
            }
            if rel_off < prev_rel_off {
                return Err(Error::new(
                    libc::EIO,
                    "corrupt binary v2 index: non-monotonic record offset",
                ));
            }
        } else if rel_off != 0 {
            return Err(Error::new(
                libc::EIO,
                "corrupt binary v2 index: first record offset must be 0",
            ));
        }
        prev_ino_off = Some(ino_off);
        prev_rel_off = rel_off;
    }
    Ok((count, data_start))
}

fn decode_inodes_bin_v1(bytes: &[u8]) -> Result<BTreeMap<u64, Arc<Inode>>> {
    let mut r = BinReader::new(bytes);
    let codec_v = r.read_u8()?;
    if codec_v != BIN_CODEC_VERSION_V1 {
        return Err(Error::new(
            libc::EIO,
            format!("unsupported binary v1 cold page codec version {codec_v}"),
        ));
    }
    let count = r.read_count(MIN_INODE_BIN_BYTES)?;
    let mut inodes = BTreeMap::new();
    if count == 0 {
        if r.remaining() != 0 {
            return Err(Error::new(
                libc::EIO,
                "trailing bytes in empty binary cold page",
            ));
        }
        return Ok(inodes);
    }

    let empty = EmptyArcs::default();
    for _ in 0..count {
        let (key, inode) = decode_one_inode_bin(&mut r, &empty)?;
        if inodes.insert(key, inode).is_some() {
            return Err(Error::new(
                libc::EIO,
                "corrupt binary cold page: duplicate inode key",
            ));
        }
    }

    if r.remaining() != 0 {
        return Err(Error::new(
            libc::EIO,
            "trailing bytes in binary cold page",
        ));
    }
    Ok(inodes)
}

fn decode_inodes_bin_v2(bytes: &[u8]) -> Result<BTreeMap<u64, Arc<Inode>>> {
    let (count, data_start) = validate_v2_index(bytes)?;
    let mut inodes = BTreeMap::new();
    if count == 0 {
        return Ok(inodes);
    }
    let data_len = bytes.len() - data_start;
    let empty = EmptyArcs::default();
    for idx in 0..count {
        let (ino_off, rel_start) = read_v2_index_entry(bytes, idx);
        let rel_end = if idx + 1 < count {
            read_v2_index_entry(bytes, idx + 1).1
        } else {
            data_len
        };
        let rec = &bytes[data_start + rel_start..data_start + rel_end];
        let mut r = BinReader::new(rec);
        let (key, inode) = decode_one_inode_bin(&mut r, &empty)?;
        if r.remaining() != 0 {
            return Err(Error::new(
                libc::EIO,
                "trailing bytes in binary v2 inode record",
            ));
        }
        if (key & INODE_PAGE_MASK) as u16 != ino_off {
            return Err(Error::new(
                libc::EIO,
                format!(
                    "corrupt binary v2 index: entry offset {ino_off} does not match inode key {key}"
                ),
            ));
        }
        if inodes.insert(key, inode).is_some() {
            return Err(Error::new(
                libc::EIO,
                "corrupt binary cold page: duplicate inode key",
            ));
        }
    }
    Ok(inodes)
}

fn decode_single_inode_v2(
    page_id: u64,
    buf: &[u8],
    target_ino: u64,
) -> Result<Option<Arc<Inode>>> {
    let (count, data_start) = parse_v2_header(buf)?;
    if count == 0 {
        return Ok(None);
    }
    let data_len = buf.len() - data_start;
    let target_off = (target_ino & INODE_PAGE_MASK) as u16;
    let mut lo = 0usize;
    let mut hi = count;
    let mut found_idx: Option<usize> = None;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (mid_ino_off, mid_rel_off) = read_v2_index_entry(buf, mid);
        if usize::from(mid_ino_off) >= MAX_INODES_PER_PAGE || mid_rel_off > data_len {
            return Err(Error::new(
                libc::EIO,
                "corrupt binary v2 index: entry out of bounds",
            ));
        }
        if mid == 0 && mid_rel_off != 0 {
            return Err(Error::new(
                libc::EIO,
                "corrupt binary v2 index: first record offset must be 0",
            ));
        }
        match mid_ino_off.cmp(&target_off) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                found_idx = Some(mid);
                break;
            }
        }
    }
    let Some(idx) = found_idx else {
        return Ok(None);
    };
    let (ino_off, rel_start) = read_v2_index_entry(buf, idx);
    let rel_end = if idx + 1 < count {
        let (next_ino_off, next_rel_off) = read_v2_index_entry(buf, idx + 1);
        if next_ino_off <= ino_off || next_rel_off > data_len || next_rel_off < rel_start {
            return Err(Error::new(
                libc::EIO,
                "corrupt binary v2 index: invalid record slice bounds",
            ));
        }
        next_rel_off
    } else {
        data_len
    };
    if idx > 0 {
        let (prev_ino_off, prev_rel_off) = read_v2_index_entry(buf, idx - 1);
        if prev_ino_off >= ino_off || prev_rel_off > rel_start {
            return Err(Error::new(
                libc::EIO,
                "corrupt binary v2 index: invalid predecessor bounds",
            ));
        }
    }
    let rec = &buf[data_start + rel_start..data_start + rel_end];
    let mut r = BinReader::new(rec);
    let empty = EmptyArcs::default();
    let (key, inode) = decode_one_inode_bin(&mut r, &empty)?;
    if r.remaining() != 0 {
        return Err(Error::new(
            libc::EIO,
            "trailing bytes in binary v2 inode record",
        ));
    }
    if (key >> INODE_PAGE_SHIFT) != page_id || key != target_ino {
        return Err(Error::new(
            libc::EIO,
            format!("binary v2 index key mismatch: expected {target_ino}, decoded {key}"),
        ));
    }
    Ok(Some(inode))
}

/// Bounds-checked Little-Endian binary decoder for `DTFSPG02` / `DTFSLZ02` bodies.
///
/// Supports both `BIN_CODEC_VERSION = 2` (indexed) and legacy `BIN_CODEC_VERSION = 1`.
/// Shares per-page empty `Arc<BTreeMap<...>>` handles across inodes in the same
/// decoded page to cut small-object heap allocations by ~80% with zero global
/// atomic contention.
pub(crate) fn decode_inodes_bin(bytes: &[u8]) -> Result<BTreeMap<u64, Arc<Inode>>> {
    if bytes.len() > PAGE_DECODE_MAX_BYTES {
        return Err(Error::new(
            libc::EIO,
            "binary cold page payload exceeds decode limit",
        ));
    }
    if bytes.is_empty() {
        return Err(Error::new(libc::EIO, "truncated binary cold page"));
    }
    match bytes[0] {
        BIN_CODEC_VERSION_V2 => decode_inodes_bin_v2(bytes),
        BIN_CODEC_VERSION_V1 => decode_inodes_bin_v1(bytes),
        codec_v => Err(Error::new(
            libc::EIO,
            format!("unsupported binary cold page codec version {codec_v}"),
        )),
    }
}

/// Decompressed cold page payload ready for either O(log N) single-inode point
/// reads (`decode_single_inode_from_body`) or full-page promotion
/// (`decode_inodes_from_body`), and zero-decode NVMe write-through
/// (`encode_page_lz4_from_body`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedPageBody {
    /// Binary body (`DTFSPG02` / `DTFSLZ02`, `BIN_CODEC_VERSION` 2 or legacy 1).
    Binary(Vec<u8>),
    /// Legacy canonical JSON body (`DTFSPG01` / `DTFSLZ01`).
    Json(Vec<u8>),
}

impl DecodedPageBody {
    #[inline]
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Binary(buf) | Self::Json(buf) => buf.as_slice(),
        }
    }
}

/// Content-addressed descriptor of one persisted 4096-inode cold page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdPageRef {
    /// Hex SHA-256 of canonical BOS object `metadata/pg/<digest>`.
    pub digest: String,
    /// Compressed object size in bytes on BOS.
    pub compressed_len: u32,
    /// Exact live inode count in this page (`0..=4096`).
    pub inode_count: u16,
    /// Sum of `stat.size` across `Kind::File` inodes in this page for O(1) statfs/boot.
    pub logical_bytes: u64,
    /// Deduplicated BOS pack/chunk digests referenced by inodes in this page
    /// (typically 4–16 packs per 4096 small files), enabling cold Data GC without
    /// downloading or deserializing cold pages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pack_digests: Vec<String>,
}

/// Uncompressed small metadata header embedded at the front of every
/// `DTFSPG01` / `DTFSPG02` page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageHeader {
    pub v: u8,
    pub page_id: u64,
    pub inode_count: u16,
    pub logical_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pack_digests: Vec<String>,
}

/// Canonical BOS object key for an L0 cold inode page (`metadata/pg/<digest>`).
pub fn page_object_key(digest: &str) -> String {
    format!("metadata/pg/{digest}")
}

/// Canonical BOS object key for an L1 page directory block (`metadata/pd/<digest>`).
pub fn dir_block_object_key(digest: &str) -> String {
    format!("metadata/pd/{digest}")
}

/// Shard identifier for a given L0 page (`page_id >> PACK_SHARD_SHIFT`).
#[inline]
pub fn pack_shard_id_for_page(page_id: u64) -> u64 {
    page_id >> PACK_SHARD_SHIFT
}

/// Canonical BOS object key for a sharded pack-digest summary (`metadata/pr/<digest>`).
pub fn pack_shard_object_key(digest: &str) -> String {
    format!("metadata/pr/{digest}")
}

#[inline]
fn parse_lower_hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s.as_bytes(), &mut out).ok()?;
    Some(out)
}

/// Encode a sharded compact binary zstd pack-summary object (`DTFSPR01`) covering
/// up to [`PACK_SHARD_PAGES`] (64) L0 pages belonging to `shard_id`.
///
/// Pages with empty digest lists are omitted and per-page digests are sorted and
/// deduplicated deterministically so identical logical pack sets always hash to
/// the exact same SHA-256 content address (`metadata/pr/<sha256>`).
///
/// Envelope:
/// - `[0..8]`   magic `b"DTFSPR01"`
/// - `[8..16]`  `shard_id: u64` (LE)
/// - `[16..20]` `uncompressed_len: u32` (LE)
/// - `[20..]`   zstd compressed binary body (`version=1`, `page_count`, per-page
///   `(page_id, hex_count, raw32[hex_count], other_count, other_strings...)`)
pub fn encode_pack_shard(
    shard_id: u64,
    pages: &BTreeMap<u64, Vec<String>>,
) -> Result<(Vec<u8>, String)> {
    if pages.len() > PACK_SHARD_PAGES as usize {
        return Err(Error::new(
            libc::EINVAL,
            format!(
                "pack shard {shard_id} page count {} exceeds {PACK_SHARD_PAGES}",
                pages.len()
            ),
        ));
    }
    let mut non_empty_count = 0usize;
    let mut est_bytes = 5usize;
    for (&page_id, digests) in pages {
        if pack_shard_id_for_page(page_id) != shard_id {
            return Err(Error::new(
                libc::EINVAL,
                format!("page {page_id} does not belong to pack shard {shard_id}"),
            ));
        }
        if !digests.is_empty() {
            non_empty_count += 1;
            est_bytes = est_bytes
                .saturating_add(16)
                .saturating_add(digests.len().saturating_mul(32));
        }
    }
    let mut body = Vec::with_capacity(est_bytes.min(PAGE_DECODE_MAX_BYTES));
    body.push(PACK_SHARD_BODY_VERSION);
    write_u32_len(&mut body, non_empty_count)?;

    let mut raw32: Vec<[u8; 32]> = Vec::new();
    let mut other: Vec<&str> = Vec::new();
    for (&page_id, digests) in pages {
        if digests.is_empty() {
            continue;
        }
        raw32.clear();
        other.clear();
        for d in digests {
            if let Some(raw) = parse_lower_hex_32(d) {
                raw32.push(raw);
            } else {
                other.push(d.as_str());
            }
        }
        raw32.sort_unstable();
        raw32.dedup();
        other.sort_unstable();
        other.dedup();

        body.extend_from_slice(&page_id.to_le_bytes());
        write_u32_len(&mut body, raw32.len())?;
        for raw in &raw32 {
            body.extend_from_slice(raw);
        }
        write_u32_len(&mut body, other.len())?;
        for s in &other {
            write_str(&mut body, s)?;
        }
        if body.len() > PAGE_DECODE_MAX_BYTES {
            return Err(Error::new(
                libc::EFBIG,
                "DTFSPR01 pack shard binary payload exceeds decode limit",
            ));
        }
    }

    let uncompressed_len = u32::try_from(body.len()).map_err(|_| {
        Error::new(
            libc::EFBIG,
            "DTFSPR01 pack shard uncompressed length exceeds u32",
        )
    })?;
    let compressed = zstd::bulk::compress(&body, PAGE_ZSTD_LEVEL)
        .map_err(|e| Error::new(libc::EIO, format!("zstd pack shard compress failed: {e}")))?;

    let mut out = Vec::with_capacity(PACK_SHARD_FIXED_HEADER_BYTES + compressed.len());
    out.extend_from_slice(PACK_SHARD_MAGIC);
    out.extend_from_slice(&shard_id.to_le_bytes());
    out.extend_from_slice(&uncompressed_len.to_le_bytes());
    out.extend_from_slice(&compressed);

    let digest = sha256_hex(&out);
    Ok((out, digest))
}

fn decompress_pack_shard(bytes: &[u8], expected_digest: Option<&str>) -> Result<(u64, Vec<u8>)> {
    if bytes.len() < PACK_SHARD_FIXED_HEADER_BYTES || &bytes[..8] != PACK_SHARD_MAGIC {
        return Err(Error::new(
            libc::EIO,
            "invalid DTFSPR01 pack shard magic",
        ));
    }
    if let Some(expected) = expected_digest {
        if sha256_hex(bytes) != expected {
            return Err(Error::new(
                libc::EIO,
                "DTFSPR01 pack shard SHA-256 checksum mismatch",
            ));
        }
    }
    let shard_id = u64::from_le_bytes(bytes[8..16].try_into().expect("fixed slice"));
    let uncompressed_len =
        u32::from_le_bytes(bytes[16..20].try_into().expect("fixed slice")) as usize;
    if uncompressed_len > PAGE_DECODE_MAX_BYTES {
        return Err(Error::new(
            libc::ENOMEM,
            "DTFSPR01 pack shard uncompressed payload exceeds limit",
        ));
    }
    let body = zstd::bulk::decompress(&bytes[PACK_SHARD_FIXED_HEADER_BYTES..], uncompressed_len)
        .map_err(|e| Error::new(libc::EIO, format!("zstd pack shard decompress failed: {e}")))?;
    if body.len() != uncompressed_len {
        return Err(Error::new(
            libc::EIO,
            "DTFSPR01 pack shard decompressed length mismatch",
        ));
    }
    Ok((shard_id, body))
}

/// Decode a `DTFSPR01` pack-summary shard into `(shard_id, BTreeMap<page_id, Vec<String>>)`,
/// verifying magic, optional SHA-256 digest, version, bounds, ascending page ownership,
/// and exact byte consumption.
pub fn decode_pack_shard(
    bytes: &[u8],
    expected_digest: Option<&str>,
) -> Result<(u64, BTreeMap<u64, Vec<String>>)> {
    let (shard_id, body) = decompress_pack_shard(bytes, expected_digest)?;
    let mut r = BinReader::new(&body);
    let version = r.read_u8()?;
    if version != PACK_SHARD_BODY_VERSION {
        return Err(Error::new(
            libc::EIO,
            format!("unsupported DTFSPR01 pack shard body version {version}"),
        ));
    }
    let page_count = r.read_u32()? as usize;
    if page_count > PACK_SHARD_PAGES as usize {
        return Err(Error::new(
            libc::EIO,
            format!(
                "corrupt DTFSPR01 pack shard: page count {page_count} exceeds {PACK_SHARD_PAGES}"
            ),
        ));
    }
    let mut out = BTreeMap::new();
    let mut prev_page_id: Option<u64> = None;
    for _ in 0..page_count {
        let page_id = r.read_u64()?;
        if pack_shard_id_for_page(page_id) != shard_id {
            return Err(Error::new(
                libc::EIO,
                format!("corrupt DTFSPR01 pack shard: page {page_id} outside shard {shard_id}"),
            ));
        }
        if let Some(prev) = prev_page_id {
            if page_id <= prev {
                return Err(Error::new(
                    libc::EIO,
                    "corrupt DTFSPR01 pack shard: non-ascending page_id",
                ));
            }
        }
        prev_page_id = Some(page_id);
        let hex_count = r.read_count(32)?;
        let raw_slice = r.read_bytes(hex_count * 32)?;
        let other_count = r.read_count(4)?;
        let mut digests = Vec::with_capacity(hex_count + other_count);
        for chunk in raw_slice.chunks_exact(32) {
            digests.push(hex::encode(chunk));
        }
        for _ in 0..other_count {
            digests.push(r.read_string()?);
        }
        out.insert(page_id, digests);
    }
    if r.remaining() != 0 {
        return Err(Error::new(
            libc::EIO,
            "trailing bytes in DTFSPR01 pack shard",
        ));
    }
    Ok((shard_id, out))
}

/// Fast streaming visitor over all pack digests in a `DTFSPR01` shard without
/// allocating an intermediate `BTreeMap<u64, Vec<String>>` or per-digest `String`s.
pub fn visit_pack_shard_digests(
    bytes: &[u8],
    expected_digest: Option<&str>,
    mut on_digest: impl FnMut(&str),
) -> Result<u64> {
    let (shard_id, body) = decompress_pack_shard(bytes, expected_digest)?;
    let mut r = BinReader::new(&body);
    let version = r.read_u8()?;
    if version != PACK_SHARD_BODY_VERSION {
        return Err(Error::new(
            libc::EIO,
            format!("unsupported DTFSPR01 pack shard body version {version}"),
        ));
    }
    let page_count = r.read_u32()? as usize;
    if page_count > PACK_SHARD_PAGES as usize {
        return Err(Error::new(
            libc::EIO,
            format!(
                "corrupt DTFSPR01 pack shard: page count {page_count} exceeds {PACK_SHARD_PAGES}"
            ),
        ));
    }
    let mut prev_page_id: Option<u64> = None;
    let mut hex_buf = [0u8; 64];
    for _ in 0..page_count {
        let page_id = r.read_u64()?;
        if pack_shard_id_for_page(page_id) != shard_id {
            return Err(Error::new(
                libc::EIO,
                format!("corrupt DTFSPR01 pack shard: page {page_id} outside shard {shard_id}"),
            ));
        }
        if let Some(prev) = prev_page_id {
            if page_id <= prev {
                return Err(Error::new(
                    libc::EIO,
                    "corrupt DTFSPR01 pack shard: non-ascending page_id",
                ));
            }
        }
        prev_page_id = Some(page_id);
        let hex_count = r.read_count(32)?;
        let raw_slice = r.read_bytes(hex_count * 32)?;
        for chunk in raw_slice.chunks_exact(32) {
            hex::encode_to_slice(chunk, &mut hex_buf)
                .map_err(|e| Error::new(libc::EIO, format!("hex encode failed: {e}")))?;
            let s = std::str::from_utf8(&hex_buf)
                .map_err(|e| Error::new(libc::EIO, format!("invalid hex utf8: {e}")))?;
            on_digest(s);
        }
        let other_count = r.read_count(4)?;
        for _ in 0..other_count {
            let len = r.read_u32()? as usize;
            if len > PAGE_DECODE_MAX_BYTES {
                return Err(Error::new(
                    libc::EIO,
                    "corrupt DTFSPR01 pack shard: string length exceeds limit",
                ));
            }
            let raw = r.read_bytes(len)?;
            let s = std::str::from_utf8(raw).map_err(|e| {
                Error::new(
                    libc::EIO,
                    format!("invalid utf8 in DTFSPR01 pack shard: {e}"),
                )
            })?;
            on_digest(s);
        }
    }
    if r.remaining() != 0 {
        return Err(Error::new(
            libc::EIO,
            "trailing bytes in DTFSPR01 pack shard",
        ));
    }
    Ok(shard_id)
}

/// Fast zero-overhead collector for `data-gc`: inserts all pack digests from a
/// verified `DTFSPR01` shard directly into `out` without allocating an
/// intermediate `BTreeMap<u64, Vec<String>>`.
pub fn decode_pack_shard_digests_into(
    bytes: &[u8],
    expected_digest: Option<&str>,
    out: &mut HashSet<String>,
) -> Result<u64> {
    visit_pack_shard_digests(bytes, expected_digest, |d| {
        if !out.contains(d) {
            out.insert(d.to_owned());
        }
    })
}

/// Compute summary counters (`inode_count`, `logical_bytes`, deduplicated `pack_digests`)
/// for a 4096-inode page.
pub fn summarize_page(inodes: &BTreeMap<u64, Arc<Inode>>) -> Result<(u16, u64, Vec<String>)> {
    let inode_count = u16::try_from(inodes.len())
        .map_err(|_| Error::new(libc::EFBIG, "inode page entry count exceeds u16"))?;
    let mut logical_bytes = 0u64;
    let mut packs = BTreeSet::new();
    for inode in inodes.values() {
        if inode.stat.kind == Kind::File {
            logical_bytes = logical_bytes
                .checked_add(inode.stat.size)
                .ok_or_else(|| Error::new(libc::EOVERFLOW, "cold page logical_bytes overflow"))?;
        }
        for (chunk_idx, chunk_digest) in inode.chunks.iter() {
            if let Some(loc) = inode.packed_chunks.get(chunk_idx) {
                packs.insert(loc.pack.clone());
            } else {
                packs.insert(chunk_digest.clone());
            }
        }
        for overlay_digest in inode.overlays.values().chain(inode.overlay_groups.values()) {
            packs.insert(overlay_digest.clone());
        }
    }
    Ok((inode_count, logical_bytes, packs.into_iter().collect()))
}

/// Encode a 4096-inode page with magic `DTFSPG02` (compact LE binary body)
/// and zstd level 3 compression.
pub fn encode_page_zstd(
    page_id: u64,
    inodes: &BTreeMap<u64, Arc<Inode>>,
) -> Result<(Vec<u8>, ColdPageRef)> {
    for &ino in inodes.keys() {
        if (ino >> INODE_PAGE_SHIFT) != page_id {
            return Err(Error::new(
                libc::EINVAL,
                format!("inode {ino} does not belong to page {page_id}"),
            ));
        }
    }
    let (inode_count, logical_bytes, pack_digests) = summarize_page(inodes)?;
    let header = PageHeader {
        v: PAGE_HEADER_VERSION,
        page_id,
        inode_count,
        logical_bytes,
        pack_digests: pack_digests.clone(),
    };
    let header_json = serde_json::to_vec(&header)?;
    let header_len = u32::try_from(header_json.len())
        .map_err(|_| Error::new(libc::EFBIG, "cold page header exceeds u32"))?;

    let body_bin = encode_inodes_bin(inodes)?;
    if body_bin.len() > PAGE_DECODE_MAX_BYTES {
        return Err(Error::new(
            libc::EFBIG,
            "cold page binary payload exceeds page decode limit",
        ));
    }
    let uncompressed_len = u32::try_from(body_bin.len())
        .map_err(|_| Error::new(libc::EFBIG, "cold page uncompressed length exceeds u32"))?;
    let compressed = zstd::bulk::compress(&body_bin, PAGE_ZSTD_LEVEL)
        .map_err(|e| Error::new(libc::EIO, format!("zstd page compress failed: {e}")))?;

    let total_len = ZSTD_FIXED_HEADER_BYTES
        .checked_add(header_json.len())
        .and_then(|n| n.checked_add(compressed.len()))
        .ok_or_else(|| Error::new(libc::EFBIG, "cold page encoded size overflow"))?;
    let compressed_len = u32::try_from(total_len)
        .map_err(|_| Error::new(libc::EFBIG, "cold page encoded length exceeds u32"))?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(PAGE_MAGIC_V2);
    out.extend_from_slice(&page_id.to_le_bytes());
    out.extend_from_slice(&header_len.to_le_bytes());
    out.extend_from_slice(&uncompressed_len.to_le_bytes());
    out.extend_from_slice(&header_json);
    out.extend_from_slice(&compressed);

    let digest = sha256_hex(&out);
    Ok((
        out,
        ColdPageRef {
            digest,
            compressed_len,
            inode_count,
            logical_bytes,
            pack_digests,
        },
    ))
}

/// Parse only the `DTFSPG01` or `DTFSPG02` header without decompressing the zstd inode body.
pub fn decode_page_header_zstd(bytes: &[u8]) -> Result<PageHeader> {
    if bytes.len() < ZSTD_FIXED_HEADER_BYTES {
        return Err(Error::new(libc::EIO, "invalid DTFSPG01/DTFSPG02 cold page magic"));
    }
    let magic = &bytes[..8];
    if magic != PAGE_MAGIC_V2 && magic != PAGE_MAGIC_V1 {
        return Err(Error::new(libc::EIO, "invalid DTFSPG01/DTFSPG02 cold page magic"));
    }
    let page_id = u64::from_le_bytes(bytes[8..16].try_into().expect("fixed slice"));
    let header_len = u32::from_le_bytes(bytes[16..20].try_into().expect("fixed slice")) as usize;
    let header_end = ZSTD_FIXED_HEADER_BYTES
        .checked_add(header_len)
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| Error::new(libc::EIO, "truncated DTFSPG cold page header"))?;
    let header: PageHeader = serde_json::from_slice(&bytes[ZSTD_FIXED_HEADER_BYTES..header_end])
        .map_err(|e| Error::new(libc::EIO, format!("corrupt DTFSPG header: {e}")))?;
    if header.v != PAGE_HEADER_VERSION || header.page_id != page_id {
        return Err(Error::new(
            libc::EIO,
            "mismatched DTFSPG header version or page_id",
        ));
    }
    Ok(header)
}

/// Decompress a `DTFSPG02` (binary) or legacy `DTFSPG01` (JSON) zstd cold page
/// once without decoding all 4,096 inodes, verifying magic, optional SHA-256
/// digest, header consistency, and (for binary V2) index table integrity.
pub fn decompress_page_zstd(
    bytes: &[u8],
    expected_digest: Option<&str>,
) -> Result<(u64, PageHeader, DecodedPageBody)> {
    if bytes.len() < ZSTD_FIXED_HEADER_BYTES {
        return Err(Error::new(
            libc::EIO,
            "invalid DTFSPG01/DTFSPG02 cold page magic",
        ));
    }
    let is_v2 = match &bytes[..8] {
        m if m == PAGE_MAGIC_V2 => true,
        m if m == PAGE_MAGIC_V1 => false,
        _ => {
            return Err(Error::new(
                libc::EIO,
                "invalid DTFSPG01/DTFSPG02 cold page magic",
            ))
        }
    };
    if let Some(expected) = expected_digest {
        if sha256_hex(bytes) != expected {
            return Err(Error::new(
                libc::EIO,
                "DTFSPG cold page SHA-256 checksum mismatch",
            ));
        }
    }
    let page_id = u64::from_le_bytes(bytes[8..16].try_into().expect("fixed slice"));
    let header_len = u32::from_le_bytes(bytes[16..20].try_into().expect("fixed slice")) as usize;
    let uncompressed_len =
        u32::from_le_bytes(bytes[20..24].try_into().expect("fixed slice")) as usize;
    if uncompressed_len > PAGE_DECODE_MAX_BYTES {
        return Err(Error::new(
            libc::ENOMEM,
            "DTFSPG uncompressed payload exceeds limit",
        ));
    }
    let header_end = ZSTD_FIXED_HEADER_BYTES
        .checked_add(header_len)
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| Error::new(libc::EIO, "truncated DTFSPG cold page header"))?;
    let header: PageHeader = serde_json::from_slice(&bytes[ZSTD_FIXED_HEADER_BYTES..header_end])
        .map_err(|e| Error::new(libc::EIO, format!("corrupt DTFSPG header: {e}")))?;
    if header.v != PAGE_HEADER_VERSION || header.page_id != page_id {
        return Err(Error::new(
            libc::EIO,
            "mismatched DTFSPG header version or page_id",
        ));
    }
    let body = zstd::bulk::decompress(&bytes[header_end..], uncompressed_len)
        .map_err(|e| Error::new(libc::EIO, format!("zstd page decompress failed: {e}")))?;
    if body.len() != uncompressed_len {
        return Err(Error::new(
            libc::EIO,
            "DTFSPG decompressed length mismatch",
        ));
    }
    if is_v2 {
        if body.is_empty() {
            return Err(Error::new(libc::EIO, "truncated binary cold page"));
        }
        match body[0] {
            BIN_CODEC_VERSION_V2 => {
                let (count, _) = validate_v2_index(&body)?;
                if count != usize::from(header.inode_count) {
                    return Err(Error::new(
                        libc::EIO,
                        "DTFSPG inode count does not match header",
                    ));
                }
            }
            BIN_CODEC_VERSION_V1 => {
                if body.len() < BIN_HEADER_BYTES {
                    return Err(Error::new(libc::EIO, "truncated binary cold page"));
                }
                let count = u32::from_le_bytes([body[1], body[2], body[3], body[4]]) as usize;
                if count != usize::from(header.inode_count) {
                    return Err(Error::new(
                        libc::EIO,
                        "DTFSPG inode count does not match header",
                    ));
                }
            }
            v => {
                return Err(Error::new(
                    libc::EIO,
                    format!("unsupported binary cold page codec version {v}"),
                ));
            }
        }
        Ok((page_id, header, DecodedPageBody::Binary(body)))
    } else {
        Ok((page_id, header, DecodedPageBody::Json(body)))
    }
}

/// Decompress a `DTFSLZ02` (binary) or legacy `DTFSLZ01` (JSON) local NVMe cached
/// page once without decoding all 4,096 inodes, verifying magic, `xxh3_64`
/// checksum, and (for binary V2) index table integrity.
pub fn decompress_page_lz4(bytes: &[u8]) -> Result<(u64, DecodedPageBody)> {
    if bytes.len() < LZ4_FIXED_HEADER_BYTES {
        return Err(Error::new(
            libc::EIO,
            "invalid DTFSLZ01/DTFSLZ02 cold page magic",
        ));
    }
    let is_v2 = match &bytes[..8] {
        m if m == PAGE_LZ4_MAGIC_V2 => true,
        m if m == PAGE_LZ4_MAGIC_V1 => false,
        _ => {
            return Err(Error::new(
                libc::EIO,
                "invalid DTFSLZ01/DTFSLZ02 cold page magic",
            ))
        }
    };
    let page_id = u64::from_le_bytes(bytes[8..16].try_into().expect("fixed slice"));
    let expected_hash = u64::from_le_bytes(bytes[16..24].try_into().expect("fixed slice"));
    if xxh3_64(&bytes[24..]) != expected_hash {
        return Err(Error::new(libc::EIO, "DTFSLZ xxh3_64 checksum mismatch"));
    }
    let uncompressed_len =
        u32::from_le_bytes(bytes[24..28].try_into().expect("fixed slice")) as usize;
    if uncompressed_len > PAGE_DECODE_MAX_BYTES {
        return Err(Error::new(
            libc::ENOMEM,
            "DTFSLZ uncompressed payload exceeds limit",
        ));
    }
    let body = lz4_flex::block::decompress(&bytes[28..], uncompressed_len)
        .map_err(|e| Error::new(libc::EIO, format!("LZ4 page decompress failed: {e}")))?;
    if body.len() != uncompressed_len {
        return Err(Error::new(
            libc::EIO,
            "DTFSLZ decompressed length mismatch",
        ));
    }
    if is_v2 {
        if body.is_empty() {
            return Err(Error::new(libc::EIO, "truncated binary cold page"));
        }
        match body[0] {
            BIN_CODEC_VERSION_V2 => {
                validate_v2_index(&body)?;
            }
            BIN_CODEC_VERSION_V1 => {
                if body.len() < BIN_HEADER_BYTES {
                    return Err(Error::new(libc::EIO, "truncated binary cold page"));
                }
            }
            v => {
                return Err(Error::new(
                    libc::EIO,
                    format!("unsupported binary cold page codec version {v}"),
                ));
            }
        }
        Ok((page_id, DecodedPageBody::Binary(body)))
    } else {
        Ok((page_id, DecodedPageBody::Json(body)))
    }
}

/// Compress an already-decompressed [`DecodedPageBody`] straight into `DTFSLZ02`
/// (for `Binary`) or `DTFSLZ01` (for `Json`) with `xxh3_64` checksum so a BOS
/// cold point-read miss can write through to local NVMe LZ4 cache without
/// decoding or re-encoding 4,096 inodes.
pub fn encode_page_lz4_from_body(page_id: u64, body: &DecodedPageBody) -> Result<Vec<u8>> {
    let (magic, raw) = match body {
        DecodedPageBody::Binary(buf) => (PAGE_LZ4_MAGIC_V2, buf.as_slice()),
        DecodedPageBody::Json(buf) => (PAGE_LZ4_MAGIC_V1, buf.as_slice()),
    };
    if raw.len() > PAGE_DECODE_MAX_BYTES {
        return Err(Error::new(
            libc::EFBIG,
            "LZ4 cold page payload exceeds limit",
        ));
    }
    let uncompressed_len = u32::try_from(raw.len())
        .map_err(|_| Error::new(libc::EFBIG, "LZ4 page uncompressed length exceeds u32"))?;
    let compressed = lz4_flex::block::compress(raw);
    let mut out = Vec::with_capacity(LZ4_FIXED_HEADER_BYTES + compressed.len());
    out.extend_from_slice(magic);
    out.extend_from_slice(&page_id.to_le_bytes());
    out.extend_from_slice(&[0u8; 8]); // xxh3_64 placeholder
    out.extend_from_slice(&uncompressed_len.to_le_bytes());
    out.extend_from_slice(&compressed);
    let checksum = xxh3_64(&out[24..]);
    out[16..24].copy_from_slice(&checksum.to_le_bytes());
    Ok(out)
}

/// Decode all inodes from a decompressed [`DecodedPageBody`] (handling V2
/// indexed binary, legacy V1 binary, and legacy JSON) and verify every inode
/// belongs to `page_id`.
pub fn decode_inodes_from_body(
    page_id: u64,
    body: &DecodedPageBody,
) -> Result<BTreeMap<u64, Arc<Inode>>> {
    let inodes: BTreeMap<u64, Arc<Inode>> = match body {
        DecodedPageBody::Binary(buf) => decode_inodes_bin(buf)?,
        DecodedPageBody::Json(buf) => serde_json::from_slice(buf)
            .map_err(|e| Error::new(libc::EIO, format!("corrupt legacy JSON cold page: {e}")))?,
    };
    for &ino in inodes.keys() {
        if (ino >> INODE_PAGE_SHIFT) != page_id {
            return Err(Error::new(
                libc::EIO,
                format!("cold page inode {ino} outside page {page_id}"),
            ));
        }
    }
    Ok(inodes)
}

/// O(log N) single-inode point decode from a decompressed [`DecodedPageBody`].
///
/// For `DecodedPageBody::Binary` with `BIN_CODEC_VERSION = 2`, binary-searches
/// the 6-byte sorted offset index and decodes ONLY `target_ino`. For legacy V1
/// binary or JSON bodies, falls back cleanly to full-page decode and lookup.
pub fn decode_single_inode_from_body(
    page_id: u64,
    body: &DecodedPageBody,
    target_ino: u64,
) -> Result<Option<Arc<Inode>>> {
    if (target_ino >> INODE_PAGE_SHIFT) != page_id {
        return Ok(None);
    }
    match body {
        DecodedPageBody::Binary(buf) => {
            if buf.is_empty() {
                return Err(Error::new(libc::EIO, "truncated binary cold page"));
            }
            match buf[0] {
                BIN_CODEC_VERSION_V2 => decode_single_inode_v2(page_id, buf, target_ino),
                BIN_CODEC_VERSION_V1 => {
                    let mut map = decode_inodes_from_body(page_id, body)?;
                    Ok(map.remove(&target_ino))
                }
                v => Err(Error::new(
                    libc::EIO,
                    format!("unsupported binary cold page codec version {v}"),
                )),
            }
        }
        DecodedPageBody::Json(_) => {
            let mut map = decode_inodes_from_body(page_id, body)?;
            Ok(map.remove(&target_ino))
        }
    }
}

/// Convenience wrapper: decompress an LZ4 cold page (`DTFSLZ02` or legacy
/// `DTFSLZ01`) and decode ONLY `target_ino`.
pub fn decode_single_inode_lz4(bytes: &[u8], target_ino: u64) -> Result<Option<Arc<Inode>>> {
    let (page_id, body) = decompress_page_lz4(bytes)?;
    decode_single_inode_from_body(page_id, &body, target_ino)
}

/// Decode a `DTFSPG02` (binary) or legacy `DTFSPG01` (JSON) zstd cold page,
/// verifying magic, optional SHA-256 digest, header consistency, and inode page ownership.
pub fn decode_page_zstd(
    bytes: &[u8],
    expected_digest: Option<&str>,
) -> Result<(u64, BTreeMap<u64, Arc<Inode>>)> {
    let (page_id, header, body) = decompress_page_zstd(bytes, expected_digest)?;
    let inodes = decode_inodes_from_body(page_id, &body)?;
    if inodes.len() != usize::from(header.inode_count) {
        return Err(Error::new(
            libc::EIO,
            "DTFSPG inode count does not match header",
        ));
    }
    Ok((page_id, inodes))
}

/// Encode a 4096-inode page with magic `DTFSLZ02` (compact LE binary body),
/// `xxh3_64` checksum, and LZ4 block compression for fast local NVMe page cache reads.
pub fn encode_page_lz4(page_id: u64, inodes: &BTreeMap<u64, Arc<Inode>>) -> Result<Vec<u8>> {
    for &ino in inodes.keys() {
        if (ino >> INODE_PAGE_SHIFT) != page_id {
            return Err(Error::new(
                libc::EINVAL,
                format!("inode {ino} does not belong to page {page_id}"),
            ));
        }
    }
    let body_bin = encode_inodes_bin(inodes)?;
    encode_page_lz4_from_body(page_id, &DecodedPageBody::Binary(body_bin))
}

/// Decode a `DTFSLZ02` (binary) or legacy `DTFSLZ01` (JSON) local NVMe cached page,
/// verifying magic and `xxh3_64` checksum.
pub fn decode_page_lz4(bytes: &[u8]) -> Result<(u64, BTreeMap<u64, Arc<Inode>>)> {
    let (page_id, body) = decompress_page_lz4(bytes)?;
    let inodes = decode_inodes_from_body(page_id, &body)?;
    Ok((page_id, inodes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Identity, PackedLocation};
    use std::time::Instant;

    fn encode_legacy_v1_zstd(
        page_id: u64,
        inodes: &BTreeMap<u64, Arc<Inode>>,
    ) -> (Vec<u8>, ColdPageRef) {
        let (inode_count, logical_bytes, pack_digests) = summarize_page(inodes).unwrap();
        let header = PageHeader {
            v: PAGE_HEADER_VERSION,
            page_id,
            inode_count,
            logical_bytes,
            pack_digests: pack_digests.clone(),
        };
        let header_json = serde_json::to_vec(&header).unwrap();
        let body_json = serde_json::to_vec(inodes).unwrap();
        let compressed = zstd::bulk::compress(&body_json, PAGE_ZSTD_LEVEL).unwrap();
        let mut out =
            Vec::with_capacity(ZSTD_FIXED_HEADER_BYTES + header_json.len() + compressed.len());
        out.extend_from_slice(PAGE_MAGIC_V1);
        out.extend_from_slice(&page_id.to_le_bytes());
        out.extend_from_slice(&(header_json.len() as u32).to_le_bytes());
        out.extend_from_slice(&(body_json.len() as u32).to_le_bytes());
        out.extend_from_slice(&header_json);
        out.extend_from_slice(&compressed);
        let digest = sha256_hex(&out);
        let compressed_len = out.len() as u32;
        (
            out,
            ColdPageRef {
                digest,
                compressed_len,
                inode_count,
                logical_bytes,
                pack_digests,
            },
        )
    }

    fn encode_legacy_v1_lz4(page_id: u64, inodes: &BTreeMap<u64, Arc<Inode>>) -> Vec<u8> {
        let body_json = serde_json::to_vec(inodes).unwrap();
        let compressed = lz4_flex::block::compress(&body_json);
        let mut out = Vec::with_capacity(LZ4_FIXED_HEADER_BYTES + compressed.len());
        out.extend_from_slice(PAGE_LZ4_MAGIC_V1);
        out.extend_from_slice(&page_id.to_le_bytes());
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&(body_json.len() as u32).to_le_bytes());
        out.extend_from_slice(&compressed);
        let checksum = xxh3_64(&out[24..]);
        out[16..24].copy_from_slice(&checksum.to_le_bytes());
        out
    }

    #[test]
    fn zstd_and_lz4_page_round_trip_with_pack_summary_and_corruption_checks() {
        let id = Identity::root();
        let mut page = BTreeMap::new();
        let pack_a = "a".repeat(64);
        let pack_b = "b".repeat(64);
        let standalone = "c".repeat(64);
        for i in 0..32u64 {
            let ino = (2 << INODE_PAGE_SHIFT) + i;
            let mut node = Inode::new(ino, Kind::File, 0o644, &id);
            node.name = format!("f-{i}");
            node.stat.size = 1024 + i;
            let chunk_hash = format!("{i:064x}");
            Arc::make_mut(&mut node.chunks).insert(0, chunk_hash);
            if i < 20 {
                Arc::make_mut(&mut node.packed_chunks).insert(
                    0,
                    PackedLocation {
                        pack: pack_a.clone(),
                        offset: (i as u32) * 2048,
                        len: (1024 + i) as u32,
                    },
                );
            } else if i < 31 {
                Arc::make_mut(&mut node.packed_chunks).insert(
                    0,
                    PackedLocation {
                        pack: pack_b.clone(),
                        offset: (i as u32) * 2048,
                        len: (1024 + i) as u32,
                    },
                );
            } else {
                Arc::make_mut(&mut node.chunks).insert(0, standalone.clone());
            }
            page.insert(ino, Arc::new(node));
        }

        let (encoded, cold_ref) = encode_page_zstd(2, &page).unwrap();
        assert!(encoded.starts_with(PAGE_MAGIC_V2));
        assert!(encoded.starts_with(PAGE_ZSTD_MAGIC));
        assert_eq!(cold_ref.inode_count, 32);
        assert_eq!(cold_ref.compressed_len as usize, encoded.len());
        let expected_logical: u64 = (0..32u64).map(|i| 1024 + i).sum();
        assert_eq!(cold_ref.logical_bytes, expected_logical);
        assert_eq!(
            cold_ref.pack_digests,
            vec![pack_a.clone(), pack_b.clone(), standalone.clone()]
        );
        assert_eq!(
            page_object_key(&cold_ref.digest),
            format!("metadata/pg/{}", cold_ref.digest)
        );
        assert_eq!(
            dir_block_object_key(&cold_ref.digest),
            format!("metadata/pd/{}", cold_ref.digest)
        );

        let hdr = decode_page_header_zstd(&encoded).unwrap();
        assert_eq!(hdr.page_id, 2);
        assert_eq!(hdr.inode_count, 32);
        assert_eq!(hdr.logical_bytes, expected_logical);
        assert_eq!(hdr.pack_digests, cold_ref.pack_digests);

        let (pid, decoded) = decode_page_zstd(&encoded, Some(&cold_ref.digest)).unwrap();
        assert_eq!(pid, 2);
        assert_eq!(decoded, page);

        // Digest mismatch rejected.
        let wrong_digest = "0".repeat(64);
        assert_eq!(
            decode_page_zstd(&encoded, Some(&wrong_digest))
                .unwrap_err()
                .code,
            libc::EIO
        );
        // Bit flip rejected.
        let mut corrupt = encoded.clone();
        *corrupt.last_mut().unwrap() ^= 0xFF;
        assert_eq!(
            decode_page_zstd(&corrupt, Some(&cold_ref.digest))
                .unwrap_err()
                .code,
            libc::EIO
        );

        // LZ4 fast path round-trip + corruption check.
        let lz4 = encode_page_lz4(2, &page).unwrap();
        assert!(lz4.starts_with(PAGE_LZ4_MAGIC_V2));
        assert!(lz4.starts_with(PAGE_LZ4_MAGIC));
        let (lz4_pid, lz4_decoded) = decode_page_lz4(&lz4).unwrap();
        assert_eq!(lz4_pid, 2);
        assert_eq!(lz4_decoded, page);

        let mut lz4_corrupt = lz4.clone();
        *lz4_corrupt.last_mut().unwrap() ^= 0x55;
        assert_eq!(decode_page_lz4(&lz4_corrupt).unwrap_err().code, libc::EIO);
    }

    #[test]
    fn binary_codec_v2_all_fields_round_trip_and_v1_backward_compat_and_bounds_checks() {
        let page_id = 7u64;
        let base = page_id << INODE_PAGE_SHIFT;
        let id = Identity {
            uid: 1001,
            gid: 2002,
            groups: vec![3003],
        };
        let all_kinds = [
            Kind::File,
            Kind::Dir,
            Kind::Symlink,
            Kind::Fifo,
            Kind::Socket,
            Kind::Char,
            Kind::Block,
        ];
        let mut orig: BTreeMap<u64, Arc<Inode>> = BTreeMap::new();
        for (idx, kind) in all_kinds.into_iter().enumerate() {
            let ino = base + idx as u64;
            let mut node = Inode::new(ino, kind.clone(), 0o2751, &id);
            node.stat.size = 123_456 + idx as u64 * 17;
            node.stat.uid = 1000 + idx as u32;
            node.stat.gid = 2000 + idx as u32;
            node.stat.nlink = 3 + idx as u32;
            node.stat.atime_ns = 1_700_000_000_000_000_001 + idx as u64;
            node.stat.mtime_ns = 1_700_000_000_000_000_101 + idx as u64;
            node.stat.ctime_ns = 1_700_000_000_000_000_201 + idx as u64;
            node.stat.rdev = if matches!(kind, Kind::Char | Kind::Block) {
                0x0001_0203 + idx as u32
            } else {
                0
            };

            // Populate custom ACL on odd indices (including edge value 0xFF) and default ACL on even.
            if idx % 2 == 1 {
                node.acl.group_permissions = Some(if idx == 1 { 0o7 } else { 0xFF });
                node.acl.owner = 5000 + idx as u32;
                node.acl.group = 6000 + idx as u32;
                node.acl.mode = 0o775;
                node.acl.users.insert(7001, 0o6);
                node.acl.users.insert(7002, 0o4);
                node.acl.groups.insert(8001, 0o5);
                node.acl.groups.insert(8002, 0o7);
            } else {
                node.acl.owner = node.stat.uid;
                node.acl.group = node.stat.gid;
                node.acl.mode = node.stat.mode;
            }

            Arc::make_mut(&mut node.chunks).insert(0, format!("{:064x}", 0x10 + idx));
            Arc::make_mut(&mut node.chunks).insert(3, format!("{:064x}", 0x20 + idx));
            Arc::make_mut(&mut node.packed_chunks).insert(
                0,
                PackedLocation {
                    pack: format!("{:064x}", 0xAA00 + idx),
                    offset: 4096 * (idx as u32 + 1),
                    len: 777 + idx as u32,
                },
            );
            Arc::make_mut(&mut node.chunk_valid_lens).insert(0, 512 + idx as u32);
            Arc::make_mut(&mut node.chunk_valid_lens).insert(3, 1024);
            Arc::make_mut(&mut node.overlays).insert(0, format!("{:064x}", 0xBB00 + idx));
            Arc::make_mut(&mut node.overlay_groups).insert(1, format!("{:064x}", 0xCC00 + idx));
            Arc::make_mut(&mut node.children).insert(format!("alpha-{idx}"), base + 100 + idx as u64);
            Arc::make_mut(&mut node.children).insert("中文-child".to_owned(), base + 200 + idx as u64);

            let mut by_name = BTreeMap::new();
            by_name.insert(format!("alpha-{idx}"), 10 + idx as u64);
            by_name.insert("中文-child".to_owned(), 20 + idx as u64);
            node.dir_cookies = Some(Arc::new(DirCookies {
                next: 42 + idx as u64,
                by_name,
                by_cookie: BTreeMap::new(),
                ordered: false,
            }));

            node.target = format!("../symlink-target-{idx}");
            node.parent = base.saturating_sub(1);
            node.name = format!("entry-{idx}-🚀");
            node.xattrs
                .insert("user.sha256".to_owned(), vec![0x00, 0xFF, 0x42, idx as u8]);
            node.xattrs.insert("security.selinux".to_owned(), Vec::new());
            node.generation = 99 + idx as u64;
            node.flags = if idx % 2 == 0 { 0xCAFE_BABE } else { 0 };
            node.version = if idx == 0 { 1 } else { 7 + idx as u32 };

            orig.insert(ino, Arc::new(node));
        }

        // 1. V2 zstd (`DTFSPG02`) + LZ4 (`DTFSLZ02`) exact lossless round-trip.
        let (v2_zstd, v2_ref) = encode_page_zstd(page_id, &orig).unwrap();
        assert!(v2_zstd.starts_with(PAGE_MAGIC_V2));
        let v2_hdr = decode_page_header_zstd(&v2_zstd).unwrap();
        assert_eq!(v2_hdr.page_id, page_id);
        assert_eq!(v2_hdr.inode_count, orig.len() as u16);
        let (dec_pid, dec_zstd) = decode_page_zstd(&v2_zstd, Some(&v2_ref.digest)).unwrap();
        assert_eq!(dec_pid, page_id);
        assert_eq!(dec_zstd, orig);

        let v2_lz4 = encode_page_lz4(page_id, &orig).unwrap();
        assert!(v2_lz4.starts_with(PAGE_LZ4_MAGIC_V2));
        let (dec_lz4_pid, dec_lz4) = decode_page_lz4(&v2_lz4).unwrap();
        assert_eq!(dec_lz4_pid, page_id);
        assert_eq!(dec_lz4, orig);

        // Determinism: encoding twice produces identical bytes & SHA-256.
        let (v2_zstd_again, v2_ref_again) = encode_page_zstd(page_id, &orig).unwrap();
        assert_eq!(v2_zstd, v2_zstd_again);
        assert_eq!(v2_ref.digest, v2_ref_again.digest);

        // Non-matching map key (`F_KEY_DIFFERS`) & empty page round-trip directly in binary codec.
        let mut diff_key_map = BTreeMap::new();
        let mut diff_node = Inode::new(base + 50, Kind::File, 0o600, &id);
        diff_node.name = "diff".to_owned();
        diff_key_map.insert(base + 51, Arc::new(diff_node));
        let diff_bin = encode_inodes_bin(&diff_key_map).unwrap();
        assert_eq!(decode_inodes_bin(&diff_bin).unwrap(), diff_key_map);

        let empty: BTreeMap<u64, Arc<Inode>> = BTreeMap::new();
        let (empty_zstd, empty_ref) = encode_page_zstd(page_id, &empty).unwrap();
        assert_eq!(
            decode_page_zstd(&empty_zstd, Some(&empty_ref.digest)).unwrap(),
            (page_id, empty.clone())
        );
        let empty_lz4 = encode_page_lz4(page_id, &empty).unwrap();
        assert_eq!(decode_page_lz4(&empty_lz4).unwrap(), (page_id, empty));

        // 2. Legacy V1 (`DTFSPG01` / `DTFSLZ01`) JSON payloads remain 100% readable.
        let (v1_zstd, v1_ref) = encode_legacy_v1_zstd(page_id, &orig);
        assert!(v1_zstd.starts_with(PAGE_MAGIC_V1));
        let v1_hdr = decode_page_header_zstd(&v1_zstd).unwrap();
        assert_eq!(v1_hdr.page_id, page_id);
        assert_eq!(v1_hdr.inode_count, orig.len() as u16);
        let (v1_pid, v1_decoded) = decode_page_zstd(&v1_zstd, Some(&v1_ref.digest)).unwrap();
        assert_eq!(v1_pid, page_id);
        assert_eq!(v1_decoded, orig);

        let v1_lz4 = encode_legacy_v1_lz4(page_id, &orig);
        assert!(v1_lz4.starts_with(PAGE_LZ4_MAGIC_V1));
        let (v1_lz4_pid, v1_lz4_decoded) = decode_page_lz4(&v1_lz4).unwrap();
        assert_eq!(v1_lz4_pid, page_id);
        assert_eq!(v1_lz4_decoded, orig);

        // 3. Bounds checks on corrupt binary payloads: must return EIO cleanly, never panic/OOM.
        let valid_bin = encode_inodes_bin(&orig).unwrap();
        assert_eq!(decode_inodes_bin(&[]).unwrap_err().code, libc::EIO);
        assert_eq!(decode_inodes_bin(&[99, 0, 0, 0, 0]).unwrap_err().code, libc::EIO);
        // Huge inode count claiming 0xFFFF_FFFF entries in a 5-byte buffer:
        assert_eq!(
            decode_inodes_bin(&[BIN_CODEC_VERSION, 0xFF, 0xFF, 0xFF, 0xFF])
                .unwrap_err()
                .code,
            libc::EIO
        );
        // Truncated valid payload at multiple cut points:
        for cut in [1, 4, 5, 10, 40, valid_bin.len() / 2, valid_bin.len() - 1] {
            assert_eq!(
                decode_inodes_bin(&valid_bin[..cut]).unwrap_err().code,
                libc::EIO,
                "truncated binary payload at byte {cut} must fail with EIO"
            );
        }
        // Trailing garbage byte rejected:
        let mut with_trailing = valid_bin.clone();
        with_trailing.push(0x00);
        assert_eq!(decode_inodes_bin(&with_trailing).unwrap_err().code, libc::EIO);
        // Unknown mask bit (bit 15) rejected:
        let data_start = BIN_HEADER_BYTES + orig.len() * BIN_V2_INDEX_ENTRY_BYTES;
        let mut bad_mask = valid_bin.clone();
        bad_mask[data_start + 1] |= 0x80;
        assert_eq!(decode_inodes_bin(&bad_mask).unwrap_err().code, libc::EIO);
        // Invalid Kind tag rejected:
        let mut bad_kind = valid_bin.clone();
        bad_kind[data_start + 2] = 99;
        assert_eq!(decode_inodes_bin(&bad_kind).unwrap_err().code, libc::EIO);
    }

    #[test]
    fn binary_codec_v2_4096_inode_page_size_and_speed_sanity() {
        let page_id = 42u64;
        let base = page_id << INODE_PAGE_SHIFT;
        let id = Identity::root();
        let packs: Vec<String> = (0..8u64).map(|p| format!("{:064x}", 0xDEAD_0000 + p)).collect();
        let mut page: BTreeMap<u64, Arc<Inode>> = BTreeMap::new();
        for i in 0..4096u64 {
            let ino = base + i;
            let mut node = Inode::new(ino, Kind::File, 0o644, &id);
            node.parent = 1 + (i % 64);
            node.name = format!("blob-{i:04}.dat");
            node.stat.size = 4096 + (i % 1024);
            Arc::make_mut(&mut node.chunks).insert(0, format!("{:064x}", ino * 2654435761));
            Arc::make_mut(&mut node.packed_chunks).insert(
                0,
                PackedLocation {
                    pack: packs[(i / 512) as usize].clone(),
                    offset: ((i % 512) as u32) * 4096,
                    len: node.stat.size as u32,
                },
            );
            page.insert(ino, Arc::new(node));
        }

        // Measure V1 JSON vs V2 Binary uncompressed, zstd, and LZ4.
        let t0 = Instant::now();
        let v1_json = serde_json::to_vec(&page).unwrap();
        let v1_json_enc = t0.elapsed();

        let t1 = Instant::now();
        let v2_bin = encode_inodes_bin(&page).unwrap();
        let v2_bin_enc = t1.elapsed();

        let t2 = Instant::now();
        let (v1_zstd, v1_ref) = encode_legacy_v1_zstd(page_id, &page);
        let v1_zstd_enc = t2.elapsed();

        let t3 = Instant::now();
        let (v2_zstd, v2_ref) = encode_page_zstd(page_id, &page).unwrap();
        let v2_zstd_enc = t3.elapsed();

        let t4 = Instant::now();
        let v1_lz4 = encode_legacy_v1_lz4(page_id, &page);
        let v1_lz4_enc = t4.elapsed();

        let t5 = Instant::now();
        let v2_lz4 = encode_page_lz4(page_id, &page).unwrap();
        let v2_lz4_enc = t5.elapsed();

        let t6 = Instant::now();
        let (_, v1_lz4_dec) = decode_page_lz4(&v1_lz4).unwrap();
        let v1_lz4_dec_dur = t6.elapsed();
        assert_eq!(v1_lz4_dec.len(), 4096);

        let t7 = Instant::now();
        let (_, v2_lz4_dec) = decode_page_lz4(&v2_lz4).unwrap();
        let v2_lz4_dec_dur = t7.elapsed();
        assert_eq!(v2_lz4_dec, page);

        let t8 = Instant::now();
        let (_, v1_zstd_dec) = decode_page_zstd(&v1_zstd, Some(&v1_ref.digest)).unwrap();
        let v1_zstd_dec_dur = t8.elapsed();
        assert_eq!(v1_zstd_dec.len(), 4096);

        let t9 = Instant::now();
        let (_, v2_zstd_dec) = decode_page_zstd(&v2_zstd, Some(&v2_ref.digest)).unwrap();
        let v2_zstd_dec_dur = t9.elapsed();
        assert_eq!(v2_zstd_dec, page);

        eprintln!(
            "4096-inode page codec benchmark:\n\
             \x20 raw:  V1_JSON={} B (enc={:?}) vs V2_BIN={} B (enc={:?})\n\
             \x20 zstd: DTFSPG01={} B (enc={:?}, dec={:?}) vs DTFSPG02={} B (enc={:?}, dec={:?})\n\
             \x20 lz4:  DTFSLZ01={} B (enc={:?}, dec={:?}) vs DTFSLZ02={} B (enc={:?}, dec={:?})",
            v1_json.len(),
            v1_json_enc,
            v2_bin.len(),
            v2_bin_enc,
            v1_zstd.len(),
            v1_zstd_enc,
            v1_zstd_dec_dur,
            v2_zstd.len(),
            v2_zstd_enc,
            v2_zstd_dec_dur,
            v1_lz4.len(),
            v1_lz4_enc,
            v1_lz4_dec_dur,
            v2_lz4.len(),
            v2_lz4_enc,
            v2_lz4_dec_dur,
        );

        // V2 binary must be dramatically more compact than V1 JSON both raw and LZ4-compressed.
        assert!(
            v2_bin.len() * 2 < v1_json.len(),
            "V2 binary ({}) should be < 50% of V1 JSON ({})",
            v2_bin.len(),
            v1_json.len()
        );
        assert!(
            v2_lz4.len() < v1_lz4.len(),
            "DTFSLZ02 ({}) should be smaller than DTFSLZ01 ({})",
            v2_lz4.len(),
            v1_lz4.len()
        );
        // Generous upper bound even in unoptimized debug builds (release is ~1ms).
        assert!(
            v2_lz4_dec_dur.as_millis() < 500,
            "DTFSLZ02 decode of 4096 inodes took unexpectedly long: {v2_lz4_dec_dur:?}"
        );
    }

    fn encode_legacy_bin_v1(inodes: &BTreeMap<u64, Arc<Inode>>) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(BIN_CODEC_VERSION_V1);
        write_u32_len(&mut out, inodes.len()).unwrap();
        for (&key, inode) in inodes {
            encode_one_inode_bin(&mut out, key, inode.as_ref()).unwrap();
        }
        out
    }

    fn wrap_bin_zstd(page_id: u64, inodes: &BTreeMap<u64, Arc<Inode>>, body: &[u8]) -> (Vec<u8>, ColdPageRef) {
        let (inode_count, logical_bytes, pack_digests) = summarize_page(inodes).unwrap();
        let header = PageHeader {
            v: PAGE_HEADER_VERSION,
            page_id,
            inode_count,
            logical_bytes,
            pack_digests: pack_digests.clone(),
        };
        let header_json = serde_json::to_vec(&header).unwrap();
        let compressed = zstd::bulk::compress(body, PAGE_ZSTD_LEVEL).unwrap();
        let mut out = Vec::with_capacity(ZSTD_FIXED_HEADER_BYTES + header_json.len() + compressed.len());
        out.extend_from_slice(PAGE_MAGIC_V2);
        out.extend_from_slice(&page_id.to_le_bytes());
        out.extend_from_slice(&(header_json.len() as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&header_json);
        out.extend_from_slice(&compressed);
        let digest = sha256_hex(&out);
        let compressed_len = out.len() as u32;
        (
            out,
            ColdPageRef {
                digest,
                compressed_len,
                inode_count,
                logical_bytes,
                pack_digests,
            },
        )
    }

    #[test]
    fn v2_indexed_single_inode_decode_v1_compat_corruption_and_speed() {
        let page_id = 19u64;
        let base = page_id << INODE_PAGE_SHIFT;
        let id = Identity::root();
        let mut full_page: BTreeMap<u64, Arc<Inode>> = BTreeMap::new();
        for i in 0..4096u64 {
            let ino = base + i;
            let kind = match i % 100 {
                0 => Kind::Dir,
                1 => Kind::Symlink,
                _ => Kind::File,
            };
            let mut node = Inode::new(ino, kind.clone(), 0o644, &id);
            node.parent = base;
            node.name = format!("item-{i:04}");
            node.stat.size = 512 + i * 3;
            node.generation = 10 + i;
            if kind == Kind::File {
                Arc::make_mut(&mut node.chunks).insert(0, format!("{:064x}", ino));
                Arc::make_mut(&mut node.packed_chunks).insert(
                    0,
                    PackedLocation {
                        pack: format!("{:064x}", 0xABCD_0000 + (i / 256)),
                        offset: ((i % 256) as u32) * 1024,
                        len: node.stat.size as u32,
                    },
                );
                if i % 13 == 0 {
                    node.xattrs
                        .insert("user.tag".to_owned(), format!("v-{i}").into_bytes());
                }
            } else if kind == Kind::Symlink {
                node.target = format!("../target-{i}");
            } else {
                Arc::make_mut(&mut node.children).insert("child".to_owned(), base + 1);
            }
            full_page.insert(ino, Arc::new(node));
        }

        // 1. V2 indexed binary zstd + zero-decode LZ4 transcode + O(log N) single-inode equivalence.
        let (v2_zstd, v2_ref) = encode_page_zstd(page_id, &full_page).unwrap();
        let (dec_pid, hdr, body) = decompress_page_zstd(&v2_zstd, Some(&v2_ref.digest)).unwrap();
        assert_eq!(dec_pid, page_id);
        assert_eq!(hdr.inode_count, 4096);
        assert!(matches!(body, DecodedPageBody::Binary(ref b) if b[0] == BIN_CODEC_VERSION_V2));

        let lz4_from_body = encode_page_lz4_from_body(page_id, &body).unwrap();
        assert!(lz4_from_body.starts_with(PAGE_LZ4_MAGIC_V2));
        let (lz4_pid, lz4_body) = decompress_page_lz4(&lz4_from_body).unwrap();
        assert_eq!(lz4_pid, page_id);
        assert_eq!(lz4_body, body);

        let full_decoded = decode_inodes_from_body(page_id, &body).unwrap();
        assert_eq!(full_decoded, full_page);

        for idx in [0u64, 1, 2, 13, 100, 2047, 2048, 4094, 4095]
            .into_iter()
            .chain((0..4096u64).step_by(37))
        {
            let target = base + idx;
            let single = decode_single_inode_from_body(page_id, &body, target)
                .unwrap()
                .expect("inode must exist");
            assert_eq!(single, full_page[&target], "mismatch for ino {target}");
        }
        // Convenience LZ4 wrapper + wrong page_id -> Ok(None).
        assert_eq!(
            decode_single_inode_lz4(&lz4_from_body, base + 2047).unwrap(),
            Some(Arc::clone(&full_page[&(base + 2047)]))
        );
        assert_eq!(
            decode_single_inode_from_body(page_id, &body, ((page_id + 1) << INODE_PAGE_SHIFT) + 5)
                .unwrap(),
            None
        );

        // Sparse page missing hole returns Ok(None).
        let mut sparse: BTreeMap<u64, Arc<Inode>> = BTreeMap::new();
        for idx in [0u64, 10, 500, 4095] {
            sparse.insert(base + idx, Arc::clone(&full_page[&(base + idx)]));
        }
        let sparse_body = DecodedPageBody::Binary(encode_inodes_bin(&sparse).unwrap());
        for idx in [0u64, 10, 500, 4095] {
            assert_eq!(
                decode_single_inode_from_body(page_id, &sparse_body, base + idx).unwrap(),
                Some(Arc::clone(&sparse[&(base + idx)]))
            );
        }
        for missing in [1u64, 9, 11, 499, 501, 4094] {
            assert_eq!(
                decode_single_inode_from_body(page_id, &sparse_body, base + missing).unwrap(),
                None
            );
        }

        // 2. Legacy V1 binary (`BIN_CODEC_VERSION = 1`) backward compatibility in DTFSPG02/DTFSLZ02.
        let v1_bin = encode_legacy_bin_v1(&sparse);
        assert_eq!(v1_bin[0], BIN_CODEC_VERSION_V1);
        let (v1_bin_zstd, v1_bin_ref) = wrap_bin_zstd(page_id, &sparse, &v1_bin);
        let (_, _, v1_bin_body) = decompress_page_zstd(&v1_bin_zstd, Some(&v1_bin_ref.digest)).unwrap();
        assert_eq!(decode_inodes_from_body(page_id, &v1_bin_body).unwrap(), sparse);
        assert_eq!(
            decode_single_inode_from_body(page_id, &v1_bin_body, base + 500).unwrap(),
            Some(Arc::clone(&sparse[&(base + 500)]))
        );
        assert_eq!(
            decode_single_inode_from_body(page_id, &v1_bin_body, base + 42).unwrap(),
            None
        );
        let v1_bin_lz4 = encode_page_lz4_from_body(page_id, &v1_bin_body).unwrap();
        assert_eq!(decode_page_lz4(&v1_bin_lz4).unwrap(), (page_id, sparse.clone()));
        assert_eq!(
            decode_single_inode_lz4(&v1_bin_lz4, base + 10).unwrap(),
            Some(Arc::clone(&sparse[&(base + 10)]))
        );

        // 3. Legacy JSON (`DTFSPG01` / `DTFSLZ01`) backward compatibility.
        let (json_zstd, json_ref) = encode_legacy_v1_zstd(page_id, &sparse);
        let (_, _, json_body) = decompress_page_zstd(&json_zstd, Some(&json_ref.digest)).unwrap();
        assert!(matches!(json_body, DecodedPageBody::Json(_)));
        let json_lz4 = encode_page_lz4_from_body(page_id, &json_body).unwrap();
        assert!(json_lz4.starts_with(PAGE_LZ4_MAGIC_V1));
        assert_eq!(
            decode_single_inode_from_body(page_id, &json_body, base + 4095).unwrap(),
            Some(Arc::clone(&sparse[&(base + 4095)]))
        );
        assert_eq!(
            decode_single_inode_lz4(&json_lz4, base + 4095).unwrap(),
            Some(Arc::clone(&sparse[&(base + 4095)]))
        );
        assert_eq!(decode_single_inode_lz4(&json_lz4, base + 77).unwrap(), None);

        // 4. Corrupted V2 index bounds errors must fail cleanly with EIO.
        let valid_sparse = encode_inodes_bin(&sparse).unwrap();
        // 4a. count > 4096
        let mut bad_count = valid_sparse.clone();
        bad_count[1..5].copy_from_slice(&4097u32.to_le_bytes());
        assert_eq!(decode_inodes_bin(&bad_count).unwrap_err().code, libc::EIO);
        assert_eq!(
            decode_single_inode_from_body(page_id, &DecodedPageBody::Binary(bad_count), base)
                .unwrap_err()
                .code,
            libc::EIO
        );
        // 4b. ino_offset >= 4096
        let mut bad_ino_off = valid_sparse.clone();
        bad_ino_off[BIN_HEADER_BYTES..BIN_HEADER_BYTES + 2].copy_from_slice(&4096u16.to_le_bytes());
        assert_eq!(decode_inodes_bin(&bad_ino_off).unwrap_err().code, libc::EIO);
        assert_eq!(
            decode_single_inode_from_body(page_id, &DecodedPageBody::Binary(bad_ino_off), base)
                .unwrap_err()
                .code,
            libc::EIO
        );
        // 4c. first rel_byte_off != 0
        let mut bad_first_off = valid_sparse.clone();
        bad_first_off[BIN_HEADER_BYTES + 2..BIN_HEADER_BYTES + 6]
            .copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(decode_inodes_bin(&bad_first_off).unwrap_err().code, libc::EIO);
        assert_eq!(
            decode_single_inode_from_body(page_id, &DecodedPageBody::Binary(bad_first_off), base)
                .unwrap_err()
                .code,
            libc::EIO
        );
        // 4d. out-of-bounds rel_byte_off
        let mut bad_oob = valid_sparse.clone();
        let entry1 = BIN_HEADER_BYTES + BIN_V2_INDEX_ENTRY_BYTES;
        bad_oob[entry1 + 2..entry1 + 6].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        assert_eq!(decode_inodes_bin(&bad_oob).unwrap_err().code, libc::EIO);
        assert_eq!(
            decode_single_inode_from_body(page_id, &DecodedPageBody::Binary(bad_oob), base + 10)
                .unwrap_err()
                .code,
            libc::EIO
        );
        // 4e. non-monotonic rel_byte_off (entry 2 < entry 1)
        let mut bad_mono = valid_sparse.clone();
        let entry2 = BIN_HEADER_BYTES + 2 * BIN_V2_INDEX_ENTRY_BYTES;
        bad_mono[entry2 + 2..entry2 + 6].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(decode_inodes_bin(&bad_mono).unwrap_err().code, libc::EIO);
        assert_eq!(
            decode_single_inode_from_body(page_id, &DecodedPageBody::Binary(bad_mono), base + 10)
                .unwrap_err()
                .code,
            libc::EIO
        );
        // 4f. non-ascending ino_offset (entry 1 == entry 0)
        let mut bad_order = valid_sparse.clone();
        bad_order[entry1..entry1 + 2].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(decode_inodes_bin(&bad_order).unwrap_err().code, libc::EIO);
        assert_eq!(
            decode_single_inode_from_body(page_id, &DecodedPageBody::Binary(bad_order), base)
                .unwrap_err()
                .code,
            libc::EIO
        );

        // 5. Speed sanity: O(log N) single-inode decode must be dramatically faster than full 4,096-inode decode.
        let t_full = Instant::now();
        for _ in 0..20 {
            let decoded = decode_inodes_from_body(page_id, &body).unwrap();
            assert_eq!(decoded.len(), 4096);
        }
        let full_dur = t_full.elapsed();

        let t_single = Instant::now();
        for i in 0..20u64 {
            let target = base + ((i * 199) % 4096);
            let node = decode_single_inode_from_body(page_id, &body, target)
                .unwrap()
                .unwrap();
            assert_eq!(node.stat.ino, target);
        }
        let single_dur = t_single.elapsed();
        eprintln!(
            "20x full 4096-inode decode={full_dur:?} vs 20x V2 single-inode decode={single_dur:?}"
        );
        assert!(
            single_dur * 10 < full_dur,
            "single-inode decode ({single_dur:?}) should be >10x faster than full page decode ({full_dur:?})"
        );
    }

    #[test]
    fn pack_shard_dtfspr01_round_trip_determinism_and_corruption_checks() {
        assert_eq!(PACK_SHARD_SHIFT, 6);
        assert_eq!(PACK_SHARD_PAGES, 64);
        assert_eq!(pack_shard_id_for_page(0), 0);
        assert_eq!(pack_shard_id_for_page(63), 0);
        assert_eq!(pack_shard_id_for_page(64), 1);
        assert_eq!(pack_shard_id_for_page(192), 3);
        assert_eq!(
            pack_shard_object_key("abcd"),
            "metadata/pr/abcd"
        );

        let shard_id = 3u64;
        let base_pid = shard_id << PACK_SHARD_SHIFT;
        let hex_a = "0".repeat(64);
        let hex_b = "a".repeat(64);
        let hex_c = format!("{:064x}", 0xDEAD_BEEFu64);
        let upper_hex = "A".repeat(64); // uppercase 64-hex must go to `other` for lossless round-trip

        let mut pages_a: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        pages_a.insert(
            base_pid,
            vec![
                hex_b.clone(),
                "synthetic-z".to_owned(),
                hex_a.clone(),
                hex_b.clone(), // duplicate
                "group-packs/custom-1".to_owned(),
                upper_hex.clone(),
                "synthetic-z".to_owned(), // duplicate
                "包-utf8".to_owned(),
            ],
        );
        pages_a.insert(base_pid + 5, Vec::new()); // empty vec should canonicalize away
        pages_a.insert(
            base_pid + 63,
            vec![hex_c.clone(), hex_a.clone(), "other-x".to_owned()],
        );

        // Same logical set in reverse order and without the empty page entry -> identical bytes & SHA-256!
        let mut pages_b: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        pages_b.insert(
            base_pid,
            vec![
                "包-utf8".to_owned(),
                upper_hex.clone(),
                "group-packs/custom-1".to_owned(),
                hex_a.clone(),
                "synthetic-z".to_owned(),
                hex_b.clone(),
            ],
        );
        pages_b.insert(
            base_pid + 63,
            vec!["other-x".to_owned(), hex_a.clone(), hex_c.clone()],
        );

        let (bytes_a, digest_a) = encode_pack_shard(shard_id, &pages_a).unwrap();
        let (bytes_b, digest_b) = encode_pack_shard(shard_id, &pages_b).unwrap();
        assert!(bytes_a.starts_with(PACK_SHARD_MAGIC));
        assert_eq!(bytes_a, bytes_b, "DTFSPR01 encoding must be deterministic");
        assert_eq!(digest_a, digest_b);

        // Full map decode parity.
        let (dec_sid, decoded) = decode_pack_shard(&bytes_a, Some(&digest_a)).unwrap();
        assert_eq!(dec_sid, shard_id);
        assert_eq!(decoded.len(), 2);
        assert_eq!(
            decoded[&base_pid],
            vec![
                hex_a.clone(),
                hex_b.clone(),
                upper_hex.clone(),
                "group-packs/custom-1".to_owned(),
                "synthetic-z".to_owned(),
                "包-utf8".to_owned(),
            ]
        );
        assert_eq!(
            decoded[&(base_pid + 63)],
            vec![hex_a.clone(), hex_c.clone(), "other-x".to_owned()]
        );

        // Streaming collector parity with `decode_pack_shard`.
        let mut collected = HashSet::new();
        let col_sid =
            decode_pack_shard_digests_into(&bytes_a, Some(&digest_a), &mut collected).unwrap();
        assert_eq!(col_sid, shard_id);
        let expected_union: HashSet<String> = decoded.values().flatten().cloned().collect();
        assert_eq!(collected, expected_union);

        // Out-of-shard page rejected at encode.
        let mut wrong_shard = BTreeMap::new();
        wrong_shard.insert(base_pid + PACK_SHARD_PAGES, vec![hex_a.clone()]);
        assert_eq!(
            encode_pack_shard(shard_id, &wrong_shard).unwrap_err().code,
            libc::EINVAL
        );

        // Envelope corruption checks: bad magic, bad digest, truncated header, flipped payload bit.
        let mut bad_magic = bytes_a.clone();
        bad_magic[7] = b'2';
        assert_eq!(decode_pack_shard(&bad_magic, None).unwrap_err().code, libc::EIO);
        assert_eq!(
            decode_pack_shard_digests_into(&bad_magic, None, &mut HashSet::new())
                .unwrap_err()
                .code,
            libc::EIO
        );

        let wrong_digest = "1".repeat(64);
        assert_eq!(
            decode_pack_shard(&bytes_a, Some(&wrong_digest))
                .unwrap_err()
                .code,
            libc::EIO
        );
        assert_eq!(
            decode_pack_shard_digests_into(&bytes_a, Some(&wrong_digest), &mut HashSet::new())
                .unwrap_err()
                .code,
            libc::EIO
        );

        assert_eq!(
            decode_pack_shard(&bytes_a[..10], None).unwrap_err().code,
            libc::EIO
        );
        let mut flipped = bytes_a.clone();
        *flipped.last_mut().unwrap() ^= 0xFF;
        assert_eq!(
            decode_pack_shard(&flipped, Some(&digest_a))
                .unwrap_err()
                .code,
            libc::EIO
        );

        // Corrupt uncompressed body checks (version, page_count > 64, wrong page_id, non-ascending, OOB count, trailing byte).
        let wrap_body = |sid: u64, body: &[u8]| -> Vec<u8> {
            let compressed = zstd::bulk::compress(body, PAGE_ZSTD_LEVEL).unwrap();
            let mut out = Vec::with_capacity(PACK_SHARD_FIXED_HEADER_BYTES + compressed.len());
            out.extend_from_slice(PACK_SHARD_MAGIC);
            out.extend_from_slice(&sid.to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&compressed);
            out
        };
        // Unsupported version 2
        let bad_ver = wrap_body(shard_id, &[2u8, 0, 0, 0, 0]);
        assert_eq!(decode_pack_shard(&bad_ver, None).unwrap_err().code, libc::EIO);
        assert_eq!(
            decode_pack_shard_digests_into(&bad_ver, None, &mut HashSet::new())
                .unwrap_err()
                .code,
            libc::EIO
        );
        // page_count = 65 > 64
        let mut bad_pcount = vec![PACK_SHARD_BODY_VERSION];
        bad_pcount.extend_from_slice(&65u32.to_le_bytes());
        let bad_pcount_blob = wrap_body(shard_id, &bad_pcount);
        assert_eq!(
            decode_pack_shard(&bad_pcount_blob, None).unwrap_err().code,
            libc::EIO
        );
        // page_id outside shard_id
        let mut bad_pid = vec![PACK_SHARD_BODY_VERSION];
        bad_pid.extend_from_slice(&1u32.to_le_bytes());
        bad_pid.extend_from_slice(&0u64.to_le_bytes()); // belongs to shard 0, not shard 3
        bad_pid.extend_from_slice(&0u32.to_le_bytes());
        bad_pid.extend_from_slice(&0u32.to_le_bytes());
        let bad_pid_blob = wrap_body(shard_id, &bad_pid);
        assert_eq!(
            decode_pack_shard(&bad_pid_blob, None).unwrap_err().code,
            libc::EIO
        );
        assert_eq!(
            decode_pack_shard_digests_into(&bad_pid_blob, None, &mut HashSet::new())
                .unwrap_err()
                .code,
            libc::EIO
        );
        // Non-ascending page_id
        let mut non_asc = vec![PACK_SHARD_BODY_VERSION];
        non_asc.extend_from_slice(&2u32.to_le_bytes());
        for pid in [base_pid + 5, base_pid + 5] {
            non_asc.extend_from_slice(&pid.to_le_bytes());
            non_asc.extend_from_slice(&0u32.to_le_bytes());
            non_asc.extend_from_slice(&0u32.to_le_bytes());
        }
        let non_asc_blob = wrap_body(shard_id, &non_asc);
        assert_eq!(
            decode_pack_shard(&non_asc_blob, None).unwrap_err().code,
            libc::EIO
        );
        // Huge hex_count OOB
        let mut huge_hex = vec![PACK_SHARD_BODY_VERSION];
        huge_hex.extend_from_slice(&1u32.to_le_bytes());
        huge_hex.extend_from_slice(&base_pid.to_le_bytes());
        huge_hex.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let huge_hex_blob = wrap_body(shard_id, &huge_hex);
        assert_eq!(
            decode_pack_shard(&huge_hex_blob, None).unwrap_err().code,
            libc::EIO
        );
        // Trailing garbage byte
        let mut trailing = vec![PACK_SHARD_BODY_VERSION];
        trailing.extend_from_slice(&0u32.to_le_bytes());
        trailing.push(0x99);
        let trailing_blob = wrap_body(shard_id, &trailing);
        assert_eq!(
            decode_pack_shard(&trailing_blob, None).unwrap_err().code,
            libc::EIO
        );
        assert_eq!(
            decode_pack_shard_digests_into(&trailing_blob, None, &mut HashSet::new())
                .unwrap_err()
                .code,
            libc::EIO
        );
    }
}
