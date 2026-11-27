//! Strict KEP v1 wire codec.
//!
//! Layout source of truth: `kernel/srv/dtfs_srv_export.h` (FROZEN in K1).
//! Every field is big-endian. The parser rejects anything it cannot prove:
//! wrong version, unknown type, payload-length mismatch, CRC mismatch,
//! unknown flag bits, nonzero reserved fields, trailing or short bodies. The
//! decoder is deliberately not tolerant: a stream that does not parse is a
//! fail-closed condition (design §1.7).
use crate::{Error, Result};

pub const KEP_VERSION: u16 = 1;
pub const KEP_HDR_BYTES: usize = 52;
pub const KEP_BODY_MAX: usize = 256 * 1024;

pub const FLAG_BASELINE_CONTEXT: u32 = 1 << 0;
pub const FLAG_PENDING: u32 = 1 << 1;
pub const FLAG_LAST: u32 = 1 << 2;
pub const FLAG_SNAP_REGISTRY: u32 = 1 << 3;
pub const FLAGS_KNOWN: u32 =
    FLAG_BASELINE_CONTEXT | FLAG_PENDING | FLAG_LAST | FLAG_SNAP_REGISTRY;

pub const TYPE_EPOCH: u16 = 1;
pub const TYPE_NODE: u16 = 2;
pub const TYPE_NODE_CONT: u16 = 3;
pub const TYPE_DIRENT_ADD: u16 = 4;
pub const TYPE_DIRENT_DEL: u16 = 5;
pub const TYPE_EXTENT: u16 = 6;
pub const TYPE_TOMBSTONE: u16 = 7;
pub const TYPE_SNAP: u16 = 8;
pub const TYPE_CUT: u16 = 9;
pub const TYPE_BASELINE_END: u16 = 10;
pub const TYPE_ERROR: u16 = 11;

pub const SNAP_MARK: u32 = 0;
pub const SNAP_CREATE: u32 = 1;
pub const SNAP_DELETE: u32 = 2;

/// Kernel stream basis (`enum dtfs_kep_basis`). K1 always emits `Fresh`;
/// `Restored`/`Unrestored` are part of the frozen numbering for K4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Basis {
    Fresh,
    Restored,
    Unrestored,
}

impl Basis {
    pub fn from_raw(raw: u32) -> Result<Self> {
        match raw {
            0 => Ok(Basis::Fresh),
            1 => Ok(Basis::Restored),
            2 => Ok(Basis::Unrestored),
            _ => Err(Error::new(
                libc::EOPNOTSUPP,
                format!("unknown KEP basis {raw}"),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Basis::Fresh => "fresh",
            Basis::Restored => "restored",
            Basis::Unrestored => "unrestored",
        }
    }
}

/// Common record header (`struct dtfs_kep_hdr`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub flags: u32,
    /// Global export sequence (reader cursor unit).
    pub seq: u64,
    /// `ns_gen` at capture time (advisory).
    pub generation: u64,
    /// Subject inode (0 = none).
    pub ino: u64,
    /// Type-specific (extent index, snapshot op, ...).
    pub aux: u64,
}

/// EPOCH body (`struct dtfs_kep_epoch`, 24 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochBody {
    pub basis: Basis,
    pub tree_gran: u32,
    pub layout_epoch: u64,
    pub next_ino: u64,
}

/// NODE body (`struct dtfs_kep_node` 96 bytes + target/xattr tail).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeBody {
    pub kind: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub rdev: u32,
    pub parent: u64,
    pub size: u64,
    pub trunc_watermark: u64,
    pub atime_ns: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
    /// Inode-level generation (per-inode monotonicity; stale records lose).
    pub generation: u64,
    pub name: Vec<u8>,
    pub target: Vec<u8>,
    pub xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    pub snap_owned: bool,
}

/// DIRENT_ADD body (`struct dtfs_kep_dirent` 32 bytes + name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirentBody {
    pub child_ino: u64,
    pub cookie: u64,
    pub dir_generation: u64,
    pub name: Vec<u8>,
}

/// EXTENT body (`struct dtfs_kep_extent`, 48 bytes). `aux` carries the
/// extent index; `PENDING`/`LAST` live in the header flags. `digest` is the
/// SHA-256 object identity; `cid` is a kernel-lifetime read handle only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtentBody {
    pub cid: u64,
    pub len: u64,
    pub digest: [u8; 32],
    pub pending: bool,
    pub last: bool,
}

/// SNAP body (`struct dtfs_kep_snap`, 40 bytes + name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapBody {
    pub op: u32,
    pub uid: u32,
    pub root_ino: u64,
    pub created_ns: u64,
    pub inodes: u64,
    pub name: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Epoch { hdr: Header, body: EpochBody },
    Node { hdr: Header, body: NodeBody },
    /// Never emitted by K1 (fixtures stay below the body bound). The frozen
    /// header sketches a split but `kernel/srv/dtfs_srv_export.c` has no
    /// split-point framing, so the consumer cannot reassemble it and fails
    /// closed.
    NodeCont { hdr: Header, bytes: Vec<u8> },
    DirentAdd { hdr: Header, body: DirentBody },
    Extent { hdr: Header, body: ExtentBody },
    Tombstone { hdr: Header, generation: u64 },
    Snap { hdr: Header, body: SnapBody },
    Cut { hdr: Header, generation: u64, dirty: u64 },
    BaselineEnd { hdr: Header, generation: u64, next_ino: u64, inodes: u64 },
    Error { hdr: Header, code: i32 },
}

impl Record {
    pub fn header(&self) -> &Header {
        match self {
            Record::Epoch { hdr, .. }
            | Record::Node { hdr, .. }
            | Record::NodeCont { hdr, .. }
            | Record::DirentAdd { hdr, .. }
            | Record::Extent { hdr, .. }
            | Record::Tombstone { hdr, .. }
            | Record::Snap { hdr, .. }
            | Record::Cut { hdr, .. }
            | Record::BaselineEnd { hdr, .. }
            | Record::Error { hdr, .. } => hdr,
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Record::Epoch { .. } => "epoch",
            Record::Node { .. } => "node",
            Record::NodeCont { .. } => "node_cont",
            Record::DirentAdd { .. } => "dirent_add",
            Record::Extent { .. } => "extent",
            Record::Tombstone { .. } => "tombstone",
            Record::Snap { .. } => "snap",
            Record::Cut { .. } => "cut",
            Record::BaselineEnd { .. } => "baseline_end",
            Record::Error { .. } => "error",
        }
    }

    /// Parse one complete record (header + body) from `bytes`. The slice must
    /// contain exactly one record: trailing bytes are rejected.
    pub fn parse(bytes: &[u8]) -> Result<Record> {
        if bytes.len() < KEP_HDR_BYTES {
            return Err(Error::new(libc::EINVAL, "KEP record shorter than its header"));
        }
        let kind = be16(bytes, 0)?;
        let version = be16(bytes, 2)?;
        let flags = be32(bytes, 4)?;
        let payload_len = be32(bytes, 8)? as usize;
        let seq = be64(bytes, 12)?;
        let generation = be64(bytes, 20)?;
        let ino = be64(bytes, 28)?;
        let aux = be64(bytes, 36)?;
        let crc = be32(bytes, 44)?;
        let reserved = be32(bytes, 48)?;
        if version != KEP_VERSION {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                format!("unsupported KEP record version {version} (expected 1)"),
            ));
        }
        if reserved != 0 {
            return Err(Error::new(libc::EINVAL, "KEP header reserved field is nonzero"));
        }
        if flags & !FLAGS_KNOWN != 0 {
            return Err(Error::new(
                libc::EINVAL,
                format!("unknown KEP header flags {:#x}", flags & !FLAGS_KNOWN),
            ));
        }
        if payload_len > KEP_BODY_MAX {
            return Err(Error::new(
                libc::EINVAL,
                format!("KEP record body {payload_len} exceeds {KEP_BODY_MAX}"),
            ));
        }
        if bytes.len() != KEP_HDR_BYTES + payload_len {
            return Err(Error::new(
                libc::EINVAL,
                format!(
                    "KEP payload length {payload_len} does not match {} bytes",
                    bytes.len().saturating_sub(KEP_HDR_BYTES)
                ),
            ));
        }
        let body = &bytes[KEP_HDR_BYTES..];
        if crc32(body) != crc {
            return Err(Error::new(libc::EINVAL, "KEP record CRC mismatch"));
        }
        let hdr = Header {
            flags,
            seq,
            generation,
            ino,
            aux,
        };
        let record = match kind {
            TYPE_EPOCH => Record::Epoch {
                hdr,
                body: parse_epoch(body)?,
            },
            TYPE_NODE => Record::Node {
                hdr,
                body: parse_node(body)?,
            },
            TYPE_NODE_CONT => {
                if ino == 0 {
                    return Err(Error::new(libc::EINVAL, "NODE_CONT without a subject inode"));
                }
                Record::NodeCont {
                    hdr,
                    bytes: body.to_vec(),
                }
            }
            TYPE_DIRENT_ADD => Record::DirentAdd {
                hdr,
                body: parse_dirent(body)?,
            },
            TYPE_DIRENT_DEL => {
                return Err(Error::new(
                    libc::EOPNOTSUPP,
                    "DIRENT_DEL has no frozen K1 body layout; refusing to guess",
                ))
            }
            TYPE_EXTENT => Record::Extent {
                hdr,
                body: parse_extent(body, flags)?,
            },
            TYPE_TOMBSTONE => {
                if body.len() != 8 {
                    return Err(body_len("TOMBSTONE", 8, body.len()));
                }
                Record::Tombstone {
                    hdr,
                    generation: be64(body, 0)?,
                }
            }
            TYPE_SNAP => Record::Snap {
                hdr,
                body: parse_snap(body)?,
            },
            TYPE_CUT => {
                if body.len() != 16 {
                    return Err(body_len("CUT", 16, body.len()));
                }
                Record::Cut {
                    hdr,
                    generation: be64(body, 0)?,
                    dirty: be64(body, 8)?,
                }
            }
            TYPE_BASELINE_END => {
                if body.len() != 24 {
                    return Err(body_len("BASELINE_END", 24, body.len()));
                }
                Record::BaselineEnd {
                    hdr,
                    generation: be64(body, 0)?,
                    next_ino: be64(body, 8)?,
                    inodes: be64(body, 16)?,
                }
            }
            TYPE_ERROR => {
                if body.len() != 8 {
                    return Err(body_len("ERROR", 8, body.len()));
                }
                Record::Error {
                    hdr,
                    code: be32(body, 0)? as i32,
                }
            }
            other => {
                return Err(Error::new(
                    libc::EOPNOTSUPP,
                    format!("unknown KEP record type {other}"),
                ))
            }
        };
        Ok(record)
    }
}

fn body_len(what: &str, expected: usize, actual: usize) -> Error {
    Error::new(
        libc::EINVAL,
        format!("KEP {what} body is {actual} bytes, expected {expected}"),
    )
}

fn be16(bytes: &[u8], at: usize) -> Result<u16> {
    let slice = bytes
        .get(at..at + 2)
        .ok_or_else(|| Error::new(libc::EINVAL, "KEP record truncated"))?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn be32(bytes: &[u8], at: usize) -> Result<u32> {
    let slice = bytes
        .get(at..at + 4)
        .ok_or_else(|| Error::new(libc::EINVAL, "KEP record truncated"))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn be64(bytes: &[u8], at: usize) -> Result<u64> {
    let slice = bytes
        .get(at..at + 8)
        .ok_or_else(|| Error::new(libc::EINVAL, "KEP record truncated"))?;
    Ok(u64::from_be_bytes(slice.try_into().expect("fixed slice")))
}

fn parse_epoch(body: &[u8]) -> Result<EpochBody> {
    if body.len() != 24 {
        return Err(body_len("EPOCH", 24, body.len()));
    }
    Ok(EpochBody {
        basis: Basis::from_raw(be32(body, 0)?)?,
        tree_gran: be32(body, 4)?,
        layout_epoch: be64(body, 8)?,
        next_ino: be64(body, 16)?,
    })
}

fn take_tail<'a>(body: &'a [u8], at: &mut usize, len: usize, what: &str) -> Result<&'a [u8]> {
    let slice = body
        .get(*at..*at + len)
        .ok_or_else(|| Error::new(libc::EINVAL, format!("NODE tail truncated in {what}")))?;
    *at += len;
    Ok(slice)
}

fn parse_node(body: &[u8]) -> Result<NodeBody> {
    if body.len() < 96 {
        return Err(body_len("NODE fixed part", 96, body.len()));
    }
    let name_len = be32(body, 80)? as usize;
    let target_len = be32(body, 84)? as usize;
    let n_xattrs = be32(body, 88)? as usize;
    let snap_owned = match be32(body, 92)? {
        0 => false,
        1 => true,
        other => {
            return Err(Error::new(
                libc::EINVAL,
                format!("NODE snap_owned {other} is not 0/1"),
            ))
        }
    };
    let mut at = 96usize;
    let name = take_tail(body, &mut at, name_len, "name")?.to_vec();
    let target = take_tail(body, &mut at, target_len, "symlink target")?.to_vec();
    let mut xattrs = Vec::with_capacity(n_xattrs.min(64));
    for _ in 0..n_xattrs {
        let nlen = be16(body, at)? as usize;
        let vlen = be16(body, at + 2)? as usize;
        at += 4;
        let name = take_tail(body, &mut at, nlen, "xattr name")?.to_vec();
        let value = take_tail(body, &mut at, vlen, "xattr value")?.to_vec();
        xattrs.push((name, value));
    }
    if at != body.len() {
        return Err(Error::new(
            libc::EINVAL,
            format!(
                "NODE tail left {} unconsumed bytes (counts do not match the body)",
                body.len() - at
            ),
        ));
    }
    Ok(NodeBody {
        kind: be32(body, 0)?,
        mode: be32(body, 4)?,
        uid: be32(body, 8)?,
        gid: be32(body, 12)?,
        nlink: be32(body, 16)?,
        rdev: be32(body, 20)?,
        parent: be64(body, 24)?,
        size: be64(body, 32)?,
        trunc_watermark: be64(body, 40)?,
        atime_ns: be64(body, 48)?,
        mtime_ns: be64(body, 56)?,
        ctime_ns: be64(body, 64)?,
        generation: be64(body, 72)?,
        name,
        target,
        xattrs,
        snap_owned,
    })
}

fn parse_dirent(body: &[u8]) -> Result<DirentBody> {
    if body.len() < 32 {
        return Err(body_len("DIRENT_ADD fixed part", 32, body.len()));
    }
    let name_len = be32(body, 24)? as usize;
    if body.len() != 32 + name_len {
        return Err(Error::new(
            libc::EINVAL,
            "DIRENT_ADD name length does not match its body",
        ));
    }
    if be32(body, 28)? != 0 {
        return Err(Error::new(libc::EINVAL, "DIRENT_ADD reserved field is nonzero"));
    }
    if name_len == 0 {
        return Err(Error::new(libc::EINVAL, "DIRENT_ADD carries an empty name"));
    }
    Ok(DirentBody {
        child_ino: be64(body, 0)?,
        cookie: be64(body, 8)?,
        dir_generation: be64(body, 16)?,
        name: body[32..].to_vec(),
    })
}

fn parse_extent(body: &[u8], flags: u32) -> Result<ExtentBody> {
    if body.len() != 48 {
        return Err(body_len("EXTENT", 48, body.len()));
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&body[16..48]);
    if digest.iter().all(|byte| *byte == 0) {
        return Err(Error::new(libc::EINVAL, "EXTENT digest is all zero"));
    }
    Ok(ExtentBody {
        cid: be64(body, 0)?,
        len: be64(body, 8)?,
        digest,
        pending: flags & FLAG_PENDING != 0,
        last: flags & FLAG_LAST != 0,
    })
}

fn parse_snap(body: &[u8]) -> Result<SnapBody> {
    if body.len() < 40 {
        return Err(body_len("SNAP fixed part", 40, body.len()));
    }
    let name_len = be32(body, 32)? as usize;
    if body.len() != 40 + name_len {
        return Err(Error::new(
            libc::EINVAL,
            "SNAP name length does not match its body",
        ));
    }
    if be32(body, 36)? != 0 {
        return Err(Error::new(libc::EINVAL, "SNAP reserved field is nonzero"));
    }
    Ok(SnapBody {
        op: be32(body, 0)?,
        uid: be32(body, 4)?,
        root_ino: be64(body, 8)?,
        created_ns: be64(body, 16)?,
        inodes: be64(body, 24)?,
        name: body[40..].to_vec(),
    })
}

/// CRC-32 (IEEE 802.3, reflected, polynomial `0xEDB88320`), the same value
/// the kernel computes with `crc32_le(~0) ^ ~0`.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= *byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

// ---- encoding (test fixtures and segment payloads) ----

/// Encode one record with the frozen header and a caller-built body.
pub fn encode_record(
    kind: u16,
    flags: u32,
    seq: u64,
    generation: u64,
    ino: u64,
    aux: u64,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(KEP_HDR_BYTES + body.len());
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&KEP_VERSION.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&ino.to_be_bytes());
    out.extend_from_slice(&aux.to_be_bytes());
    out.extend_from_slice(&crc32(body).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(body);
    out
}

impl EpochBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(24);
        body.extend_from_slice(&basis_raw(self.basis).to_be_bytes());
        body.extend_from_slice(&self.tree_gran.to_be_bytes());
        body.extend_from_slice(&self.layout_epoch.to_be_bytes());
        body.extend_from_slice(&self.next_ino.to_be_bytes());
        body
    }
}

pub fn basis_raw(basis: Basis) -> u32 {
    match basis {
        Basis::Fresh => 0,
        Basis::Restored => 1,
        Basis::Unrestored => 2,
    }
}

impl NodeBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(
            96 + self.name.len() + self.target.len() + self.xattrs.iter().map(|(n, v)| 4 + n.len() + v.len()).sum::<usize>(),
        );
        for value in [
            self.kind,
            self.mode,
            self.uid,
            self.gid,
            self.nlink,
            self.rdev,
        ] {
            body.extend_from_slice(&value.to_be_bytes());
        }
        for value in [
            self.parent,
            self.size,
            self.trunc_watermark,
            self.atime_ns,
            self.mtime_ns,
            self.ctime_ns,
            self.generation,
        ] {
            body.extend_from_slice(&value.to_be_bytes());
        }
        body.extend_from_slice(&(self.name.len() as u32).to_be_bytes());
        body.extend_from_slice(&(self.target.len() as u32).to_be_bytes());
        body.extend_from_slice(&(self.xattrs.len() as u32).to_be_bytes());
        body.extend_from_slice(&(u32::from(self.snap_owned)).to_be_bytes());
        body.extend_from_slice(&self.name);
        body.extend_from_slice(&self.target);
        for (name, value) in &self.xattrs {
            body.extend_from_slice(&(name.len() as u16).to_be_bytes());
            body.extend_from_slice(&(value.len() as u16).to_be_bytes());
            body.extend_from_slice(name);
            body.extend_from_slice(value);
        }
        body
    }
}

impl DirentBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(32 + self.name.len());
        body.extend_from_slice(&self.child_ino.to_be_bytes());
        body.extend_from_slice(&self.cookie.to_be_bytes());
        body.extend_from_slice(&self.dir_generation.to_be_bytes());
        body.extend_from_slice(&(self.name.len() as u32).to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&self.name);
        body
    }
}

impl ExtentBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(48);
        body.extend_from_slice(&self.cid.to_be_bytes());
        body.extend_from_slice(&self.len.to_be_bytes());
        body.extend_from_slice(&self.digest);
        body
    }
}

impl SnapBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(40 + self.name.len());
        body.extend_from_slice(&self.op.to_be_bytes());
        body.extend_from_slice(&self.uid.to_be_bytes());
        body.extend_from_slice(&self.root_ino.to_be_bytes());
        body.extend_from_slice(&self.created_ns.to_be_bytes());
        body.extend_from_slice(&self.inodes.to_be_bytes());
        body.extend_from_slice(&(self.name.len() as u32).to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&self.name);
        body
    }
}

pub fn encode_epoch(flags: u32, seq: u64, generation: u64, body: &EpochBody) -> Vec<u8> {
    encode_record(TYPE_EPOCH, flags, seq, generation, 0, 0, &body.encode())
}

pub fn encode_node(flags: u32, seq: u64, generation: u64, ino: u64, body: &NodeBody) -> Vec<u8> {
    encode_record(TYPE_NODE, flags, seq, generation, ino, 0, &body.encode())
}

pub fn encode_dirent_add(
    flags: u32,
    seq: u64,
    generation: u64,
    parent: u64,
    body: &DirentBody,
) -> Vec<u8> {
    encode_record(
        TYPE_DIRENT_ADD,
        flags,
        seq,
        generation,
        parent,
        0,
        &body.encode(),
    )
}

pub fn encode_extent(
    seq: u64,
    generation: u64,
    ino: u64,
    index: u64,
    body: &ExtentBody,
) -> Vec<u8> {
    let mut flags = 0u32;
    if body.pending {
        flags |= FLAG_PENDING;
    }
    if body.last {
        flags |= FLAG_LAST;
    }
    encode_record(TYPE_EXTENT, flags, seq, generation, ino, index, &body.encode())
}

pub fn encode_tombstone(seq: u64, generation: u64, ino: u64, inode_generation: u64) -> Vec<u8> {
    encode_record(
        TYPE_TOMBSTONE,
        0,
        seq,
        generation,
        ino,
        0,
        &inode_generation.to_be_bytes(),
    )
}

pub fn encode_snap(flags: u32, seq: u64, generation: u64, body: &SnapBody) -> Vec<u8> {
    encode_record(TYPE_SNAP, flags, seq, generation, 0, 0, &body.encode())
}

pub fn encode_cut(seq: u64, generation: u64, cut_generation: u64) -> Vec<u8> {
    let mut body = Vec::with_capacity(16);
    body.extend_from_slice(&cut_generation.to_be_bytes());
    body.extend_from_slice(&0u64.to_be_bytes());
    encode_record(TYPE_CUT, 0, seq, generation, 0, 0, &body)
}

pub fn encode_baseline_end(seq: u64, generation: u64, next_ino: u64, inodes: u64) -> Vec<u8> {
    let mut body = Vec::with_capacity(24);
    body.extend_from_slice(&generation.to_be_bytes());
    body.extend_from_slice(&next_ino.to_be_bytes());
    body.extend_from_slice(&inodes.to_be_bytes());
    encode_record(TYPE_BASELINE_END, FLAG_BASELINE_CONTEXT, seq, generation, 0, 0, &body)
}

pub fn encode_error(seq: u64, generation: u64, code: i32) -> Vec<u8> {
    let mut body = Vec::with_capacity(8);
    body.extend_from_slice(&(code as u32).to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes());
    encode_record(TYPE_ERROR, 0, seq, generation, 0, 0, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn epoch_record() -> Vec<u8> {
        encode_epoch(
            FLAG_BASELINE_CONTEXT,
            1,
            7,
            &EpochBody {
                basis: Basis::Fresh,
                tree_gran: 1 << 20,
                layout_epoch: 0,
                next_ino: 42,
            },
        )
    }

    fn node_record() -> Vec<u8> {
        encode_node(
            0,
            2,
            7,
            2,
            &NodeBody {
                kind: 1,
                mode: 0o100644,
                uid: 0,
                gid: 0,
                nlink: 1,
                rdev: 0,
                parent: 1,
                size: 5,
                trunc_watermark: 0,
                atime_ns: 1,
                mtime_ns: 2,
                ctime_ns: 3,
                generation: 9,
                name: Vec::new(),
                target: Vec::new(),
                xattrs: vec![(b"user.k".to_vec(), b"v".to_vec())],
                snap_owned: false,
            },
        )
    }

    #[test]
    fn crc32_matches_the_standard_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn epoch_and_node_roundtrip() {
        let record = Record::parse(&epoch_record()).unwrap();
        match record {
            Record::Epoch { hdr, body } => {
                assert_eq!(hdr.seq, 1);
                assert_eq!(hdr.generation, 7);
                assert_eq!(hdr.flags, FLAG_BASELINE_CONTEXT);
                assert_eq!(body.basis, Basis::Fresh);
                assert_eq!(body.tree_gran, 1 << 20);
                assert_eq!(body.next_ino, 42);
            }
            other => panic!("wrong record: {other:?}"),
        }
        let record = Record::parse(&node_record()).unwrap();
        match record {
            Record::Node { hdr, body } => {
                assert_eq!(hdr.ino, 2);
                assert_eq!(body.generation, 9);
                assert_eq!(body.xattrs, vec![(b"user.k".to_vec(), b"v".to_vec())]);
                assert!(!body.snap_owned);
            }
            other => panic!("wrong record: {other:?}"),
        }
    }

    #[test]
    fn dirent_extent_snap_cut_baseline_roundtrip() {
        let dirent = encode_dirent_add(
            0,
            3,
            7,
            1,
            &DirentBody {
                child_ino: 2,
                cookie: 5,
                dir_generation: 4,
                name: b"file".to_vec(),
            },
        );
        match Record::parse(&dirent).unwrap() {
            Record::DirentAdd { hdr, body } => {
                assert_eq!(hdr.ino, 1);
                assert_eq!(body.child_ino, 2);
                assert_eq!(body.name, b"file");
            }
            other => panic!("wrong record: {other:?}"),
        }
        let extent = encode_extent(
            4,
            7,
            2,
            3,
            &ExtentBody {
                cid: 77,
                len: 4096,
                digest: [0xAB; 32],
                pending: true,
                last: true,
            },
        );
        match Record::parse(&extent).unwrap() {
            Record::Extent { hdr, body } => {
                assert_eq!(hdr.aux, 3);
                assert!(body.pending && body.last);
                assert_eq!(body.digest, [0xAB; 32]);
            }
            other => panic!("wrong record: {other:?}"),
        }
        let snap = encode_snap(
            FLAG_SNAP_REGISTRY,
            5,
            7,
            &SnapBody {
                op: SNAP_CREATE,
                uid: 0,
                root_ino: 9,
                created_ns: 11,
                inodes: 3,
                name: b"s1".to_vec(),
            },
        );
        match Record::parse(&snap).unwrap() {
            Record::Snap { body, .. } => {
                assert_eq!(body.op, SNAP_CREATE);
                assert_eq!(body.name, b"s1");
            }
            other => panic!("wrong record: {other:?}"),
        }
        match Record::parse(&encode_cut(6, 7, 8)).unwrap() {
            Record::Cut { generation, dirty, .. } => {
                assert_eq!((generation, dirty), (8, 0));
            }
            other => panic!("wrong record: {other:?}"),
        }
        match Record::parse(&encode_baseline_end(7, 8, 42, 3)).unwrap() {
            Record::BaselineEnd {
                generation,
                next_ino,
                inodes,
                ..
            } => assert_eq!((generation, next_ino, inodes), (8, 42, 3)),
            other => panic!("wrong record: {other:?}"),
        }
        let tombstone = encode_tombstone(8, 8, 5, 6);
        match Record::parse(&tombstone).unwrap() {
            Record::Tombstone { hdr, generation } => {
                assert_eq!(hdr.ino, 5);
                assert_eq!(generation, 6);
            }
            other => panic!("wrong record: {other:?}"),
        }
        match Record::parse(&encode_error(9, 8, -5)).unwrap() {
            Record::Error { code, .. } => assert_eq!(code, -5),
            other => panic!("wrong record: {other:?}"),
        }
    }

    fn corrupt(bytes: &[u8], at: usize, xor: u8) -> Vec<u8> {
        let mut copy = bytes.to_vec();
        copy[at] ^= xor;
        copy
    }

    #[test]
    fn bad_version_type_length_crc_and_flags_fail_closed() {
        let record = epoch_record();
        let version = Record::parse(&corrupt(&record, 3, 1)).unwrap_err();
        assert_eq!(version.code, libc::EOPNOTSUPP);
        let kind = corrupt(&record, 1, 1); // type 1 -> 0 (unknown)
        assert_eq!(
            Record::parse(&kind).unwrap_err().code,
            libc::EOPNOTSUPP
        );
        let len = corrupt(&record, 11, 1);
        assert_eq!(Record::parse(&len).unwrap_err().code, libc::EINVAL);
        let crc = corrupt(&record, 45, 1);
        assert_eq!(Record::parse(&crc).unwrap_err().code, libc::EINVAL);
        let reserved = corrupt(&record, 51, 1);
        assert_eq!(Record::parse(&reserved).unwrap_err().code, libc::EINVAL);
        let flags = corrupt(&record, 7, 0x10);
        assert_eq!(Record::parse(&flags).unwrap_err().code, libc::EINVAL);
        assert_eq!(Record::parse(&record[..50]).unwrap_err().code, libc::EINVAL);
        let mut trailing = record.clone();
        trailing.push(0);
        assert_eq!(Record::parse(&trailing).unwrap_err().code, libc::EINVAL);
    }

    #[test]
    fn node_tail_counts_must_match_the_body() {
        let mut body = NodeBody {
            kind: 1,
            generation: 1,
            xattrs: vec![(b"a".to_vec(), b"b".to_vec())],
            ..NodeBody::default()
        };
        let record = encode_node(0, 1, 1, 2, &body);
        assert!(Record::parse(&record).is_ok());
        // Claim one more xattr than the tail holds.
        body.xattrs.push((b"c".to_vec(), b"d".to_vec()));
        let encoded = {
            let valid = encode_node(0, 1, 1, 2, &body);
            // Strip the tail of the second xattr but keep the count.
            let mut truncated = valid.clone();
            truncated.truncate(valid.len() - 6);
            let payload = (truncated.len() - KEP_HDR_BYTES) as u32;
            truncated[8..12].copy_from_slice(&payload.to_be_bytes());
            let crc = crc32(&truncated[KEP_HDR_BYTES..]);
            truncated[44..48].copy_from_slice(&crc.to_be_bytes());
            truncated
        };
        assert_eq!(
            Record::parse(&encoded).unwrap_err().code,
            libc::EINVAL
        );
    }

    #[test]
    fn zero_digest_and_unknown_basis_are_rejected() {
        let mut body = vec![0u8; 48];
        body[0..8].copy_from_slice(&1u64.to_be_bytes());
        body[8..16].copy_from_slice(&1u64.to_be_bytes());
        let record = encode_record(TYPE_EXTENT, 0, 1, 1, 2, 0, &body);
        assert_eq!(Record::parse(&record).unwrap_err().code, libc::EINVAL);
        let mut epoch = EpochBody {
            basis: Basis::Fresh,
            tree_gran: 1,
            layout_epoch: 0,
            next_ino: 1,
        }
        .encode();
        epoch[0..4].copy_from_slice(&9u32.to_be_bytes());
        let record = encode_record(TYPE_EPOCH, 0, 1, 1, 0, 0, &epoch);
        assert_eq!(Record::parse(&record).unwrap_err().code, libc::EOPNOTSUPP);
    }
}
