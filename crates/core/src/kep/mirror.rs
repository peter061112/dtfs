//! Absolute-state mirror of the KEP export stream.
//!
//! The kernel emits absolute records (design §1.2-§1.4): a captured inode is
//! always `NODE` followed by its *complete* `DIRENT_ADD` set (directories) or
//! `EXTENT` set (regular files). The mirror therefore replaces a directory's
//! entry map or a file's extent map when its `NODE` arrives and then fills it
//! from the following records; re-applying a group is idempotent and a stale
//! record (smaller inode generation) loses. A `CUT` is the only publication
//! point: records up to the CUT are known to describe generation `G`
//! completely.
use crate::kep::record::*;
use crate::{Error, Result};
use std::collections::BTreeMap;

pub const ROOT_INO: u64 = 1;
pub const KIND_REG: u32 = 1;
pub const KIND_DIR: u32 = 2;
pub const KIND_SYMLINK: u32 = 3;
pub const KIND_FIFO: u32 = 4;
pub const KIND_SOCK: u32 = 5;
pub const KIND_CHR: u32 = 6;
pub const KIND_BLK: u32 = 7;

/// One extent mapping of a regular file. `digest` names the object; `cid` is
/// the kernel-lifetime read handle used by `IOC_CHUNK_READ`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorExtent {
    pub cid: u64,
    pub len: u64,
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorDirent {
    pub child: u64,
    pub cookie: u64,
    pub dir_generation: u64,
}

#[derive(Clone, Debug, Default)]
pub struct MirrorNode {
    pub body: NodeBody,
    pub extents: BTreeMap<u64, MirrorExtent>,
    pub dirents: BTreeMap<Vec<u8>, MirrorDirent>,
}

impl MirrorNode {
    pub fn kind(&self) -> u32 {
        self.body.kind
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapEntry {
    pub root_ino: u64,
    pub created_ns: u64,
    pub uid: u32,
    pub inodes: u64,
}

#[derive(Clone, Debug)]
struct Group {
    ino: u64,
    kind: u32,
    accepted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MirrorEvent {
    Record,
    /// A baseline started: the mirror was reset. The publisher assigns the
    /// client-side export epoch here (K1 carries no kernel epoch id; see the
    /// module docs on `KepPublisher`).
    Epoch {
        basis: Basis,
        tree_gran: u32,
        layout_epoch: u64,
        next_ino: u64,
    },
    BaselineDone {
        generation: u64,
        next_ino: u64,
    },
    Cut {
        generation: u64,
        seq: u64,
    },
}

#[derive(Default)]
pub struct Mirror {
    epoch: u64,
    basis: Option<Basis>,
    tree_gran: u32,
    layout_epoch: u64,
    next_ino: u64,
    baseline_done: bool,
    applied_seq: u64,
    kernel_generation: u64,
    inodes: BTreeMap<u64, MirrorNode>,
    snapshots: BTreeMap<String, SnapEntry>,
    in_battery: bool,
    group: Option<Group>,
    /// Set by every namespace-touching record; the publisher takes it to
    /// retry a cut that failed on missing content only after new state
    /// arrived.
    dirty_touched: bool,
}

impl Mirror {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn set_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
    }
    pub fn basis(&self) -> Option<Basis> {
        self.basis
    }
    pub fn tree_gran(&self) -> u32 {
        self.tree_gran
    }
    pub fn layout_epoch(&self) -> u64 {
        self.layout_epoch
    }
    pub fn next_ino(&self) -> u64 {
        self.next_ino
    }
    pub fn baseline_done(&self) -> bool {
        self.baseline_done
    }
    pub fn applied_seq(&self) -> u64 {
        self.applied_seq
    }
    pub fn kernel_generation(&self) -> u64 {
        self.kernel_generation
    }
    pub fn inodes(&self) -> &BTreeMap<u64, MirrorNode> {
        &self.inodes
    }
    pub fn snapshots(&self) -> &BTreeMap<String, SnapEntry> {
        &self.snapshots
    }
    pub fn inode_count(&self) -> usize {
        self.inodes.len()
    }

    /// Take (and reset) the namespace-touched flag.
    pub fn take_dirty_touched(&mut self) -> bool {
        std::mem::take(&mut self.dirty_touched)
    }

    fn reset(&mut self) {
        self.inodes.clear();
        self.snapshots.clear();
        self.in_battery = false;
        self.group = None;
        self.baseline_done = false;
        self.dirty_touched = true;
    }

    /// The kernel answered `-ENODATA`: the cursor expired (or the queue
    /// overflowed) and the next baseline must rebuild the mirror. The state
    /// is kept until the new EPOCH resets it, but no cut from it may publish.
    pub fn invalidate_baseline(&mut self) {
        self.baseline_done = false;
        self.group = None;
        self.in_battery = false;
    }

    /// Apply one parsed record. Errors are fail-closed conditions: a stream
    /// whose records do not compose a coherent namespace stops publication.
    pub fn apply(&mut self, record: &Record) -> Result<MirrorEvent> {
        let hdr = record.header();
        self.applied_seq = self.applied_seq.max(hdr.seq);
        self.kernel_generation = self.kernel_generation.max(hdr.generation);
        match record {
            Record::Epoch { body, .. } => {
                self.reset();
                self.basis = Some(body.basis);
                self.tree_gran = body.tree_gran;
                self.layout_epoch = body.layout_epoch;
                self.next_ino = body.next_ino;
                return Ok(MirrorEvent::Epoch {
                    basis: body.basis,
                    tree_gran: body.tree_gran,
                    layout_epoch: body.layout_epoch,
                    next_ino: body.next_ino,
                });
            }
            Record::Node { hdr, body } => {
                if hdr.ino == 0 {
                    return Err(Error::new(libc::EINVAL, "NODE without a subject inode"));
                }
                if !matches!(
                    body.kind,
                    KIND_REG | KIND_DIR | KIND_SYMLINK | KIND_FIFO | KIND_SOCK | KIND_CHR | KIND_BLK
                ) {
                    return Err(Error::new(
                        libc::EINVAL,
                        format!("NODE ino {} has unknown kind {}", hdr.ino, body.kind),
                    ));
                }
                let stale = self
                    .inodes
                    .get(&hdr.ino)
                    .is_some_and(|node| body.generation < node.body.generation);
                self.group = Some(Group {
                    ino: hdr.ino,
                    kind: body.kind,
                    accepted: !stale,
                });
                self.dirty_touched = true;
                if stale {
                    return Ok(MirrorEvent::Record);
                }
                let node = self.inodes.entry(hdr.ino).or_default();
                node.body = body.clone();
                node.extents.clear();
                node.dirents.clear();
                self.next_ino = self.next_ino.max(hdr.ino.saturating_add(1));
                return Ok(MirrorEvent::Record);
            }
            Record::NodeCont { .. } => {
                return Err(Error::new(
                    libc::EOPNOTSUPP,
                    "KEP NODE_CONT split has no frozen framing; cannot reassemble",
                ))
            }
            Record::DirentAdd { hdr, body } => {
                let group = self.require_group(hdr.ino, KIND_DIR, "DIRENT_ADD")?;
                if !group.accepted {
                    return Ok(MirrorEvent::Record);
                }
                if body.child_ino == 0 {
                    return Err(Error::new(libc::EINVAL, "DIRENT_ADD child ino is zero"));
                }
                let node = self
                    .inodes
                    .get_mut(&hdr.ino)
                    .ok_or_else(|| Error::new(libc::EINVAL, "DIRENT_ADD outside its NODE group"))?;
                node.dirents.insert(
                    body.name.clone(),
                    MirrorDirent {
                        child: body.child_ino,
                        cookie: body.cookie,
                        dir_generation: body.dir_generation,
                    },
                );
                return Ok(MirrorEvent::Record);
            }
            Record::Extent { hdr, body } => {
                let group = self.require_group(hdr.ino, KIND_REG, "EXTENT")?;
                if !group.accepted {
                    return Ok(MirrorEvent::Record);
                }
                if body.len == 0 {
                    return Err(Error::new(libc::EINVAL, "EXTENT length is zero"));
                }
                let node = self
                    .inodes
                    .get_mut(&hdr.ino)
                    .ok_or_else(|| Error::new(libc::EINVAL, "EXTENT outside its NODE group"))?;
                node.extents.insert(
                    hdr.aux,
                    MirrorExtent {
                        cid: body.cid,
                        len: body.len,
                        digest: body.digest,
                    },
                );
                return Ok(MirrorEvent::Record);
            }
            Record::Tombstone { hdr, .. } => {
                if hdr.ino == 0 {
                    return Err(Error::new(libc::EINVAL, "TOMBSTONE without an inode"));
                }
                self.inodes.remove(&hdr.ino);
                self.group = None;
                self.dirty_touched = true;
                return Ok(MirrorEvent::Record);
            }
            Record::Snap { body, .. } => {
                self.dirty_touched = true;
                match body.op {
                    SNAP_MARK => {
                        self.snapshots.clear();
                        self.in_battery = true;
                    }
                    SNAP_CREATE => {
                        let name = String::from_utf8(body.name.clone()).map_err(|_| {
                            Error::new(libc::EINVAL, "SNAP name is not valid UTF-8")
                        })?;
                        if !self.in_battery {
                            // K1 always opens a battery with a marker; a bare
                            // CREATE is still an absolute insert.
                            self.in_battery = true;
                        }
                        self.snapshots.insert(
                            name,
                            SnapEntry {
                                root_ino: body.root_ino,
                                created_ns: body.created_ns,
                                uid: body.uid,
                                inodes: body.inodes,
                            },
                        );
                    }
                    SNAP_DELETE => {
                        let name = String::from_utf8(body.name.clone()).map_err(|_| {
                            Error::new(libc::EINVAL, "SNAP name is not valid UTF-8")
                        })?;
                        self.snapshots.remove(&name);
                    }
                    other => {
                        return Err(Error::new(
                            libc::EINVAL,
                            format!("SNAP op {other} is unknown"),
                        ))
                    }
                }
                return Ok(MirrorEvent::Record);
            }
            Record::Cut {
                hdr,
                generation,
                dirty,
            } => {
                if *dirty != 0 {
                    return Err(Error::new(
                        libc::EINVAL,
                        "CUT claims a nonempty dirty queue; not a consistent cut",
                    ));
                }
                self.in_battery = false;
                self.group = None;
                return Ok(MirrorEvent::Cut {
                    generation: *generation,
                    seq: hdr.seq,
                });
            }
            Record::BaselineEnd {
                generation,
                next_ino,
                ..
            } => {
                self.baseline_done = true;
                self.group = None;
                if *next_ino != 0 {
                    self.next_ino = *next_ino;
                } else if self.next_ino == 0 {
                    // K1's BASELINE_END.next_ino is always 0 (the scan cursor
                    // is never assigned); derive a safe bound from the walk.
                    self.next_ino = self
                        .inodes
                        .keys()
                        .next_back()
                        .map_or(ROOT_INO + 1, |ino| ino.saturating_add(1));
                }
                self.next_ino = self.next_ino.max(ROOT_INO + 1);
                self.kernel_generation = self.kernel_generation.max(*generation);
                return Ok(MirrorEvent::BaselineDone {
                    generation: *generation,
                    next_ino: self.next_ino,
                });
            }
            Record::Error { code, .. } => {
                // Recoverable exporter-side error; the publisher counts it.
                let _ = code;
                return Ok(MirrorEvent::Record);
            }
        }
    }

    fn require_group(&self, ino: u64, kind: u32, what: &str) -> Result<Group> {
        match &self.group {
            Some(group) if group.ino == ino && group.kind == kind => Ok(group.clone()),
            _ => Err(Error::new(
                libc::EINVAL,
                format!("{what} for ino {ino} is outside its NODE group"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(kind: u32, generation: u64, size: u64) -> NodeBody {
        NodeBody {
            kind,
            mode: 0o755,
            nlink: 1,
            parent: 1,
            size,
            generation,
            ..NodeBody::default()
        }
    }

    fn digest(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn step(mirror: &mut Mirror, record: Record) -> MirrorEvent {
        mirror.apply(&record).unwrap()
    }

    fn epoch(seq: u64, generation: u64, next_ino: u64) -> Record {
        Record::Epoch {
            hdr: Header { flags: FLAG_BASELINE_CONTEXT, seq, generation, ino: 0, aux: 0 },
            body: EpochBody {
                basis: Basis::Fresh,
                tree_gran: 1 << 20,
                layout_epoch: 0,
                next_ino,
            },
        }
    }

    fn node_record(seq: u64, generation: u64, ino: u64, body: NodeBody, flags: u32) -> Record {
        Record::Node {
            hdr: Header { flags, seq, generation, ino, aux: 0 },
            body,
        }
    }

    #[test]
    fn baseline_applies_and_is_idempotent() {
        let mut mirror = Mirror::default();
        let event = step(&mut mirror, epoch(1, 0, 10));
        assert!(matches!(event, MirrorEvent::Epoch { basis: Basis::Fresh, .. }));
        step(
            &mut mirror,
            node_record(2, 1, 1, node(KIND_DIR, 1, 0), FLAG_BASELINE_CONTEXT),
        );
        step(
            &mut mirror,
            Record::DirentAdd {
                hdr: Header { flags: FLAG_BASELINE_CONTEXT, seq: 3, generation: 1, ino: 1, aux: 0 },
                body: DirentBody {
                    child_ino: 2,
                    cookie: 1,
                    dir_generation: 1,
                    name: b"a".to_vec(),
                },
            },
        );
        step(
            &mut mirror,
            node_record(4, 1, 2, node(KIND_REG, 3, 8), FLAG_BASELINE_CONTEXT),
        );
        step(
            &mut mirror,
            Record::Extent {
                hdr: Header {
                    flags: FLAG_BASELINE_CONTEXT | FLAG_LAST,
                    seq: 5,
                    generation: 1,
                    ino: 2,
                    aux: 0,
                },
                body: ExtentBody {
                    cid: 11,
                    len: 8,
                    digest: digest(0xAB),
                    pending: true,
                    last: true,
                },
            },
        );
        step(
            &mut mirror,
            Record::Snap {
                hdr: Header { flags: FLAG_SNAP_REGISTRY, seq: 6, generation: 1, ino: 0, aux: 0 },
                body: SnapBody {
                    op: SNAP_MARK,
                    uid: 0,
                    root_ino: 0,
                    created_ns: 0,
                    inodes: 0,
                    name: vec![],
                },
            },
        );
        step(
            &mut mirror,
            Record::Snap {
                hdr: Header { flags: FLAG_SNAP_REGISTRY, seq: 7, generation: 1, ino: 0, aux: 0 },
                body: SnapBody {
                    op: SNAP_CREATE,
                    uid: 0,
                    root_ino: 2,
                    created_ns: 9,
                    inodes: 1,
                    name: b"s1".to_vec(),
                },
            },
        );
        let event = step(
            &mut mirror,
            Record::BaselineEnd {
                hdr: Header { flags: FLAG_BASELINE_CONTEXT, seq: 8, generation: 1, ino: 0, aux: 0 },
                generation: 1,
                next_ino: 10,
                inodes: 2,
            },
        );
        assert!(matches!(event, MirrorEvent::BaselineDone { .. }));
        assert!(mirror.baseline_done());
        assert_eq!(mirror.inode_count(), 2);
        assert_eq!(mirror.inodes()[&1].dirents[&b"a".to_vec()].child, 2);
        assert_eq!(mirror.inodes()[&2].extents[&0].digest, digest(0xAB));
        assert_eq!(mirror.snapshots()["s1"].root_ino, 2);
        assert_eq!(mirror.next_ino(), 10);
        // Replaying the exact same absolute state is idempotent.
        let before = (
            mirror.inode_count(),
            mirror.inodes()[&2].extents.clone(),
            mirror.snapshots().clone(),
        );
        step(&mut mirror, node_record(9, 2, 2, node(KIND_REG, 3, 8), 0));
        step(
            &mut mirror,
            Record::Extent {
                hdr: Header { flags: FLAG_LAST, seq: 10, generation: 2, ino: 2, aux: 0 },
                body: ExtentBody {
                    cid: 11,
                    len: 8,
                    digest: digest(0xAB),
                    pending: false,
                    last: true,
                },
            },
        );
        assert_eq!(mirror.inode_count(), before.0);
        assert_eq!(mirror.inodes()[&2].extents, before.1);
        assert_eq!(mirror.snapshots().clone(), before.2);
    }

    fn dir_capture(mirror: &mut Mirror, seq: &mut u64, names: &[&str]) {
        *seq += 1;
        step(
            mirror,
            node_record(*seq, 1, 1, node(KIND_DIR, *seq, 0), 0),
        );
        for name in names {
            *seq += 1;
            step(
                mirror,
                Record::DirentAdd {
                    hdr: Header { flags: 0, seq: *seq, generation: 1, ino: 1, aux: 0 },
                    body: DirentBody {
                        child_ino: name.len() as u64 + 10,
                        cookie: 0,
                        dir_generation: *seq,
                        name: name.as_bytes().to_vec(),
                    },
                },
            );
        }
    }

    #[test]
    fn dirent_sets_are_replaced_and_tombstones_remove() {
        let mut mirror = Mirror::default();
        step(&mut mirror, epoch(1, 0, 5));
        let mut seq = 1;
        dir_capture(&mut mirror, &mut seq, &["a", "b"]);
        assert_eq!(mirror.inodes()[&1].dirents.len(), 2);
        // Absolute capture after a rename: only the new name survives.
        dir_capture(&mut mirror, &mut seq, &["c"]);
        assert_eq!(mirror.inodes()[&1].dirents.len(), 1);
        assert!(mirror.inodes()[&1].dirents.contains_key(b"c".as_slice()));
        seq += 1;
        step(
            &mut mirror,
            Record::Tombstone {
                hdr: Header { flags: 0, seq, generation: 2, ino: 1, aux: 0 },
                generation: 7,
            },
        );
        assert!(mirror.inodes().is_empty());
    }

    #[test]
    fn stale_node_generation_loses_and_subrecords_are_ignored() {
        let mut mirror = Mirror::default();
        step(&mut mirror, epoch(1, 0, 3));
        step(&mut mirror, node_record(2, 2, 2, node(KIND_REG, 5, 1), 0));
        step(
            &mut mirror,
            Record::Extent {
                hdr: Header { flags: FLAG_LAST, seq: 3, generation: 2, ino: 2, aux: 0 },
                body: ExtentBody {
                    cid: 1,
                    len: 1,
                    digest: digest(1),
                    pending: false,
                    last: true,
                },
            },
        );
        // Stale replay: smaller inode generation, its extent must not apply.
        step(&mut mirror, node_record(4, 2, 2, node(KIND_REG, 4, 1), 0));
        step(
            &mut mirror,
            Record::Extent {
                hdr: Header { flags: FLAG_LAST, seq: 5, generation: 2, ino: 2, aux: 1 },
                body: ExtentBody {
                    cid: 2,
                    len: 1,
                    digest: digest(2),
                    pending: false,
                    last: true,
                },
            },
        );
        assert_eq!(mirror.inodes()[&2].extents[&0].digest, digest(1));
        assert!(!mirror.inodes()[&2].extents.contains_key(&1));
    }

    #[test]
    fn misordered_subrecords_and_unknown_snap_ops_fail_closed() {
        let mut mirror = Mirror::default();
        assert_eq!(
            mirror
                .apply(&Record::Extent {
                    hdr: Header { flags: 0, seq: 1, generation: 0, ino: 2, aux: 0 },
                    body: ExtentBody {
                        cid: 1,
                        len: 1,
                        digest: digest(1),
                        pending: false,
                        last: true,
                    },
                })
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        step(&mut mirror, epoch(1, 0, 3));
        let error = mirror
            .apply(&Record::Snap {
                hdr: Header { flags: FLAG_SNAP_REGISTRY, seq: 2, generation: 0, ino: 0, aux: 0 },
                body: SnapBody {
                    op: 9,
                    uid: 0,
                    root_ino: 0,
                    created_ns: 0,
                    inodes: 0,
                    name: vec![],
                },
            })
            .unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
    }

    #[test]
    fn cut_requires_an_empty_dirty_queue() {
        let mut mirror = Mirror::default();
        let error = mirror
            .apply(&Record::Cut {
                hdr: Header { flags: 0, seq: 1, generation: 1, ino: 0, aux: 0 },
                generation: 1,
                dirty: 3,
            })
            .unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        let event = step(
            &mut mirror,
            Record::Cut {
                hdr: Header { flags: 0, seq: 2, generation: 1, ino: 0, aux: 0 },
                generation: 1,
                dirty: 0,
            },
        );
        assert!(matches!(event, MirrorEvent::Cut { generation: 1, seq: 2 }));
    }
}
