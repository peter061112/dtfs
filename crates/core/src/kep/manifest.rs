//! KEP durable object encoding: manifest and segment payloads.
//!
//! Both objects keep the native `DTFSC002` framed-zlib envelope (design Q5)
//! so a reader branches on the same magic, but the KEP manifest carries a
//! dedicated schema value and `dialect: "kernel-kep-v1"`. The native Rust
//! restore path refuses that dialect explicitly (`fs.rs::load_checkpoint`);
//! nothing ever best-effort-parses KEP objects in the native stack.
//!
//! Segments are content-addressed KEP v1 record batches (raw bytes inside the
//! envelope), each covering a contiguous inode range. Their record stream is
//! generated from the absolute mirror at the published cut: one `NODE` per
//! inode followed by the complete `DIRENT_ADD`/`EXTENT` set, exactly like a
//! baseline capture, so a restore replay is the same code path as stream
//! application.
use crate::checkpoint_codec;
use crate::kep::mirror::{Mirror, KIND_DIR, KIND_REG, ROOT_INO};
use crate::kep::record::{
    encode_dirent_add, encode_extent, encode_node, DirentBody, ExtentBody, NodeBody, Record,
    KEP_BODY_MAX,
};
use crate::{storage::digest as sha256_hex, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// `DTFSC002` payload schema marker for kernel KEP manifests. Native schemas
/// are 1..=5 (`fs.rs::CHECKPOINT_SCHEMA_*`); this value must never collide.
pub const KEP_SCHEMA: u32 = 0x4b45_5031; // "KEP1"
pub const KEP_DIALECT: &str = "kernel-kep-v1";
pub const KEP_MANIFEST_VERSION: u8 = 2;
pub const KEP_MANIFEST_MINOR: u8 = 0;
pub const KEP_RECORD_VERSION: u16 = 1;
pub const DEFAULT_SEGMENT_INODES: u64 = 262_144;

/// Content-addressed segment reference. JSON-compatible with the native
/// `checkpoint_segments::SegmentRef` so shared manifest members decode in
/// both stacks' mirror-image readers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentRef {
    pub first_ino: u64,
    pub count: u64,
    pub digest: String,
    pub bytes: u64,
}

/// Snapshot registry entry. JSON-compatible with the native
/// `checkpoint_segments::SnapshotSegments` (segmented variant).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSegments {
    pub name: String,
    pub path: String,
    pub created_ns: u64,
    pub root: u64,
    pub generation: u64,
    pub inodes: Vec<SegmentRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KepLayout {
    pub tree_gran: u32,
    pub layout_epoch: u64,
    pub record_version: u16,
}

/// Kernel KEP durable manifest. Field-compatible with the native
/// `CheckpointManifest` for the shared members (`v`, `minor`, `schema`,
/// `generation`, `next_ino`, `root`, `inodes`, `snapshots`, `quotas`,
/// `list_limits`) so the native fencing root-generation decoder can still
/// read the generation floor; the dialect tag is what makes the native
/// restore path refuse the object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KepManifest {
    pub v: u8,
    pub minor: u8,
    pub schema: u32,
    pub dialect: Option<String>,
    /// Durable generation (monotone across export epochs; the pointer CAS
    /// unit).
    pub generation: u64,
    /// Client-side export epoch (`KepPublisher` fenced epoch).
    pub epoch: u64,
    /// Kernel `ns_gen` at the published cut (advisory).
    pub export_generation: u64,
    /// Export sequence of the CUT this generation was captured at.
    pub cut_seq: u64,
    pub next_ino: u64,
    pub root: u64,
    pub published_ns: u64,
    pub layout: KepLayout,
    pub inodes: Vec<SegmentRef>,
    pub snapshots: BTreeMap<String, SnapshotSegments>,
    #[serde(default)]
    pub quotas: BTreeMap<u64, u64>,
    #[serde(default)]
    pub list_limits: BTreeMap<u64, usize>,
    /// Kernel export lineage id (`EPOCH.aux`, preserved across H2 handover).
    #[serde(default)]
    pub kernel_export_epoch: u64,
}

impl KepManifest {
    pub fn new(
        generation: u64,
        epoch: u64,
        export_generation: u64,
        cut_seq: u64,
        next_ino: u64,
        layout: KepLayout,
        inodes: Vec<SegmentRef>,
        snapshots: BTreeMap<String, SnapshotSegments>,
    ) -> Self {
        Self {
            v: KEP_MANIFEST_VERSION,
            minor: KEP_MANIFEST_MINOR,
            schema: KEP_SCHEMA,
            dialect: Some(KEP_DIALECT.to_string()),
            generation,
            epoch,
            export_generation,
            cut_seq,
            next_ino,
            root: ROOT_INO,
            published_ns: crate::now_ns(),
            layout,
            inodes,
            snapshots,
            quotas: BTreeMap::new(),
            list_limits: BTreeMap::new(),
            kernel_export_epoch: 0,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.v != KEP_MANIFEST_VERSION || self.minor > KEP_MANIFEST_MINOR {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                format!("KEP manifest v{}.{} is unsupported", self.v, self.minor),
            ));
        }
        if self.schema != KEP_SCHEMA
            || self.dialect.as_deref() != Some(KEP_DIALECT)
        {
            return Err(Error::new(
                libc::EINVAL,
                "durable root is not a kernel KEP manifest",
            ));
        }
        if self.root == 0 || self.next_ino <= self.root || self.layout.tree_gran == 0 {
            return Err(Error::new(libc::EINVAL, "KEP manifest bounds are invalid"));
        }
        if self.layout.record_version != KEP_RECORD_VERSION {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "KEP manifest pins an unsupported record version",
            ));
        }
        Ok(())
    }

    pub fn encode(&self, limit: usize) -> Result<Vec<u8>> {
        checkpoint_codec::encode_v2(self, limit)
    }

    pub fn decode(bytes: &[u8], limit: usize) -> Result<Self> {
        let manifest: Self = checkpoint_codec::decode_v2(bytes, limit)?;
        manifest.validate()?;
        Ok(manifest)
    }
}

pub fn segment_key(digest: &str) -> String {
    format!("metadata/seg/{digest}")
}

/// Decode a durable root object of either dialect. A native root is a
/// configuration error for the KEP exporter (never mix dialects on a
/// prefix); the error is explicit because a silent interpretation would be a
/// correctness bug.
pub fn decode_root(bytes: &[u8], limit: usize) -> Result<KepManifest> {
    if !checkpoint_codec::is_v2(bytes) {
        return Err(Error::new(
            libc::EINVAL,
            "durable root is not a DTFSC002 manifest; refusing to mix dialects",
        ));
    }
    let value: serde_json::Value = checkpoint_codec::decode_v2(bytes, limit)?;
    let schema = value.get("schema").and_then(|v| v.as_u64());
    let dialect = value.get("dialect").and_then(|v| v.as_str());
    if schema != Some(KEP_SCHEMA as u64) || dialect != Some(KEP_DIALECT) {
        return Err(Error::new(
            libc::EINVAL,
            "durable root is a native Rust checkpoint; refusing to mix dialects",
        ));
    }
    let manifest: KepManifest = serde_json::from_value(value)?;
    manifest.validate()?;
    Ok(manifest)
}

/// Object keys the manifest keeps alive (design §5.1): every segment it lists.
/// Snapshot subtrees live inside the same global segments (KEP snapshots have
/// no separate segment list; `snap_owned` NODE records identify them).
pub fn manifest_references(manifest: &KepManifest) -> Vec<String> {
    manifest
        .inodes
        .iter()
        .map(|segment| segment_key(&segment.digest))
        .collect()
}

/// Split the mirror's live inode numbers into deterministic batches of at
/// most `segment_inodes` entries. A batch is `(first_ino, span)` where span
/// covers the numeric ino range including holes left by deleted inodes, so
/// `[first_ino, first_ino + span)` always contains every inode of the batch
/// and nothing beyond it.
pub fn segment_batches(mirror: &Mirror, segment_inodes: u64) -> Vec<(u64, u64)> {
    let mut batches = Vec::new();
    let mut current: Option<(u64, u64, u64)> = None; // (first, last, inodes)
    for ino in mirror.inodes().keys() {
        let continue_batch = current.is_some_and(|(_, last, count)| {
            count < segment_inodes && *ino == last.saturating_add(1)
        });
        if continue_batch {
            if let Some((first, _, count)) = current {
                current = Some((first, *ino, count + 1));
            }
        } else {
            if let Some((first, last, _)) = current {
                batches.push((first, last - first + 1));
            }
            current = Some((*ino, *ino, 1));
        }
    }
    if let Some((first, last, _)) = current {
        batches.push((first, last - first + 1));
    }
    batches
}

/// Encode one segment covering `[first_ino, first_ino + count)` from the
/// mirror at cut `generation`. Returns (payload bytes, segment ref).
pub fn encode_segment(
    mirror: &Mirror,
    first_ino: u64,
    count: u64,
    _generation: u64,
    limit: usize,
) -> Result<(Vec<u8>, SegmentRef)> {
    let mut records = Vec::new();
    let mut seq = 0u64;
    let mut encoded = 0u64;
    for (ino, node) in mirror.inodes().range(first_ino..first_ino + count) {
        let body = node.body.clone();
        // K1 never splits NODE records and the frozen split framing is not
        // implemented; a record that cannot fit the frozen body bound is a
        // hard error rather than a silently truncated segment.
        let body_len = body.encode().len();
        if body_len > KEP_BODY_MAX {
            return Err(Error::new(
                libc::EFBIG,
                format!(
                    "inode {ino} NODE body {body_len} exceeds the frozen KEP body bound"
                ),
            ));
        }
        seq += 1;
        // The record generation is the inode generation, not the cut
        // generation: unchanged inodes then encode byte-identically across
        // generations and the segment object dedups (design §3.1).
        let record_generation = body.generation;
        records.extend_from_slice(&encode_node(0, seq, record_generation, *ino, &body));
        if node.kind() == KIND_DIR {
            for (name, dirent) in &node.dirents {
                seq += 1;
                records.extend_from_slice(&encode_dirent_add(
                    0,
                    seq,
                    record_generation,
                    *ino,
                    &DirentBody {
                        child_ino: dirent.child,
                        cookie: dirent.cookie,
                        dir_generation: dirent.dir_generation,
                        name: name.clone(),
                    },
                ));
            }
        } else if node.kind() == KIND_REG {
            let last_index = node.extents.keys().next_back().copied();
            for (index, extent) in &node.extents {
                seq += 1;
                records.extend_from_slice(&encode_extent(
                    seq,
                    record_generation,
                    *ino,
                    *index,
                    &ExtentBody {
                        cid: extent.cid,
                        len: extent.len,
                        digest: extent.digest,
                        // Content is durable before the segment is written.
                        pending: false,
                        last: Some(*index) == last_index,
                    },
                ));
            }
        }
        encoded += 1;
    }
    if encoded == 0 {
        return Err(Error::new(
            libc::EINVAL,
            format!("segment range [{first_ino}, +{count}) contains no inode"),
        ));
    }
    if records.len() > KEP_BODY_MAX * 256 {
        return Err(Error::new(
            libc::EFBIG,
            "segment record batch exceeds the configured bound",
        ));
    }
    let payload = checkpoint_codec::encode_raw_v2(&records, limit)?;
    let digest = sha256_hex(&payload);
    Ok((
        payload,
        SegmentRef {
            first_ino,
            count,
            digest,
            bytes: records.len() as u64,
        },
    ))
}

/// Decode a segment payload back into KEP records (restore/K4 and tests).
pub fn decode_segment(payload: &[u8], limit: usize) -> Result<Vec<Record>> {
    let bytes = checkpoint_codec::decode_raw_v2(payload, limit)?;
    let mut records = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        if bytes.len() - at < crate::kep::record::KEP_HDR_BYTES {
            return Err(Error::new(libc::EINVAL, "truncated KEP segment tail"));
        }
        let body_len =
            u32::from_be_bytes(bytes[at + 8..at + 12].try_into().expect("fixed")) as usize;
        let total = crate::kep::record::KEP_HDR_BYTES + body_len;
        let end = at
            .checked_add(total)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| Error::new(libc::EINVAL, "truncated KEP segment record"))?;
        records.push(Record::parse(&bytes[at..end])?);
        at = end;
    }
    Ok(records)
}

/// Snapshot registry entries serialized in the native `SnapshotSegments`
/// shape so the shared manifest members stay decodable; KEP snapshot subtrees
/// are carried by the global segments (`snap_owned` NODE records), hence the
/// empty per-snapshot segment list.
pub fn snapshot_manifest(
    name: &str,
    entry: &crate::kep::mirror::SnapEntry,
    generation: u64,
) -> SnapshotSegments {
    SnapshotSegments {
        name: name.to_string(),
        path: String::new(),
        created_ns: entry.created_ns,
        root: entry.root_ino,
        generation,
        inodes: Vec::new(),
    }
}

/// NodeBody from a mirror entry (used by segments and tests).
pub fn node_body(node: &crate::kep::mirror::MirrorNode) -> &NodeBody {
    &node.body
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint_segments::CheckpointManifest;
    use crate::kep::mirror::Mirror;
    use crate::kep::record::{
        encode_baseline_end, encode_dirent_add, encode_epoch, encode_extent,
        encode_node, Basis, DirentBody, EpochBody, ExtentBody, NodeBody, Record,
    };

    fn fixture_mirror() -> Mirror {
        let mut mirror = Mirror::default();
        mirror
            .apply(&Record::parse(&encode_epoch(
                crate::kep::record::FLAG_BASELINE_CONTEXT,
                1,
                0,
                &EpochBody {
                    basis: Basis::Fresh,
                    tree_gran: 1 << 20,
                    layout_epoch: 0,
                    next_ino: 4,
                },
            ))
            .unwrap())
            .unwrap();
        mirror
            .apply(
                &Record::parse(&encode_node(
                    crate::kep::record::FLAG_BASELINE_CONTEXT,
                    2,
                    1,
                    1,
                    &NodeBody {
                        kind: KIND_DIR,
                        mode: 0o755,
                        nlink: 2,
                        generation: 1,
                        ..NodeBody::default()
                    },
                ))
                .unwrap(),
            )
            .unwrap();
        mirror
            .apply(
                &Record::parse(&encode_dirent_add(
                    0,
                    3,
                    1,
                    1,
                    &DirentBody {
                        child_ino: 2,
                        cookie: 0,
                        dir_generation: 1,
                        name: b"f".to_vec(),
                    },
                ))
                .unwrap(),
            )
            .unwrap();
        mirror
            .apply(
                &Record::parse(&encode_node(
                    0,
                    4,
                    1,
                    2,
                    &NodeBody {
                        kind: KIND_REG,
                        mode: 0o644,
                        nlink: 1,
                        size: 5,
                        generation: 3,
                        ..NodeBody::default()
                    },
                ))
                .unwrap(),
            )
            .unwrap();
        mirror
            .apply(
                &Record::parse(&encode_extent(
                    5,
                    1,
                    2,
                    0,
                    &ExtentBody {
                        cid: 9,
                        len: 5,
                        digest: [0x11; 32],
                        pending: true,
                        last: true,
                    },
                ))
                .unwrap(),
            )
            .unwrap();
        mirror
            .apply(&Record::parse(&encode_baseline_end(6, 1, 0, 2)).unwrap())
            .unwrap();
        mirror
    }

    #[test]
    fn manifest_roundtrips_and_the_native_decoder_sees_the_dialect() {
        let manifest = KepManifest::new(
            7,
            1,
            6,
            9,
            4,
            KepLayout {
                tree_gran: 1 << 20,
                layout_epoch: 0,
                record_version: 1,
            },
            Vec::new(),
            BTreeMap::new(),
        );
        let bytes = manifest.encode(1 << 20).unwrap();
        let decoded = KepManifest::decode(&bytes, 1 << 20).unwrap();
        assert_eq!(decoded, manifest);
        // Native decode of the same bytes succeeds structurally (shared
        // members) and exposes the dialect, which is what `fs.rs` refuses.
        let native: CheckpointManifest = checkpoint_codec::decode_v2(&bytes, 1 << 20).unwrap();
        assert_eq!(native.dialect.as_deref(), Some(KEP_DIALECT));
        assert_eq!(native.schema, KEP_SCHEMA);
        assert_eq!(native.generation, 7);
        assert_eq!(native.next_ino, 4);
        // The KEP decoder refuses a native manifest.
        let native_manifest = CheckpointManifest {
            v: 2,
            minor: 0,
            schema: 1,
            generation: 1,
            next_ino: 2,
            root: 1,
            inodes: vec![],
            snapshots: BTreeMap::new(),
            quotas: BTreeMap::new(),
            list_limits: BTreeMap::new(),
            pack_locations: BTreeMap::new(),
            dialect: None,
        };
        let native_bytes = checkpoint_codec::encode_v2(&native_manifest, 1 << 20).unwrap();
        let error = KepManifest::decode(&native_bytes, 1 << 20).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
    }

    #[test]
    fn segments_are_deterministic_and_restore_the_mirror() {
        let mirror = fixture_mirror();
        assert_eq!(segment_batches(&mirror, 1), vec![(1, 1), (2, 1)]);
        assert_eq!(segment_batches(&mirror, 100), vec![(1, 2)]);
        let (payload, first) = encode_segment(&mirror, 1, 2, 11, 1 << 20).unwrap();
        let (again, _) = encode_segment(&mirror, 1, 2, 11, 1 << 20).unwrap();
        assert_eq!(payload, again, "segment encoding must be deterministic");
        assert_eq!(first.digest, sha256_hex(&payload));
        assert_eq!(first.count, 2);
        let records = decode_segment(&payload, 1 << 20).unwrap();
        let mut replay = Mirror::default();
        replay
            .apply(&Record::parse(&encode_epoch(0, 1, 0, &EpochBody {
                basis: Basis::Fresh,
                tree_gran: 1 << 20,
                layout_epoch: 0,
                next_ino: first.first_ino + first.count,
            })).unwrap())
            .unwrap();
        for record in records {
            replay.apply(&record).unwrap();
        }
        assert_eq!(replay.inode_count(), mirror.inode_count());
        assert_eq!(replay.inodes()[&1].dirents[&b"f".to_vec()].child, 2);
        let extent = &replay.inodes()[&2].extents[&0];
        assert_eq!(extent.digest, [0x11; 32]);
        assert_eq!(extent.len, 5);
        assert_eq!(extent.cid, 9);
    }

    #[test]
    fn manifests_pin_segment_references_and_are_kept_alive() {
        let mirror = fixture_mirror();
        let (payload, segment) = encode_segment(&mirror, 1, 2, 3, 1 << 20).unwrap();
        let manifest = KepManifest::new(
            3,
            1,
            3,
            4,
            4,
            KepLayout { tree_gran: 1 << 20, layout_epoch: 0, record_version: 1 },
            vec![segment.clone()],
            BTreeMap::new(),
        );
        assert_eq!(manifest_references(&manifest), vec![segment_key(&segment.digest)]);
        let bytes = manifest.encode(1 << 20).unwrap();
        assert_eq!(bytes.starts_with(b"DTFSC002"), true);
        assert!(!payload.is_empty());
        assert!(decode_root(&bytes, 1 << 20).is_ok());
    }
}
