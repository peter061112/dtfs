//! Segmented checkpoint format v2 (`DTFSC002`).
//!
//! A v2 root is a small manifest listing content-addressed inode-range
//! segments (`metadata/seg/<sha>`); snapshots stay monolithic inside the
//! manifest for v2.1 (see prd/checkpoint-segmented-v2.md). The manifest is
//! published through the same content-addressed root + pointer path as v1,
//! so publication ordering and the delta chain are unchanged.
use crate::model::{Inode, InodeMap, Snapshot};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

pub(crate) const VERSION: u8 = 2;
/// Oldest binary that must keep reading; a larger manifest `minor` is
/// rejected with an explicit upgrade hint instead of best-effort parsing.
/// minor 1 (v2.2) segments snapshot trees instead of inlining them; readers
/// accept both, writers emit `WRITE_MINOR`.
pub(crate) const SUPPORTED_MINOR: u8 = 1;
/// Manifest minor version this build writes.
pub(crate) const WRITE_MINOR: u8 = 1;

/// Paged cold-metadata checkpoint format v3 (`DTFSC003`).
pub const VERSION_V3: u8 = 3;
pub const SUPPORTED_MINOR_V3: u8 = 0;
pub const WRITE_MINOR_V3: u8 = 0;

#[derive(Clone, Serialize, Deserialize)]
pub struct SegmentRef {
    pub first_ino: u64,
    pub count: u64,
    pub digest: String,
    pub bytes: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct CheckpointManifest {
    pub v: u8,
    pub minor: u8,
    pub schema: u32,
    pub generation: u64,
    pub next_ino: u64,
    pub root: u64,
    pub inodes: Vec<SegmentRef>,
    pub snapshots: BTreeMap<String, SnapshotManifest>,
    pub quotas: BTreeMap<u64, u64>,
    pub list_limits: BTreeMap<u64, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pack_locations: BTreeMap<String, crate::model::PackedLocation>,
    /// Durable-format dialect tag. Native Rust manifests leave it absent; a
    /// kernel KEP manifest carries `kernel-kep-v1` and must be refused by the
    /// native restore path (`doc/design/srv-kernel-bos-export.md` D5/Q5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialect: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct TreeSegment {
    pub v: u8,
    pub minor: u8,
    pub first_ino: u64,
    pub inodes: BTreeMap<u64, Arc<Inode>>,
}

/// Borrowed form of [`TreeSegment`] that serializes an inode-map range
/// without materializing a per-segment `BTreeMap` copy.
///
/// The encode workers used to clone every inode `Arc` into a fresh
/// `BTreeMap` only to serialize it; over a full publish that is one map
/// insert and allocation per inode. Streaming the same range through
/// `SerializeMap` produces byte-identical JSON (same fields in declaration
/// order; `u64` keys serialize as quoted strings in both forms), so
/// content-addressed segment digests and dedup are unchanged.
pub(crate) struct TreeSegmentView<'a> {
    pub v: u8,
    pub minor: u8,
    pub first_ino: u64,
    pub inodes: &'a InodeMap,
    /// Exclusive end of the inode range serialized from `inodes`.
    pub end_ino: u64,
}

/// `inodes` member of [`TreeSegmentView`]: the `[first_ino, end_ino)` slice
/// of the frozen inode map, serialized as a JSON object in BTreeMap order.
struct InodeRange<'a> {
    inodes: &'a InodeMap,
    first_ino: u64,
    end_ino: u64,
}

impl serde::Serialize for InodeRange<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        for (ino, inode) in self.inodes.range(self.first_ino..self.end_ino) {
            map.serialize_entry(ino, inode)?;
        }
        map.end()
    }
}

impl serde::Serialize for TreeSegmentView<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("TreeSegment", 4)?;
        state.serialize_field("v", &self.v)?;
        state.serialize_field("minor", &self.minor)?;
        state.serialize_field("first_ino", &self.first_ino)?;
        state.serialize_field(
            "inodes",
            &InodeRange {
                inodes: self.inodes,
                first_ino: self.first_ino,
                end_ino: self.end_ino,
            },
        )?;
        state.end()
    }
}

/// Snapshot representation inside the manifest: inline (v2.1 manifests must
/// stay readable during rolling upgrades) or segmented (v2.2 writers).
///
/// A `#[serde(untagged)]` derive cannot be used here: it buffers through
/// `serde::__private::de::Content`, which loses serde_json's integer-key
/// coercion for the `BTreeMap<u64, _>` inode maps. The manual impl inspects
/// the buffered JSON value with serde_json's own deserializer instead.
#[derive(Clone, Serialize)]
#[serde(untagged)]
pub enum SnapshotManifest {
    Inline(Snapshot),
    Segmented(SnapshotSegments),
}

/// Snapshot tree written as its own segment list (v2.2, manifest minor 1).
#[derive(Clone, Serialize, Deserialize)]
pub struct SnapshotSegments {
    pub name: String,
    pub path: String,
    pub created_ns: u64,
    pub root: u64,
    pub generation: u64,
    pub inodes: Vec<SegmentRef>,
}

/// L1 directory block (`metadata/pd/<sha256>`) covering up to 4096 L0 pages
/// (`16,777,216` inodes; 10B inodes = 596–597 L1 blocks).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1DirBlock {
    pub v: u8,
    pub dir_id: u64,
    pub pages: BTreeMap<u64, crate::page_codec::ColdPageRef>,
    /// Sharded compact binary pack-digest summaries (`shard_id = page_id >> 6` -> `metadata/pr/<sha256>`),
    /// at most 64 entries per L1 block (~4.5 KiB JSON). Keeps `L1DirBlock` strictly <= ~550 KiB even
    /// at 10B small files with 1 file/pack while enabling zero-page-GET fail-closed cold Data GC.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pack_shards: BTreeMap<u64, String>,
}

/// Reference to one content-addressed L1 directory block in [`CheckpointManifestV3`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirBlockRef {
    pub dir_id: u64,
    pub digest: String,
    pub page_count: u32,
    pub inode_count: u64,
    pub logical_bytes: u64,
    pub bytes: u64,
}

/// Two-tier cold-metadata checkpoint root (`DTFSC003`).
///
/// Unlike v2 (`DTFSC002`), v3 carries O(L1 blocks) directory refs instead of
/// flat inode segments, stores `total_inodes` and `logical_file_bytes` directly
/// for sub-100ms cold boot, and omits unbounded global `pack_locations` because
/// pack locations live inline on their paged `Inode`s (`Inode::packed_chunks`).
#[derive(Clone, Serialize, Deserialize)]
pub struct CheckpointManifestV3 {
    pub v: u8,
    pub minor: u8,
    pub schema: u32,
    pub generation: u64,
    pub next_ino: u64,
    pub root: u64,
    pub total_inodes: u64,
    pub logical_file_bytes: u64,
    pub dir_blocks: Vec<DirBlockRef>,
    pub snapshots: BTreeMap<String, SnapshotManifest>,
    pub quotas: BTreeMap<u64, u64>,
    pub list_limits: BTreeMap<u64, usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialect: Option<String>,
}

impl<'de> Deserialize<'de> for SnapshotManifest {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;
        let value = serde_json::Value::deserialize(deserializer)?;
        if value.get("inodes").is_some() {
            serde_json::from_value(value)
                .map(SnapshotManifest::Segmented)
                .map_err(D::Error::custom)
        } else {
            serde_json::from_value(value)
                .map(SnapshotManifest::Inline)
                .map_err(D::Error::custom)
        }
    }
}

pub(crate) fn segment_key(digest: &str) -> String {
    format!("metadata/seg/{digest}")
}

pub(crate) fn check_version(v: u8, minor: u8, what: &str) -> Result<()> {
    if v != VERSION {
        return Err(Error::new(
            libc::EIO,
            format!("checkpoint {what} format v{v} unsupported"),
        ));
    }
    if minor > SUPPORTED_MINOR {
        return Err(Error::new(
            libc::EOPNOTSUPP,
            format!(
                "checkpoint {what} minor {minor} requires a newer server (upgrade required)"
            ),
        ));
    }
    Ok(())
}

pub(crate) fn check_version_v3(v: u8, minor: u8, what: &str) -> Result<()> {
    if v != VERSION_V3 {
        return Err(Error::new(
            libc::EIO,
            format!("checkpoint {what} format v{v} unsupported"),
        ));
    }
    if minor > SUPPORTED_MINOR_V3 {
        return Err(Error::new(
            libc::EOPNOTSUPP,
            format!(
                "checkpoint {what} v3 minor {minor} requires a newer server (upgrade required)"
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Identity, Kind};

    /// The streaming view must be byte-identical to the owned segment and
    /// cover only its declared range: segment digests (content-addressed
    /// dedup across publishers) and the reader's manifest count check both
    /// depend on it.
    #[test]
    fn tree_segment_view_matches_owned_encoding_and_range() {
        let identity = Identity::root();
        let mut inodes = InodeMap::new();
        for ino in 0..40u64 {
            let mut inode = Inode::new(ino + 1, Kind::File, 0o644, &identity);
            inode.name = format!("e{ino:03}");
            inodes.insert(ino + 1, Arc::new(inode));
        }
        let owned = TreeSegment {
            v: VERSION,
            minor: WRITE_MINOR,
            first_ino: 16,
            inodes: inodes.range(16..32).map(|(ino, n)| (*ino, n.clone())).collect(),
        };
        let view = TreeSegmentView {
            v: VERSION,
            minor: WRITE_MINOR,
            first_ino: 16,
            inodes: &inodes,
            end_ino: 32,
        };
        let owned_bytes = crate::checkpoint_codec::encode_v2(&owned, 1 << 20).unwrap();
        let view_bytes = crate::checkpoint_codec::encode_v2(&view, 1 << 20).unwrap();
        assert_eq!(owned_bytes, view_bytes);
        let decoded: TreeSegment =
            crate::checkpoint_codec::decode_v2(&view_bytes, 1 << 20).unwrap();
        assert_eq!(decoded.first_ino, 16);
        assert_eq!(decoded.inodes.len(), 16);
        assert_eq!(decoded.inodes.keys().next(), Some(&16));
        assert_eq!(decoded.inodes.keys().next_back(), Some(&31));
        // An empty range serializes as an empty inode object; the segment
        // planner never emits one, but the encoding must stay well-formed.
        let empty = TreeSegmentView {
            v: VERSION,
            minor: WRITE_MINOR,
            first_ino: 100,
            inodes: &inodes,
            end_ino: 100,
        };
        let bytes = crate::checkpoint_codec::encode_v2(&empty, 1 << 20).unwrap();
        let decoded: TreeSegment = crate::checkpoint_codec::decode_v2(&bytes, 1 << 20).unwrap();
        assert!(decoded.inodes.is_empty());
    }
}
