//! Bounded page-edit records linked to an immutable checkpoint root.
use crate::{
    model::{Checkpoint, Kind, PackedLocation, CHUNK},
    overlay_keys::{page_key, page_start, GROUP_BYTES, PAGE_BYTES},
    Error, Result,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    sync::Arc,
};

pub(crate) const MAGIC: &[u8; 8] = b"DTFSD001";
pub(crate) const SCHEMA: u32 = 6;
pub(crate) const MAX_DEPTH: u8 = 8;
pub(crate) const MAX_BYTES: usize = 2 << 20;
pub(crate) const MAX_PAGES: usize = 8192;
pub(crate) const MAX_FOLD_CACHED_PAGES: usize = 512;
pub(crate) const MAX_FOLD_CACHED_BYTES: usize = 128 << 10;

// The frame header fits in 256 bytes, including the magic and the longest
// decimal generations. Charge each edit for a separate inode with all fields
// and one maximum-width pack location, including JSON keys and separators.
const SPARSE_CAPTURE_HEADER_BYTES: usize = 256;
const SPARSE_CAPTURE_PAGE_BYTES: usize = 512;

pub(crate) fn fits_sparse_capture(pages: usize, limit: usize) -> bool {
    pages
        .checked_mul(SPARSE_CAPTURE_PAGE_BYTES)
        .and_then(|bytes| bytes.checked_add(SPARSE_CAPTURE_HEADER_BYTES))
        .is_some_and(|bytes| bytes <= limit)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PageEdit {
    pub(crate) digest: String,
    pub(crate) drop_group: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InodePages {
    pub(crate) generation: u64,
    pub(crate) mtime_ns: u64,
    pub(crate) ctime_ns: u64,
    pub(crate) pages: BTreeMap<u64, PageEdit>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CheckpointDelta {
    pub(crate) schema: u32,
    pub(crate) parent: String,
    pub(crate) depth: u8,
    pub(crate) base_generation: u64,
    pub(crate) generation: u64,
    pub(crate) inodes: BTreeMap<u64, InodePages>,
    pub(crate) pack_locations: BTreeMap<String, PackedLocation>,
}

fn invalid(message: &'static str) -> Error {
    Error::new(libc::EIO, message)
}

pub(crate) fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

struct DeltaBuffer {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for DeltaBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let end = self
            .bytes
            .len()
            .checked_add(data.len())
            .filter(|&end| end <= self.limit)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EFBIG))?;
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
                .map_err(|_| io::Error::from_raw_os_error(libc::ENOMEM))?;
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn size_limit() -> Error {
    Error::new(libc::EFBIG, "checkpoint delta exceeds metadata budget")
}

impl CheckpointDelta {
    pub(crate) fn page_count(&self) -> usize {
        self.inodes
            .values()
            .map(|edit| edit.pages.len())
            .fold(0usize, usize::saturating_add)
    }

    /// Replace a complete chain and its pending update with one frame against
    /// the original full checkpoint. The caller supplies its published chain
    /// in order and resolves pack locations for the surviving page digests.
    pub(crate) fn fold_for_publish(
        ancestors: &[Arc<Self>],
        pending: &Self,
    ) -> Result<Option<Self>> {
        if ancestors.len() != MAX_DEPTH as usize {
            return Ok(None);
        }
        let first = &ancestors[0];
        let frames = ancestors
            .iter()
            .map(Arc::as_ref)
            .chain(std::iter::once(pending));
        let pages = frames
            .clone()
            .map(Self::page_count)
            .fold(0usize, usize::saturating_add);
        if pages > MAX_FOLD_CACHED_PAGES {
            return Ok(None);
        }

        let mut generation = first.base_generation;
        let mut inodes: BTreeMap<u64, InodePages> = BTreeMap::new();
        for (index, frame) in frames.enumerate() {
            frame.validate()?;
            if (index < ancestors.len() && frame.depth as usize != index + 1)
                || frame.base_generation != generation
            {
                return Err(invalid("noncontiguous checkpoint fold history"));
            }
            generation = frame.generation;
            for (&ino, edit) in &frame.inodes {
                let combined = inodes.entry(ino).or_insert_with(|| InodePages {
                    generation: 0,
                    mtime_ns: 0,
                    ctime_ns: 0,
                    pages: BTreeMap::new(),
                });
                if edit.generation.saturating_sub(combined.generation) < edit.pages.len() as u64 {
                    return Err(invalid("invalid checkpoint fold inode generation"));
                }
                combined.generation = edit.generation;
                combined.mtime_ns = edit.mtime_ns;
                combined.ctime_ns = edit.ctime_ns;
                for (&key, page) in &edit.pages {
                    let mut page = page.clone();
                    // Removing a legacy group is irreversible along a page-only
                    // chain, even when a later write replaces the dropping page.
                    if let Some(prior) = combined.pages.get(&key) {
                        page.drop_group |= prior.drop_group;
                    }
                    combined.pages.insert(key, page);
                }
            }
        }
        let folded = Self {
            schema: SCHEMA,
            parent: first.parent.clone(),
            depth: 1,
            base_generation: first.base_generation,
            generation,
            inodes,
            pack_locations: BTreeMap::new(),
        };
        folded.validate()?;
        Ok(Some(folded))
    }

    fn validate(&self) -> Result<BTreeSet<&str>> {
        if self.schema != SCHEMA
            || !valid_digest(&self.parent)
            || !(1..=MAX_DEPTH).contains(&self.depth)
            || self.base_generation == 0
            || self.generation <= self.base_generation
            || self.inodes.is_empty()
        {
            return Err(invalid("invalid checkpoint delta header"));
        }
        let pages = self.page_count();
        if pages > MAX_PAGES || self.pack_locations.len() > MAX_PAGES {
            return Err(size_limit());
        }
        if self.generation - self.base_generation < pages as u64 {
            return Err(invalid("invalid checkpoint delta generation"));
        }
        let mut digests = BTreeSet::new();
        for (&ino, edit) in &self.inodes {
            if ino == 0 || edit.generation == 0 || edit.pages.is_empty() {
                return Err(invalid("invalid checkpoint delta inode"));
            }
            for (&key, page) in &edit.pages {
                if page_start(key).is_none() || !valid_digest(&page.digest) {
                    return Err(invalid("invalid checkpoint delta page"));
                }
                digests.insert(page.digest.as_str());
            }
        }
        for (digest, location) in &self.pack_locations {
            let offset = location.offset as usize;
            if !digests.contains(digest.as_str())
                || !valid_digest(&location.pack)
                || location.len as usize != PAGE_BYTES
                || offset % PAGE_BYTES != 0
                || offset > CHUNK - PAGE_BYTES
            {
                return Err(invalid("invalid checkpoint delta page locator"));
            }
        }
        Ok(digests)
    }

    pub(crate) fn encode(&self, limit: usize) -> Result<Vec<u8>> {
        self.validate()?;
        let mut writer = DeltaBuffer {
            bytes: Vec::new(),
            limit: limit.min(MAX_BYTES),
        };
        writer.write_all(MAGIC).map_err(|error| {
            if error.kind() == io::ErrorKind::FileTooLarge {
                size_limit()
            } else {
                error.into()
            }
        })?;
        serde_json::to_writer(&mut writer, self).map_err(|error| match error.io_error_kind() {
            Some(io::ErrorKind::FileTooLarge) => size_limit(),
            Some(io::ErrorKind::OutOfMemory) => {
                Error::new(libc::ENOMEM, "checkpoint delta allocation failed")
            }
            _ => error.into(),
        })?;
        Ok(writer.bytes)
    }

    pub(crate) fn decode(bytes: &[u8], limit: usize) -> Result<Option<Self>> {
        let Some(payload) = bytes.strip_prefix(MAGIC) else {
            return Ok(None);
        };
        if bytes.len() > limit.min(MAX_BYTES) {
            return Err(size_limit());
        }
        // Keep delta JSON uncompressed so the accumulated frame size bounds replay input.
        let delta: Self = serde_json::from_slice(payload)?;
        delta.validate()?;
        Ok(Some(delta))
    }

    pub(crate) fn apply(self, checkpoint: &mut Checkpoint) -> Result<()> {
        let digests = self.validate()?;
        if checkpoint.tree.generation != self.base_generation {
            return Err(invalid("checkpoint delta parent generation mismatch"));
        }
        let mut generation_advance = 0u64;
        for (ino, edit) in &self.inodes {
            let inode = checkpoint
                .tree
                .inodes
                .get(ino)
                .filter(|inode| {
                    inode.stat.ino == *ino && inode.stat.kind == Kind::File && inode.stat.nlink > 0
                })
                .ok_or_else(|| invalid("checkpoint delta target is not a linked file"))?;
            let advance = edit
                .generation
                .checked_sub(inode.generation)
                .filter(|&advance| advance >= edit.pages.len() as u64)
                .ok_or_else(|| invalid("invalid checkpoint delta inode generation"))?;
            generation_advance = generation_advance
                .checked_add(advance)
                .ok_or_else(|| invalid("invalid checkpoint delta generation"))?;
            let mut removed_group = None;
            for (&key, page) in &edit.pages {
                let offset = page_start(key).expect("validated page key");
                let extent = offset / CHUNK as u64;
                if inode.stat.size.saturating_sub(offset) < PAGE_BYTES as u64
                    || !inode.chunks.contains_key(&extent)
                    || inode.overlays.contains_key(&extent)
                {
                    return Err(invalid("invalid checkpoint delta page range"));
                }
                if page.drop_group {
                    let group = offset / GROUP_BYTES as u64;
                    let start = group * GROUP_BYTES as u64;
                    let full_pages = inode
                        .stat
                        .size
                        .saturating_sub(start)
                        .min(GROUP_BYTES as u64)
                        / PAGE_BYTES as u64;
                    let first = page_key(start);
                    if removed_group == Some(group)
                        || !inode.overlay_groups.contains_key(&group)
                        || !(first..first + full_pages).all(|key| {
                            edit.pages.contains_key(&key) || inode.overlay_groups.contains_key(&key)
                        })
                    {
                        return Err(invalid("invalid checkpoint delta group removal"));
                    }
                    removed_group = Some(group);
                }
            }
        }
        if generation_advance != self.generation - self.base_generation {
            return Err(invalid(
                "checkpoint delta generation changes are incomplete",
            ));
        }

        // Validate the entire delta before changing the candidate checkpoint.
        for digest in digests {
            if !self.pack_locations.contains_key(digest) {
                checkpoint.pack_locations.remove(digest);
            }
        }
        checkpoint.pack_locations.extend(self.pack_locations);
        for (ino, edit) in self.inodes {
            let inode = Arc::make_mut(
                checkpoint
                    .tree
                    .inodes
                    .get_mut(&ino)
                    .expect("validated inode"),
            );
            let groups = Arc::make_mut(&mut inode.overlay_groups);
            for (key, page) in edit.pages {
                if page.drop_group {
                    let offset = page_start(key).expect("validated page key");
                    groups.remove(&(offset / GROUP_BYTES as u64));
                }
                groups.insert(key, page.digest);
            }
            inode.generation = edit.generation;
            inode.stat.mtime_ns = edit.mtime_ns;
            inode.stat.ctime_ns = edit.ctime_ns;
        }
        checkpoint.tree.generation = self.generation;
        // The reconstructed namespace uses the existing v5 page-overlay representation.
        checkpoint.schema = 5;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Identity, Inode, Tree};

    fn base() -> Checkpoint {
        let mut tree = Tree::new();
        let mut file = Inode::new(2, Kind::File, 0o600, &Identity::root());
        file.stat.size = GROUP_BYTES as u64;
        Arc::make_mut(&mut file.chunks).insert(0, "a".repeat(64));
        Arc::make_mut(&mut file.overlay_groups).insert(0, "b".repeat(64));
        tree.inodes.insert(2, Arc::new(file));
        tree.generation = 10;
        Checkpoint {
            schema: 4,
            tree,
            snapshots: BTreeMap::new(),
            quotas: BTreeMap::new(),
            list_limits: BTreeMap::new(),
            pack_locations: BTreeMap::new(),
        }
    }

    fn edit(digest: char, drop_group: bool) -> PageEdit {
        PageEdit {
            digest: digest.to_string().repeat(64),
            drop_group,
        }
    }

    fn location(offset: u32) -> PackedLocation {
        PackedLocation {
            pack: "f".repeat(64),
            offset,
            len: PAGE_BYTES as u32,
        }
    }

    fn delta() -> CheckpointDelta {
        CheckpointDelta {
            schema: SCHEMA,
            parent: "a".repeat(64),
            depth: 1,
            base_generation: 10,
            generation: 11,
            inodes: BTreeMap::from([(
                2,
                InodePages {
                    generation: 2,
                    mtime_ns: 123,
                    ctime_ns: 456,
                    pages: BTreeMap::from([(page_key(0), edit('c', false))]),
                },
            )]),
            pack_locations: BTreeMap::new(),
        }
    }

    fn fold_history() -> (Vec<Arc<CheckpointDelta>>, CheckpointDelta) {
        let mut first = delta();
        let initial = first.inodes.get_mut(&2).unwrap();
        for (index, digest) in ['d', 'e', 'f'].into_iter().enumerate() {
            initial.pages.insert(
                page_key((index + 1) as u64 * PAGE_BYTES as u64),
                edit(digest, index == 0),
            );
        }
        initial.generation = 5;
        first.generation = 14;
        first.pack_locations.insert("d".repeat(64), location(0));
        let mut ancestors = vec![Arc::new(first)];
        let mut pending = delta();
        for depth in 2..=MAX_DEPTH + 1 {
            let previous = ancestors.last().unwrap();
            let mut frame = delta();
            frame.depth = if depth <= MAX_DEPTH { depth } else { 1 };
            frame.parent = format!("{depth:064x}");
            frame.base_generation = previous.generation;
            frame.generation = previous.generation + 1;
            let page = frame.inodes.get_mut(&2).unwrap();
            page.generation = previous.inodes[&2].generation + 1;
            page.mtime_ns = u64::from(depth);
            page.ctime_ns = u64::from(depth) + 1;
            page.pages = BTreeMap::from([(
                page_key(PAGE_BYTES as u64),
                edit(char::from(b'0' + depth), false),
            )]);
            if depth <= MAX_DEPTH {
                ancestors.push(Arc::new(frame));
            } else {
                pending = frame;
            }
        }
        (ancestors, pending)
    }

    #[test]
    fn fold_matches_sequential_replay_and_preserves_legacy_group_removal() {
        let (ancestors, pending) = fold_history();
        let folded = CheckpointDelta::fold_for_publish(&ancestors, &pending)
            .unwrap()
            .unwrap();
        assert_eq!(folded.depth, 1);
        assert_eq!(folded.parent, ancestors[0].parent);
        assert_eq!(folded.base_generation, ancestors[0].base_generation);
        assert_eq!(folded.generation, pending.generation);
        assert_eq!(folded.page_count(), 4);
        assert!(folded.pack_locations.is_empty());
        let last_edit = &folded.inodes[&2].pages[&page_key(PAGE_BYTES as u64)];
        assert!(last_edit.drop_group);
        assert_eq!(last_edit.digest, "9".repeat(64));

        let mut sequential = base();
        let mut compacted = sequential.clone();
        for frame in &ancestors {
            frame.as_ref().clone().apply(&mut sequential).unwrap();
        }
        pending.apply(&mut sequential).unwrap();
        let bytes = folded.encode(MAX_FOLD_CACHED_BYTES).unwrap();
        CheckpointDelta::decode(&bytes, MAX_FOLD_CACHED_BYTES)
            .unwrap()
            .unwrap()
            .apply(&mut compacted)
            .unwrap();
        assert_eq!(
            serde_json::to_vec(&compacted.tree).unwrap(),
            serde_json::to_vec(&sequential.tree).unwrap()
        );
        assert!(!compacted.tree.inodes[&2].overlay_groups.contains_key(&0));
    }

    #[test]
    fn fold_rejects_incomplete_invalid_and_oversized_histories() {
        let (mut ancestors, mut pending) = fold_history();
        assert!(CheckpointDelta::fold_for_publish(&ancestors[1..], &pending)
            .unwrap()
            .is_none());
        let broken = Arc::make_mut(&mut ancestors[2]);
        broken.depth -= 1;
        assert_eq!(
            CheckpointDelta::fold_for_publish(&ancestors, &pending)
                .unwrap_err()
                .code,
            libc::EIO
        );
        Arc::make_mut(&mut ancestors[2]).depth += 1;
        pending.base_generation -= 1;
        assert_eq!(
            CheckpointDelta::fold_for_publish(&ancestors, &pending)
                .unwrap_err()
                .code,
            libc::EIO
        );
        pending.base_generation += 1;
        pending.generation = pending.base_generation + MAX_FOLD_CACHED_PAGES as u64;
        let patch = pending.inodes.get_mut(&2).unwrap();
        patch.generation =
            ancestors.last().unwrap().inodes[&2].generation + MAX_FOLD_CACHED_PAGES as u64;
        patch.pages = (0..MAX_FOLD_CACHED_PAGES)
            .map(|page| (page_key((page * PAGE_BYTES) as u64), edit('9', false)))
            .collect();
        assert_eq!(pending.page_count(), MAX_FOLD_CACHED_PAGES);
        assert!(CheckpointDelta::fold_for_publish(&ancestors, &pending)
            .unwrap()
            .is_none());
    }

    #[test]
    fn frame_dispatch_enforces_stored_bounds_and_canonical_header() {
        assert!(CheckpointDelta::decode(b"{}", MAX_BYTES).unwrap().is_none());
        let mut delta = delta();
        let bytes = delta.encode(MAX_BYTES).unwrap();
        assert_eq!(
            CheckpointDelta::decode(&bytes, MAX_BYTES)
                .unwrap()
                .unwrap()
                .parent,
            delta.parent
        );
        assert_eq!(
            CheckpointDelta::decode(&bytes, bytes.len() - 1)
                .unwrap_err()
                .code,
            libc::EFBIG
        );
        assert!(CheckpointDelta::decode(b"DTFSD001DTFSZ001", MAX_BYTES).is_err());
        for limit in [0, 64] {
            assert_eq!(delta.encode(limit).unwrap_err().code, libc::EFBIG);
        }
        delta.parent = "A".repeat(64);
        assert_eq!(delta.encode(MAX_BYTES).unwrap_err().code, libc::EIO);
        delta.parent = "a".repeat(64);
        delta.depth = MAX_DEPTH + 1;
        assert_eq!(delta.encode(MAX_BYTES).unwrap_err().code, libc::EIO);
    }

    #[test]
    fn sparse_capture_bound_covers_maximum_width_fields() {
        for pages in [1, 1024] {
            let mut frame = delta();
            frame.depth = MAX_DEPTH;
            frame.base_generation = u64::MAX - pages as u64;
            frame.generation = u64::MAX;
            frame.inodes.clear();
            for index in 0..pages {
                let digest = format!("{index:064x}");
                frame.inodes.insert(
                    u64::MAX - index as u64,
                    InodePages {
                        generation: u64::MAX,
                        mtime_ns: u64::MAX,
                        ctime_ns: u64::MAX,
                        pages: BTreeMap::from([(
                            page_key(u64::MAX - PAGE_BYTES as u64),
                            PageEdit {
                                digest: digest.clone(),
                                drop_group: false,
                            },
                        )]),
                    },
                );
                frame
                    .pack_locations
                    .insert(digest, location((CHUNK - PAGE_BYTES) as u32));
            }
            let limit = SPARSE_CAPTURE_HEADER_BYTES + pages * SPARSE_CAPTURE_PAGE_BYTES;
            assert!(!fits_sparse_capture(pages, limit - 1));
            assert!(fits_sparse_capture(pages, limit));
            assert!(frame.encode(limit).unwrap().len() <= limit);
        }
        assert!(!fits_sparse_capture(usize::MAX, usize::MAX));
    }

    #[test]
    fn applies_final_page_versions_and_removes_replaced_legacy_group() {
        let mut checkpoint = base();
        let mut delta = delta();
        let patch = delta.inodes.get_mut(&2).unwrap();
        for (index, digest) in ['d', 'e', 'f'].into_iter().enumerate() {
            patch.pages.insert(
                page_key((index + 1) as u64 * PAGE_BYTES as u64),
                edit(digest, index == 0),
            );
        }
        // The page carrying the removal may sort before other covering edits.
        patch.generation = 5;
        delta.generation = 14;
        checkpoint
            .pack_locations
            .insert("c".repeat(64), location(0));
        delta
            .pack_locations
            .insert("d".repeat(64), location(PAGE_BYTES as u32));

        delta.apply(&mut checkpoint).unwrap();
        let file = &checkpoint.tree.inodes[&2];
        assert_eq!(checkpoint.schema, 5);
        assert_eq!(checkpoint.tree.generation, 14);
        assert_eq!(file.generation, 5);
        assert_eq!((file.stat.mtime_ns, file.stat.ctime_ns), (123, 456));
        assert_eq!(file.overlay_groups.len(), 4);
        assert!(!file.overlay_groups.contains_key(&0));
        assert_eq!(file.overlay_groups[&page_key(0)], "c".repeat(64));
        assert_eq!(
            checkpoint.pack_locations,
            BTreeMap::from([("d".repeat(64), location(PAGE_BYTES as u32))])
        );
    }

    #[test]
    fn rejects_incomplete_or_out_of_range_replay_without_mutating_base() {
        let mut checkpoint = base();
        let original = serde_json::to_vec(&checkpoint).unwrap();
        let mut invalid_removal = delta();
        invalid_removal.inodes.get_mut(&2).unwrap().pages =
            BTreeMap::from([(page_key(0), edit('c', true))]);
        let mut invalid_range = delta();
        invalid_range.inodes.get_mut(&2).unwrap().pages =
            BTreeMap::from([(page_key(GROUP_BYTES as u64), edit('c', false))]);
        let mut wrong_version = delta();
        wrong_version.generation += 1;
        let mut unaligned_location = delta();
        unaligned_location
            .pack_locations
            .insert("c".repeat(64), location(1));
        let mut unrelated_location = delta();
        unrelated_location
            .pack_locations
            .insert("d".repeat(64), location(0));
        for delta in [
            invalid_removal,
            invalid_range,
            wrong_version,
            unaligned_location,
            unrelated_location,
        ] {
            assert_eq!(delta.apply(&mut checkpoint).unwrap_err().code, libc::EIO);
            assert_eq!(serde_json::to_vec(&checkpoint).unwrap(), original);
        }
    }
}
