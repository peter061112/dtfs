//! Mark-sweep GC planner for backend objects (UC-031 C5/D10).
//!
//! Pure planning logic only: the caller passes the live digest/root closure
//! (from every published root: namespace, snapshots, clone views) and the
//! listing from `Backend::list_prefix`, and gets back a bounded, deterministic
//! delete batch. No reference counting, tombstones or transactions -- the
//! tmp-filesystem philosophy accepts a bounded orphan window, never unbounded
//! growth. `metadata/current` and unknown key classes are never deleted.
use crate::{Error, Result};
use std::collections::BTreeSet;

/// Keys that must survive every sweep regardless of reachability input.
pub const PROTECTED_KEYS: &[&str] = &["metadata/current", "metadata/roots-v1"];

/// Backend key classes eligible for sweeping.
pub const ELIGIBLE_CLASSES: &[&str] = &["chunks/", "group-packs/", "metadata/", "tree/"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepPlan {
    pub delete: Vec<String>,
    pub retained_reachable: usize,
    pub retained_protected: usize,
    pub ineligible: usize,
    pub deferred: usize,
}

pub fn plan_sweep(
    live: &BTreeSet<String>,
    listed: &[String],
    max_batch: usize,
) -> Result<SweepPlan> {
    if max_batch == 0 {
        return Err(Error::new(libc::EINVAL, "max_batch must be positive"));
    }
    let mut candidates = BTreeSet::new();
    let mut plan = SweepPlan {
        delete: Vec::new(),
        retained_reachable: 0,
        retained_protected: 0,
        ineligible: 0,
        deferred: 0,
    };
    for key in listed {
        if PROTECTED_KEYS.contains(&key.as_str()) {
            plan.retained_protected += 1;
            continue;
        }
        if !ELIGIBLE_CLASSES.iter().any(|class| key.starts_with(class)) {
            plan.ineligible += 1;
            continue;
        }
        if live.contains(key) {
            plan.retained_reachable += 1;
            continue;
        }
        candidates.insert(key.clone());
    }
    plan.deferred = candidates.len().saturating_sub(max_batch);
    plan.delete = candidates.into_iter().take(max_batch).collect();
    Ok(plan)
}

/// Upper bound on the metadata parent-chain walk (delta frames go at most
/// `checkpoint_delta::MAX_DEPTH` deep; the margin covers a full root plus a
/// frame chain).
pub const MAX_METADATA_CHAIN: usize = 16;

/// Walk one checkpoint root digest (`64` lowercase hex chars) and add the root
/// plus its entire delta parent chain and/or v2 segmented manifest children
/// (`inodes` + `snapshots` segments) to `out`.
pub fn metadata_root_closure(
    backend: &dyn crate::storage::Backend,
    initial_digest: &str,
    read_limit: usize,
    out: &mut BTreeSet<String>,
) -> Result<()> {
    use crate::checkpoint_delta::CheckpointDelta;
    let mut digest = initial_digest.trim().to_string();
    for _ in 0..MAX_METADATA_CHAIN {
        if digest.is_empty()
            || digest.len() != 64
            || !digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            break;
        }
        let key = format!("metadata/{digest}");
        if !out.insert(key.clone()) {
            break;
        }
        let prefix = match backend.get_prefix(&key, crate::checkpoint_delta::MAGIC.len()) {
            Ok(prefix) => prefix,
            Err(error) if error.code == libc::ENOENT => break,
            Err(error) => return Err(error),
        };
        if crate::checkpoint_codec::is_v2(&prefix) {
            let bytes = match backend.get(&key, read_limit) {
                Ok(bytes) => bytes,
                Err(error) if error.code == libc::ENOENT => break,
                Err(error) => return Err(error),
            };
            let manifest: crate::checkpoint_segments::CheckpointManifest =
                crate::checkpoint_codec::decode_v2(&bytes, read_limit)?;
            crate::checkpoint_segments::check_version(manifest.v, manifest.minor, "manifest")?;
            for segment in &manifest.inodes {
                out.insert(crate::checkpoint_segments::segment_key(&segment.digest));
            }
            for snapshot in manifest.snapshots.values() {
                if let crate::checkpoint_segments::SnapshotManifest::Segmented(snapshot) =
                    snapshot
                {
                    for segment in &snapshot.inodes {
                        out.insert(crate::checkpoint_segments::segment_key(&segment.digest));
                    }
                }
            }
            break;
        }
        if crate::checkpoint_codec::is_v3(&prefix) {
            let v3_limit = read_limit.max(64 << 20);
            let bytes = match backend.get(&key, v3_limit) {
                Ok(bytes) => bytes,
                Err(error) if error.code == libc::ENOENT => break,
                Err(error) => return Err(error),
            };
            let manifest: crate::checkpoint_segments::CheckpointManifestV3 =
                crate::checkpoint_codec::decode_v3(&bytes, v3_limit)?;
            crate::checkpoint_segments::check_version_v3(manifest.v, manifest.minor, "manifest")?;
            for dir_ref in &manifest.dir_blocks {
                let dir_key = crate::page_codec::dir_block_object_key(&dir_ref.digest);
                out.insert(dir_key.clone());
                let dir_bytes = match backend.get(&dir_key, v3_limit) {
                    Ok(bytes) => bytes,
                    Err(error) if error.code == libc::ENOENT => continue,
                    Err(error) => return Err(error),
                };
                let block: crate::checkpoint_segments::L1DirBlock =
                    crate::checkpoint_codec::decode_v3(&dir_bytes, v3_limit)?;
                for page_ref in block.pages.values() {
                    out.insert(crate::page_codec::page_object_key(&page_ref.digest));
                }
                for pr_digest in block.pack_shards.values() {
                    out.insert(crate::page_codec::pack_shard_object_key(pr_digest));
                }
            }
            for snapshot in manifest.snapshots.values() {
                if let crate::checkpoint_segments::SnapshotManifest::Segmented(snapshot) =
                    snapshot
                {
                    for segment in &snapshot.inodes {
                        out.insert(crate::checkpoint_segments::segment_key(&segment.digest));
                    }
                }
            }
            break;
        }
        if !prefix.starts_with(crate::checkpoint_delta::MAGIC) {
            break;
        }
        let bytes = match backend.get(&key, read_limit) {
            Ok(bytes) => bytes,
            Err(error) if error.code == libc::ENOENT => break,
            Err(error) => return Err(error),
        };
        match CheckpointDelta::decode(&bytes, read_limit) {
            Ok(Some(delta)) => digest = delta.parent.clone(),
            _ => break,
        }
    }
    Ok(())
}

/// Objects that must survive a metadata sweep: the pointer(s), `metadata/current`
/// closure, persisted `metadata/roots-v1` retained historical roots closure, and
/// any caller-supplied retained root digests (`retain_roots`).
pub fn metadata_live_keys_with_roots(
    backend: &dyn crate::storage::Backend,
    extra_roots: &[String],
    read_limit: usize,
) -> Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    out.insert("metadata/current".to_string());
    if let Ok(pointer) = backend.get("metadata/current", 128) {
        let digest = String::from_utf8(pointer)
            .map_err(|_| Error::new(libc::EINVAL, "metadata/current is not a digest"))?;
        metadata_root_closure(backend, &digest, read_limit, &mut out)?;
    } else if let Err(error) = backend.get("metadata/current", 128) {
        if error.code != libc::ENOENT {
            return Err(error);
        }
    }
    if let Ok(roots_raw) = backend.get("metadata/roots-v1", 64 * 1024) {
        out.insert("metadata/roots-v1".to_string());
        if let Ok(persisted_roots) = serde_json::from_slice::<Vec<String>>(&roots_raw) {
            for root_digest in persisted_roots.iter().take(256) {
                let _ = metadata_root_closure(backend, root_digest, read_limit, &mut out);
            }
        }
    }
    for root_digest in extra_roots {
        metadata_root_closure(backend, root_digest, read_limit, &mut out)?;
    }
    Ok(out)
}

pub fn metadata_live_keys(
    backend: &dyn crate::storage::Backend,
    read_limit: usize,
) -> Result<BTreeSet<String>> {
    metadata_live_keys_with_roots(backend, &[], read_limit)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataGcReport {
    pub live: usize,
    pub listed: usize,
    pub listed_bytes: u64,
    pub planned: usize,
    pub deleted: usize,
    pub deferred: usize,
    pub dry_run: bool,
}

/// Sweep unreachable `metadata/` objects only (the 530 G/day class). Data
/// objects (chunks/group-packs/tree) are deliberately untouched until the
/// mark-sweep root closure covers them (Phase 2). The caller must hold the
/// checkpoint serialization lock: that excludes in-flight publishes, so a
/// newly written root is either already the current chain or not yet written.
pub fn sweep_metadata_prefix(
    backend: &dyn crate::storage::Backend,
    live: &BTreeSet<String>,
    batch: usize,
    dry_run: bool,
) -> Result<MetadataGcReport> {
    let listed = list_metadata_meta(backend)?;
    sweep_metadata_meta_listing(backend, listed, live, 0, 0, batch, dry_run)
}

/// List the metadata class in the deterministic order the sweep expects.
/// Callers that must check for in-flight publications between the listing
/// and the live-chain walk (see the server GC thread) split the phases.
pub fn list_metadata(backend: &dyn crate::storage::Backend) -> Result<Vec<String>> {
    let mut listed: Vec<String> = backend
        .list_prefix("metadata/")?
        .into_iter()
        .filter(|key| key.starts_with("metadata/"))
        .collect();
    listed.sort();
    listed.dedup();
    Ok(listed)
}

pub fn list_metadata_meta(
    backend: &dyn crate::storage::Backend,
) -> Result<Vec<crate::storage::ListedObject>> {
    let mut listed: Vec<crate::storage::ListedObject> = backend
        .list_prefix_meta("metadata/")?
        .into_iter()
        .filter(|item| item.key.starts_with("metadata/"))
        .collect();
    listed.sort_by(|a, b| a.key.cmp(&b.key));
    listed.dedup_by(|a, b| a.key == b.key);
    Ok(listed)
}

pub fn sweep_metadata_listing(
    backend: &dyn crate::storage::Backend,
    listed: Vec<String>,
    live: &BTreeSet<String>,
    batch: usize,
    dry_run: bool,
) -> Result<MetadataGcReport> {
    let items = listed
        .into_iter()
        .map(|key| crate::storage::ListedObject {
            key,
            size: 0,
            mtime_ns: 0,
        })
        .collect();
    sweep_metadata_meta_listing(backend, items, live, 0, 0, batch, dry_run)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaSweepPlan {
    pub live: usize,
    pub listed: usize,
    pub listed_bytes: u64,
    pub planned: usize,
    pub grace_deferred: usize,
    pub batch_deferred: usize,
    pub to_delete: Vec<String>,
}

/// Pure planning pass over a `ListedObject` listing against a live set and
/// grace window. Split from execution so two-phase data-gc can filter outside
/// locks, re-verify candidates against a fresh live set, and reserve keys
/// before issuing `Backend::delete_batch`.
pub fn plan_meta_sweep(
    listed: &[crate::storage::ListedObject],
    live: &BTreeSet<String>,
    now_ns: u64,
    grace_ns: u64,
    batch: usize,
) -> Result<MetaSweepPlan> {
    if batch == 0 {
        return Err(Error::new(libc::EINVAL, "gc batch must be positive"));
    }
    let listed_bytes: u64 = listed.iter().map(|item| item.size).sum();
    let mut candidates: Vec<String> = Vec::new();
    let mut grace_deferred: usize = 0;
    for item in listed {
        let key = item.key.as_str();
        if PROTECTED_KEYS.contains(&key) || live.contains(key) {
            continue;
        }
        if grace_ns > 0 && item.mtime_ns > 0 && now_ns.saturating_sub(item.mtime_ns) < grace_ns {
            grace_deferred += 1;
            continue;
        }
        candidates.push(item.key.clone());
    }
    let planned = candidates.len();
    let to_delete: Vec<String> = candidates.into_iter().take(batch).collect();
    let batch_deferred = planned.saturating_sub(to_delete.len());
    Ok(MetaSweepPlan {
        live: live.len(),
        listed: listed.len(),
        listed_bytes,
        planned,
        grace_deferred,
        batch_deferred,
        to_delete,
    })
}

pub fn sweep_metadata_meta_listing(
    backend: &dyn crate::storage::Backend,
    listed: Vec<crate::storage::ListedObject>,
    live: &BTreeSet<String>,
    now_ns: u64,
    grace_ns: u64,
    batch: usize,
    dry_run: bool,
) -> Result<MetadataGcReport> {
    let plan = plan_meta_sweep(&listed, live, now_ns, grace_ns, batch)?;
    if dry_run || plan.planned == 0 {
        return Ok(MetadataGcReport {
            live: plan.live,
            listed: plan.listed,
            listed_bytes: plan.listed_bytes,
            planned: plan.planned,
            deleted: 0,
            deferred: plan.planned + plan.grace_deferred,
            dry_run,
        });
    }
    let mut deleted = 0;
    let mut err_deferred = 0;
    for chunk in plan.to_delete.chunks(batch) {
        match backend.delete_batch(chunk) {
            Ok(()) => deleted += chunk.len(),
            Err(_) => {
                err_deferred += chunk.len();
            }
        }
    }
    Ok(MetadataGcReport {
        live: plan.live,
        listed: plan.listed,
        listed_bytes: plan.listed_bytes,
        planned: plan.planned,
        deleted,
        deferred: plan.grace_deferred + plan.batch_deferred + err_deferred,
        dry_run,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|k| k.to_string()).collect()
    }

    #[test]
    fn sweeps_only_unreachable_eligible_objects() {
        let l = live(&["chunks/aa", "metadata/root1"]);
        let listed = vec![
            "chunks/aa".to_string(),      // reachable
            "chunks/bb".to_string(),      // unreachable -> delete
            "group-packs/cc".to_string(), // unreachable -> delete
            "metadata/root1".to_string(), // reachable
            "metadata/old".to_string(),   // unreachable -> delete
            "tree/dd".to_string(),        // unreachable -> delete
            "metadata/current".to_string(), // protected
            "provenance/x".to_string(),   // ineligible class
            "chunks/.tmp".to_string(),    // unreachable -> delete (class eligible)
        ];
        let plan = plan_sweep(&l, &listed, 100).unwrap();
        assert_eq!(
            plan.delete,
            vec![
                "chunks/.tmp".to_string(),
                "chunks/bb".to_string(),
                "group-packs/cc".to_string(),
                "metadata/old".to_string(),
                "tree/dd".to_string(),
            ]
        );
        assert_eq!(plan.retained_reachable, 2);
        assert_eq!(plan.retained_protected, 1);
        assert_eq!(plan.ineligible, 1);
        assert_eq!(plan.deferred, 0);
    }

    #[test]
    fn batch_is_bounded_deterministic_and_progresses() {
        let listed: Vec<String> = (0..10).map(|i| format!("chunks/{i:064x}")).collect();
        let empty = BTreeSet::new();
        let first = plan_sweep(&empty, &listed, 4).unwrap();
        assert_eq!(first.delete.len(), 4);
        assert_eq!(first.deferred, 6);
        // First batch is the lexicographic head, so repeated rounds converge.
        let mut remaining = listed.clone();
        remaining.retain(|k| !first.delete.contains(k));
        let second = plan_sweep(&empty, &remaining, 4).unwrap();
        assert!(second.delete.iter().all(|k| !first.delete.contains(k)));
        assert_eq!(plan_sweep(&empty, &listed, 0).unwrap_err().code, libc::EINVAL);
        // Determinism: same inputs, same batch.
        assert_eq!(plan_sweep(&empty, &listed, 4).unwrap(), first);
    }

    #[test]
    fn everything_live_sweeps_nothing() {
        let listed: Vec<String> = (0..3).map(|i| format!("chunks/{i:064x}")).collect();
        let l: BTreeSet<String> = listed.iter().cloned().collect();
        let plan = plan_sweep(&l, &listed, 100).unwrap();
        assert!(plan.delete.is_empty());
        assert_eq!(plan.retained_reachable, 3);
    }
}

#[cfg(test)]
mod metadata_gc_tests {
    use super::*;
    use crate::{
        fs::Fs,
        model::{Identity, Kind, Limits},
        storage::{Backend, Chunks, FileBackend},
    };
    use std::sync::Arc;

    struct Fixture {
        dir: std::path::PathBuf,
        fs: Fs,
        backend: Arc<dyn Backend>,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "dtfs-gc-{}-{}",
                std::process::id(),
                crate::now_ns()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let limits = Limits {
                checkpoint_page_deltas: true,
                page_overwrites: true,
                grouped_overwrites: true,
                packed_overwrites: true,
                ..Limits::default()
            };
            let backend: Arc<dyn Backend> =
                Arc::new(FileBackend::new(dir.join("objects")).unwrap());
            let chunks = Arc::new(
                Chunks::new(dir.join("cache"), backend.clone(), limits.hot_bytes, limits.disk_bytes)
                    .unwrap(),
            );
            let fs = Fs::new(chunks, limits).unwrap();
            Self { dir, fs, backend }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn metadata_live_chain_survives_sweep_and_recovery() {
        let mut fixture = Fixture::new();
        let root = Identity::root();
        let file = fixture
            .fs
            .create("/gc-file", Kind::File, 0o644, &root, None)
            .unwrap();
        // First checkpoint: a full root object.
        fixture.fs.write(file.ino, 0, &[1u8; 4096], &root, None).unwrap();
        fixture.fs.sync().unwrap();
        // Second checkpoint: a page-delta frame whose parent is the root.
        fixture.fs.write(file.ino, 0, &[2u8; 4096], &root, None).unwrap();
        fixture.fs.sync().unwrap();
        let backend = fixture.backend.as_ref();
        let listed = backend.list_prefix("metadata/").unwrap();
        assert!(
            listed.len() >= 3,
            "expected current + root + frame, got {listed:?}"
        );
        let live = metadata_live_keys(backend, 256 << 20).unwrap();
        assert!(live.contains("metadata/current"));
        assert!(
            live.len() >= 3,
            "chain must include the full root and its frame: {live:?}"
        );
        // Unreachable object from a previous era is swept; the chain stays.
        backend
            .put("metadata/deadbeef", b"stale-object")
            .unwrap();
        let dry = sweep_metadata_prefix(backend, &live, 16, true).unwrap();
        assert_eq!(dry.planned, 1);
        assert_eq!(dry.deleted, 0);
        let real = sweep_metadata_prefix(backend, &live, 16, false).unwrap();
        assert_eq!(real.deleted, 1);
        let after = backend.list_prefix("metadata/").unwrap();
        assert_eq!(after.len(), live.len());
        assert!(after.iter().all(|key| live.contains(key)));
        // The surviving chain still recovers the namespace.
        let chunks = Arc::new(
            Chunks::new(
                fixture.dir.join("cache2"),
                fixture.backend.clone(),
                fixture.fs.limits.hot_bytes,
                fixture.fs.limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut cold = Fs::new(chunks, fixture.fs.limits.clone()).unwrap();
        assert!(cold.recover().unwrap());
        let ino = cold.resolve("/gc-file", &root).unwrap();
        assert_eq!(cold.read(ino, 0, 4096, &root, false).unwrap(), vec![2u8; 4096]);
    }

    #[test]
    fn metadata_live_chain_classifies_oversized_root_from_prefix() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-gc-prefix-{}-{}",
            std::process::id(),
            crate::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = crate::storage::FileBackend::new(dir.join("objects")).unwrap();
        // A full root far beyond the caller's read budget: only its prefix is
        // read for classification, so the chain must still resolve.
        let root_digest = "a".repeat(64);
        backend
            .put(
                &format!("metadata/{root_digest}"),
                &vec![0u8; 256 * 1024],
            )
            .unwrap();
        // One delta frame whose parent is that oversized root.
        let mut pages = std::collections::BTreeMap::new();
        pages.insert(
            crate::overlay_keys::PAGE_TAG,
            crate::checkpoint_delta::PageEdit {
                digest: "b".repeat(64),
                drop_group: false,
            },
        );
        let mut inodes = std::collections::BTreeMap::new();
        inodes.insert(
            2u64,
            crate::checkpoint_delta::InodePages {
                generation: 2,
                mtime_ns: 0,
                ctime_ns: 0,
                pages,
            },
        );
        let delta = crate::checkpoint_delta::CheckpointDelta {
            schema: crate::checkpoint_delta::SCHEMA,
            parent: root_digest.clone(),
            depth: 1,
            base_generation: 1,
            generation: 2,
            inodes,
            pack_locations: std::collections::BTreeMap::new(),
        };
        let frame = delta.encode(64 << 20).unwrap();
        let frame_digest = format!("{:064x}", 1);
        backend
            .put(&format!("metadata/{frame_digest}"), &frame)
            .unwrap();
        backend
            .put("metadata/current", frame_digest.as_bytes())
            .unwrap();
        let live = metadata_live_keys(&backend, 64 << 10).unwrap();
        assert!(live.contains("metadata/current"));
        assert!(live.contains(&format!("metadata/{frame_digest}")));
        assert!(
            live.contains(&format!("metadata/{root_digest}")),
            "oversized root must stay in the live chain: {live:?}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
