//! Multi-bucket BOS backend for UC-031 A10 (temporary reuse of the five
//! JuiceFS physical buckets, `dtfs/` prefix only).
//!
//! Routing contract (doc/design/storage-bos-cow.md D2/D10):
//! - `metadata/`, `tree/` and root pointers always live in bucket 0;
//! - `chunks/` and `group-packs/` shard by `fnv1a32(digest) % N` over the
//!   data buckets, where `digest` is the 64-hex object name after the last
//!   slash of the key (the same function JuiceFS uses for sharding);
//! - every configured prefix must be `dtfs` or start with `dtfs/`.
//!
//! The wrapper is transparent to `Fs`/`Chunks`: keys reach it exactly as the
//! chunk store builds them, so content-addressed objects route deterministically.
pub mod layout;
pub mod route;

use crate::storage::{Backend, ConditionalPut, ObjectVersion, PutPrecondition};
use crate::{Error, Result};
use route::{validate_prefix, BucketRole};
use std::sync::Arc;

pub struct BucketEntry {
    pub role: BucketRole,
    pub prefix: String,
    pub backend: Arc<dyn Backend>,
}

pub struct MultiBucketBackend {
    buckets: Vec<BucketEntry>,
    data: Vec<usize>,
    authority: usize,
    fixed: bool,
    skip_head_dedup: bool,
    name: String,
    /// Reads served from a non-routed bucket after a shard remap.
    pub route_fallbacks: std::sync::atomic::AtomicU64,
    /// Content-addressed PUTs skipped because the object already exists.
    pub dedup_skips: std::sync::atomic::AtomicU64,
    pub dedup_skip_bytes: std::sync::atomic::AtomicU64,
}

impl MultiBucketBackend {
    /// Build from bucket entries; the first entry must be the metadata bucket.
    pub fn new(buckets: Vec<BucketEntry>) -> Result<Self> {
        if buckets.len() < 2 {
            return Err(Error::new(libc::EINVAL, "multi-bucket needs >=2 buckets"));
        }
        if buckets[0].role != BucketRole::Metadata {
            return Err(Error::new(libc::EINVAL, "bucket 0 must hold metadata"));
        }
        Self::with_layout(buckets, false)
    }

    fn with_layout(buckets: Vec<BucketEntry>, fixed: bool) -> Result<Self> {
        for entry in &buckets {
            validate_prefix(&entry.prefix)?;
        }
        let mut authorities = buckets.iter().enumerate().filter(|(_, bucket)| {
            matches!(bucket.role, BucketRole::Metadata | BucketRole::MetadataData)
        });
        let authority = authorities
            .next()
            .ok_or_else(|| Error::new(libc::EINVAL, "missing metadata authority"))?
            .0;
        if authorities.next().is_some() {
            return Err(Error::new(libc::EINVAL, "multiple metadata authorities"));
        }
        let data: Vec<usize> = buckets
            .iter()
            .enumerate()
            .filter(|(_, bucket)| {
                matches!(bucket.role, BucketRole::Data | BucketRole::MetadataData)
            })
            .map(|(index, _)| index)
            .collect();
        if data.is_empty() {
            return Err(Error::new(libc::EINVAL, "no data buckets configured"));
        }
        let name = format!(
            "multi-bucket[{}]",
            buckets
                .iter()
                .map(|b| b.prefix.clone())
                .collect::<Vec<_>>()
                .join(",")
        );
        Ok(Self {
            buckets,
            data,
            authority,
            fixed,
            skip_head_dedup: false,
            name,
            route_fallbacks: std::sync::atomic::AtomicU64::new(0),
            dedup_skips: std::sync::atomic::AtomicU64::new(0),
            dedup_skip_bytes: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Configure whether content-addressed PUTs (`chunks/`, `group-packs/`)
    /// skip the synchronous cross-bucket `HEAD` existence probe and write
    /// directly to `bucket_for(key)`. Default is `false` for backward
    /// compatibility.
    pub fn with_skip_head_dedup(mut self, skip: bool) -> Self {
        self.skip_head_dedup = skip;
        self
    }

    fn is_content_key(key: &str) -> bool {
        matches!(
            key.split_once('/').map(|(class, _)| class),
            Some("chunks" | "group-packs")
        )
    }

    /// Global single-copy write: content-addressed objects are skipped when
    /// they already exist in ANY bucket (a remap may route the same key to a
    /// different bucket; reads fall back across buckets), unless
    /// `skip_head_dedup` is enabled.
    fn put_dedup(
        &self,
        key: &str,
        bytes: u64,
        write: impl FnOnce(&dyn Backend) -> Result<()>,
    ) -> Result<()> {
        if !self.skip_head_dedup && Self::is_content_key(key) && self.exists(key)? {
            self.dedup_skips
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.dedup_skip_bytes
                .fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }
        write(self.bucket_for(key)?.backend.as_ref())
    }

    fn bucket_for(&self, key: &str) -> Result<&BucketEntry> {
        Ok(&self.buckets[self.route_index(key)?])
    }

    pub fn route_index(&self, key: &str) -> Result<usize> {
        Ok(match route::route_key(key, self.data.len())? {
            0 => self.authority,
            index => self.data[index - 1],
        })
    }

    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }
}

impl Backend for MultiBucketBackend {
    fn exists(&self, key: &str) -> Result<bool> {
        if self.fixed || !Self::is_content_key(key) {
            return self.bucket_for(key)?.backend.exists(key);
        }
        for entry in &self.buckets {
            if entry.backend.exists(key)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
        let routed = self.bucket_for(key)?;
        match routed.backend.get(key, max) {
            Ok(value) => Ok(value),
            Err(error)
                if error.code == libc::ENOENT && !self.fixed && Self::is_content_key(key) =>
            {
                for entry in &self.buckets {
                    if std::ptr::eq(entry, routed) {
                        continue;
                    }
                    match entry.backend.get(key, max) {
                        Ok(value) => {
                            self.route_fallbacks
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            return Ok(value);
                        }
                        Err(error) if error.code == libc::ENOENT => {}
                        Err(error) => return Err(error),
                    }
                }
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        let routed = self.bucket_for(key)?;
        match routed.backend.get_range(key, offset, len) {
            Ok(value) => Ok(value),
            Err(error)
                if error.code == libc::ENOENT && !self.fixed && Self::is_content_key(key) =>
            {
                for entry in &self.buckets {
                    if std::ptr::eq(entry, routed) {
                        continue;
                    }
                    match entry.backend.get_range(key, offset, len) {
                        Ok(value) => {
                            self.route_fallbacks
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            return Ok(value);
                        }
                        Err(error) if error.code == libc::ENOENT => {}
                        Err(error) => return Err(error),
                    }
                }
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    fn get_prefix(&self, key: &str, len: usize) -> Result<Vec<u8>> {
        if self.fixed || !Self::is_content_key(key) {
            self.bucket_for(key)?.backend.get_prefix(key, len)
        } else {
            self.get_range(key, 0, len)
        }
    }

    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        self.put_dedup(key, value.len() as u64, |backend| backend.put(key, value))
    }

    fn put_owned(&self, key: &str, value: Vec<u8>) -> Result<()> {
        self.put_dedup(key, value.len() as u64, |backend| {
            backend.put_owned(key, value)
        })
    }

    fn put_shared(&self, key: &str, value: Arc<Vec<u8>>) -> Result<()> {
        self.put_dedup(key, value.len() as u64, |backend| {
            backend.put_shared(key, value)
        })
    }

    fn append_metrics(&self, out: &mut String) {
        for bucket in &self.buckets {
            bucket.backend.append_metrics(out);
        }
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        // A prefix may span buckets (e.g. "chunks/"); list shards in parallel
        // and merge deterministically.
        let shard_lists: Vec<Result<Vec<String>>> = if self.buckets.len() <= 1 {
            self.buckets
                .iter()
                .enumerate()
                .map(|(index, entry)| match entry.backend.list_prefix(prefix) {
                    Ok(keys) if self.fixed => {
                        for key in &keys {
                            if self.route_index(key)? != index {
                                return Err(Error::new(libc::EIO, "object in unexpected shard"));
                            }
                        }
                        Ok(keys)
                    }
                    Ok(keys) => Ok(keys),
                    Err(e) if !self.fixed && e.code == libc::ENOSYS => Ok(Vec::new()),
                    Err(e) => Err(e),
                })
                .collect()
        } else {
            std::thread::scope(|scope| {
                let handles: Vec<_> = self
                    .buckets
                    .iter()
                    .enumerate()
                    .map(|(index, entry)| {
                        scope.spawn(move || match entry.backend.list_prefix(prefix) {
                            Ok(keys) if self.fixed => {
                                for key in &keys {
                                    if self.route_index(key)? != index {
                                        return Err(Error::new(
                                            libc::EIO,
                                            "object in unexpected shard",
                                        ));
                                    }
                                }
                                Ok(keys)
                            }
                            Ok(keys) => Ok(keys),
                            Err(e) if !self.fixed && e.code == libc::ENOSYS => Ok(Vec::new()),
                            Err(e) => Err(e),
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| {
                        handle
                            .join()
                            .map_err(|_| Error::new(libc::EIO, "bucket list thread panicked"))?
                    })
                    .collect()
            })
        };
        let mut out = Vec::new();
        for res in shard_lists {
            out.append(&mut res?);
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    fn list_prefix_meta(
        &self,
        prefix: &str,
    ) -> Result<Vec<crate::storage::ListedObject>> {
        let shard_items: Vec<Result<Vec<crate::storage::ListedObject>>> = if self.buckets.len() <= 1
        {
            self.buckets
                .iter()
                .enumerate()
                .map(
                    |(index, entry)| match entry.backend.list_prefix_meta(prefix) {
                        Ok(items) if self.fixed => {
                            for item in &items {
                                if self.route_index(&item.key)? != index {
                                    return Err(Error::new(
                                        libc::EIO,
                                        "object in unexpected shard",
                                    ));
                                }
                            }
                            Ok(items)
                        }
                        Ok(items) => Ok(items),
                        Err(e) if !self.fixed && e.code == libc::ENOSYS => Ok(Vec::new()),
                        Err(e) => Err(e),
                    },
                )
                .collect()
        } else {
            std::thread::scope(|scope| {
                let handles: Vec<_> = self
                    .buckets
                    .iter()
                    .enumerate()
                    .map(|(index, entry)| {
                        scope.spawn(move || match entry.backend.list_prefix_meta(prefix) {
                            Ok(items) if self.fixed => {
                                for item in &items {
                                    if self.route_index(&item.key)? != index {
                                        return Err(Error::new(
                                            libc::EIO,
                                            "object in unexpected shard",
                                        ));
                                    }
                                }
                                Ok(items)
                            }
                            Ok(items) => Ok(items),
                            Err(e) if !self.fixed && e.code == libc::ENOSYS => Ok(Vec::new()),
                            Err(e) => Err(e),
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| {
                        handle.join().map_err(|_| {
                            Error::new(libc::EIO, "bucket list_meta thread panicked")
                        })?
                    })
                    .collect()
            })
        };
        let mut by_key: std::collections::BTreeMap<String, crate::storage::ListedObject> =
            std::collections::BTreeMap::new();
        for res in shard_items {
            for item in res? {
                if self.fixed {
                    by_key.insert(item.key.clone(), item);
                } else {
                    by_key
                        .entry(item.key.clone())
                        .and_modify(|prev| {
                            prev.size = prev.size.max(item.size);
                            prev.mtime_ns = prev.mtime_ns.max(item.mtime_ns);
                        })
                        .or_insert(item);
                }
            }
        }
        Ok(by_key.into_values().collect())
    }

    fn delete_batch(&self, keys: &[String]) -> Result<()> {
        // Content-addressed objects may live in any bucket after a shard
        // remap; delete them from every bucket (absent keys are success).
        let mut groups: Vec<Vec<String>> = vec![Vec::new(); self.buckets.len()];
        for key in keys {
            if !self.fixed && Self::is_content_key(key) {
                for group in &mut groups {
                    group.push(key.clone());
                }
                continue;
            }
            let index = self.route_index(key)?;
            groups[index].push(key.clone());
        }
        let non_empty: Vec<(usize, Vec<String>)> = groups
            .into_iter()
            .enumerate()
            .filter(|(_, batch)| !batch.is_empty())
            .collect();
        if non_empty.len() <= 1 {
            for (index, batch) in non_empty {
                self.buckets[index].backend.delete_batch(&batch)?;
            }
            return Ok(());
        }
        let results: Vec<Result<()>> = std::thread::scope(|scope| {
            let handles: Vec<_> = non_empty
                .into_iter()
                .map(|(index, batch)| {
                    let backend = &self.buckets[index].backend;
                    scope.spawn(move || backend.delete_batch(&batch))
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .map_err(|_| Error::new(libc::EIO, "bucket delete thread panicked"))?
                })
                .collect()
        });
        for res in results {
            res?;
        }
        Ok(())
    }

    fn get_versioned(&self, key: &str, max: usize) -> Result<(Vec<u8>, Option<ObjectVersion>)> {
        // Pointer and fence objects always route to the metadata authority;
        // there is no cross-bucket fallback to consider for them.
        self.bucket_for(key)?.backend.get_versioned(key, max)
    }

    fn put_conditional(
        &self,
        key: &str,
        value: Vec<u8>,
        precondition: PutPrecondition<'_>,
    ) -> Result<ConditionalPut> {
        self.bucket_for(key)?
            .backend
            .put_conditional(key, value, precondition)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::FileBackend;

    fn backend(dir: &std::path::Path, name: &str) -> Arc<dyn Backend> {
        Arc::new(FileBackend::new(dir.join(name)).unwrap())
    }

    #[test]
    fn remapped_content_key_is_stored_once_and_read_via_fallback() {
        use std::sync::atomic::Ordering;
        static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "dtfs-bos-dedup-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let entry = |name: &str, role: BucketRole| BucketEntry {
            role,
            prefix: format!("dtfs/{name}"),
            backend: backend(&dir, name),
        };
        let two = MultiBucketBackend::new(vec![
            entry("b0", BucketRole::Metadata),
            entry("b1", BucketRole::Data),
            entry("b2", BucketRole::Data),
        ])
        .unwrap();
        // Pick a digest whose shard changes when a third data bucket appears.
        let key = (0u64..)
            .map(|nonce| format!("chunks/{nonce:064x}"))
            .find(|key| {
                super::route::route_key(key, 2).unwrap() != super::route::route_key(key, 3).unwrap()
            })
            .unwrap();
        let value = vec![7u8; 4096];
        two.put(&key, &value).unwrap();
        let three = MultiBucketBackend::new(vec![
            entry("b0", BucketRole::Metadata),
            entry("b1", BucketRole::Data),
            entry("b2", BucketRole::Data),
            entry("b3", BucketRole::Data),
        ])
        .unwrap();
        // Remapped PUT: the object already exists in another bucket, so the
        // write is skipped — still exactly one physical copy globally.
        three.put(&key, &value).unwrap();
        assert_eq!(three.dedup_skips.load(Ordering::Relaxed), 1);
        assert_eq!(
            three.dedup_skip_bytes.load(Ordering::Relaxed),
            value.len() as u64
        );
        let copies = ["b1", "b2", "b3"]
            .iter()
            .filter(|bucket| dir.join(bucket).join(&key).is_file())
            .count();
        assert_eq!(copies, 1, "content must have one physical key");
        // Reads through the new router fall back to the bucket holding it.
        assert_eq!(three.get(&key, 1 << 20).unwrap(), value);
        assert!(three.route_fallbacks.load(Ordering::Relaxed) >= 1);
        assert_eq!(three.list_prefix("chunks/").unwrap(), vec![key.clone()]);
        // GC deletes the object wherever it lives.
        three.delete_batch(&[key.clone()]).unwrap();
        assert!(three.list_prefix("chunks/").unwrap().is_empty());
    }

    fn fixture(dir: &std::path::Path) -> MultiBucketBackend {
        MultiBucketBackend::new(vec![
            BucketEntry {
                role: BucketRole::Metadata,
                prefix: "dtfs/meta".into(),
                backend: backend(dir, "b0"),
            },
            BucketEntry {
                role: BucketRole::Data,
                prefix: "dtfs/cache-0".into(),
                backend: backend(dir, "b1"),
            },
            BucketEntry {
                role: BucketRole::Data,
                prefix: "dtfs/cache-1".into(),
                backend: backend(dir, "b2"),
            },
        ])
        .unwrap()
    }

    #[test]
    fn metadata_always_routes_to_bucket_zero() {
        let dir = std::env::temp_dir().join(format!("dtfs-mb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mb = fixture(&dir);
        for key in ["metadata/current", "metadata/deadbeef", "tree/aa"] {
            assert_eq!(mb.route_index(key).unwrap(), 0, "{key}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn metadata_conditional_writes_reach_the_authority_backend() {
        use crate::storage::ConditionalPut;
        let dir = std::env::temp_dir().join(format!("dtfs-mb-cas-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mb = fixture(&dir);
        let first = vec![b'a'; 64];
        let outcome = mb
            .put_conditional("metadata/current", first.clone(), PutPrecondition::Absent)
            .unwrap();
        assert!(matches!(outcome, ConditionalPut::Stored(Some(_))));
        assert!(dir.join("b0/metadata/current").is_file());
        assert!(!dir.join("b1/metadata/current").exists());
        assert_eq!(
            mb.put_conditional("metadata/current", vec![b'b'; 64], PutPrecondition::Absent)
                .unwrap(),
            ConditionalPut::Conflict
        );
        let (bytes, version) = mb.get_versioned("metadata/current", 64).unwrap();
        assert_eq!(bytes, first);
        let version = version.expect("file backend reports a version");
        let outcome = mb
            .put_conditional(
                "metadata/current",
                vec![b'c'; 64],
                PutPrecondition::Version(&version),
            )
            .unwrap();
        assert!(matches!(outcome, ConditionalPut::Stored(Some(_))));
        assert_eq!(
            mb.get("metadata/current", 64).unwrap(),
            vec![b'c'; 64],
            "metadata pointer stays in the authority bucket"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn data_keys_shard_deterministically_and_roundtrip() {
        let dir = std::env::temp_dir().join(format!("dtfs-mb2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mb = fixture(&dir);
        let key = "chunks/00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let first = mb.route_index(key).unwrap();
        assert_eq!(first, mb.route_index(key).unwrap());
        assert!(first < mb.bucket_count());
        mb.put(key, b"payload").unwrap();
        assert_eq!(mb.get(key, 1024).unwrap(), b"payload");
        let listed = mb.list_prefix("chunks/").unwrap();
        assert!(listed.contains(&key.to_string()), "{listed:?}");
        mb.delete_batch(&[key.to_string()]).unwrap();
        assert!(mb.list_prefix("chunks/").unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fixed_layout_routes_data_to_all_five_buckets_and_pins_metadata() {
        let dir = std::env::temp_dir().join(format!("dtfs-fixed-{}", std::process::id()));
        let entries = (0..5)
            .map(|index| BucketEntry {
                role: if index == 2 {
                    BucketRole::MetadataData
                } else {
                    BucketRole::Data
                },
                prefix: "dtfs-ci-prod/acceptance/router".into(),
                backend: backend(&dir, &index.to_string()),
            })
            .collect();
        let mb = MultiBucketBackend::with_layout(entries, true).unwrap();
        let mut keys = Vec::new();
        let mut shards = std::collections::BTreeSet::new();
        for i in 0..80 {
            let key = format!("chunks/{i:064x}");
            let target = mb.route_index(&key).unwrap();
            mb.put(&key, b"content").unwrap();
            assert!(dir.join(target.to_string()).join(&key).exists());
            assert!(mb.exists(&key).unwrap());
            assert_eq!(mb.get_range(&key, 1, 3).unwrap(), b"ont");
            shards.insert(target);
            keys.push(key);
        }
        assert_eq!(shards.len(), 5);
        assert_eq!(mb.list_prefix("chunks/").unwrap(), keys);
        mb.put("metadata/current", b"pointer").unwrap();
        assert!(dir.join("2/metadata/current").is_file());
        mb.delete_batch(&keys).unwrap();
        assert!(mb.list_prefix("chunks/").unwrap().is_empty());
        assert_eq!(mb.get_prefix("metadata/current", 2).unwrap(), b"po");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_bad_prefixes_and_shapes() {
        let dir = std::env::temp_dir().join(format!("dtfs-mb3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let b = backend(&dir, "x");
        for bad in ["", "/abs", "juice/", "dtfs/../x"] {
            let built = MultiBucketBackend::new(vec![
                BucketEntry {
                    role: BucketRole::Metadata,
                    prefix: "dtfs/m".into(),
                    backend: b.clone(),
                },
                BucketEntry {
                    role: BucketRole::Data,
                    prefix: bad.into(),
                    backend: b.clone(),
                },
            ]);
            assert!(built.is_err(), "prefix {bad:?} accepted");
        }
        // First bucket must be metadata.
        assert!(MultiBucketBackend::new(vec![
            BucketEntry {
                role: BucketRole::Data,
                prefix: "dtfs/d".into(),
                backend: b.clone()
            },
            BucketEntry {
                role: BucketRole::Metadata,
                prefix: "dtfs/m".into(),
                backend: b
            },
        ])
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_bucket_chunks_recognized_as_remote() {
        let dir = std::env::temp_dir().join(format!("dtfs-mb-remote-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mb = MultiBucketBackend::new(vec![
            BucketEntry {
                role: BucketRole::Metadata,
                prefix: "dtfs/m".into(),
                backend: backend(&dir, "m"),
            },
            BucketEntry {
                role: BucketRole::Data,
                prefix: "dtfs/d1".into(),
                backend: backend(&dir, "d1"),
            },
        ])
        .unwrap();
        assert!(mb.name().starts_with("multi-bucket["));
        let chunks = crate::storage::Chunks::new(
            dir.join("chunks"),
            Arc::new(mb),
            1024 * 1024,
            16 * 1024 * 1024,
        )
        .unwrap();
        assert!(chunks.backend_is_remote());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_bucket_parallel_list_meta_and_delete_across_five_shards() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-mb-5shard-par-{}-{}",
            std::process::id(),
            crate::now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut entries = vec![BucketEntry {
            role: BucketRole::MetadataData,
            prefix: "dtfs/shard-0".into(),
            backend: backend(&dir, "s0"),
        }];
        for i in 1..5 {
            entries.push(BucketEntry {
                role: BucketRole::Data,
                prefix: format!("dtfs/shard-{i}"),
                backend: backend(&dir, &format!("s{i}")),
            });
        }
        let mb = MultiBucketBackend::with_layout(entries, true).unwrap();
        let mut expected_keys = Vec::new();
        let mut shards_hit = std::collections::BTreeSet::new();
        for i in 0u64..50 {
            let body = format!("shard-payload-{i:04}").into_bytes();
            let h = crate::storage::digest(&body);
            let key = format!("chunks/{h}");
            shards_hit.insert(mb.route_index(&key).unwrap());
            mb.put(&key, &body).unwrap();
            expected_keys.push(key);
        }
        expected_keys.sort();
        assert_eq!(shards_hit.len(), 5, "test keys must span all 5 shards");

        let listed = mb.list_prefix("chunks/").unwrap();
        assert_eq!(listed, expected_keys);

        let listed_meta = mb.list_prefix_meta("chunks/").unwrap();
        let meta_keys: Vec<String> = listed_meta.iter().map(|m| m.key.clone()).collect();
        assert_eq!(meta_keys, expected_keys);
        assert!(listed_meta.iter().all(|m| m.size == 18));

        mb.delete_batch(&expected_keys).unwrap();
        assert!(mb.list_prefix_meta("chunks/").unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_skip_head_dedup_bypasses_exists_probe_on_put() {
        use std::sync::atomic::{AtomicU64, Ordering};

        struct CountingBackend {
            inner: FileBackend,
            exists_calls: AtomicU64,
            put_calls: AtomicU64,
        }
        impl Backend for CountingBackend {
            fn exists(&self, key: &str) -> Result<bool> {
                self.exists_calls.fetch_add(1, Ordering::Relaxed);
                self.inner.exists(key)
            }
            fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
                self.inner.get(key, max)
            }
            fn put(&self, key: &str, value: &[u8]) -> Result<()> {
                self.put_calls.fetch_add(1, Ordering::Relaxed);
                self.inner.put(key, value)
            }
            fn name(&self) -> &str {
                "counting-file"
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "dtfs-mb-skip-head-{}-{}",
            std::process::id(),
            crate::now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let make = |name: &str| {
            Arc::new(CountingBackend {
                inner: FileBackend::new(dir.join(name)).unwrap(),
                exists_calls: AtomicU64::new(0),
                put_calls: AtomicU64::new(0),
            })
        };
        let b0 = make("b0");
        let b1 = make("b1");
        let b2 = make("b2");

        let mb = MultiBucketBackend::with_layout(
            vec![
                BucketEntry {
                    role: BucketRole::Metadata,
                    prefix: "dtfs/m".into(),
                    backend: b0.clone(),
                },
                BucketEntry {
                    role: BucketRole::Data,
                    prefix: "dtfs/d1".into(),
                    backend: b1.clone(),
                },
                BucketEntry {
                    role: BucketRole::Data,
                    prefix: "dtfs/d2".into(),
                    backend: b2.clone(),
                },
            ],
            true,
        )
        .unwrap()
        .with_skip_head_dedup(true);

        let key = "chunks/111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000";
        mb.put(key, b"payload-1").unwrap();
        mb.put(key, b"payload-1").unwrap();
        assert_eq!(b0.exists_calls.load(Ordering::Relaxed), 0);
        assert_eq!(b1.exists_calls.load(Ordering::Relaxed), 0);
        assert_eq!(b2.exists_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            b1.put_calls.load(Ordering::Relaxed) + b2.put_calls.load(Ordering::Relaxed),
            2
        );
        assert_eq!(mb.dedup_skips.load(Ordering::Relaxed), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
