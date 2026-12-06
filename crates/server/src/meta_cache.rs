//! Bounded server-side metadata cache for the FUSE metadata plane.
//!
//! User directive 2026-11-16 asks the server to cache metadata. In this
//! single-authority design `Fs` already keeps the namespace in memory, so the
//! cache's value is skipping repeated *rebuild* work: directory listings
//! (child iteration + per-child stat clone + ACL walk) and single-name
//! resolution, both of which the mount-time prefetch and ordinary `List` /
//! `Lookup` RPCs repeat for the same directories.
//!
//! Correctness is version-based, never time-based: every entry records the
//! `Tree.generation` it was built at, and a hit requires the current tree
//! generation to match. `Fs` advances that generation on every namespace or
//! data mutation, so a hit can never return a stale stat — a busy writer
//! simply turns the cache into a miss path with the original cost. Permission
//! checks are never cached: a hit re-runs the directory ACL check with the
//! caller's identity, so the cache cannot cross an identity boundary.
//!
//! Memory is bounded by both entry count and bytes; least-recently-used
//! entries are evicted first, and oversized listings bypass the cache.

use dtfs_core::{
    fs::Fs,
    model::{Identity, Kind, Stat},
    Error, Result,
};
use std::{
    collections::{BTreeMap, HashMap},
    mem::size_of,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

/// Estimated per-entry bookkeeping bytes on top of the payload itself
/// (key, hash-map slot, LRU node). Deliberately generous: the byte budget is
/// a hard ceiling, not an accounting exercise.
const ENTRY_OVERHEAD: usize = 96;

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct Config {
    pub entries: usize,
    pub bytes: usize,
    /// Listings larger than this are answered but never retained.
    pub max_listing_entries: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            entries: 4096,
            bytes: 32 << 20,
            max_listing_entries: 65_536,
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if self.entries > 1_000_000 {
            return Err(Error::new(
                libc::EINVAL,
                "meta_cache entries must be <= 1000000",
            ));
        }
        if self.bytes > 1 << 30 {
            return Err(Error::new(
                libc::EINVAL,
                "meta_cache bytes must be <= 1073741824",
            ));
        }
        if self.max_listing_entries > 1 << 20 {
            return Err(Error::new(
                libc::EINVAL,
                "meta_cache max_listing_entries must be <= 1048576",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    Dir(u64),
    Lookup(u64, Vec<u8>),
}

enum Payload {
    Listing(std::sync::Arc<Vec<(String, Stat)>>),
    Stat(Stat),
}

struct Entry {
    generation: u64,
    payload: Payload,
    bytes: usize,
    tick: u64,
}

#[derive(Default)]
struct Inner {
    map: HashMap<Key, Entry>,
    order: BTreeMap<u64, Key>,
    tick: u64,
    bytes: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub entries: usize,
    pub bytes: usize,
    pub entries_limit: usize,
    pub bytes_limit: usize,
}

pub struct MetaCache {
    config: Config,
    inner: Mutex<Inner>,
    /// Sequential-pagination memo for directories too large to keep a full
    /// listing (`children.len() > config.max_listing_entries`): the name of
    /// the first entry that did not fit the last served page, keyed by the
    /// inode and its tree generation. Positional offsets alone force an
    /// O(offset) walk on every page, which makes one full readdir O(N^2) at a
    /// million entries; resuming from the recorded name keeps every
    /// sequential page O(page) while the reply stays byte-identical. Memos
    /// for a changed generation are ignored (the tree mutated, the cursor is
    /// stale), and the table is bounded so a namespace-wide scan cannot grow
    /// it without limit.
    cursors: Mutex<HashMap<u64, PageCursor>>,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

/// One sequential-pagination resume point (see [`MetaCache::cursors`]).
struct PageCursor {
    generation: u64,
    /// Offset of the first entry of the *next* page.
    offset: u64,
    /// Name of that entry; `None` when the previous page ended at the end of
    /// the directory.
    next: Option<String>,
}

/// Bound for the cursor memo table; a bound that large covers every
/// directory a realistic mount walks concurrently, and overflow clears the
/// table (a cleared memo only costs one positional walk per active scan).
const MAX_PAGE_CURSORS: usize = 4096;

fn listing_bytes(listing: &[(String, Stat)]) -> usize {
    listing
        .iter()
        .map(|(name, _)| name.len() + size_of::<Stat>() + ENTRY_OVERHEAD)
        .sum::<usize>()
        + ENTRY_OVERHEAD
}

/// Paginate a full listing with the exact byte accounting of `Fs::list_page`
/// (4 bytes header, 68 bytes overhead per entry, ERANGE when the first entry
/// cannot fit). This is the one implementation behind both the cached
/// `List` path and the scaling harness, so cached replies stay byte-for-byte
/// equal to uncached ones. Indexing starts the page in O(1).
pub fn page_listing(
    listing: &[(String, Stat)],
    offset: u64,
    max_bytes: usize,
) -> Result<Vec<(String, Stat)>> {
    let offset = usize::try_from(offset).map_err(|_| Error::new(libc::EINVAL, "directory offset"))?;
    let mut used = 4;
    let mut out = Vec::new();
    for (name, stat) in listing.get(offset.min(listing.len())..).unwrap_or_default() {
        let size = 68 + name.len();
        if used + size > max_bytes {
            if out.is_empty() {
                return Err(Error::new(libc::ERANGE, "directory response too small"));
            }
            break;
        }
        out.push((name.clone(), stat.clone()));
        used += size;
    }
    Ok(out)
}

impl MetaCache {
    pub fn new(config: Config) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            inner: Mutex::new(Inner::default()),
            cursors: Mutex::new(HashMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn cursors(&self) -> std::sync::MutexGuard<'_, HashMap<u64, PageCursor>> {
        self.cursors
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn cursor_start(&self, ino: u64, generation: u64, offset: u64) -> Option<Option<String>> {
        let cursors = self.cursors();
        let cursor = cursors.get(&ino)?;
        (cursor.generation == generation && cursor.offset == offset).then(|| cursor.next.clone())
    }

    fn cursor_store(&self, ino: u64, generation: u64, offset: u64, next: Option<String>) {
        let mut cursors = self.cursors();
        if cursors.len() >= MAX_PAGE_CURSORS && !cursors.contains_key(&ino) {
            cursors.clear();
        }
        cursors.insert(
            ino,
            PageCursor {
                generation,
                offset,
                next,
            },
        );
    }

    fn get(&self, key: &Key, generation: u64) -> Option<Payload> {
        let mut inner = self.lock();
        let (tick_old, payload) = {
            let entry = inner.map.get(key)?;
            if entry.generation != generation {
                return None;
            }
            let payload = match &entry.payload {
                Payload::Listing(listing) => Payload::Listing(listing.clone()),
                Payload::Stat(stat) => Payload::Stat(stat.clone()),
            };
            (entry.tick, payload)
        };
        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;
        if let Some(entry) = inner.map.get_mut(key) {
            entry.tick = tick;
        }
        inner.order.remove(&tick_old);
        inner.order.insert(tick, key.clone());
        Some(payload)
    }

    fn put(&self, key: Key, generation: u64, payload: Payload, bytes: usize) {
        if self.config.entries == 0 || bytes > self.config.bytes {
            return;
        }
        let mut inner = self.lock();
        if let Some(old) = inner.map.remove(&key) {
            inner.order.remove(&old.tick);
            inner.bytes = inner.bytes.saturating_sub(old.bytes);
        }
        while inner.map.len() >= self.config.entries {
            let Some((_, evict)) = inner.order.pop_first() else {
                break;
            };
            if let Some(old) = inner.map.remove(&evict) {
                inner.bytes = inner.bytes.saturating_sub(old.bytes);
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
        while inner.bytes.saturating_add(bytes) > self.config.bytes {
            let Some((_, evict)) = inner.order.pop_first() else {
                break;
            };
            if let Some(old) = inner.map.remove(&evict) {
                inner.bytes = inner.bytes.saturating_sub(old.bytes);
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
        if inner.bytes.saturating_add(bytes) > self.config.bytes {
            return;
        }
        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;
        inner.bytes += bytes;
        inner.map.insert(
            key.clone(),
            Entry {
                generation,
                payload,
                bytes,
                tick,
            },
        );
        inner.order.insert(tick, key);
    }

    /// Directory checks shared by hit and miss paths. Mirrors `Fs::list` so a
    /// cached listing can never widen permissions or bypass the listing cap.
    fn check_listable(&self, fs: &Fs, ino: u64, id: &Identity) -> Result<()> {
        let node = fs.inode(ino)?;
        if node.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "not a directory"));
        }
        node.acl.check(id, 5)?;
        if node.children.len() > fs.list_limit(ino) {
            return Err(Error::new(libc::EOVERFLOW, "DirectoryListingDisabled"));
        }
        Ok(())
    }

    /// Cached full-directory listing, version-compared against the current
    /// tree generation. Callers must hold the `Fs` read guard for the whole
    /// call so generation and listing cannot race a writer.
    pub fn list(
        &self,
        fs: &Fs,
        ino: u64,
        id: &Identity,
    ) -> Result<std::sync::Arc<Vec<(String, Stat)>>> {
        self.check_listable(fs, ino, id)?;
        let generation = fs.tree().generation;
        if let Some(Payload::Listing(listing)) = self.get(&Key::Dir(ino), generation) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(listing);
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let listing = std::sync::Arc::new(fs.list(ino, id)?);
        if listing.len() <= self.config.max_listing_entries {
            let bytes = listing_bytes(&listing);
            self.put(Key::Dir(ino), generation, Payload::Listing(listing.clone()), bytes);
        }
        Ok(listing)
    }

    /// One `List` page of a directory, byte-for-byte equal to the reply the
    /// full-listing path produces, but with per-page cost proportional to the
    /// page (plus one O(offset) positional walk when a sequential cursor is
    /// unavailable) instead of rebuilding the whole listing:
    ///
    /// * a generation-stable cached listing (small directories) serves the
    ///   page by slice indexing — O(1) start;
    /// * a directory above `max_listing_entries` is walked directly in name
    ///   order and the next page's start name is memoized, so the sequential
    ///   pagination every full readdir performs is O(N) total instead of the
    ///   O(N^2) the rebuild-per-page path cost at a million entries.
    ///
    /// Callers must hold the `Fs` read guard for the whole call so the
    /// generation, the cursor and the entries cannot race a writer.
    pub fn list_page(
        &self,
        fs: &Fs,
        ino: u64,
        offset: u64,
        max_bytes: usize,
        id: &Identity,
    ) -> Result<Vec<(String, Stat)>> {
        self.check_listable(fs, ino, id)?;
        let generation = fs.tree().generation;
        if let Some(Payload::Listing(listing)) = self.get(&Key::Dir(ino), generation) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return page_listing(&listing, offset, max_bytes);
        }
        let node = fs.inode(ino)?;
        if node.children.len() <= self.config.max_listing_entries {
            // Small directory: materialize once (cached below), then page.
            self.misses.fetch_add(1, Ordering::Relaxed);
            let listing = std::sync::Arc::new(fs.list(ino, id)?);
            let bytes = listing_bytes(&listing);
            self.put(Key::Dir(ino), generation, Payload::Listing(listing.clone()), bytes);
            return page_listing(&listing, offset, max_bytes);
        }
        // Oversized directory: never materialize the listing. Resume from the
        // memoized sequential cursor when it matches this exact offset,
        // otherwise walk positionally.
        self.misses.fetch_add(1, Ordering::Relaxed);
        let start = self.cursor_start(ino, generation, offset);
        if matches!(start, Some(None)) {
            // The previous page ended at the end of the directory.
            return Ok(Vec::new());
        }
        let mut used = 4usize;
        let mut out = Vec::new();
        let mut cut: Option<&String> = None;
        let mut exhausted = true;
        let skip = usize::try_from(offset).unwrap_or(usize::MAX);
        if fs.has_cold_pages() {
            let mut used_est = 4usize;
            let mut child_inos = Vec::new();
            let pre_walk: Box<dyn Iterator<Item = (&String, &u64)>> = match &start {
                Some(Some(name)) => Box::new(node.children.range::<str, _>((
                    std::ops::Bound::Included(name.as_str()),
                    std::ops::Bound::Unbounded,
                ))),
                _ => Box::new(node.children.iter().skip(skip)),
            };
            for (name, &child) in pre_walk {
                let size = 68 + name.len();
                if used_est + size > max_bytes && !child_inos.is_empty() {
                    break;
                }
                child_inos.push(child);
                used_est += size;
            }
            let missing = fs.missing_cold_pages_for_inodes(&child_inos);
            if !missing.is_empty() {
                return Err(Error::page_fault_batch(missing));
            }
        }
        let walk: Box<dyn Iterator<Item = (&String, &u64)>> = match &start {
            Some(Some(name)) => Box::new(node.children.range::<str, _>((
                std::ops::Bound::Included(name.as_str()),
                std::ops::Bound::Unbounded,
            ))),
            _ => Box::new(node.children.iter().skip(skip)),
        };
        for (name, child) in walk {
            let size = 68 + name.len();
            if used + size > max_bytes {
                if out.is_empty() {
                    return Err(Error::new(libc::ERANGE, "directory response too small"));
                }
                cut = Some(name);
                exhausted = false;
                break;
            }
            out.push((name.clone(), fs.stat(*child)?));
            used += size;
        }
        let next_offset = offset.saturating_add(out.len() as u64);
        self.cursor_store(
            ino,
            generation,
            next_offset,
            if exhausted {
                None
            } else {
                cut.map(String::clone)
            },
        );
        Ok(out)
    }

    /// Cached single-name resolution. Parent execute/search permission is
    /// checked on every call, hit or miss.
    pub fn lookup(&self, fs: &Fs, parent: u64, name: &str, id: &Identity) -> Result<Stat> {
        let node = fs.inode(parent)?;
        if node.stat.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "lookup parent"));
        }
        node.acl.check(id, 1)?;
        let generation = fs.tree().generation;
        let key = Key::Lookup(parent, name.as_bytes().to_vec());
        if let Some(Payload::Stat(stat)) = self.get(&key, generation) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(stat);
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let stat = fs.lookup_child(parent, name, id)?;
        let bytes = name.len() + size_of::<Stat>() + ENTRY_OVERHEAD;
        self.put(key, generation, Payload::Stat(stat.clone()), bytes);
        Ok(stat)
    }

    pub fn snapshot(&self) -> Snapshot {
        let inner = self.lock();
        Snapshot {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            entries: inner.map.len(),
            bytes: inner.bytes,
            entries_limit: self.config.entries,
            bytes_limit: self.config.bytes,
        }
    }

    pub fn metrics(&self, output: &mut String) {
        use std::fmt::Write as _;
        let snapshot = self.snapshot();
        let _ = writeln!(
            output,
            concat!(
                "dtfs_meta_cache_hits_total {}\n",
                "dtfs_meta_cache_misses_total {}\n",
                "dtfs_meta_cache_evictions_total {}\n",
                "dtfs_meta_cache_entries {}\n",
                "dtfs_meta_cache_bytes {}\n",
                "dtfs_meta_cache_entries_limit {}\n",
                "dtfs_meta_cache_bytes_limit {}\n",
            ),
            snapshot.hits,
            snapshot.misses,
            snapshot.evictions,
            snapshot.entries,
            snapshot.bytes,
            snapshot.entries_limit,
            snapshot.bytes_limit,
        );
    }

    pub fn stats_json(&self) -> serde_json::Value {
        let snapshot = self.snapshot();
        serde_json::json!({
            "hits": snapshot.hits,
            "misses": snapshot.misses,
            "evictions": snapshot.evictions,
            "entries": snapshot.entries,
            "bytes": snapshot.bytes,
            "entries_limit": snapshot.entries_limit,
            "bytes_limit": snapshot.bytes_limit,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtfs_core::{
        model::Limits,
        storage::{Chunks, FileBackend},
    };
    use std::{path::PathBuf, sync::Arc};

    struct Fixture {
        fs: Fs,
        root: PathBuf,
        id: Identity,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn fixture() -> Fixture {
        let root = std::env::temp_dir().join(format!("dtfs-meta-cache-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(root.join("objects")).unwrap());
        let chunks =
            Chunks::new(root.join("cache"), backend, limits.hot_bytes, limits.disk_bytes).unwrap();
        let fs = Fs::new(Arc::new(chunks), limits).unwrap();
        Fixture {
            fs,
            root,
            id: Identity::root(),
        }
    }

    fn names(listing: &[(String, Stat)]) -> Vec<&str> {
        listing.iter().map(|(name, _)| name.as_str()).collect()
    }

    #[test]
    fn listing_hit_skips_rebuild_and_generation_invalidates() {
        let mut fixture = fixture();
        let id = fixture.id.clone();
        fixture
            .fs
            .create_node("/a", Kind::File, 0o644, 0, &id, None)
            .unwrap();
        let cache = MetaCache::new(Config::default()).unwrap();
        let first = cache.list(&fixture.fs, 1, &id).unwrap();
        assert_eq!(names(&first), vec!["a"]);
        let again = cache.list(&fixture.fs, 1, &id).unwrap();
        assert!(
            Arc::ptr_eq(&first, &again),
            "a generation-stable hit must reuse the cached listing"
        );
        assert_eq!(cache.snapshot().hits, 1);
        fixture
            .fs
            .create_node("/b", Kind::File, 0o644, 0, &id, None)
            .unwrap();
        let third = cache.list(&fixture.fs, 1, &id).unwrap();
        assert_eq!(names(&third), vec!["a", "b"]);
        assert_eq!(cache.snapshot().misses, 2);
        fixture
            .fs
            .unlink("/a", false, &id)
            .unwrap();
        let fourth = cache.list(&fixture.fs, 1, &id).unwrap();
        assert_eq!(names(&fourth), vec!["b"]);
    }

    #[test]
    fn lookup_hits_but_permission_checks_never_bypass() {
        let mut fixture = fixture();
        let id = fixture.id.clone();
        fixture
            .fs
            .create_node("/a", Kind::File, 0o644, 0, &id, None)
            .unwrap();
        let cache = MetaCache::new(Config::default()).unwrap();
        assert_eq!(cache.lookup(&fixture.fs, 1, "a", &id).unwrap().ino, 2);
        assert_eq!(cache.lookup(&fixture.fs, 1, "a", &id).unwrap().ino, 2);
        assert_eq!(cache.snapshot().hits, 1);
        assert_eq!(
            cache.lookup(&fixture.fs, 1, "missing", &id).unwrap_err().code,
            libc::ENOENT
        );
        // Private directory: the execute check runs on hits too.
        fixture
            .fs
            .create_node("/priv", Kind::Dir, 0o700, 0, &id, None)
            .unwrap();
        let priv_ino = fixture.fs.resolve("/priv", &id).unwrap();
        fixture
            .fs
            .create_node("/priv/secret", Kind::File, 0o600, 0, &id, None)
            .unwrap();
        cache.lookup(&fixture.fs, priv_ino, "secret", &id).unwrap();
        let other = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![],
        };
        assert_eq!(
            cache
                .lookup(&fixture.fs, priv_ino, "secret", &other)
                .unwrap_err()
                .code,
            libc::EACCES
        );
    }

    #[test]
    fn entry_bound_evicts_lru() {
        let mut fixture = fixture();
        let id = fixture.id.clone();
        fixture
            .fs
            .create_node("/a", Kind::Dir, 0o755, 0, &id, None)
            .unwrap();
        fixture
            .fs
            .create_node("/b", Kind::Dir, 0o755, 0, &id, None)
            .unwrap();
        let cache = MetaCache::new(Config {
            entries: 1,
            bytes: 1 << 20,
            max_listing_entries: 65536,
        })
        .unwrap();
        cache.list(&fixture.fs, 1, &id).unwrap();
        cache.list(&fixture.fs, 1, &id).unwrap();
        assert_eq!(cache.snapshot().hits, 1);
        let a = fixture.fs.resolve("/a", &id).unwrap();
        cache.list(&fixture.fs, a, &id).unwrap();
        assert!(cache.snapshot().evictions >= 1);
        assert!(cache.snapshot().entries <= 1);
    }

    #[test]
    fn oversized_listings_bypass_the_cache() {
        let mut fixture = fixture();
        let id = fixture.id.clone();
        fixture
            .fs
            .create_node("/a", Kind::File, 0o644, 0, &id, None)
            .unwrap();
        fixture
            .fs
            .create_node("/b", Kind::File, 0o644, 0, &id, None)
            .unwrap();
        let cache = MetaCache::new(Config {
            entries: 16,
            bytes: 1 << 20,
            max_listing_entries: 1,
        })
        .unwrap();
        cache.list(&fixture.fs, 1, &id).unwrap();
        cache.list(&fixture.fs, 1, &id).unwrap();
        assert_eq!(cache.snapshot().hits, 0);
        assert_eq!(cache.snapshot().entries, 0);
    }

    #[test]
    fn disabled_cache_answers_from_the_filesystem() {
        let mut fixture = fixture();
        let id = fixture.id.clone();
        fixture
            .fs
            .create_node("/a", Kind::File, 0o644, 0, &id, None)
            .unwrap();
        let cache = MetaCache::new(Config {
            entries: 0,
            bytes: 0,
            max_listing_entries: 65536,
        })
        .unwrap();
        assert_eq!(names(&cache.list(&fixture.fs, 1, &id).unwrap()), vec!["a"]);
        assert_eq!(names(&cache.list(&fixture.fs, 1, &id).unwrap()), vec!["a"]);
        assert_eq!(cache.snapshot().hits, 0);
        assert_eq!(cache.snapshot().entries, 0);
    }

    /// Drive one complete pagination with `list_page` and return the names in
    /// reply order, asserting the offset cursor never skips or repeats.
    fn page_all(cache: &MetaCache, fs: &Fs, ino: u64, page_bytes: usize, id: &Identity) -> Vec<String> {
        let mut names = Vec::new();
        let mut offset = 0u64;
        loop {
            let page = cache.list_page(fs, ino, offset, page_bytes, id).unwrap();
            if page.is_empty() {
                return names;
            }
            offset += page.len() as u64;
            names.extend(page.into_iter().map(|(name, _)| name));
        }
    }

    #[test]
    fn list_page_oversized_directory_never_caches_a_full_listing() {
        let mut fixture = fixture();
        let id = fixture.id.clone();
        for index in 0..3 {
            fixture
                .fs
                .create_node(
                    &format!("/big{index}"),
                    Kind::File,
                    0o644,
                    0,
                    &id,
                    None,
                )
                .unwrap();
        }
        let cache = MetaCache::new(Config {
            entries: 64,
            bytes: 1 << 20,
            max_listing_entries: 1,
        })
        .unwrap();
        let page = cache.list_page(&fixture.fs, 1, 0, 4 << 10, &id).unwrap();
        assert_eq!(names(&page), vec!["big0", "big1", "big2"]);
        // The oversized path pages straight from the tree; no listing (or any
        // other payload) may be retained for the directory.
        assert_eq!(cache.snapshot().entries, 0);
        assert_eq!(cache.snapshot().misses, 1);
    }

    #[test]
    fn list_page_matches_fs_list_page_byte_for_byte() {
        let mut fixture = fixture();
        let id = fixture.id.clone();
        for index in 0..40 {
            fixture
                .fs
                .create_node(
                    &format!("/entry-{index:03}"),
                    Kind::File,
                    0o644,
                    0,
                    &id,
                    None,
                )
                .unwrap();
        }
        // `max_listing_entries: 1` forces the direct tree walk used for
        // oversized directories; a large cap exercises the cached-listing
        // slice path. Both must equal `Fs::list_page` for every offset.
        for max_listing_entries in [1usize, 65536] {
            let cache = MetaCache::new(Config {
                entries: 1024,
                bytes: 8 << 20,
                max_listing_entries,
            })
            .unwrap();
            for page_bytes in [64usize * 1024, 4 + 68 + 9, 4 + 68 + 8] {
                for offset in 0..45u64 {
                    let expected = match fixture
                        .fs
                        .list_page(1, offset, page_bytes, &id)
                    {
                        Ok(page) => page,
                        Err(error) => {
                            assert_eq!(error.code, libc::ERANGE, "reference error");
                            let error = cache
                                .list_page(&fixture.fs, 1, offset, page_bytes, &id)
                                .unwrap_err();
                            assert_eq!(error.code, libc::ERANGE);
                            continue;
                        }
                    };
                    let actual = cache
                        .list_page(&fixture.fs, 1, offset, page_bytes, &id)
                        .unwrap();
                    assert_eq!(
                        names(&actual),
                        names(&expected),
                        "max_listing_entries={max_listing_entries} page_bytes={page_bytes} offset={offset}"
                    );
                    assert!(
                        actual
                            .iter()
                            .zip(&expected)
                            .all(|(a, e)| a.1.ino == e.1.ino
                                && a.1.kind == e.1.kind
                                && a.1.size == e.1.size
                                && a.1.mode == e.1.mode),
                        "stats must match at offset {offset}"
                    );
                }
            }
        }
    }

    #[test]
    fn list_page_full_pagination_is_exhaustive_and_ordered() {
        let mut fixture = fixture();
        let id = fixture.id.clone();
        for index in 0..200 {
            fixture
                .fs
                .create_node(
                    &format!("/n{index:04}"),
                    Kind::File,
                    0o644,
                    0,
                    &id,
                    None,
                )
                .unwrap();
        }
        let expected: Vec<String> = (0..200).map(|index| format!("n{index:04}")).collect();
        for max_listing_entries in [1usize, 65536] {
            let cache = MetaCache::new(Config {
                entries: 1024,
                bytes: 8 << 20,
                max_listing_entries,
            })
            .unwrap();
            // 4 KiB pages force many sequential pages (cursor resume path).
            assert_eq!(
                page_all(&cache, &fixture.fs, 1, 4 << 10, &id),
                expected,
                "max_listing_entries={max_listing_entries}"
            );
        }
    }

    #[test]
    fn list_page_cursor_never_skips_after_namespace_mutation() {
        let mut fixture = fixture();
        let id = fixture.id.clone();
        for index in 0..120 {
            fixture
                .fs
                .create_node(
                    &format!("/m{index:04}"),
                    Kind::File,
                    0o644,
                    0,
                    &id,
                    None,
                )
                .unwrap();
        }
        let cache = MetaCache::new(Config {
            entries: 64,
            bytes: 1 << 20,
            max_listing_entries: 1,
        })
        .unwrap();
        // First page memoizes a cursor at the current generation.
        let first = cache.list_page(&fixture.fs, 1, 0, 4 << 10, &id).unwrap();
        assert!(!first.is_empty());
        let offset = first.len() as u64;
        // A namespace mutation advances the tree generation: the memoized
        // cursor is stale, and the page must be the exact positional slice of
        // the *new* listing (no skip, no replay).
        fixture
            .fs
            .create_node("/a-new", Kind::File, 0o644, 0, &id, None)
            .unwrap();
        let expected = fixture.fs.list_page(1, offset, 4 << 10, &id).unwrap();
        let actual = cache.list_page(&fixture.fs, 1, offset, 4 << 10, &id).unwrap();
        assert_eq!(names(&actual), names(&expected));
        // And a fresh full scan of the mutated directory is complete.
        let mut expected_all: Vec<String> = (0..120).map(|index| format!("m{index:04}")).collect();
        expected_all.push("a-new".into());
        expected_all.sort();
        assert_eq!(page_all(&cache, &fixture.fs, 1, 4 << 10, &id), expected_all);
    }

    #[test]
    fn list_page_permission_checks_run_on_every_page() {
        let mut fixture = fixture();
        let id = fixture.id.clone();
        fixture
            .fs
            .create_node("/priv", Kind::Dir, 0o700, 0, &id, None)
            .unwrap();
        let priv_ino = fixture.fs.resolve("/priv", &id).unwrap();
        for index in 0..4 {
            fixture
                .fs
                .create_node(
                    &format!("/priv/s{index}"),
                    Kind::File,
                    0o600,
                    0,
                    &id,
                    None,
                )
                .unwrap();
        }
        let cache = MetaCache::new(Config {
            entries: 64,
            bytes: 1 << 20,
            max_listing_entries: 1,
        })
        .unwrap();
        cache.list_page(&fixture.fs, priv_ino, 0, 4 << 10, &id).unwrap();
        let other = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![],
        };
        assert_eq!(
            cache
                .list_page(&fixture.fs, priv_ino, 0, 4 << 10, &other)
                .unwrap_err()
                .code,
            libc::EACCES
        );
    }
}
