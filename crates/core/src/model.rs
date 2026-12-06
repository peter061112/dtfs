use crate::page_codec::ColdPageRef;
use crate::paged_inodes::{ColdPageDirectory, L1_DIR_SHIFT, PAGES_PER_L1_DIR};
use crate::{now_ns, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::{Bound, RangeBounds},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
pub const CHUNK: usize = 1024 * 1024;
pub const INODE_PAGE_SHIFT: u32 = 12;
pub const INODE_PAGE_SIZE: u64 = 1 << INODE_PAGE_SHIFT;
pub const INODE_PAGE_MASK: u64 = INODE_PAGE_SIZE - 1;
pub const DIGEST_XATTR: &str = "user.sha256";
pub const DIGEST_XATTR_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Fifo,
    Socket,
    Char,
    Block,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Stat {
    pub ino: u64,
    pub kind: Kind,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub atime_ns: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
    /// Encoded dev_t (new_encode_dev form) for Char/Block nodes; 0 otherwise.
    /// Overlayfs whiteouts are exactly char 0:0.
    #[serde(default)]
    pub rdev: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Acl {
    #[serde(default)]
    pub group_permissions: Option<u8>,
    pub owner: u32,
    pub group: u32,
    pub mode: u32,
    #[serde(default)]
    pub users: BTreeMap<u32, u8>,
    #[serde(default)]
    pub groups: BTreeMap<u32, u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    pub uid: u32,
    pub gid: u32,
    #[serde(default)]
    pub groups: Vec<u32>,
}
impl Identity {
    pub fn root() -> Self {
        Self {
            uid: 0,
            gid: 0,
            groups: vec![],
        }
    }
}
impl Acl {
    pub fn check(&self, id: &Identity, want: u8) -> Result<()> {
        if id.uid == 0 {
            return Ok(());
        }
        let bits = if id.uid == self.owner {
            (self.mode >> 6) as u8 & 7
        } else if let Some(p) = self.users.get(&id.uid) {
            *p & ((self.mode >> 3) as u8 & 7)
        } else {
            let mut p = 0;
            let mut matched = false;
            for g in std::iter::once(&id.gid).chain(id.groups.iter()) {
                if *g == self.group {
                    p |= self.group_permissions.unwrap_or((self.mode >> 3) as u8 & 7);
                    matched = true;
                }
                if let Some(v) = self.groups.get(g) {
                    p |= *v;
                    matched = true;
                }
            }
            if matched {
                p & ((self.mode >> 3) as u8 & 7)
            } else {
                self.mode as u8 & 7
            }
        };
        if bits & want == want {
            Ok(())
        } else {
            Err(Error::new(libc::EACCES, "path permission denied"))
        }
    }
}
/// Per-directory cursor state for DTF1 `READDIR_COOKIE(39)`
/// (kernel/WIRE.md「追加能力：READDIR_COOKIE(39)」).
///
/// Every dirent gets a cookie that is stable for its whole life and larger
/// than every cookie handed out before it in that directory, so a client
/// resuming after a concurrent create/unlink neither skips an entry that
/// existed all along nor replays one (the legacy READDIR(4) index cursor does
/// both). `by_name` is the authoritative assignment and is persisted so an
/// interrupted scan keeps its cursor across a server restart; `by_cookie` is
/// the ordered index the cursor walks and is rebuilt lazily after a
/// checkpoint restore (`ordered == false`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DirCookies {
    /// Next cookie to assign; strictly greater than every assigned cookie.
    #[serde(default)]
    pub next: u64,
    /// Stable cookie per dirent name.
    #[serde(default)]
    pub by_name: BTreeMap<String, u64>,
    /// Derivation cache: cookie -> name in assignment (= creation) order.
    #[serde(skip)]
    pub by_cookie: BTreeMap<u64, String>,
    /// `by_cookie` is materialized and current for `by_name`.
    #[serde(skip)]
    pub ordered: bool,
}
impl PartialEq for DirCookies {
    fn eq(&self, other: &Self) -> bool {
        self.next == other.next && self.by_name == other.by_name
    }
}
impl Eq for DirCookies {}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Inode {
    pub stat: Stat,
    pub acl: Acl,
    pub chunks: Arc<BTreeMap<u64, String>>,
    /// Per-chunk physical pack location (`group-packs/<pack>`, offset, len)
    /// stored inline on the inode so packed small files scale to 10B+ inodes
    /// without an unbounded global `pack_index` in RAM or checkpoint manifests.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub packed_chunks: Arc<BTreeMap<u64, PackedLocation>>,
    /// Per-chunk valid byte ceiling set by pure-metadata non-1MiB-aligned
    /// `truncate` shrinks on durable chunks (avoids server-side chunk read +
    /// unpublished local tail chunk in `metadata_only` Direct-BOS mode).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) chunk_valid_lens: Arc<BTreeMap<u64, u32>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) overlays: Arc<BTreeMap<u64, String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) overlay_groups: Arc<BTreeMap<u64, String>>,
    pub children: Arc<BTreeMap<String, u64>>,
    /// DTF1 READDIR_COOKIE(39) state for directories; `None` until the
    /// directory is first served by op39, so directories that never use the
    /// cookie cursor carry no extra state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dir_cookies: Option<Arc<DirCookies>>,
    pub target: String,
    #[serde(default)]
    pub parent: u64,
    #[serde(default)]
    pub name: String,
    pub xattrs: BTreeMap<String, Vec<u8>>,
    pub generation: u64,
    #[serde(default)]
    pub flags: u32,
    #[serde(default)]
    pub version: u32,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WriteMtime {
    #[default]
    Now,
    Preserve,
    Set(u64),
}

impl Inode {
    pub fn new(ino: u64, kind: Kind, mode: u32, id: &Identity) -> Self {
        let now = now_ns();
        let nlink = if kind == Kind::Dir { 2 } else { 1 };
        Self {
            stat: Stat {
                ino,
                kind,
                size: 0,
                mode: mode & 0o7777,
                uid: id.uid,
                gid: id.gid,
                nlink,
                atime_ns: now,
                mtime_ns: now,
                ctime_ns: now,
                rdev: 0,
            },
            acl: Acl {
                group_permissions: None,
                owner: id.uid,
                group: id.gid,
                mode: mode & 0o7777,
                users: BTreeMap::new(),
                groups: BTreeMap::new(),
            },
            chunks: Arc::new(BTreeMap::new()),
            packed_chunks: Arc::default(),
            chunk_valid_lens: Arc::default(),
            overlays: Arc::default(),
            overlay_groups: Arc::default(),
            children: Arc::new(BTreeMap::new()),
            dir_cookies: None,
            target: String::new(),
            parent: 0,
            name: String::new(),
            xattrs: BTreeMap::new(),
            generation: 1,
            flags: 0,
            version: 1,
        }
    }
    pub fn touched(&mut self) {
        self.touched_with_mtime(WriteMtime::Now);
    }
    pub fn touched_with_mtime(&mut self, mtime: WriteMtime) {
        self.generation += 1;
        match mtime {
            WriteMtime::Now => {
                self.stat.ctime_ns = now_ns();
                self.stat.mtime_ns = self.stat.ctime_ns;
            }
            WriteMtime::Preserve => {}
            WriteMtime::Set(ns) => {
                self.stat.mtime_ns = ns;
                if ns > self.stat.ctime_ns || self.stat.ctime_ns == 0 {
                    self.stat.ctime_ns = ns;
                }
            }
        }
        if self.stat.kind == Kind::File && !self.xattrs.is_empty() {
            self.xattrs.remove(DIGEST_XATTR);
            self.xattrs
                .retain(|k, _| !k.starts_with("user.s3-checksum-"));
        }
    }
    pub fn chunk_hashes(&self) -> impl Iterator<Item = &String> {
        self.chunks
            .values()
            .chain(self.overlays.values())
            .chain(self.overlay_groups.values())
    }
    /// Record a newly created dirent for READDIR_COOKIE(39). No-op until the
    /// directory's cookie index exists (it is created lazily on the first
    /// cookie readdir). A name that already carries a cookie is treated as a
    /// replaced dirent: the stale assignment is dropped and the entry gets a
    /// fresh cookie, matching the kernel server (rename-over/whiteout create a
    /// new dirent instead of retargeting the old one).
    pub(crate) fn dirent_cookie_assign(&mut self, name: &str) -> Result<()> {
        let Some(index) = self.dir_cookies.as_mut() else {
            return Ok(());
        };
        let index = Arc::make_mut(index);
        if let Some(stale) = index.by_name.remove(name) {
            if index.ordered {
                index.by_cookie.remove(&stale);
            }
        }
        let cookie = index.next.max(1);
        index.next = cookie
            .checked_add(1)
            .ok_or_else(|| Error::new(libc::EOVERFLOW, "readdir cookie space exhausted"))?;
        index.by_name.insert(name.to_owned(), cookie);
        if index.ordered {
            index.by_cookie.insert(cookie, name.to_owned());
        }
        Ok(())
    }
    /// Drop a deleted dirent from the READDIR_COOKIE(39) index (no-op until
    /// the index exists).
    pub(crate) fn dirent_cookie_forget(&mut self, name: &str) {
        let Some(index) = self.dir_cookies.as_mut() else {
            return;
        };
        let index = Arc::make_mut(index);
        if let Some(cookie) = index.by_name.remove(name) {
            if index.ordered {
                index.by_cookie.remove(&cookie);
            }
        }
    }
}
/// Resident 4096-inode page slot inside [`InodeMap`].
#[derive(Debug)]
pub(crate) struct HotPage {
    pub(crate) inodes: Arc<BTreeMap<u64, Arc<Inode>>>,
    pub(crate) dirty: bool,
    pub(crate) page_gen: u64,
    pub(crate) last_access: AtomicU64,
    pub(crate) backing: Option<ColdPageRef>,
}

impl HotPage {
    fn new_dirty(inodes: BTreeMap<u64, Arc<Inode>>, tick: u64) -> Self {
        Self {
            inodes: Arc::new(inodes),
            dirty: true,
            page_gen: 1,
            last_access: AtomicU64::new(tick),
            backing: None,
        }
    }

    fn new_clean(inodes: BTreeMap<u64, Arc<Inode>>, backing: ColdPageRef, tick: u64) -> Self {
        Self {
            inodes: Arc::new(inodes),
            dirty: false,
            page_gen: 0,
            last_access: AtomicU64::new(tick),
            backing: Some(backing),
        }
    }

    #[inline]
    fn touch(&self, tick: u64) {
        self.last_access.store(tick, Ordering::Relaxed);
    }

    #[inline]
    fn mark_dirty(&mut self, tick: u64) {
        self.dirty = true;
        self.page_gen = self.page_gen.wrapping_add(1).max(1);
        self.last_access.store(tick, Ordering::Relaxed);
    }
}

impl Clone for HotPage {
    fn clone(&self) -> Self {
        Self {
            inodes: Arc::clone(&self.inodes),
            dirty: self.dirty,
            page_gen: self.page_gen,
            last_access: AtomicU64::new(self.last_access.load(Ordering::Relaxed)),
            backing: self.backing.clone(),
        }
    }
}

/// Copy-on-write 4096-inode two-tier hot/cold paged map backing `Tree.inodes`.
///
/// Hot pages live in `pages: BTreeMap<u64, HotPage>` with O(1) COW `Arc` cloning.
/// Evicted cold pages live in a compact 2-level L1->L0 [`ColdPageDirectory`]
/// (`48 bytes/page`, ~117 MiB for 10B inodes). Every `page_id` is in at most one
/// of `pages` or `cold` (mutually exclusive invariant).
///
/// Result of inspecting an inode in [`InodeMap`] without faulting its cold page.
#[derive(Debug, Clone)]
pub enum HotOrColdInode {
    Hot(Arc<Inode>),
    Cold { page_id: u64, digest: String },
    Missing,
}

/// Serde representation is a flat `{ino: Inode, ...}` map in ascending `u64`
/// order, byte-for-byte identical to `BTreeMap<u64, Arc<Inode>>`.
#[derive(Debug, Default)]
pub struct InodeMap {
    pages: BTreeMap<u64, HotPage>,
    cold: ColdPageDirectory,
    /// Total live inodes across BOTH hot and cold pages.
    len: usize,
    /// Total inodes currently resident in hot `pages`.
    hot_len: usize,
    /// Monotonic LRU access tick for clean-page eviction.
    access_clock: AtomicU64,
    /// Pages with persisted BOS backing that became empty since last checkpoint.
    deleted_pages: BTreeSet<u64>,
    evictions_total: u64,
    faults_installed_total: u64,
}

impl Clone for InodeMap {
    fn clone(&self) -> Self {
        Self {
            pages: self.pages.clone(),
            cold: self.cold.clone(),
            len: self.len,
            hot_len: self.hot_len,
            access_clock: AtomicU64::new(self.access_clock.load(Ordering::Relaxed)),
            deleted_pages: self.deleted_pages.clone(),
            evictions_total: self.evictions_total,
            faults_installed_total: self.faults_installed_total,
        }
    }
}

impl PartialEq for InodeMap {
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len
            || self.hot_len != other.hot_len
            || self.pages.len() != other.pages.len()
            || self.cold != other.cold
        {
            return false;
        }
        self.pages
            .iter()
            .zip(other.pages.iter())
            .all(|((ka, pa), (kb, pb))| {
                ka == kb && (Arc::ptr_eq(&pa.inodes, &pb.inodes) || pa.inodes == pb.inodes)
            })
    }
}

impl Eq for InodeMap {}

impl InodeMap {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn next_tick(&self) -> u64 {
        self.access_clock
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn hot_len(&self) -> usize {
        self.hot_len
    }

    pub fn cold_len(&self) -> u64 {
        self.cold.total_inodes()
    }

    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    pub fn hot_page_count(&self) -> usize {
        self.pages.len()
    }

    pub fn cold_page_count(&self) -> u64 {
        self.cold.page_count()
    }

    pub fn has_cold_pages(&self) -> bool {
        !self.cold.is_empty()
    }

    pub fn dirty_page_count(&self) -> usize {
        self.pages.values().filter(|p| p.dirty).count()
    }

    pub fn l1_dir_block_count(&self) -> usize {
        if !self.cold.is_empty() {
            self.all_dir_ids().len()
        } else if self.pages.is_empty() {
            0
        } else {
            let mut dirs = BTreeSet::new();
            for &pid in self.pages.keys() {
                dirs.insert(ColdPageDirectory::dir_id_for_page(pid));
            }
            dirs.len()
        }
    }

    pub fn evictions_total(&self) -> u64 {
        self.evictions_total
    }

    pub fn faults_installed_total(&self) -> u64 {
        self.faults_installed_total
    }

    pub(crate) fn reset_boot_fault_counter(&mut self) {
        self.faults_installed_total = 0;
    }

    pub fn is_page_cold(&self, page_id: u64) -> Option<ColdPageRef> {
        self.cold.get(page_id)
    }

    pub fn cold_page_digest(&self, page_id: u64) -> Option<String> {
        self.cold.page_digest(page_id)
    }

    pub fn cold_directory(&self) -> &ColdPageDirectory {
        &self.cold
    }

    pub fn seed_cold_directory(&mut self, dir: ColdPageDirectory) {
        self.cold = dir;
        self.len = self
            .hot_len
            .saturating_add(self.cold.total_inodes() as usize);
    }

    pub fn get(&self, ino: &u64) -> Option<&Arc<Inode>> {
        let page_id = *ino >> INODE_PAGE_SHIFT;
        let page = self.pages.get(&page_id)?;
        page.touch(self.next_tick());
        page.inodes.get(ino)
    }

    /// Inspect `ino` without triggering a cold-page fault: returns
    /// `Hot(Arc<Inode>)` when resident, `Cold { page_id, digest }` when its
    /// 4096-inode page is currently evicted, or `Missing` when absent.
    pub fn get_or_cold(&self, ino: u64) -> HotOrColdInode {
        let page_id = ino >> INODE_PAGE_SHIFT;
        if let Some(digest) = self.cold.page_digest(page_id) {
            return HotOrColdInode::Cold { page_id, digest };
        }
        match self.pages.get(&page_id) {
            Some(page) => {
                page.touch(self.next_tick());
                match page.inodes.get(&ino) {
                    Some(node) => HotOrColdInode::Hot(Arc::clone(node)),
                    None => HotOrColdInode::Missing,
                }
            }
            None => HotOrColdInode::Missing,
        }
    }

    pub fn get_checked(&self, ino: &u64) -> Result<Option<&Arc<Inode>>> {
        let page_id = *ino >> INODE_PAGE_SHIFT;
        if let Some(digest) = self.cold.page_digest(page_id) {
            return Err(Error::page_fault(page_id, digest));
        }
        let Some(page) = self.pages.get(&page_id) else {
            return Ok(None);
        };
        page.touch(self.next_tick());
        Ok(page.inodes.get(ino))
    }

    pub fn get_mut(&mut self, ino: &u64) -> Option<&mut Arc<Inode>> {
        let page_id = *ino >> INODE_PAGE_SHIFT;
        let tick = self.next_tick();
        let page = self.pages.get_mut(&page_id)?;
        if !page.inodes.contains_key(ino) {
            return None;
        }
        page.mark_dirty(tick);
        Arc::make_mut(&mut page.inodes).get_mut(ino)
    }

    pub fn get_mut_checked(&mut self, ino: &u64) -> Result<Option<&mut Arc<Inode>>> {
        let page_id = *ino >> INODE_PAGE_SHIFT;
        if let Some(digest) = self.cold.page_digest(page_id) {
            return Err(Error::page_fault(page_id, digest));
        }
        let tick = self.next_tick();
        let Some(page) = self.pages.get_mut(&page_id) else {
            return Ok(None);
        };
        if !page.inodes.contains_key(ino) {
            return Ok(None);
        }
        page.mark_dirty(tick);
        Ok(Arc::make_mut(&mut page.inodes).get_mut(ino))
    }

    pub fn contains_key(&self, ino: &u64) -> bool {
        self.get(ino).is_some()
    }

    pub fn contains_key_checked(&self, ino: &u64) -> Result<bool> {
        Ok(self.get_checked(ino)?.is_some())
    }

    pub fn insert(&mut self, ino: u64, val: Arc<Inode>) -> Option<Arc<Inode>> {
        let page_id = ino >> INODE_PAGE_SHIFT;
        debug_assert!(
            !self.cold.contains_page(page_id),
            "unchecked insert into cold page {page_id}"
        );
        self.deleted_pages.remove(&page_id);
        let tick = self.next_tick();
        let page = self
            .pages
            .entry(page_id)
            .or_insert_with(|| HotPage::new_dirty(BTreeMap::new(), tick));
        page.mark_dirty(tick);
        let prev = Arc::make_mut(&mut page.inodes).insert(ino, val);
        if prev.is_none() {
            self.len += 1;
            self.hot_len += 1;
        }
        prev
    }

    pub fn insert_checked(&mut self, ino: u64, val: Arc<Inode>) -> Result<Option<Arc<Inode>>> {
        let page_id = ino >> INODE_PAGE_SHIFT;
        if let Some(digest) = self.cold.page_digest(page_id) {
            return Err(Error::page_fault(page_id, digest));
        }
        Ok(self.insert(ino, val))
    }

    pub fn remove(&mut self, ino: &u64) -> Option<Arc<Inode>> {
        let page_id = *ino >> INODE_PAGE_SHIFT;
        debug_assert!(
            !self.cold.contains_page(page_id),
            "unchecked remove from cold page {page_id}"
        );
        let tick = self.next_tick();
        let page = self.pages.get_mut(&page_id)?;
        if !page.inodes.contains_key(ino) {
            return None;
        }
        page.mark_dirty(tick);
        let removed = Arc::make_mut(&mut page.inodes).remove(ino)?;
        self.len -= 1;
        self.hot_len -= 1;
        if page.inodes.is_empty() {
            let had_backing = page.backing.is_some();
            self.pages.remove(&page_id);
            if had_backing {
                self.deleted_pages.insert(page_id);
            }
        }
        Some(removed)
    }

    pub fn remove_checked(&mut self, ino: &u64) -> Result<Option<Arc<Inode>>> {
        let page_id = *ino >> INODE_PAGE_SHIFT;
        if let Some(digest) = self.cold.page_digest(page_id) {
            return Err(Error::page_fault(page_id, digest));
        }
        Ok(self.remove(ino))
    }

    /// Idempotently install a cold page loaded from BOS/NVMe into the hot map.
    /// Returns `true` if moved from cold to hot, or `false` if already hot (race).
    pub fn install_cold_page(
        &mut self,
        page_id: u64,
        cold_ref: ColdPageRef,
        inodes: BTreeMap<u64, Arc<Inode>>,
    ) -> bool {
        if !self.cold.contains_page(page_id) {
            return false;
        }
        self.cold.remove(page_id);
        let tick = self.next_tick();
        self.hot_len += inodes.len();
        self.len = self
            .hot_len
            .saturating_add(self.cold.total_inodes() as usize);
        self.pages
            .insert(page_id, HotPage::new_clean(inodes, cold_ref, tick));
        self.deleted_pages.remove(&page_id);
        self.faults_installed_total = self.faults_installed_total.saturating_add(1);
        true
    }

    /// Evict oldest-accessed clean hot pages (`dirty == false && backing.is_some()
    /// && page_id != 0`) back into the cold directory until `hot_page_count() <=
    /// target_hot_pages`. Returns the number of evicted pages.
    pub fn evict_clean_pages(&mut self, target_hot_pages: usize) -> usize {
        self.evict_clean_pages_deferred(target_hot_pages).len()
    }

    /// Evict oldest-accessed clean hot pages (`dirty == false && backing.is_some()
    /// && page_id != 0`) back into the cold directory until `hot_page_count() <=
    /// target_hot_pages`, returning the evicted page maps so the caller can drop
    /// them strictly outside the exclusive `Fs` write lock.
    pub fn evict_clean_pages_deferred(
        &mut self,
        target_hot_pages: usize,
    ) -> Vec<Arc<BTreeMap<u64, Arc<Inode>>>> {
        if target_hot_pages == 0 || self.pages.len() <= target_hot_pages {
            return Vec::new();
        }
        let need_evict = self.pages.len() - target_hot_pages;
        let mut candidates: Vec<(u64, u64)> = self
            .pages
            .iter()
            .filter(|(&pid, page)| pid != 0 && !page.dirty && page.backing.is_some())
            .map(|(&pid, page)| (page.last_access.load(Ordering::Relaxed), pid))
            .collect();
        if candidates.is_empty() {
            return Vec::new();
        }
        let evict_count = need_evict.min(candidates.len());
        if evict_count < candidates.len() {
            candidates.select_nth_unstable_by_key(evict_count, |&(tick, pid)| (tick, pid));
            candidates.truncate(evict_count);
        }
        let mut evicted = Vec::with_capacity(evict_count);
        for (_, pid) in candidates {
            if let Some(page) = self.pages.remove(&pid) {
                let HotPage {
                    inodes, backing, ..
                } = page;
                let backing = backing.expect("evict candidate checked backing.is_some()");
                self.hot_len = self.hot_len.saturating_sub(inodes.len());
                self.cold.insert(pid, backing);
                self.len = self
                    .hot_len
                    .saturating_add(self.cold.total_inodes() as usize);
                self.evictions_total = self.evictions_total.saturating_add(1);
                evicted.push(inodes);
            }
        }
        evicted
    }

    /// Mark a persisted dirty page clean if its mutation counter `page_gen` has
    /// not advanced since the checkpoint snapshot was taken.
    pub fn mark_page_persisted(
        &mut self,
        page_id: u64,
        expected_page_gen: u64,
        cold_ref: ColdPageRef,
    ) {
        if let Some(page) = self.pages.get_mut(&page_id) {
            page.backing = Some(cold_ref);
            if page.page_gen == expected_page_gen {
                page.dirty = false;
            }
        }
    }

    pub fn mark_deleted_pages_persisted(&mut self, persisted_deleted: &[u64]) {
        for &pid in persisted_deleted {
            if !self.pages.contains_key(&pid) {
                self.deleted_pages.remove(&pid);
            }
        }
    }

    /// Apply persisted `DTFSPR01` pack-summary shard updates to the cold directory
    /// and drop any legacy inline `pack_digests` from resident `HotPage::backing`
    /// descriptors in those migrated shards so future evictions never re-populate
    /// per-page inline packs in RAM.
    pub fn apply_persisted_pack_shards(&mut self, shard_updates: &BTreeMap<u64, Option<String>>) {
        for (&shard_id, digest) in shard_updates {
            self.cold.set_pack_shard(shard_id, digest.clone());
            let start_pid = shard_id << crate::page_codec::PACK_SHARD_SHIFT;
            let end_pid = start_pid.saturating_add(crate::page_codec::PACK_SHARD_PAGES);
            for (_, page) in self.pages.range_mut(start_pid..end_pid) {
                if let Some(ref mut backing) = page.backing {
                    if !backing.pack_digests.is_empty() {
                        backing.pack_digests.clear();
                        backing.pack_digests.shrink_to_fit();
                    }
                }
            }
        }
    }

    pub fn dirty_page_ids(&self) -> Vec<u64> {
        self.pages
            .iter()
            .filter(|(_, p)| p.dirty)
            .map(|(&pid, _)| pid)
            .collect()
    }

    pub fn deleted_page_ids(&self) -> Vec<u64> {
        self.deleted_pages.iter().copied().collect()
    }

    /// O(dirty_pages) snapshot of dirty hot pages for incremental `DTFSC003` checkpoints.
    pub fn snapshot_dirty_pages(&self) -> Vec<(u64, u64, Arc<BTreeMap<u64, Arc<Inode>>>)> {
        self.pages
            .iter()
            .filter(|(_, p)| p.dirty)
            .map(|(&pid, p)| (pid, p.page_gen, Arc::clone(&p.inodes)))
            .collect()
    }

    pub(crate) fn for_each_clean_hot_backing_in_dir(
        &self,
        dir_id: u64,
        mut f: impl FnMut(u64, &ColdPageRef),
    ) {
        let start = dir_id << L1_DIR_SHIFT;
        let end = start.saturating_add(PAGES_PER_L1_DIR);
        for (&pid, page) in self.pages.range(start..end) {
            if !page.dirty {
                if let Some(ref backing) = page.backing {
                    f(pid, backing);
                }
            }
        }
    }

    pub(crate) fn for_each_hot_backing_digest(&self, mut f: impl FnMut(&str)) {
        for page in self.pages.values() {
            if let Some(ref backing) = page.backing {
                f(&backing.digest);
            }
        }
    }

    pub(crate) fn all_dir_ids(&self) -> BTreeSet<u64> {
        let mut dirs: BTreeSet<u64> = self.cold.dir_ids().into_iter().collect();
        for &pid in self.pages.keys() {
            dirs.insert(ColdPageDirectory::dir_id_for_page(pid));
        }
        dirs
    }

    pub fn clear(&mut self) {
        self.pages.clear();
        self.cold.clear();
        self.deleted_pages.clear();
        self.len = 0;
        self.hot_len = 0;
    }

    pub fn first_key_value(&self) -> Option<(&u64, &Arc<Inode>)> {
        self.pages
            .first_key_value()
            .and_then(|(_, page)| page.inodes.first_key_value())
    }

    pub fn last_key_value(&self) -> Option<(&u64, &Arc<Inode>)> {
        self.pages
            .last_key_value()
            .and_then(|(_, page)| page.inodes.last_key_value())
    }

    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&u64, &mut Arc<Inode>) -> bool,
    {
        let mut new_hot_len = 0usize;
        let tick = self.next_tick();
        let deleted = &mut self.deleted_pages;
        self.pages.retain(|&page_id, page| {
            let before = page.inodes.len();
            let (after, is_empty) = {
                let map = Arc::make_mut(&mut page.inodes);
                map.retain(|k, v| f(k, v));
                (map.len(), map.is_empty())
            };
            if after != before {
                page.mark_dirty(tick);
            }
            new_hot_len += after;
            if is_empty {
                if page.backing.is_some() {
                    deleted.insert(page_id);
                }
                false
            } else {
                true
            }
        });
        self.hot_len = new_hot_len;
        self.len = self
            .hot_len
            .saturating_add(self.cold.total_inodes() as usize);
    }

    pub fn append(&mut self, other: &mut Self) {
        if other.is_empty() {
            return;
        }
        let other_pages = std::mem::take(&mut other.pages);
        other.hot_len = 0;
        other.len = other.cold.total_inodes() as usize;
        let tick = self.next_tick();
        for (page_id, mut other_page) in other_pages {
            if other_page.inodes.is_empty() {
                continue;
            }
            self.deleted_pages.remove(&page_id);
            match self.pages.entry(page_id) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    self.hot_len += other_page.inodes.len();
                    other_page.mark_dirty(tick);
                    slot.insert(other_page);
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    let mut incoming = Arc::unwrap_or_clone(other_page.inodes);
                    let page = slot.get_mut();
                    page.mark_dirty(tick);
                    let target = Arc::make_mut(&mut page.inodes);
                    let before = target.len();
                    if target.last_key_value().is_none_or(|(&lk, _)| {
                        incoming.first_key_value().is_none_or(|(&fk, _)| lk < fk)
                    }) {
                        target.append(&mut incoming);
                    } else {
                        target.extend(incoming);
                    }
                    self.hot_len += target.len() - before;
                }
            }
        }
        self.len = self
            .hot_len
            .saturating_add(self.cold.total_inodes() as usize);
    }

    pub fn iter(&self) -> InodeMapIter<'_> {
        InodeMapIter {
            pages: self.pages.iter(),
            front: None,
            back: None,
            remaining: self.hot_len,
        }
    }

    pub fn keys(&self) -> impl DoubleEndedIterator<Item = &u64> + ExactSizeIterator + '_ {
        self.iter().map(|(k, _)| k)
    }

    pub fn values(&self) -> impl DoubleEndedIterator<Item = &Arc<Inode>> + ExactSizeIterator + '_ {
        self.iter().map(|(_, v)| v)
    }

    pub fn range<R>(&self, range: R) -> InodeMapRange<'_>
    where
        R: RangeBounds<u64>,
    {
        let lo = match range.start_bound() {
            Bound::Unbounded => 0,
            Bound::Included(&s) => s,
            Bound::Excluded(&s) => match s.checked_add(1) {
                Some(v) => v,
                None => return InodeMapRange::empty(),
            },
        };
        let hi = match range.end_bound() {
            Bound::Unbounded => u64::MAX,
            Bound::Included(&e) => e,
            Bound::Excluded(&e) => match e.checked_sub(1) {
                Some(v) => v,
                None => return InodeMapRange::empty(),
            },
        };
        if lo > hi {
            return InodeMapRange::empty();
        }
        let start_page = lo >> INODE_PAGE_SHIFT;
        let end_page = hi >> INODE_PAGE_SHIFT;
        InodeMapRange {
            pages: Some(self.pages.range(start_page..=end_page)),
            front: None,
            back: None,
            lo,
            hi,
        }
    }

    pub fn pages(
        &self,
    ) -> impl DoubleEndedIterator<Item = &Arc<BTreeMap<u64, Arc<Inode>>>> + ExactSizeIterator + '_
    {
        self.pages.values().map(|p| &p.inodes)
    }

    pub fn page(&self, page_id: u64) -> Option<&Arc<BTreeMap<u64, Arc<Inode>>>> {
        self.pages.get(&page_id).map(|p| &p.inodes)
    }

    pub fn page_ids(&self) -> impl DoubleEndedIterator<Item = u64> + ExactSizeIterator + '_ {
        self.pages.keys().copied()
    }

    fn merge_page(&mut self, page_id: u64, mut batch: BTreeMap<u64, Arc<Inode>>) {
        if batch.is_empty() {
            return;
        }
        self.deleted_pages.remove(&page_id);
        let tick = self.next_tick();
        match self.pages.entry(page_id) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                self.hot_len += batch.len();
                slot.insert(HotPage::new_dirty(batch, tick));
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let page = slot.get_mut();
                page.mark_dirty(tick);
                let target = Arc::make_mut(&mut page.inodes);
                let before = target.len();
                if target.last_key_value().is_none_or(|(&lk, _)| {
                    batch.first_key_value().is_none_or(|(&fk, _)| lk < fk)
                }) {
                    target.append(&mut batch);
                } else {
                    target.extend(batch);
                }
                self.hot_len += target.len() - before;
            }
        }
        self.len = self
            .hot_len
            .saturating_add(self.cold.total_inodes() as usize);
    }
}

#[derive(Clone)]
pub struct InodeMapIter<'a> {
    pages: std::collections::btree_map::Iter<'a, u64, HotPage>,
    front: Option<std::collections::btree_map::Iter<'a, u64, Arc<Inode>>>,
    back: Option<std::collections::btree_map::Iter<'a, u64, Arc<Inode>>>,
    remaining: usize,
}

impl<'a> Iterator for InodeMapIter<'a> {
    type Item = (&'a u64, &'a Arc<Inode>);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(front) = &mut self.front {
                if let Some(item) = front.next() {
                    self.remaining -= 1;
                    return Some(item);
                }
                self.front = None;
            }
            if let Some((_, page)) = self.pages.next() {
                self.front = Some(page.inodes.iter());
                continue;
            }
            if let Some(back) = &mut self.back {
                if let Some(item) = back.next() {
                    self.remaining -= 1;
                    return Some(item);
                }
                self.back = None;
            }
            return None;
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl DoubleEndedIterator for InodeMapIter<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(back) = &mut self.back {
                if let Some(item) = back.next_back() {
                    self.remaining -= 1;
                    return Some(item);
                }
                self.back = None;
            }
            if let Some((_, page)) = self.pages.next_back() {
                self.back = Some(page.inodes.iter());
                continue;
            }
            if let Some(front) = &mut self.front {
                if let Some(item) = front.next_back() {
                    self.remaining -= 1;
                    return Some(item);
                }
                self.front = None;
            }
            return None;
        }
    }
}

impl ExactSizeIterator for InodeMapIter<'_> {
    fn len(&self) -> usize {
        self.remaining
    }
}

impl std::iter::FusedIterator for InodeMapIter<'_> {}

pub struct InodeMapIntoIter {
    pages: std::collections::btree_map::IntoIter<u64, HotPage>,
    front: Option<std::collections::btree_map::IntoIter<u64, Arc<Inode>>>,
    back: Option<std::collections::btree_map::IntoIter<u64, Arc<Inode>>>,
    remaining: usize,
}

impl Iterator for InodeMapIntoIter {
    type Item = (u64, Arc<Inode>);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(front) = &mut self.front {
                if let Some(item) = front.next() {
                    self.remaining -= 1;
                    return Some(item);
                }
                self.front = None;
            }
            if let Some((_, page)) = self.pages.next() {
                self.front = Some(Arc::unwrap_or_clone(page.inodes).into_iter());
                continue;
            }
            if let Some(back) = &mut self.back {
                if let Some(item) = back.next() {
                    self.remaining -= 1;
                    return Some(item);
                }
                self.back = None;
            }
            return None;
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl DoubleEndedIterator for InodeMapIntoIter {
    fn next_back(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(back) = &mut self.back {
                if let Some(item) = back.next_back() {
                    self.remaining -= 1;
                    return Some(item);
                }
                self.back = None;
            }
            if let Some((_, page)) = self.pages.next_back() {
                self.back = Some(Arc::unwrap_or_clone(page.inodes).into_iter());
                continue;
            }
            if let Some(front) = &mut self.front {
                if let Some(item) = front.next_back() {
                    self.remaining -= 1;
                    return Some(item);
                }
                self.front = None;
            }
            return None;
        }
    }
}

impl ExactSizeIterator for InodeMapIntoIter {
    fn len(&self) -> usize {
        self.remaining
    }
}

impl std::iter::FusedIterator for InodeMapIntoIter {}

#[derive(Clone)]
pub struct InodeMapRange<'a> {
    pages: Option<std::collections::btree_map::Range<'a, u64, HotPage>>,
    front: Option<std::collections::btree_map::Range<'a, u64, Arc<Inode>>>,
    back: Option<std::collections::btree_map::Range<'a, u64, Arc<Inode>>>,
    lo: u64,
    hi: u64,
}

impl InodeMapRange<'_> {
    fn empty() -> Self {
        Self {
            pages: None,
            front: None,
            back: None,
            lo: 1,
            hi: 0,
        }
    }
}

impl<'a> Iterator for InodeMapRange<'a> {
    type Item = (&'a u64, &'a Arc<Inode>);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(front) = &mut self.front {
                if let Some(item) = front.next() {
                    return Some(item);
                }
                self.front = None;
            }
            if let Some(pages) = &mut self.pages {
                if let Some((_, page)) = pages.next() {
                    self.front = Some(page.inodes.range(self.lo..=self.hi));
                    continue;
                }
                self.pages = None;
            }
            if let Some(back) = &mut self.back {
                if let Some(item) = back.next() {
                    return Some(item);
                }
                self.back = None;
            }
            return None;
        }
    }
}

impl DoubleEndedIterator for InodeMapRange<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(back) = &mut self.back {
                if let Some(item) = back.next_back() {
                    return Some(item);
                }
                self.back = None;
            }
            if let Some(pages) = &mut self.pages {
                if let Some((_, page)) = pages.next_back() {
                    self.back = Some(page.inodes.range(self.lo..=self.hi));
                    continue;
                }
                self.pages = None;
            }
            if let Some(front) = &mut self.front {
                if let Some(item) = front.next_back() {
                    return Some(item);
                }
                self.front = None;
            }
            return None;
        }
    }
}

impl std::iter::FusedIterator for InodeMapRange<'_> {}

impl std::ops::Index<&u64> for InodeMap {
    type Output = Arc<Inode>;

    fn index(&self, ino: &u64) -> &Self::Output {
        self.get(ino).expect("no entry found for inode")
    }
}

impl IntoIterator for InodeMap {
    type Item = (u64, Arc<Inode>);
    type IntoIter = InodeMapIntoIter;

    fn into_iter(self) -> Self::IntoIter {
        InodeMapIntoIter {
            pages: self.pages.into_iter(),
            front: None,
            back: None,
            remaining: self.hot_len,
        }
    }
}

impl<'a> IntoIterator for &'a InodeMap {
    type Item = (&'a u64, &'a Arc<Inode>);
    type IntoIter = InodeMapIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl Extend<(u64, Arc<Inode>)> for InodeMap {
    fn extend<T: IntoIterator<Item = (u64, Arc<Inode>)>>(&mut self, iter: T) {
        let mut active: Option<(u64, BTreeMap<u64, Arc<Inode>>)> = None;
        for (ino, val) in iter {
            let page_id = ino >> INODE_PAGE_SHIFT;
            match &mut active {
                Some((cur_id, batch)) if *cur_id == page_id => {
                    batch.insert(ino, val);
                }
                _ => {
                    if let Some((prev_id, prev_batch)) =
                        active.replace((page_id, BTreeMap::from([(ino, val)])))
                    {
                        self.merge_page(prev_id, prev_batch);
                    }
                }
            }
        }
        if let Some((prev_id, prev_batch)) = active {
            self.merge_page(prev_id, prev_batch);
        }
    }
}

impl FromIterator<(u64, Arc<Inode>)> for InodeMap {
    fn from_iter<T: IntoIterator<Item = (u64, Arc<Inode>)>>(iter: T) -> Self {
        let mut map = Self::new();
        map.extend(iter);
        map
    }
}

impl<const N: usize> From<[(u64, Arc<Inode>); N]> for InodeMap {
    fn from(items: [(u64, Arc<Inode>); N]) -> Self {
        Self::from_iter(items)
    }
}

impl From<BTreeMap<u64, Arc<Inode>>> for InodeMap {
    fn from(map: BTreeMap<u64, Arc<Inode>>) -> Self {
        Self::from_iter(map)
    }
}

impl Serialize for InodeMap {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.hot_len))?;
        for (ino, inode) in self.iter() {
            map.serialize_entry(ino, inode)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for InodeMap {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct InodeMapVisitor;

        impl<'de> serde::de::Visitor<'de> for InodeMapVisitor {
            type Value = InodeMap;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a map of inode numbers to inodes")
            }

            fn visit_map<M>(self, mut access: M) -> std::result::Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut map = InodeMap::new();
                let mut active: Option<(u64, BTreeMap<u64, Arc<Inode>>)> = None;
                while let Some((ino, inode)) = access.next_entry::<u64, Arc<Inode>>()? {
                    let page_id = ino >> INODE_PAGE_SHIFT;
                    match &mut active {
                        Some((cur_id, batch)) if *cur_id == page_id => {
                            batch.insert(ino, inode);
                        }
                        _ => {
                            if let Some((prev_id, prev_batch)) =
                                active.replace((page_id, BTreeMap::from([(ino, inode)])))
                            {
                                map.merge_page(prev_id, prev_batch);
                            }
                        }
                    }
                }
                if let Some((prev_id, prev_batch)) = active {
                    map.merge_page(prev_id, prev_batch);
                }
                Ok(map)
            }
        }

        deserializer.deserialize_map(InodeMapVisitor)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Tree {
    pub root: u64,
    pub next_ino: u64,
    pub generation: u64,
    pub inodes: InodeMap,
}
impl Tree {
    pub fn new() -> Self {
        let root = Inode::new(1, Kind::Dir, 0o755, &Identity::root());
        Self {
            root: 1,
            next_ino: 2,
            generation: 1,
            inodes: InodeMap::from([(1, Arc::new(root))]),
        }
    }
}
impl Default for Tree {
    fn default() -> Self {
        Self::new()
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub name: String,
    pub path: String,
    pub created_ns: u64,
    pub root: u64,
    /// Shared with every later checkpoint capture: cloning the snapshot table
    /// then copies one `Arc` per snapshot instead of one full inode map.
    pub tree: Arc<Tree>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackedLocation {
    pub pack: String,
    pub offset: u32,
    pub len: u32,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub schema: u32,
    pub tree: Tree,
    pub snapshots: BTreeMap<String, Snapshot>,
    #[serde(default)]
    pub quotas: BTreeMap<u64, u64>,
    #[serde(default)]
    pub list_limits: BTreeMap<u64, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) pack_locations: BTreeMap<String, PackedLocation>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub memory_bytes: u64,
    pub hot_bytes: u64,
    pub inflight_bytes: u64,
    pub metadata_bytes: u64,
    pub disk_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_physical_bytes: Option<u64>,
    /// Bounded foreground wait for one local-disk staging write (A05 server
    /// dual path). The write path hands the atomic staging write to a
    /// background lane outside the metadata lock and waits at most this long;
    /// on expiry the write fails retryably (EAGAIN) instead of stalling on a
    /// suspended or very slow data disk. Healthy disks complete far inside
    /// the bound, so the happy path is unchanged. Server default: 2000 ms.
    #[serde(default = "default_stage_timeout_ms")]
    pub stage_timeout_ms: u64,
    pub logical_bytes: u64,
    pub max_inodes: usize,
    pub max_handles: usize,
    pub max_snapshots: usize,
    pub list_entries: usize,
    pub max_request_bytes: usize,
    #[serde(default)]
    pub packed_overwrites: bool,
    #[serde(default)]
    pub grouped_overwrites: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub compact_group_overwrites: bool,
    #[serde(default)]
    pub page_overwrites: bool,
    #[serde(default)]
    pub checkpoint_group_packs: bool,
    #[serde(default)]
    pub checkpoint_compression: bool,
    #[serde(default)]
    pub checkpoint_page_deltas: bool,
    #[serde(default)]
    pub volatile_packed_writes: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub volatile_raw_extents: bool,
    /// Read-time local chunk verification. Default `true` keeps the historical
    /// full-chunk SHA-256 on every local read (compat). The performance profile
    /// sets `false`: local objects were verified when materialized, so hot and
    /// local-disk reads skip hashing. Remote (BOS) materialization is always
    /// verified once regardless of this flag.
    /// Admission v2 tier 2 (reject bound): the oldest un-durable generation
    /// older than this backpressures new mutations (EAGAIN/EBUSY) until a
    /// checkpoint publishes. Doubles as the crash-loss bound promised to
    /// clients; the server plumbs its resolved
    /// `admission.dirty_reject_ms` (or the `admission.dirty_age_ms`
    /// compatibility alias) here so one knob drives both gates.
    #[serde(default = "default_admission_dirty_age_ms")]
    pub admission_dirty_age_ms: u64,
    /// Admission v2 tier 2 (warn bound): the oldest un-durable generation
    /// older than this is counted in `fs.dirty_warn_total()` and logged, but
    /// never rejects. Must not exceed the reject bound to be observable;
    /// when it does, the reject tier fires first and the warn tier stays
    /// silent (the historical compatibility behavior).
    #[serde(default = "default_admission_dirty_warn_ms")]
    pub admission_dirty_warn_ms: u64,
    /// Admission v2 tier 1 (main gate): bytes of the in-flight persist —
    /// capture-frozen change bytes plus segment PUTs, estimated as the sum of
    /// changed-segment bytes — above this bound reject new mutations. The
    /// default (`0`) resolves to `memory_bytes / 4`; the existing
    /// `used_bytes <= memory_bytes` budget admission is unchanged.
    #[serde(default)]
    pub admission_pending_bytes: u64,
    /// Segmented checkpoint format v2 (manifest + content-addressed
    /// `metadata/seg/<sha>` inode-range segments). Off keeps the v1
    /// single-object format; switching on is a restart-scoped decision
    /// documented in config/README.md and prd/checkpoint-segmented-v2.md.
    #[serde(default)]
    pub checkpoint_segmented: bool,
    /// Target inode count per segment (v2 only).
    #[serde(default = "default_checkpoint_segment_inodes")]
    pub checkpoint_segment_inodes: u64,
    /// Segment encode/upload workers; 0 resolves to min(8, upload lanes).
    #[serde(default)]
    pub checkpoint_segment_parallel: u64,
    #[serde(default = "default_verify_reads")]
    pub verify_reads: bool,
    /// Rename-over/unlink zombie grace (ms). When a replaced or unlinked
    /// inode loses its last link and handle, the server keeps it openable by
    /// inode for this long so overlay copy-up and writeback can reopen it.
    /// 0 keeps the historical immediate reap (core default); the server sets
    /// its own policy (default 120 s).
    #[serde(default)]
    pub zombie_grace_ms: u64,
    /// Enable 2-tier hot/cold paged metadata (`DTFSC003` checkpoints, inline
    /// `Inode::packed_chunks`, bounded non-authoritative `pack_index` LRU,
    /// bounded `DurableChunks` dedup window, O(dirty_pages) incremental persist).
    #[serde(default)]
    pub cold_metadata_enabled: bool,
    /// Cap on hot resident 4096-inode pages in RAM (`0` = unlimited). When > 0,
    /// clean persisted pages (except page 0) evict to the compact L1->L0 cold
    /// directory and fault on demand.
    #[serde(default)]
    pub hot_inode_pages_max: usize,
    /// BOS cold metadata storage budget in bytes (`0` = unlimited), decoupled
    /// from the in-memory `metadata_bytes` RAM budget.
    #[serde(default)]
    pub metadata_store_bytes: u64,
    /// Maximum hot durable-chunk dedup window entries (`0` = legacy full set;
    /// when > 0 or `cold_metadata_enabled`, bounds `DurableChunks` hot dedup
    /// cache to `durable_dedup_window_max.max(262_144)` entries).
    #[serde(default)]
    pub durable_dedup_window_max: usize,
}

fn default_admission_dirty_age_ms() -> u64 {
    30_000
}
fn default_admission_dirty_warn_ms() -> u64 {
    30_000
}
fn default_checkpoint_segment_inodes() -> u64 {
    262_144
}
fn default_stage_timeout_ms() -> u64 {
    crate::storage::DEFAULT_STAGE_TIMEOUT_MS
}
fn default_verify_reads() -> bool {
    true
}

fn is_false(value: &bool) -> bool {
    !value
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            memory_bytes: 512 << 20,
            hot_bytes: 128 << 20,
            inflight_bytes: 64 << 20,
            metadata_bytes: 128 << 20,
            disk_bytes: 16 << 30,
            disk_physical_bytes: None,
            stage_timeout_ms: default_stage_timeout_ms(),
            logical_bytes: 64 << 30,
            max_inodes: 100000,
            max_handles: 8192,
            max_snapshots: 128,
            list_entries: 100000,
            max_request_bytes: 8 << 20,
            // UC-031 T9 vs C12: the compat default profile keeps the legacy
            // write paths unchanged. Performance profiles enable page/group
            // overwrite explicitly (see config/server.performance.json) --
            // without them a 4 KiB overwrite materializes the whole 1 MiB
            // extent (256x amplification, see doc/audit/core-chunks-audit.md).
            packed_overwrites: false,
            grouped_overwrites: false,
            compact_group_overwrites: false,
            page_overwrites: false,
            checkpoint_group_packs: false,
            checkpoint_compression: false,
            checkpoint_page_deltas: false,
            volatile_packed_writes: false,
            volatile_raw_extents: false,
            admission_dirty_age_ms: default_admission_dirty_age_ms(),
            admission_dirty_warn_ms: default_admission_dirty_warn_ms(),
            admission_pending_bytes: 0,
            checkpoint_segmented: false,
            checkpoint_segment_inodes: default_checkpoint_segment_inodes(),
            checkpoint_segment_parallel: 0,
            verify_reads: true,
            zombie_grace_ms: 0,
            cold_metadata_enabled: false,
            hot_inode_pages_max: 0,
            metadata_store_bytes: 0,
            durable_dedup_window_max: 0,
        }
    }
}
impl Limits {
    /// True when the two-tier cold metadata engine (`DTFSC003`) is active.
    pub fn cold_mode(&self) -> bool {
        self.cold_metadata_enabled || self.hot_inode_pages_max > 0
    }

    /// Bounded `DurableChunks` hot dedup window cap when cold metadata or
    /// explicit dedup window bounding is enabled.
    pub fn effective_durable_dedup_window(&self) -> Option<usize> {
        if self.cold_mode() || self.durable_dedup_window_max > 0 {
            Some(self.durable_dedup_window_max.max(262_144))
        } else {
            None
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !(16..=16_777_216).contains(&self.checkpoint_segment_inodes) {
            return Err(Error::new(
                libc::EINVAL,
                "checkpoint segment inodes must be 16..=16777216",
            ));
        }
        if self.checkpoint_segment_parallel > 32 {
            return Err(Error::new(
                libc::EINVAL,
                "checkpoint segment parallel must be 0..=32",
            ));
        }
        if !(1..=600_000).contains(&self.admission_dirty_age_ms) {
            return Err(Error::new(
                libc::EINVAL,
                "admission dirty age must be 1..=600000 ms",
            ));
        }
        if !(1..=600_000).contains(&self.admission_dirty_warn_ms) {
            return Err(Error::new(
                libc::EINVAL,
                "admission dirty warn age must be 1..=600000 ms",
            ));
        }
        if self.admission_pending_bytes > self.memory_bytes {
            return Err(Error::new(
                libc::EINVAL,
                "admission pending bytes must fit the memory budget",
            ));
        }
        if self.checkpoint_group_packs && !self.grouped_overwrites {
            return Err(Error::new(
                libc::EINVAL,
                "checkpoint group packs require grouped overwrites",
            ));
        }
        if self.grouped_overwrites && !self.packed_overwrites {
            return Err(Error::new(
                libc::EINVAL,
                "grouped overwrites require packed overwrites",
            ));
        }
        if self.compact_group_overwrites
            && (!self.packed_overwrites
                || !self.grouped_overwrites
                || !self.checkpoint_group_packs
                || self.page_overwrites)
        {
            return Err(Error::new(
                libc::EINVAL,
                "group compaction requires packed grouped overwrites and checkpoint group packs with page overwrites disabled",
            ));
        }
        if self.page_overwrites && !self.grouped_overwrites {
            return Err(Error::new(
                libc::EINVAL,
                "page overwrites require grouped overwrites",
            ));
        }
        if self.checkpoint_page_deltas && !self.page_overwrites {
            return Err(Error::new(
                libc::EINVAL,
                "checkpoint page deltas require page overwrites",
            ));
        }
        if self.volatile_packed_writes && !self.packed_overwrites {
            return Err(Error::new(
                libc::EINVAL,
                "volatile packed writes require packed overwrites",
            ));
        }
        let used = self
            .hot_bytes
            .checked_add(self.inflight_bytes)
            .and_then(|n| n.checked_add(self.metadata_bytes))
            .ok_or_else(|| Error::new(libc::EINVAL, "budget overflow"))?;
        if used >= self.memory_bytes
            || self.max_request_bytes > self.inflight_bytes as usize
            || self.max_inodes < 2
            || self.list_entries == 0
            || self.hot_bytes < CHUNK as u64
            || self.disk_physical_bytes == Some(0)
        {
            return Err(Error::new(
                libc::EINVAL,
                "invalid memory or capacity budget",
            ));
        }
        if self.checkpoint_compression
            && self.memory_bytes - used < crate::checkpoint_codec::MEMORY_HEADROOM_BYTES
        {
            return Err(Error::new(
                libc::EINVAL,
                "checkpoint compression requires reserved memory headroom",
            ));
        }
        if self.zombie_grace_ms > 600_000 {
            return Err(Error::new(
                libc::EINVAL,
                "zombie_grace_ms must be 0..=600000",
            ));
        }
        if !(1..=600_000).contains(&self.stage_timeout_ms) {
            return Err(Error::new(
                libc::EINVAL,
                "stage_timeout_ms must be 1..=600000",
            ));
        }
        if self.checkpoint_page_deltas
            && self.memory_bytes - used < crate::fs::CHECKPOINT_DELTA_HEADROOM_BYTES
        {
            return Err(Error::new(
                libc::EINVAL,
                "checkpoint page deltas require reserved memory headroom",
            ));
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn acl_named_user_respects_mask() {
        let a = Acl {
            group_permissions: None,
            owner: 1,
            group: 2,
            mode: 0o640,
            users: BTreeMap::from([(3, 7)]),
            groups: BTreeMap::new(),
        };
        let u = Identity {
            uid: 3,
            gid: 9,
            groups: vec![],
        };
        assert!(a.check(&u, 4).is_ok());
        assert!(a.check(&u, 2).is_err());
    }
    #[test]
    fn budgets_reject_overflow() {
        let mut l = Limits::default();
        l.hot_bytes = u64::MAX;
        assert!(l.validate().is_err());
    }
    #[test]
    fn stage_timeout_defaults_and_bounds_are_enforced() {
        let limits = Limits::default();
        assert_eq!(limits.stage_timeout_ms, crate::storage::DEFAULT_STAGE_TIMEOUT_MS);
        assert_eq!(limits.stage_timeout_ms, 2_000);
        let mut limits = Limits::default();
        limits.stage_timeout_ms = 0;
        assert_eq!(limits.validate().unwrap_err().code, libc::EINVAL);
        limits.stage_timeout_ms = 600_001;
        assert_eq!(limits.validate().unwrap_err().code, libc::EINVAL);
        limits.stage_timeout_ms = 600_000;
        assert!(limits.validate().is_ok());
    }
    #[test]
    fn stage_timeout_serialization_defaults_when_absent() {
        // Existing server configs (limits without the new key) keep parsing.
        let limits: Limits = serde_json::from_value(serde_json::json!({
            "memory_bytes": 1u64 << 30,
            "hot_bytes": 128u64 << 20,
            "inflight_bytes": 64u64 << 20,
            "metadata_bytes": 128u64 << 20,
            "disk_bytes": 1u64 << 30,
            "logical_bytes": 1u64 << 30,
            "max_inodes": 100000,
            "max_handles": 8192,
            "max_snapshots": 128,
            "list_entries": 100000,
            "max_request_bytes": 8u64 << 20,
        }))
        .unwrap();
        assert_eq!(limits.stage_timeout_ms, 2_000);
        let round_trip: Limits =
            serde_json::from_value(serde_json::to_value(&limits).unwrap()).unwrap();
        assert_eq!(round_trip.stage_timeout_ms, 2_000);
    }

    fn make_inode(ino: u64, name: &str) -> Arc<Inode> {
        let mut node = Inode::new(ino, Kind::File, 0o644, &Identity::root());
        node.name = name.to_owned();
        node.stat.size = ino * 7;
        Arc::new(node)
    }

    #[test]
    fn inode_map_cow_clone_isolation_and_empty_page_cleanup() {
        let mut map = InodeMap::new();
        assert!(map.is_empty());
        assert_eq!(map.len(), 0);
        assert_eq!(map.page_count(), 0);

        // Populate across 4 distinct 4096-inode pages: 0, 1, 2, 100.
        let keys = [1u64, 4095, 4096, 4097, 8192, 409_600];
        for &k in &keys {
            assert!(map.insert(k, make_inode(k, &format!("f{k}"))).is_none());
        }
        assert_eq!(map.len(), keys.len());
        assert_eq!(map.page_count(), 4);
        assert_eq!(map.first_key_value().map(|(&k, _)| k), Some(1));
        assert_eq!(map.last_key_value().map(|(&k, _)| k), Some(409_600));

        // Clone shares every underlying page Arc pointer.
        let snap = map.clone();
        assert_eq!(map, snap);
        for page_id in [0u64, 1, 2, 100] {
            assert!(Arc::ptr_eq(
                map.page(page_id).unwrap(),
                snap.page(page_id).unwrap()
            ));
        }

        // Lookup/miss on get_mut and remove must NOT COW-clone shared pages.
        assert!(map.get_mut(&2).is_none());
        assert!(map.remove(&2).is_none());
        assert!(Arc::ptr_eq(map.page(0).unwrap(), snap.page(0).unwrap()));

        // Mutating one inode in page 1 splits ONLY page 1; pages 0, 2, 100 remain shared.
        Arc::make_mut(map.get_mut(&4096).unwrap()).name = "mutated".to_owned();
        assert_ne!(map, snap);
        assert!(!Arc::ptr_eq(map.page(1).unwrap(), snap.page(1).unwrap()));
        assert!(Arc::ptr_eq(map.page(0).unwrap(), snap.page(0).unwrap()));
        assert!(Arc::ptr_eq(map.page(2).unwrap(), snap.page(2).unwrap()));
        assert!(Arc::ptr_eq(map.page(100).unwrap(), snap.page(100).unwrap()));
        assert_eq!(map[&4096].name, "mutated");
        assert_eq!(snap[&4096].name, "f4096");

        // Removing the sole inode in page 2 drops that page completely.
        assert!(map.remove(&8192).is_some());
        assert_eq!(map.len(), keys.len() - 1);
        assert_eq!(map.page_count(), 3);
        assert!(map.page(2).is_none());
        assert!(snap.contains_key(&8192));

        // retain() drops pages that become empty and keeps len exact.
        map.retain(|&ino, _| ino < 4096);
        assert_eq!(map.len(), 2);
        assert_eq!(map.page_count(), 1);
        assert_eq!(map.keys().copied().collect::<Vec<_>>(), vec![1, 4095]);

        map.clear();
        assert!(map.is_empty());
        assert_eq!(map.page_count(), 0);
        assert_eq!(snap.len(), keys.len());
    }

    #[test]
    fn inode_map_iter_range_double_ended_and_bulk_ops_match_btreemap() {
        let mut flat = BTreeMap::new();
        let mut paged = InodeMap::new();
        // Mix ascending, descending, boundary, and sparse keys across 6 pages.
        for ino in [
            0u64, 1, 4094, 4095, 4096, 4097, 8191, 8192, 12_288, 12_289, 20_480, 20_481,
        ]
        .into_iter()
        .rev()
        {
            let node = make_inode(ino, &format!("n{ino}"));
            flat.insert(ino, node.clone());
            paged.insert(ino, node);
        }

        assert_eq!(
            paged.iter().map(|(&k, _)| k).collect::<Vec<_>>(),
            flat.iter().map(|(&k, _)| k).collect::<Vec<_>>()
        );
        assert_eq!(
            paged.iter().rev().map(|(&k, _)| k).collect::<Vec<_>>(),
            flat.iter().rev().map(|(&k, _)| k).collect::<Vec<_>>()
        );

        // Interleaved front/back double-ended iteration on both iter() and into_iter().
        let mut it = paged.iter();
        let mut fit = flat.iter();
        let mut step = 0;
        loop {
            assert_eq!(it.len(), fit.len());
            let (a, b) = if step % 2 == 0 {
                (it.next().map(|(&k, _)| k), fit.next().map(|(&k, _)| k))
            } else {
                (
                    it.next_back().map(|(&k, _)| k),
                    fit.next_back().map(|(&k, _)| k),
                )
            };
            assert_eq!(a, b);
            if a.is_none() {
                break;
            }
            step += 1;
        }

        let mut owned_it = paged.clone().into_iter();
        let mut flat_owned_it = flat.clone().into_iter();
        step = 0;
        loop {
            assert_eq!(owned_it.len(), flat_owned_it.len());
            let (a, b) = if step % 2 == 0 {
                (
                    owned_it.next().map(|(k, _)| k),
                    flat_owned_it.next().map(|(k, _)| k),
                )
            } else {
                (
                    owned_it.next_back().map(|(k, _)| k),
                    flat_owned_it.next_back().map(|(k, _)| k),
                )
            };
            assert_eq!(a, b);
            if a.is_none() {
                break;
            }
            step += 1;
        }

        // Range queries including page boundaries, unbounded, excluded, and empty bounds.
        assert_eq!(
            paged.range(4095..8192).map(|(&k, _)| k).collect::<Vec<_>>(),
            flat.range(4095..8192).map(|(&k, _)| k).collect::<Vec<_>>()
        );
        assert_eq!(
            paged
                .range(4095..=8192)
                .rev()
                .map(|(&k, _)| k)
                .collect::<Vec<_>>(),
            flat.range(4095..=8192)
                .rev()
                .map(|(&k, _)| k)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            paged.range(8192..).map(|(&k, _)| k).collect::<Vec<_>>(),
            flat.range(8192..).map(|(&k, _)| k).collect::<Vec<_>>()
        );
        assert_eq!(
            paged.range(..4096).map(|(&k, _)| k).collect::<Vec<_>>(),
            flat.range(..4096).map(|(&k, _)| k).collect::<Vec<_>>()
        );
        assert!(paged.range(5000..5000).next().is_none());
        assert!(paged.range((Bound::Excluded(u64::MAX), Bound::Unbounded)).next().is_none());
        assert!(paged.range((Bound::Unbounded, Bound::Excluded(0))).next().is_none());
        assert_eq!(
            paged
                .range((Bound::Excluded(4095), Bound::Excluded(12_289)))
                .map(|(&k, _)| k)
                .collect::<Vec<_>>(),
            vec![4096, 4097, 8191, 8192, 12_288]
        );

        // append() across overlapping and disjoint pages.
        let mut left = InodeMap::from_iter([
            (1, make_inode(1, "l1")),
            (4095, make_inode(4095, "l4095")),
            (4096, make_inode(4096, "old")),
        ]);
        let mut right = InodeMap::from_iter([
            (4096, make_inode(4096, "new")),
            (4097, make_inode(4097, "r4097")),
            (16_384, make_inode(16_384, "r16384")),
        ]);
        left.append(&mut right);
        assert!(right.is_empty());
        assert_eq!(left.page_count(), 3);
        assert_eq!(left.len(), 5);
        assert_eq!(left[&4096].name, "new");
        assert_eq!(
            left.keys().copied().collect::<Vec<_>>(),
            vec![1, 4095, 4096, 4097, 16_384]
        );
    }

    #[test]
    fn inode_map_serde_and_checkpoint_codec_byte_identical_to_btreemap() {
        #[derive(Serialize, Deserialize)]
        struct LegacyTree {
            root: u64,
            next_ino: u64,
            generation: u64,
            inodes: BTreeMap<u64, Arc<Inode>>,
        }

        let mut flat = BTreeMap::new();
        let mut paged = InodeMap::new();
        for ino in [1u64, 2, 4095, 4096, 4097, 8192, 20_000] {
            let mut node = Inode::new(ino, if ino == 1 { Kind::Dir } else { Kind::File }, 0o644, &Identity::root());
            node.name = format!("entry-{ino}");
            node.stat.size = ino * 13;
            let arc = Arc::new(node);
            flat.insert(ino, arc.clone());
            paged.insert(ino, arc);
        }

        let legacy = LegacyTree {
            root: 1,
            next_ino: 20_001,
            generation: 42,
            inodes: flat.clone(),
        };
        let modern = Tree {
            root: 1,
            next_ino: 20_001,
            generation: 42,
            inodes: paged.clone(),
        };

        // 1. Plain JSON bytes are byte-for-byte identical.
        let legacy_json = serde_json::to_vec(&legacy).unwrap();
        let modern_json = serde_json::to_vec(&modern).unwrap();
        assert_eq!(legacy_json, modern_json);

        // 2. Compressed checkpoint_codec v1 envelopes are byte-for-byte identical.
        let legacy_z = crate::checkpoint_codec::encode(&legacy, 1 << 20).unwrap();
        let modern_z = crate::checkpoint_codec::encode(&modern, 1 << 20).unwrap();
        assert_eq!(legacy_z, modern_z);

        // 3. Cross-deserialization both ways (legacy -> modern, modern -> legacy, and via serde_json::Value).
        let decoded_modern: Tree = crate::checkpoint_codec::decode(&legacy_z, 1 << 20).unwrap();
        assert_eq!(decoded_modern.inodes, paged);
        assert_eq!(decoded_modern.inodes.page_count(), 4);

        let decoded_legacy: LegacyTree = crate::checkpoint_codec::decode(&modern_z, 1 << 20).unwrap();
        assert_eq!(decoded_legacy.inodes, flat);

        let val = serde_json::to_value(&legacy).unwrap();
        let from_val: Tree = serde_json::from_value(val).unwrap();
        assert_eq!(from_val.inodes, paged);
    }
}
