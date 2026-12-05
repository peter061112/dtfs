use crate::{now_ns, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ops::{Bound, RangeBounds},
    sync::Arc,
};
pub const CHUNK: usize = 1024 * 1024;
pub const INODE_PAGE_SHIFT: u32 = 12;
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
/// Copy-on-write 4096-inode paged map backing `Tree.inodes`.
///
/// Cloning clones only the outer `page_id -> Arc<BTreeMap<u64, Arc<Inode>>>`
/// table (~4,150 `Arc` clones at 17M inodes: ~50 us vs ~3.5 s for a flat
/// `BTreeMap` clone). Mutating one inode copies at most its single 4096-entry
/// page via `Arc::make_mut` when shared with a frozen checkpoint or snapshot.
///
/// Serde representation is a flat `{ino: Inode, ...}` map in ascending `u64`
/// order, byte-for-byte identical to `BTreeMap<u64, Arc<Inode>>`.
#[derive(Clone, Debug, Default)]
pub struct InodeMap {
    pages: BTreeMap<u64, Arc<BTreeMap<u64, Arc<Inode>>>>,
    len: usize,
}

impl PartialEq for InodeMap {
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len || self.pages.len() != other.pages.len() {
            return false;
        }
        self.pages
            .iter()
            .zip(other.pages.iter())
            .all(|((ka, pa), (kb, pb))| ka == kb && (Arc::ptr_eq(pa, pb) || pa == pb))
    }
}

impl Eq for InodeMap {}

impl InodeMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    pub fn get(&self, ino: &u64) -> Option<&Arc<Inode>> {
        let page_id = *ino >> INODE_PAGE_SHIFT;
        self.pages.get(&page_id).and_then(|page| page.get(ino))
    }

    pub fn get_mut(&mut self, ino: &u64) -> Option<&mut Arc<Inode>> {
        let page_id = *ino >> INODE_PAGE_SHIFT;
        let page = self.pages.get_mut(&page_id)?;
        if !page.contains_key(ino) {
            return None;
        }
        Arc::make_mut(page).get_mut(ino)
    }

    pub fn contains_key(&self, ino: &u64) -> bool {
        self.get(ino).is_some()
    }

    pub fn insert(&mut self, ino: u64, val: Arc<Inode>) -> Option<Arc<Inode>> {
        let page_id = ino >> INODE_PAGE_SHIFT;
        let page = self
            .pages
            .entry(page_id)
            .or_insert_with(|| Arc::new(BTreeMap::new()));
        let prev = Arc::make_mut(page).insert(ino, val);
        if prev.is_none() {
            self.len += 1;
        }
        prev
    }

    pub fn remove(&mut self, ino: &u64) -> Option<Arc<Inode>> {
        let page_id = *ino >> INODE_PAGE_SHIFT;
        let page = self.pages.get_mut(&page_id)?;
        if !page.contains_key(ino) {
            return None;
        }
        let removed = Arc::make_mut(page).remove(ino)?;
        self.len -= 1;
        if page.is_empty() {
            self.pages.remove(&page_id);
        }
        Some(removed)
    }

    pub fn clear(&mut self) {
        self.pages.clear();
        self.len = 0;
    }

    pub fn first_key_value(&self) -> Option<(&u64, &Arc<Inode>)> {
        self.pages
            .first_key_value()
            .and_then(|(_, page)| page.first_key_value())
    }

    pub fn last_key_value(&self) -> Option<(&u64, &Arc<Inode>)> {
        self.pages
            .last_key_value()
            .and_then(|(_, page)| page.last_key_value())
    }

    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&u64, &mut Arc<Inode>) -> bool,
    {
        let mut new_len = 0usize;
        self.pages.retain(|_, page| {
            let map = Arc::make_mut(page);
            map.retain(|k, v| f(k, v));
            new_len += map.len();
            !map.is_empty()
        });
        self.len = new_len;
    }

    pub fn append(&mut self, other: &mut Self) {
        if other.is_empty() {
            return;
        }
        let other_pages = std::mem::take(&mut other.pages);
        other.len = 0;
        for (page_id, other_page) in other_pages {
            if other_page.is_empty() {
                continue;
            }
            match self.pages.entry(page_id) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    self.len += other_page.len();
                    slot.insert(other_page);
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    let mut incoming = Arc::unwrap_or_clone(other_page);
                    let target = Arc::make_mut(slot.get_mut());
                    let before = target.len();
                    if target.last_key_value().is_none_or(|(&lk, _)| {
                        incoming.first_key_value().is_none_or(|(&fk, _)| lk < fk)
                    }) {
                        target.append(&mut incoming);
                    } else {
                        target.extend(incoming);
                    }
                    self.len += target.len() - before;
                }
            }
        }
    }

    pub fn iter(&self) -> InodeMapIter<'_> {
        InodeMapIter {
            pages: self.pages.iter(),
            front: None,
            back: None,
            remaining: self.len,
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
        self.pages.values()
    }

    pub fn page(&self, page_id: u64) -> Option<&Arc<BTreeMap<u64, Arc<Inode>>>> {
        self.pages.get(&page_id)
    }

    pub fn page_ids(&self) -> impl DoubleEndedIterator<Item = u64> + ExactSizeIterator + '_ {
        self.pages.keys().copied()
    }

    fn merge_page(&mut self, page_id: u64, mut batch: BTreeMap<u64, Arc<Inode>>) {
        if batch.is_empty() {
            return;
        }
        match self.pages.entry(page_id) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                self.len += batch.len();
                slot.insert(Arc::new(batch));
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let target = Arc::make_mut(slot.get_mut());
                let before = target.len();
                if target.last_key_value().is_none_or(|(&lk, _)| {
                    batch.first_key_value().is_none_or(|(&fk, _)| lk < fk)
                }) {
                    target.append(&mut batch);
                } else {
                    target.extend(batch);
                }
                self.len += target.len() - before;
            }
        }
    }
}

#[derive(Clone)]
pub struct InodeMapIter<'a> {
    pages: std::collections::btree_map::Iter<'a, u64, Arc<BTreeMap<u64, Arc<Inode>>>>,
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
                self.front = Some(page.iter());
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
                self.back = Some(page.iter());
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
    pages: std::collections::btree_map::IntoIter<u64, Arc<BTreeMap<u64, Arc<Inode>>>>,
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
                self.front = Some(Arc::unwrap_or_clone(page).into_iter());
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
                self.back = Some(Arc::unwrap_or_clone(page).into_iter());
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
    pages: Option<std::collections::btree_map::Range<'a, u64, Arc<BTreeMap<u64, Arc<Inode>>>>>,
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
                    self.front = Some(page.range(self.lo..=self.hi));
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
                    self.back = Some(page.range(self.lo..=self.hi));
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
            remaining: self.len,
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
        let mut map = serializer.serialize_map(Some(self.len))?;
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
pub(crate) struct PackedLocation {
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
        }
    }
}
impl Limits {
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
