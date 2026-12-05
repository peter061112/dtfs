//! 64-shard high-concurrency metadata cache & per-inode async barrier table.
//!
//! Design invariants:
//! - 64 independent `std::sync::RwLock` shards (`ino & 63` / `parent_ino & 63`):
//!   eliminates the legacy global `Arc<Mutex<Core>>` bottleneck.
//! - No `std::sync::RwLock` guard is EVER held across an `.await` point.
//! - Per-inode async barrier (`Arc<tokio::sync::Mutex<()>>`) is cloned under a
//!   brief sync read/write lock and awaited OUTSIDE the shard lock — acquired
//!   ONLY on ordering barriers (`truncate`, `fallocate`, `clone`, `fsync`),
//!   never on hot `read`/`write`/`getattr`.
//! - Bounded entry caps per shard prevent unbounded RSS growth under millions
//!   of files.

use dtfs_client::{FileStat, XATTR_HINT_NONE, XATTR_HINT_PRESENT};
use dtfs_core::model::DIGEST_XATTR;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

/// Number of independent shards for both inode and directory caches.
pub const META_CACHE_SHARDS: usize = 64;

/// Maximum cached symlink targets across all 64 shards (`512` per shard, ~5 MiB cap).
/// The Linux kernel already caches symlink targets in dcache/icache via `FUSE_CACHE_SYMLINKS`.
pub const MAX_SYMLINK_CACHE_ENTRIES: usize = 32_768;
pub const MAX_SYMLINK_CACHE_PER_SHARD: usize = MAX_SYMLINK_CACHE_ENTRIES / META_CACHE_SHARDS;

/// Maximum tracked per-directory mutation generation entries per shard before epoch rollover.
const DIR_MUTATION_GEN_CAP_PER_SHARD: usize = 2048;

static MONOTONIC_EPOCH: OnceLock<Instant> = OnceLock::new();

#[inline]
pub(crate) fn monotonic_now_us() -> u64 {
    let epoch = MONOTONIC_EPOCH.get_or_init(Instant::now);
    Instant::now().saturating_duration_since(*epoch).as_micros() as u64
}

#[inline]
pub(crate) fn instant_to_epoch_us(t: Instant) -> u64 {
    let epoch = MONOTONIC_EPOCH.get_or_init(Instant::now);
    t.saturating_duration_since(*epoch).as_micros() as u64
}

#[inline]
pub(crate) fn duration_to_ttl_ms(ttl: Duration) -> u32 {
    if ttl.is_zero() {
        0
    } else {
        (ttl.as_millis() as u64).clamp(1, u32::MAX as u64) as u32
    }
}

/// Compact `CompactStat::kind` discriminator values (zero heap `String` allocation).
pub const STAT_KIND_UNKNOWN: u8 = 0;
pub const STAT_KIND_FILE: u8 = 1;
pub const STAT_KIND_DIR: u8 = 2;
pub const STAT_KIND_SYMLINK: u8 = 3;
pub const STAT_KIND_FIFO: u8 = 4;
pub const STAT_KIND_SOCKET: u8 = 5;
pub const STAT_KIND_CHAR: u8 = 6;
pub const STAT_KIND_BLOCK: u8 = 7;

#[inline]
pub fn stat_kind_from_str(kind: &str) -> u8 {
    match kind {
        "file" => STAT_KIND_FILE,
        "dir" => STAT_KIND_DIR,
        "symlink" => STAT_KIND_SYMLINK,
        "fifo" => STAT_KIND_FIFO,
        "socket" => STAT_KIND_SOCKET,
        "char" => STAT_KIND_CHAR,
        "block" => STAT_KIND_BLOCK,
        _ => STAT_KIND_UNKNOWN,
    }
}

#[inline]
pub fn stat_kind_to_str(kind: u8) -> &'static str {
    match kind {
        STAT_KIND_FILE => "file",
        STAT_KIND_DIR => "dir",
        STAT_KIND_SYMLINK => "symlink",
        STAT_KIND_FIFO => "fifo",
        STAT_KIND_SOCKET => "socket",
        STAT_KIND_CHAR => "char",
        STAT_KIND_BLOCK => "block",
        _ => "",
    }
}

#[inline]
pub fn stat_kind_to_ifmt(kind: u8) -> u32 {
    match kind {
        STAT_KIND_FILE => libc::S_IFREG,
        STAT_KIND_DIR => libc::S_IFDIR,
        STAT_KIND_SYMLINK => libc::S_IFLNK,
        STAT_KIND_FIFO => libc::S_IFIFO,
        STAT_KIND_SOCKET => libc::S_IFSOCK,
        STAT_KIND_CHAR => libc::S_IFCHR,
        STAT_KIND_BLOCK => libc::S_IFBLK,
        _ => libc::S_IFREG,
    }
}

#[inline]
pub fn stat_kind_from_mode(mode: u32) -> u8 {
    match mode & libc::S_IFMT {
        libc::S_IFREG => STAT_KIND_FILE,
        libc::S_IFDIR => STAT_KIND_DIR,
        libc::S_IFLNK => STAT_KIND_SYMLINK,
        libc::S_IFIFO => STAT_KIND_FIFO,
        libc::S_IFSOCK => STAT_KIND_SOCKET,
        libc::S_IFCHR => STAT_KIND_CHAR,
        libc::S_IFBLK => STAT_KIND_BLOCK,
        _ => STAT_KIND_UNKNOWN,
    }
}

/// Copyable, zero-heap-allocation representation of `dtfs_client::FileStat` (64 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactStat {
    pub ino: u64,
    pub size: u64,
    pub atime_ns: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub rdev: u32,
    pub kind: u8,
    pub xattr_hint: u8,
}

impl CompactStat {
    #[inline]
    pub fn from_file_stat(st: &FileStat) -> Self {
        let mut kind = stat_kind_from_str(&st.kind);
        if kind == STAT_KIND_UNKNOWN {
            kind = stat_kind_from_mode(st.mode);
        }
        Self {
            ino: st.ino,
            size: st.size,
            atime_ns: st.atime_ns,
            mtime_ns: st.mtime_ns,
            ctime_ns: st.ctime_ns,
            mode: st.mode,
            uid: st.uid,
            gid: st.gid,
            nlink: st.nlink,
            rdev: st.rdev,
            kind,
            xattr_hint: st.xattr_hint,
        }
    }

    #[inline]
    pub fn to_file_stat(&self) -> FileStat {
        FileStat {
            ino: self.ino,
            kind: stat_kind_to_str(self.kind).to_owned(),
            size: self.size,
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            nlink: self.nlink,
            atime_ns: self.atime_ns,
            mtime_ns: self.mtime_ns,
            ctime_ns: self.ctime_ns,
            blocks: Some(self.size.div_ceil(512)),
            rdev: self.rdev,
            xattr_hint: self.xattr_hint,
        }
    }

    #[inline]
    pub fn effective_mode(&self) -> u32 {
        if (self.mode & libc::S_IFMT) != 0 {
            self.mode
        } else {
            stat_kind_to_ifmt(self.kind) | (self.mode & 0o7777)
        }
    }

    #[inline]
    pub fn is_dir(&self) -> bool {
        (self.mode & libc::S_IFMT) == libc::S_IFDIR || self.kind == STAT_KIND_DIR
    }

    #[inline]
    pub fn is_reg(&self) -> bool {
        let ifmt = self.mode & libc::S_IFMT;
        ifmt == libc::S_IFREG || (ifmt == 0 && self.kind == STAT_KIND_FILE)
    }

    #[inline]
    pub fn is_symlink(&self) -> bool {
        let ifmt = self.mode & libc::S_IFMT;
        ifmt == libc::S_IFLNK || (ifmt == 0 && self.kind == STAT_KIND_SYMLINK)
    }
}

/// Cached xattr value (or negative entry when `value == None`), bound to `generation`.
#[derive(Debug, Clone)]
pub struct CachedXattr {
    pub value: Option<Vec<u8>>,
    pub generation: u64,
    pub cached_at: Instant,
}

/// I/O caching mode of an open file handle for Linux 6.9+ `FUSE_PASSTHROUGH`
/// mutual-exclusion accounting (`fs/fuse/iomode.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenIoMode {
    /// Standard FUSE page-cache backed open (`!FOPEN_DIRECT_IO && !FOPEN_PASSTHROUGH`).
    Cached,
    /// Uncached direct I/O open (`FOPEN_DIRECT_IO`).
    Direct,
    /// Kernel backing-file passthrough open (`FOPEN_PASSTHROUGH`).
    Passthrough,
}

/// Rarely-populated per-inode fields stored out-of-line behind `Option<Box<InodeCold>>`.
/// Symlinks, directories, and clean read-only files stay `cold: None` (8 bytes inline, 0 heap!).
#[derive(Debug, Clone, Default)]
pub struct InodeCold {
    pub local_size: Option<u64>,
    pub local_mtime_ns: Option<u64>,
    pub open_readers: u32,
    pub open_writers: u32,
    /// Active open handles backed by a real server `remote_fh != 0`.
    pub open_server_fhs: u32,
    /// Active Linux 6.9+ `FOPEN_PASSTHROUGH` handles on this inode.
    pub open_passthrough: u32,
    /// Active cached (`!FOPEN_DIRECT_IO && !FOPEN_PASSTHROUGH`) handles on this inode.
    pub open_cached: u32,
    /// Shared `(owner_local_fh, kernel_backing_id)` for concurrent `O_RDONLY` passthrough opens.
    pub passthrough_backing: Option<(u64, i32)>,
    pub xattrs: HashMap<String, CachedXattr>,
    /// Lazily initialized per-inode ordering barrier for `truncate` / `fallocate` / `clone` /
    /// `fsync` (write lock) vs concurrent `write` (shared read lock, zero writer-writer contention).
    pub barrier: Option<Arc<tokio::sync::RwLock<()>>>,
}

impl InodeCold {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.local_size.is_none()
            && self.local_mtime_ns.is_none()
            && self.open_readers == 0
            && self.open_writers == 0
            && self.open_server_fhs == 0
            && self.open_passthrough == 0
            && self.open_cached == 0
            && self.passthrough_backing.is_none()
            && self.xattrs.is_empty()
            && self.barrier.is_none()
    }
}

const FLAG_UNLINKED_OPEN: u8 = 1 << 0;
const FLAG_LOCAL_DIR_MUTATED: u8 = 1 << 1;
const FLAG_NO_SECURITY_XATTRS: u8 = 1 << 2;
const FLAG_NO_XATTRS: u8 = 1 << 3;
const FLAG_HAS_POSIX_ACL: u8 = 1 << 4;

/// Compact hot per-inode cached metadata (104 bytes inline, zero heap allocations for
/// symlinks, directories, and clean read-only files).
#[derive(Debug, Clone)]
pub struct InodeMeta {
    pub stat: CompactStat,
    pub generation: u64,
    /// Monotonic microseconds since `MONOTONIC_EPOCH` when `stat` was fetched.
    pub fetched_at_us: u64,
    pub lookup_count: u64,
    pub cold: Option<Box<InodeCold>>,
    /// Attribute TTL in milliseconds (`0` = expired / uncached).
    pub ttl_ms: u32,
    /// Bitpacked flags (`unlinked_open`, `local_dir_mutated`, `no_security_xattrs`,
    /// `no_xattrs`, `has_posix_acl`).
    pub flags: u8,
}

impl InodeMeta {
    pub fn new(stat: FileStat, generation: u64, ttl: Duration) -> Self {
        Self::from_compact(CompactStat::from_file_stat(&stat), generation, ttl)
    }

    pub fn from_compact(stat: CompactStat, generation: u64, ttl: Duration) -> Self {
        let mut flags = 0u8;
        if stat.xattr_hint == XATTR_HINT_NONE {
            flags |= FLAG_NO_XATTRS | FLAG_NO_SECURITY_XATTRS;
        }
        Self {
            stat,
            generation,
            fetched_at_us: monotonic_now_us(),
            lookup_count: 0,
            cold: None,
            ttl_ms: duration_to_ttl_ms(ttl),
            flags,
        }
    }

    #[inline]
    pub fn ttl(&self) -> Duration {
        Duration::from_millis(self.ttl_ms as u64)
    }

    #[inline]
    pub fn unlinked_open(&self) -> bool {
        (self.flags & FLAG_UNLINKED_OPEN) != 0
    }

    #[inline]
    pub fn set_unlinked_open(&mut self, v: bool) {
        if v {
            self.flags |= FLAG_UNLINKED_OPEN;
        } else {
            self.flags &= !FLAG_UNLINKED_OPEN;
        }
    }

    #[inline]
    pub fn local_dir_mutated(&self) -> bool {
        (self.flags & FLAG_LOCAL_DIR_MUTATED) != 0
    }

    #[inline]
    pub fn set_local_dir_mutated(&mut self, v: bool) {
        if v {
            self.flags |= FLAG_LOCAL_DIR_MUTATED;
        } else {
            self.flags &= !FLAG_LOCAL_DIR_MUTATED;
        }
    }

    #[inline]
    pub fn no_security_xattrs(&self) -> bool {
        (self.flags & FLAG_NO_SECURITY_XATTRS) != 0
    }

    #[inline]
    pub fn set_no_security_xattrs(&mut self, v: bool) {
        if v {
            self.flags |= FLAG_NO_SECURITY_XATTRS;
        } else {
            self.flags &= !FLAG_NO_SECURITY_XATTRS;
        }
    }

    #[inline]
    pub fn no_xattrs(&self) -> bool {
        (self.flags & FLAG_NO_XATTRS) != 0
    }

    #[inline]
    pub fn set_no_xattrs(&mut self, v: bool) {
        if v {
            self.flags |= FLAG_NO_XATTRS;
        } else {
            self.flags &= !FLAG_NO_XATTRS;
        }
    }

    #[inline]
    pub fn has_posix_acl(&self) -> bool {
        (self.flags & FLAG_HAS_POSIX_ACL) != 0
    }

    #[inline]
    pub fn set_has_posix_acl(&mut self, v: bool) {
        if v {
            self.flags |= FLAG_HAS_POSIX_ACL;
        } else {
            self.flags &= !FLAG_HAS_POSIX_ACL;
        }
    }

    #[inline]
    pub fn has_cold(&self) -> bool {
        self.cold.is_some()
    }

    #[inline]
    pub fn local_size(&self) -> Option<u64> {
        self.cold.as_deref().and_then(|c| c.local_size)
    }

    #[inline]
    pub fn local_mtime_ns(&self) -> Option<u64> {
        self.cold.as_deref().and_then(|c| c.local_mtime_ns)
    }

    #[inline]
    pub fn open_readers(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.open_readers)
    }

    #[inline]
    pub fn open_writers(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.open_writers)
    }

    #[inline]
    pub fn open_server_fhs(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.open_server_fhs)
    }

    #[inline]
    pub fn open_passthrough(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.open_passthrough)
    }

    #[inline]
    pub fn open_cached(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.open_cached)
    }

    #[inline]
    pub fn barrier(&self) -> Option<&Arc<tokio::sync::RwLock<()>>> {
        self.cold.as_deref().and_then(|c| c.barrier.as_ref())
    }

    #[inline]
    fn cold_mut(&mut self) -> &mut InodeCold {
        self.cold.get_or_insert_with(|| Box::new(InodeCold::default()))
    }

    #[inline]
    fn maybe_drop_empty_cold(&mut self) {
        if self.cold.as_deref().is_some_and(InodeCold::is_empty) {
            self.cold = None;
        }
    }

    /// True if this inode's cached attributes are still within `ttl`.
    #[inline]
    pub fn is_fresh(&self, now: Instant) -> bool {
        self.is_fresh_at_us(instant_to_epoch_us(now))
    }

    #[inline]
    pub fn is_fresh_at_us(&self, now_us: u64) -> bool {
        self.ttl_ms != 0
            && now_us.saturating_sub(self.fetched_at_us) < (self.ttl_ms as u64).saturating_mul(1000)
    }

    #[inline]
    pub fn is_fresh_within_us(&self, now_us: u64, max_ttl: Duration) -> bool {
        if self.ttl_ms == 0 || max_ttl.is_zero() {
            return false;
        }
        let ttl_us = (self.ttl_ms as u64).saturating_mul(1000);
        let max_us = (max_ttl.as_micros().min(u64::MAX as u128)) as u64;
        let eff_us = ttl_us.min(max_us);
        eff_us != 0 && now_us.saturating_sub(self.fetched_at_us) < eff_us
    }

    /// Zero-allocation effective `CompactStat` overlaying local writeback size/mtime when present.
    #[inline]
    pub fn effective_compact_stat(&self) -> CompactStat {
        let mut s = self.stat;
        if let Some(c) = self.cold.as_deref() {
            if let Some(sz) = c.local_size {
                if sz > s.size {
                    s.size = sz;
                }
            }
            if let Some(mt) = c.local_mtime_ns {
                if mt > s.mtime_ns {
                    s.mtime_ns = mt;
                }
            }
        }
        s
    }

    /// Effective `FileStat` overlaying local writeback size/mtime when present.
    pub fn effective_stat(&self) -> FileStat {
        self.effective_compact_stat().to_file_stat()
    }

    /// Whether this inode is pinned by live kernel references or open file handles.
    #[inline]
    pub fn is_pinned(&self) -> bool {
        if self.lookup_count > 0 || self.unlinked_open() {
            return true;
        }
        match self.cold.as_deref() {
            Some(c) => {
                c.open_readers > 0
                    || c.open_writers > 0
                    || c.open_passthrough > 0
                    || c.open_cached > 0
            }
            None => false,
        }
    }
}

/// Compact directory listing entry stored in `DirSnapshot` and `BufferedDirPage`
/// (zero `FileStat` duplication; attributes are resolved live from `MetaCache`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactDirEntry {
    pub cookie: u64,
    pub ino: u64,
    pub name: Box<str>,
    pub dtype: u8,
}

/// Materialized directory listing snapshot for `READDIR` / `READDIRPLUS`.
#[derive(Debug, Clone)]
pub struct DirSnapshot {
    pub entries: Arc<Vec<CompactDirEntry>>,
    pub fetched_at: Instant,
    pub ttl: Duration,
    /// Next strictly increasing synthetic cookie for incremental `SingleWriter` appends.
    pub next_cookie: u64,
}

impl DirSnapshot {
    #[inline]
    pub fn is_fresh(&self, now: Instant) -> bool {
        !self.ttl.is_zero() && now.saturating_duration_since(self.fetched_at) < self.ttl
    }
}

/// Lookup result from the directory shard cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirLookupResult {
    /// Fresh positive mapping to `child_ino`.
    Hit(u64),
    /// Fresh negative lookup (ENOENT).
    Negative,
    /// Cache miss (absent or expired).
    Miss,
}

/// Capacity & TTL limits for [`MetaCache`].
#[derive(Debug, Clone, Copy)]
pub struct MetaCacheConfig {
    pub max_inodes: usize,
    pub max_dir_entries: usize,
    pub max_negatives: usize,
    pub default_ttl: Duration,
    pub negative_ttl: Duration,
    pub xattr_ttl: Duration,
    pub symlink_ttl: Duration,
}

impl Default for MetaCacheConfig {
    fn default() -> Self {
        Self {
            max_inodes: 262_144,
            max_dir_entries: 524_288,
            max_negatives: 65_536,
            default_ttl: Duration::from_secs(1),
            negative_ttl: Duration::from_millis(500),
            xattr_ttl: Duration::from_secs(30),
            symlink_ttl: Duration::from_secs(60),
        }
    }
}

#[derive(Default)]
struct InodeShard {
    inodes: HashMap<u64, InodeMeta>,
    /// Exact count of entries in `inodes` with `!meta.is_pinned()`, enabling O(1)
    /// short-circuit in `evict_inode_shard` when all cached inodes in this shard are pinned.
    unpinned_count: usize,
    /// Detached barriers for inodes that aren't currently cached in `inodes`.
    barriers: HashMap<u64, Arc<tokio::sync::RwLock<()>>>,
    /// Dedicated bounded symlink target cache (`<= MAX_SYMLINK_CACHE_PER_SHARD` entries/shard,
    /// `<= 32,768` total across all 64 shards; values store `(target, cached_at_us)`).
    symlinks: HashMap<u64, (Box<str>, u64)>,
}

impl InodeShard {
    #[inline]
    fn record_pin_transition(&mut self, was_pinned: bool, now_pinned: bool) {
        if was_pinned && !now_pinned {
            self.unpinned_count = self.unpinned_count.saturating_add(1);
        } else if !was_pinned && now_pinned {
            self.unpinned_count = self.unpinned_count.saturating_sub(1);
        }
    }

    #[inline]
    fn insert_inode(&mut self, ino: u64, meta: InodeMeta) {
        if !meta.is_pinned() {
            self.unpinned_count = self.unpinned_count.saturating_add(1);
        }
        if let Some(old) = self.inodes.insert(ino, meta) {
            if !old.is_pinned() {
                self.unpinned_count = self.unpinned_count.saturating_sub(1);
            }
        }
    }

    #[inline]
    fn remove_inode(&mut self, ino: u64) -> Option<InodeMeta> {
        let old = self.inodes.remove(&ino)?;
        if !old.is_pinned() {
            self.unpinned_count = self.unpinned_count.saturating_sub(1);
        }
        Some(old)
    }
}

#[derive(Default)]
struct DirCacheShard {
    children: HashMap<u64, HashMap<String, (u64, Instant, Duration)>>,
    negatives: HashMap<u64, HashMap<String, Instant>>,
    snapshots: HashMap<u64, DirSnapshot>,
    /// Directories whose complete child set is cached in `children` (bounded by expiration `Instant`).
    complete_dirs: HashMap<u64, Instant>,
    /// Per-directory monotonic mutation generation used by `populate_complete_dir_atomic`
    /// to reject stale `ListCookie` results raced by concurrent local mutations.
    dir_mutation_gen: HashMap<u64, u64>,
    next_mutation_gen: u64,
    evict_epoch: u64,
    child_count: usize,
    neg_count: usize,
    snapshot_entry_count: usize,
}

impl DirCacheShard {
    #[inline]
    fn dir_gen(&self, parent_ino: u64) -> u64 {
        self.dir_mutation_gen
            .get(&parent_ino)
            .copied()
            .unwrap_or(self.evict_epoch)
    }

    #[inline]
    fn bump_dir_gen(&mut self, parent_ino: u64) -> u64 {
        if self.dir_mutation_gen.len() >= DIR_MUTATION_GEN_CAP_PER_SHARD
            && !self.dir_mutation_gen.contains_key(&parent_ino)
        {
            self.bump_all_dir_gens();
        }
        self.next_mutation_gen = self.next_mutation_gen.wrapping_add(1);
        if self.next_mutation_gen == self.evict_epoch {
            self.next_mutation_gen = self.next_mutation_gen.wrapping_add(1);
        }
        let g = self.next_mutation_gen;
        self.dir_mutation_gen.insert(parent_ino, g);
        g
    }

    #[inline]
    fn bump_all_dir_gens(&mut self) {
        self.next_mutation_gen = self.next_mutation_gen.wrapping_add(1);
        self.evict_epoch = self.next_mutation_gen;
        self.dir_mutation_gen.clear();
    }
}

/// 64-shard metadata & directory cache with bounded memory and per-inode async barriers.
pub struct MetaCache {
    cfg: MetaCacheConfig,
    inode_cap_per_shard: usize,
    dir_cap_per_shard: usize,
    neg_cap_per_shard: usize,
    snapshot_cap_per_shard: usize,
    snapshot_entries_cap_per_shard: usize,
    inode_shards: [RwLock<InodeShard>; META_CACHE_SHARDS],
    dir_shards: [RwLock<DirCacheShard>; META_CACHE_SHARDS],
}

impl MetaCache {
    pub fn new(cfg: MetaCacheConfig) -> Self {
        let _ = MONOTONIC_EPOCH.get_or_init(Instant::now);
        let inode_cap_per_shard = cfg.max_inodes.div_ceil(META_CACHE_SHARDS).max(16);
        let dir_cap_per_shard = cfg.max_dir_entries.div_ceil(META_CACHE_SHARDS).max(32);
        let neg_cap_per_shard = cfg.max_negatives.div_ceil(META_CACHE_SHARDS).max(16);
        let snapshot_cap_per_shard = (dir_cap_per_shard / 64).clamp(4, 64);
        let snapshot_entries_cap_per_shard = dir_cap_per_shard.max(1024);
        Self {
            cfg,
            inode_cap_per_shard,
            dir_cap_per_shard,
            neg_cap_per_shard,
            snapshot_cap_per_shard,
            snapshot_entries_cap_per_shard,
            inode_shards: std::array::from_fn(|_| RwLock::new(InodeShard::default())),
            dir_shards: std::array::from_fn(|_| RwLock::new(DirCacheShard::default())),
        }
    }

    pub fn config(&self) -> MetaCacheConfig {
        self.cfg
    }

    pub fn dir_cap_per_shard(&self) -> usize {
        self.dir_cap_per_shard
    }

    #[inline]
    fn shard_idx(ino: u64) -> usize {
        (ino as usize) & (META_CACHE_SHARDS - 1)
    }

    /// Read-only probe for an already-allocated per-inode async ordering barrier.
    /// Acquires only a shard `read()` lock and returns `None` when no barrier exists yet,
    /// ensuring clean inodes allocate zero `InodeCold` boxes or `tokio::sync::RwLock`s.
    pub fn try_get_inode_barrier(&self, ino: u64) -> Option<Arc<tokio::sync::RwLock<()>>> {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get(&ino) {
            meta.cold.as_deref().and_then(|c| c.barrier.clone())
        } else {
            shard.barriers.get(&ino).cloned()
        }
    }

    /// Obtain the per-inode async ordering barrier without holding any sync lock across `.await`.
    /// Lazily allocates `Arc<tokio::sync::RwLock<()>>` on first call for an inode.
    pub fn inode_barrier(&self, ino: u64) -> Arc<tokio::sync::RwLock<()>> {
        let idx = Self::shard_idx(ino);
        {
            let shard = self.inode_shards[idx]
                .read()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(meta) = shard.inodes.get(&ino) {
                if let Some(b) = meta.barrier() {
                    return b.clone();
                }
            } else if let Some(b) = shard.barriers.get(&ino) {
                return b.clone();
            }
        }
        let mut shard = self.inode_shards[idx]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            return meta
                .cold_mut()
                .barrier
                .get_or_insert_with(|| Arc::new(tokio::sync::RwLock::new(())))
                .clone();
        }
        if shard.barriers.len() >= self.inode_cap_per_shard && !shard.barriers.contains_key(&ino) {
            shard.barriers.retain(|_, b| Arc::strong_count(b) > 1);
        }
        shard
            .barriers
            .entry(ino)
            .or_insert_with(|| Arc::new(tokio::sync::RwLock::new(())))
            .clone()
    }

    /// Prune all detached per-inode barriers with no external holders (`Arc::strong_count == 1`).
    pub fn prune_idle_barriers(&self) {
        for lock in &self.inode_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            shard.barriers.retain(|_, b| Arc::strong_count(b) > 1);
        }
    }

    /// True if `ino` currently exists in `inode_shards` (O(1) shard read).
    pub fn has_inode(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.contains_key(&ino)
    }

    /// True if `ino` is cached in `inode_shards` and currently pinned (`lookup_count > 0`,
    /// open handles, or `unlinked_open`).
    pub fn is_pinned_inode(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.get(&ino).is_some_and(InodeMeta::is_pinned)
    }

    /// Collect up to `limit` cached inode numbers across all 64 shards matching `predicate`.
    pub fn collect_inodes_up_to<F>(&self, limit: usize, mut predicate: F) -> Vec<u64>
    where
        F: FnMut(u64) -> bool,
    {
        let mut out = Vec::new();
        for lock in &self.inode_shards {
            if out.len() >= limit {
                break;
            }
            let shard = lock.read().unwrap_or_else(|p| p.into_inner());
            for &ino in shard.inodes.keys() {
                if out.len() >= limit {
                    break;
                }
                if predicate(ino) {
                    out.push(ino);
                }
            }
        }
        out
    }

    /// Invalidate all clean cached inodes (and clean symlink targets) across all 64 shards
    /// without disturbing open handles, barriers, or dirty writeback state.
    pub fn invalidate_clean_inodes<F>(&self, mut is_clean: F)
    where
        F: FnMut(u64) -> bool,
    {
        for lock in &self.inode_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            for (&ino, meta) in shard.inodes.iter_mut() {
                if is_clean(ino) {
                    meta.ttl_ms = 0;
                    meta.set_local_dir_mutated(false);
                    meta.set_no_security_xattrs(false);
                    meta.set_no_xattrs(false);
                    if let Some(c) = meta.cold.as_deref_mut() {
                        c.xattrs.clear();
                        c.local_size = None;
                        c.local_mtime_ns = None;
                    }
                    meta.maybe_drop_empty_cold();
                }
            }
            shard.symlinks.retain(|&ino, _| !is_clean(ino));
        }
    }

    /// Return fresh cached `InodeMeta` (or `None` if missing or expired).
    pub fn get_fresh_inode(&self, ino: u64) -> Option<InodeMeta> {
        let now_us = monotonic_now_us();
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let meta = shard.inodes.get(&ino)?;
        if meta.is_fresh_at_us(now_us) {
            Some(meta.clone())
        } else {
            None
        }
    }

    /// Return fresh cached `InodeMeta` only if within both `meta.ttl` and `max_ttl`.
    pub fn get_fresh_inode_within(&self, ino: u64, max_ttl: Duration) -> Option<InodeMeta> {
        if max_ttl.is_zero() {
            return None;
        }
        let now_us = monotonic_now_us();
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let meta = shard.inodes.get(&ino)?;
        if meta.is_fresh_within_us(now_us, max_ttl) {
            Some(meta.clone())
        } else {
            None
        }
    }

    /// Zero-allocation hot path for `getattr` / `statx`: returns effective `CompactStat`
    /// only if fresh within both `meta.ttl` and `max_ttl`.
    pub fn get_fresh_effective_stat_within(
        &self,
        ino: u64,
        max_ttl: Duration,
    ) -> Option<CompactStat> {
        if max_ttl.is_zero() {
            return None;
        }
        let now_us = monotonic_now_us();
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let meta = shard.inodes.get(&ino)?;
        if meta.is_fresh_within_us(now_us, max_ttl) {
            Some(meta.effective_compact_stat())
        } else {
            None
        }
    }

    /// Zero-allocation hot path for `try_access_sync`: returns `(effective_stat, has_posix_acl)`.
    pub fn get_fresh_effective_stat_and_acl(&self, ino: u64) -> Option<(CompactStat, bool)> {
        let now_us = monotonic_now_us();
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let meta = shard.inodes.get(&ino)?;
        if meta.is_fresh_at_us(now_us) {
            Some((meta.effective_compact_stat(), meta.has_posix_acl()))
        } else {
            None
        }
    }

    /// Zero-allocation single-lock hot path for `lookup` / `try_lookup_sync`: verifies freshness
    /// within `max_ttl`, increments `lookup_count` by `delta`, and returns effective `CompactStat`.
    pub fn get_fresh_effective_stat_and_inc_lookup_within(
        &self,
        ino: u64,
        max_ttl: Duration,
        delta: u64,
    ) -> Option<CompactStat> {
        if max_ttl.is_zero() {
            return None;
        }
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let transition = {
            let meta = shard.inodes.get_mut(&ino)?;
            if !meta.is_fresh_within_us(now_us, max_ttl) {
                return None;
            }
            let was_pinned = meta.is_pinned();
            if delta > 0 {
                meta.lookup_count = meta.lookup_count.saturating_add(delta);
            }
            (was_pinned, meta.is_pinned(), meta.effective_compact_stat())
        };
        shard.record_pin_transition(transition.0, transition.1);
        Some(transition.2)
    }

    /// Read-only zero-allocation lookup for `try_readdirplus_sync`: returns
    /// `(raw_stat, effective_stat, generation, ttl_ms)` when fresh within `max_ttl`.
    pub fn get_fresh_stat_for_readdirplus(
        &self,
        ino: u64,
        max_ttl: Duration,
    ) -> Option<(CompactStat, CompactStat, u64, u32)> {
        if max_ttl.is_zero() {
            return None;
        }
        let now_us = monotonic_now_us();
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let meta = shard.inodes.get(&ino)?;
        if meta.is_fresh_within_us(now_us, max_ttl) {
            Some((
                meta.stat,
                meta.effective_compact_stat(),
                meta.generation,
                meta.ttl_ms,
            ))
        } else {
            None
        }
    }

    /// Single-lock lookup + `inc_lookup(delta)` ignoring TTL expiration (used by async
    /// `do_readdir(plus = true)` immediately after a fresh `ListCookie` RPC, including TTL=0).
    pub fn get_inode_any_stat_and_inc_lookup(&self, ino: u64, delta: u64) -> Option<CompactStat> {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let transition = {
            let meta = shard.inodes.get_mut(&ino)?;
            let was_pinned = meta.is_pinned();
            if delta > 0 {
                meta.lookup_count = meta.lookup_count.saturating_add(delta);
            }
            (was_pinned, meta.is_pinned(), meta.effective_compact_stat())
        };
        shard.record_pin_transition(transition.0, transition.1);
        Some(transition.2)
    }

    /// Bump `lookup_count` by `delta` for `ino`, re-inserting `stat` if an unpinned entry was
    /// evicted concurrently before `nlookup` was committed.
    pub fn inc_lookup_or_reinsert(
        &self,
        stat: CompactStat,
        generation: u64,
        ttl_ms: u32,
        delta: u64,
    ) {
        let ino = stat.ino;
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            let was_pinned = meta.is_pinned();
            meta.lookup_count = meta.lookup_count.saturating_add(delta);
            let now_pinned = meta.is_pinned();
            shard.record_pin_transition(was_pinned, now_pinned);
            return;
        }
        let mut meta = InodeMeta::from_compact(stat, generation, Duration::from_millis(ttl_ms as u64));
        meta.fetched_at_us = now_us;
        meta.ttl_ms = ttl_ms;
        meta.lookup_count = delta;
        if let Some(existing_barrier) = shard.barriers.remove(&ino) {
            meta.cold_mut().barrier = Some(existing_barrier);
        }
        shard.insert_inode(ino, meta);
    }

    /// Return cached `InodeMeta` regardless of TTL expiration (useful for local state/generation).
    pub fn get_inode_any(&self, ino: u64) -> Option<InodeMeta> {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.get(&ino).cloned()
    }

    /// Return cached `stat.mode` for `ino` without cloning `InodeMeta` (zero-allocation hot path
    /// for `FUSE_HANDLE_KILLPRIV_V2` SUID/SGID checks on `FUSE_WRITE` / `FUSE_SETATTR`).
    pub fn get_inode_mode(&self, ino: u64) -> Option<u32> {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.get(&ino).map(|m| m.stat.mode)
    }

    /// Insert or refresh an inode's server attributes, preserving open handle counts,
    /// lookup counts, barrier lock, and generation-matched xattrs.
    pub fn upsert_inode(&self, stat: FileStat, generation: u64, ttl: Duration) -> InodeMeta {
        self.upsert_inode_and_inc_lookup(stat, generation, ttl, 0)
    }

    /// Atomically insert/refresh an inode AND bump `lookup_count` by `lookup_delta` under
    /// the same shard lock (prevents `--metadata-ttl-ms 0` eviction/forget races from losing
    /// `nlookup` between `upsert_inode` and `inc_lookup`).
    pub fn upsert_inode_and_inc_lookup(
        &self,
        stat: FileStat,
        generation: u64,
        ttl: Duration,
        lookup_delta: u64,
    ) -> InodeMeta {
        self.upsert_inode_and_inc_lookup_returning_evicted(stat, generation, ttl, lookup_delta)
            .0
    }

    /// Variant of [`Self::upsert_inode_and_inc_lookup`] that also returns any unpinned inodes
    /// evicted from the target shard so callers can prune auxiliary tracking maps in lockstep.
    pub fn upsert_inode_and_inc_lookup_returning_evicted(
        &self,
        stat: FileStat,
        generation: u64,
        ttl: Duration,
        lookup_delta: u64,
    ) -> (InodeMeta, Vec<u64>) {
        let compact = CompactStat::from_file_stat(&stat);
        let ino = compact.ino;
        let now_us = monotonic_now_us();
        let ttl_ms = duration_to_ttl_ms(ttl);
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());

        let evicted =
            if shard.inodes.len() >= self.inode_cap_per_shard && !shard.inodes.contains_key(&ino) {
                evict_inode_shard(&mut shard, self.inode_cap_per_shard, now_us)
            } else {
                Vec::new()
            };

        if let Some(existing) = shard.inodes.get_mut(&ino) {
            let was_pinned = existing.is_pinned();
            let gen_changed = existing.generation != generation
                || existing.stat.mtime_ns != compact.mtime_ns
                || existing.stat.size != compact.size;
            let xattr_hint = compact.xattr_hint;
            existing.stat = compact;
            existing.generation = generation;
            existing.fetched_at_us = now_us;
            existing.ttl_ms = ttl_ms;
            existing.set_local_dir_mutated(false);
            match xattr_hint {
                XATTR_HINT_NONE => {
                    existing.set_no_xattrs(true);
                    existing.set_no_security_xattrs(true);
                }
                XATTR_HINT_PRESENT => {
                    if existing.no_xattrs() || gen_changed {
                        existing.set_no_security_xattrs(false);
                    }
                    existing.set_no_xattrs(false);
                }
                _ => {}
            }
            if lookup_delta > 0 {
                existing.lookup_count = existing.lookup_count.saturating_add(lookup_delta);
            }
            if gen_changed {
                if let Some(c) = existing.cold.as_deref_mut() {
                    c.xattrs.retain(|_, v| v.generation == generation);
                }
                existing.maybe_drop_empty_cold();
            }
            let now_pinned = existing.is_pinned();
            let out = existing.clone();
            shard.record_pin_transition(was_pinned, now_pinned);
            return (out, evicted);
        }

        let mut meta = InodeMeta::from_compact(compact, generation, ttl);
        meta.fetched_at_us = now_us;
        meta.ttl_ms = ttl_ms;
        meta.lookup_count = lookup_delta;
        if let Some(existing_barrier) = shard.barriers.remove(&ino) {
            meta.cold_mut().barrier = Some(existing_barrier);
        }
        shard.insert_inode(ino, meta.clone());
        (meta, evicted)
    }

    /// Update local writeback size and mtime after a buffered write.
    /// Automatically invalidates cached `user.sha256` xattr.
    pub fn note_local_write(&self, ino: u64, end_offset: u64, mtime_ns: u64) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            let base_size = meta.stat.size;
            let base_mtime = meta.stat.mtime_ns;
            let c = meta.cold_mut();
            c.local_size = Some(c.local_size.unwrap_or(base_size).max(end_offset));
            c.local_mtime_ns = Some(c.local_mtime_ns.unwrap_or(base_mtime).max(mtime_ns));
            c.xattrs.remove("user.sha256");
        }
    }

    /// Reset local writeback overrides (e.g., after `truncate` or `flush` + server refresh).
    pub fn clear_local_overrides(&self, ino: u64, new_size: Option<u64>) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            if let Some(sz) = new_size {
                meta.stat.size = sz;
            }
            if let Some(c) = meta.cold.as_deref_mut() {
                c.local_size = None;
                c.local_mtime_ns = None;
                c.xattrs.remove("user.sha256");
            }
            meta.maybe_drop_empty_cold();
        }
    }

    /// Update local directory `mtime_ns`/`ctime_ns`/`nlink` in-place after a local mutation
    /// (`create`/`mkdir`/`mknod`/`symlink`/`link`/`unlink`/`rmdir`/`rename`) WITHOUT marking
    /// the cached parent directory stale, preventing spurious `async_stat(parent)` + false
    /// `FUSE_NOTIFY_INVAL_INODE(parent)` storms.
    pub fn note_local_dir_mutation(&self, ino: u64, nlink_delta: i64, now_ns: u64) {
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            meta.stat.mtime_ns = meta.stat.mtime_ns.max(now_ns);
            meta.stat.ctime_ns = meta.stat.ctime_ns.max(now_ns);
            let new_nlink = (meta.stat.nlink as i64)
                .saturating_add(nlink_delta)
                .clamp(2, u32::MAX as i64) as u32;
            meta.stat.nlink = new_nlink;
            meta.set_local_dir_mutated(true);
            meta.fetched_at_us = now_us;
        }
    }

    /// Update cached `atime_ns` in-place (e.g., kernel `relatime` eviction flush in
    /// `SingleWriter + writeback_cache` mode) without touching `mtime`/`ctime`/`ttl`.
    pub fn note_local_atime(&self, ino: u64, atime_ns: u64) -> Option<InodeMeta> {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let meta = shard.inodes.get_mut(&ino)?;
        meta.stat.atime_ns = atime_ns;
        Some(meta.clone())
    }

    /// Update local writeback size/mtime/atime/ctime after coalescing a dirty writeback
    /// `FUSE_SETATTR` into `DataEngine`.
    pub fn note_local_setattr_dirty(
        &self,
        ino: u64,
        size: Option<u64>,
        mtime_ns: Option<u64>,
        atime_ns: Option<u64>,
        ctime_ns: Option<u64>,
    ) -> Option<InodeMeta> {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let meta = shard.inodes.get_mut(&ino)?;
        if let Some(at) = atime_ns {
            meta.stat.atime_ns = at;
        }
        if let Some(ct) = ctime_ns {
            meta.stat.ctime_ns = meta.stat.ctime_ns.max(ct);
        }
        if size.is_some() || mtime_ns.is_some() {
            let base_size = meta.stat.size;
            let c = meta.cold_mut();
            if let Some(sz) = size {
                c.local_size = Some(c.local_size.unwrap_or(base_size).max(sz));
                c.xattrs.remove("user.sha256");
            }
            if let Some(mt) = mtime_ns {
                c.local_mtime_ns = Some(mt);
            }
        }
        Some(meta.clone())
    }

    /// Clear only `local_mtime_ns` (e.g., after `utimensat` without `FATTR_SIZE`), preserving
    /// any uncommitted `local_size` from pending dirty writes.
    pub fn clear_local_mtime_only(&self, ino: u64) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            if let Some(c) = meta.cold.as_deref_mut() {
                c.local_mtime_ns = None;
            }
            meta.maybe_drop_empty_cold();
        }
    }

    /// Increment open reader or writer count (cached mode); returns `(open_readers, open_writers)`.
    pub fn note_open(&self, ino: u64, is_writer: bool) -> (u32, u32) {
        self.note_open_mode(ino, is_writer, OpenIoMode::Cached, None)
    }

    /// Increment open handle accounting for `mode` (`Cached`, `Direct`, or `Passthrough`).
    /// For `Passthrough`, optionally records the shared `(owner_local_fh, backing_id)`.
    pub fn note_open_mode(
        &self,
        ino: u64,
        is_writer: bool,
        mode: OpenIoMode,
        backing: Option<(u64, i32)>,
    ) -> (u32, u32) {
        self.note_open_mode_with_fh(ino, is_writer, mode, backing, false)
    }

    /// Increment open handle accounting for `mode` and optional server-backed `remote_fh != 0`.
    pub fn note_open_mode_with_fh(
        &self,
        ino: u64,
        is_writer: bool,
        mode: OpenIoMode,
        backing: Option<(u64, i32)>,
        has_server_fh: bool,
    ) -> (u32, u32) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let transition = if let Some(meta) = shard.inodes.get_mut(&ino) {
            let was_pinned = meta.is_pinned();
            let (readers, writers) = {
                let c = meta.cold_mut();
                if is_writer {
                    c.open_writers = c.open_writers.saturating_add(1);
                } else {
                    c.open_readers = c.open_readers.saturating_add(1);
                }
                if has_server_fh {
                    c.open_server_fhs = c.open_server_fhs.saturating_add(1);
                }
                match mode {
                    OpenIoMode::Cached => {
                        c.open_cached = c.open_cached.saturating_add(1);
                    }
                    OpenIoMode::Passthrough => {
                        c.open_passthrough = c.open_passthrough.saturating_add(1);
                        if let Some(b) = backing {
                            if c.passthrough_backing.is_none() {
                                c.passthrough_backing = Some(b);
                            }
                        }
                    }
                    OpenIoMode::Direct => {}
                }
                (c.open_readers, c.open_writers)
            };
            Some((was_pinned, meta.is_pinned(), (readers, writers)))
        } else {
            None
        };
        if let Some((was_pinned, now_pinned, counts)) = transition {
            shard.record_pin_transition(was_pinned, now_pinned);
            counts
        } else {
            (0, 0)
        }
    }

    /// Atomically verify `ino` is a fresh cached regular file with zero active passthrough
    /// handles and not unlinked-while-open, and increment cached `O_RDONLY` open accounting.
    /// Used by zero-RPC `SingleWriter` `try_open_sync`.
    pub fn try_open_cached_ro_sync(&self, ino: u64) -> bool {
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let transition = {
            let Some(meta) = shard.inodes.get_mut(&ino) else {
                return false;
            };
            if !meta.is_fresh_at_us(now_us)
                || !meta.stat.is_reg()
                || meta.open_passthrough() > 0
                || meta.unlinked_open()
            {
                return false;
            }
            let was_pinned = meta.is_pinned();
            {
                let c = meta.cold_mut();
                c.open_readers = c.open_readers.saturating_add(1);
                c.open_cached = c.open_cached.saturating_add(1);
            }
            (was_pinned, meta.is_pinned())
        };
        shard.record_pin_transition(transition.0, transition.1);
        true
    }

    /// Atomically reuse an active `FUSE_PASSTHROUGH` backing_id on `ino` for a concurrent
    /// `O_RDONLY` open, incrementing `open_readers` and `open_passthrough`.
    pub fn try_reuse_passthrough(&self, ino: u64) -> Option<i32> {
        self.try_reuse_passthrough_with_fh(ino, false)
    }

    /// Variant of [`Self::try_reuse_passthrough`] that also increments `open_server_fhs`
    /// atomically when `has_server_fh` is true.
    pub fn try_reuse_passthrough_with_fh(&self, ino: u64, has_server_fh: bool) -> Option<i32> {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let res = {
            let meta = shard.inodes.get_mut(&ino)?;
            let was_pinned = meta.is_pinned();
            let bid = {
                let c = meta.cold.as_deref_mut()?;
                if c.open_writers == 0 && c.open_cached == 0 && c.open_passthrough > 0 {
                    let (_, bid) = c.passthrough_backing?;
                    c.open_readers = c.open_readers.saturating_add(1);
                    c.open_passthrough = c.open_passthrough.saturating_add(1);
                    if has_server_fh {
                        c.open_server_fhs = c.open_server_fhs.saturating_add(1);
                    }
                    bid
                } else {
                    return None;
                }
            };
            Some((was_pinned, meta.is_pinned(), bid))
        };
        if let Some((was_pinned, now_pinned, bid)) = res {
            shard.record_pin_transition(was_pinned, now_pinned);
            Some(bid)
        } else {
            None
        }
    }

    /// True if `ino` has zero active opens (`open_readers == 0 && open_writers == 0 &&
    /// open_cached == 0 && open_passthrough == 0`) and may safely enter passthrough mode.
    pub fn can_start_new_passthrough(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.get(&ino).is_some_and(|m| match m.cold.as_deref() {
            None => true,
            Some(c) => {
                c.open_readers == 0
                    && c.open_writers == 0
                    && c.open_cached == 0
                    && c.open_passthrough == 0
            }
        })
    }

    /// True if `ino` currently has one or more active passthrough opens.
    pub fn has_active_passthrough(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard
            .inodes
            .get(&ino)
            .is_some_and(|m| m.open_passthrough() > 0)
    }

    /// Decrement open reader or writer count (cached mode); returns `(open_readers, open_writers, should_discard_unlinked)`.
    pub fn note_release(&self, ino: u64, is_writer: bool) -> (u32, u32, bool) {
        let (r, w, discard, _) = self.note_release_mode(ino, is_writer, OpenIoMode::Cached);
        (r, w, discard)
    }

    /// Decrement open handle accounting for `mode`; returns
    /// `(open_readers, open_writers, should_discard_unlinked, passthrough_owner_fh_to_close)`.
    pub fn note_release_mode(
        &self,
        ino: u64,
        is_writer: bool,
        mode: OpenIoMode,
    ) -> (u32, u32, bool, Option<u64>) {
        self.note_release_mode_with_fh(ino, is_writer, mode, false)
    }

    /// Decrement open handle accounting for `mode` and optional server-backed `remote_fh != 0`.
    pub fn note_release_mode_with_fh(
        &self,
        ino: u64,
        is_writer: bool,
        mode: OpenIoMode,
        has_server_fh: bool,
    ) -> (u32, u32, bool, Option<u64>) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let res = if let Some(meta) = shard.inodes.get_mut(&ino) {
            let was_pinned = meta.is_pinned();
            let mut close_pt_owner = None;
            let (readers, writers) = if let Some(c) = meta.cold.as_deref_mut() {
                if is_writer {
                    c.open_writers = c.open_writers.saturating_sub(1);
                } else {
                    c.open_readers = c.open_readers.saturating_sub(1);
                }
                if has_server_fh {
                    c.open_server_fhs = c.open_server_fhs.saturating_sub(1);
                }
                match mode {
                    OpenIoMode::Cached => {
                        c.open_cached = c.open_cached.saturating_sub(1);
                    }
                    OpenIoMode::Passthrough => {
                        c.open_passthrough = c.open_passthrough.saturating_sub(1);
                        if c.open_passthrough == 0 {
                            close_pt_owner =
                                c.passthrough_backing.take().map(|(owner_fh, _)| owner_fh);
                        }
                    }
                    OpenIoMode::Direct => {}
                }
                (c.open_readers, c.open_writers)
            } else {
                (0, 0)
            };
            let total = readers + writers;
            let discard = meta.unlinked_open() && total == 0;
            if discard {
                meta.set_unlinked_open(false);
            }
            meta.maybe_drop_empty_cold();
            let now_pinned = meta.is_pinned();
            Some((
                was_pinned,
                now_pinned,
                (readers, writers, discard, close_pt_owner),
            ))
        } else {
            None
        };
        if let Some((was_pinned, now_pinned, out)) = res {
            shard.record_pin_transition(was_pinned, now_pinned);
            out
        } else {
            (0, 0, false, None)
        }
    }

    /// True if `ino` currently has at least one open file handle.
    pub fn has_open_handles(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard
            .inodes
            .get(&ino)
            .is_some_and(|m| (m.open_readers() + m.open_writers()) > 0)
    }

    /// True if `ino` has at least one open handle that does not have its own server `remote_fh`
    /// (i.e. opened via zero-RPC `try_open_sync`).
    pub fn has_unpinned_open_handles(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.get(&ino).is_some_and(|m| {
            m.cold
                .as_deref()
                .is_some_and(|c| (c.open_readers + c.open_writers) > c.open_server_fhs)
        })
    }

    /// True if `ino` was unlinked while still open (`unlinked_open == true`).
    pub fn is_unlinked_open(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard
            .inodes
            .get(&ino)
            .is_some_and(InodeMeta::unlinked_open)
    }

    /// Return all inodes that currently have unpinned zero-RPC open handles (`total_open > open_server_fhs`).
    pub fn unpinned_open_inodes(&self) -> Vec<u64> {
        let mut out = Vec::new();
        for lock in &self.inode_shards {
            let shard = lock.read().unwrap_or_else(|p| p.into_inner());
            for (&ino, meta) in &shard.inodes {
                if let Some(c) = meta.cold.as_deref() {
                    if (c.open_readers + c.open_writers) > c.open_server_fhs {
                        out.push(ino);
                    }
                }
            }
        }
        out
    }

    /// Mark an inode as unlinked. Returns `true` if there are still active open
    /// handles (meaning data discard must wait until last `RELEASE`), or `false`
    /// if it can be discarded immediately.
    pub fn mark_unlinked(&self, ino: u64) -> bool {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let res = if let Some(meta) = shard.inodes.get_mut(&ino) {
            let was_pinned = meta.is_pinned();
            if meta.open_readers() + meta.open_writers() > 0 {
                meta.set_unlinked_open(true);
                Some((was_pinned, meta.is_pinned(), true))
            } else {
                meta.ttl_ms = 0;
                Some((was_pinned, meta.is_pinned(), false))
            }
        } else {
            None
        };
        if let Some((was_pinned, now_pinned, ret)) = res {
            shard.record_pin_transition(was_pinned, now_pinned);
            ret
        } else {
            false
        }
    }

    /// Clear `unlinked_open` flag (e.g. when an unlinked-while-open inode is re-linked
    /// via `FUSE_LINK`), preventing discard on final `RELEASE`.
    pub fn clear_unlinked_open(&self, ino: u64) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let transition = if let Some(meta) = shard.inodes.get_mut(&ino) {
            let was_pinned = meta.is_pinned();
            meta.set_unlinked_open(false);
            Some((was_pinned, meta.is_pinned()))
        } else {
            None
        };
        if let Some((was_pinned, now_pinned)) = transition {
            shard.record_pin_transition(was_pinned, now_pinned);
        }
    }

    /// Bump kernel `lookup_count` for `ino` (on `LOOKUP`, `CREATE`, `MKDIR`, `READDIRPLUS`).
    pub fn inc_lookup(&self, ino: u64, delta: u64) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let transition = if let Some(meta) = shard.inodes.get_mut(&ino) {
            let was_pinned = meta.is_pinned();
            meta.lookup_count = meta.lookup_count.saturating_add(delta);
            Some((was_pinned, meta.is_pinned()))
        } else {
            None
        };
        if let Some((was_pinned, now_pinned)) = transition {
            shard.record_pin_transition(was_pinned, now_pinned);
        }
    }

    /// Decrement kernel `lookup_count` on `FORGET` / `BATCH_FORGET`.
    ///
    /// Returns `true` when the inode is completely forgotten (`lookup_count == 0 && !is_pinned()`,
    /// or already absent), pruning `shard.inodes`, `shard.symlinks`, idle `shard.barriers`
    /// (`Arc::strong_count == 1`), and any directory caches (`snapshots`, `children`, `negatives`)
    /// owned by `ino`.
    pub fn dec_lookup(&self, ino: u64, nlookup: u64) -> bool {
        let forgotten = {
            let mut shard = self.inode_shards[Self::shard_idx(ino)]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            let (transition, forgotten) = if let Some(meta) = shard.inodes.get_mut(&ino) {
                let was_pinned = meta.is_pinned();
                meta.lookup_count = meta.lookup_count.saturating_sub(nlookup);
                let now_pinned = meta.is_pinned();
                (
                    Some((was_pinned, now_pinned)),
                    meta.lookup_count == 0 && !now_pinned,
                )
            } else {
                (None, true)
            };
            if let Some((was_pinned, now_pinned)) = transition {
                shard.record_pin_transition(was_pinned, now_pinned);
            }
            if forgotten {
                if let Some(meta) = shard.remove_inode(ino) {
                    if let Some(barrier) = meta.cold.and_then(|c| c.barrier) {
                        if Arc::strong_count(&barrier) > 1 {
                            shard.barriers.insert(ino, barrier);
                        }
                    }
                }
                shard.symlinks.remove(&ino);
                if let Some(b) = shard.barriers.get(&ino) {
                    if Arc::strong_count(b) == 1 {
                        shard.barriers.remove(&ino);
                    }
                }
            }
            forgotten
        };
        if forgotten {
            self.invalidate_dir(ino);
        }
        forgotten
    }

    /// Expire cached attributes for `ino` without losing open handle / barrier state.
    pub fn invalidate_inode(&self, ino: u64) {
        {
            let mut shard = self.inode_shards[Self::shard_idx(ino)]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(meta) = shard.inodes.get_mut(&ino) {
                meta.ttl_ms = 0;
                meta.set_local_dir_mutated(false);
                meta.set_no_security_xattrs(false);
                meta.set_no_xattrs(false);
                if let Some(c) = meta.cold.as_deref_mut() {
                    c.xattrs.clear();
                }
                meta.maybe_drop_empty_cold();
            }
            shard.symlinks.remove(&ino);
        }
        // Maintain strict lock-ordering invariant (never hold inode_shard & dir_shard together).
        self.clear_dir_complete(ino);
    }

    /// Set or clear the `no_security_xattrs` fast-negative flag on `ino`.
    pub fn set_no_security_xattrs(&self, ino: u64, val: bool) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            meta.set_no_security_xattrs(val);
            if !val {
                meta.set_no_xattrs(false);
            }
        }
    }

    /// Set or clear the `no_xattrs` flag on `ino` (all non-virtual xattrs known absent).
    /// Setting `val = true` also implies `no_security_xattrs = true`.
    pub fn set_no_xattrs(&self, ino: u64, val: bool) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            meta.set_no_xattrs(val);
            if val {
                meta.set_no_security_xattrs(true);
            }
        }
    }

    /// True if `ino` is cached and marked as having zero stored xattrs.
    pub fn has_no_xattrs(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.get(&ino).is_some_and(InodeMeta::no_xattrs)
    }

    /// Set `no_security_xattrs = true` on `ino` unless a positive `security.*` xattr is
    /// already cached for this inode.
    pub fn mark_no_security_xattrs_if_absent(&self, ino: u64) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            let has_pos_security = meta.cold.as_deref().is_some_and(|c| {
                c.xattrs
                    .iter()
                    .any(|(k, v)| k.starts_with("security.") && v.value.is_some())
            });
            if !has_pos_security {
                meta.set_no_security_xattrs(true);
            }
        }
    }

    /// True if `ino` is cached and marked as having no `security.*` xattrs
    /// (including when `no_xattrs == true`).
    pub fn has_no_security_xattrs(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard
            .inodes
            .get(&ino)
            .is_some_and(|m| m.no_security_xattrs() || m.no_xattrs())
    }

    /// Clear `no_security_xattrs` and `no_xattrs` across all cached inodes
    /// (called on `clear_clean_meta` / `RecallToShared`).
    pub fn clear_all_no_security_xattrs(&self) {
        for lock in &self.inode_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            for meta in shard.inodes.values_mut() {
                meta.set_no_security_xattrs(false);
                meta.set_no_xattrs(false);
            }
        }
    }

    /// Record whether `ino` has an extended `system.posix_acl_access` xattr.
    pub fn set_has_posix_acl(&self, ino: u64, val: bool) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            meta.set_has_posix_acl(val);
        }
    }

    /// Look up a cached xattr (returns `Some(Some(bytes))` for positive hit,
    /// `Some(None)` for cached negative hit such as `security.capability`, or
    /// `None` on miss/stale generation).
    pub fn get_xattr(&self, ino: u64, name: &str) -> Option<Option<Vec<u8>>> {
        let now = Instant::now();
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let meta = shard.inodes.get(&ino)?;
        let entry = meta.cold.as_deref()?.xattrs.get(name)?;
        if entry.generation == meta.generation
            && now.saturating_duration_since(entry.cached_at) < self.cfg.xattr_ttl
        {
            Some(entry.value.clone())
        } else {
            None
        }
    }

    /// Cache a positive or negative xattr value keyed by the inode's current `generation`.
    pub fn put_xattr(&self, ino: u64, name: String, value: Option<Vec<u8>>, generation: u64) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            if value.is_some() {
                if name != DIGEST_XATTR && !name.starts_with("dtfs.") {
                    meta.set_no_xattrs(false);
                }
                if name.starts_with("security.") {
                    meta.set_no_security_xattrs(false);
                }
            }
            meta.cold_mut().xattrs.insert(
                name,
                CachedXattr {
                    value,
                    generation,
                    cached_at: Instant::now(),
                },
            );
        }
    }

    /// Clear all cached xattrs (and `no_security_xattrs` / `no_xattrs`) on `ino`.
    pub fn invalidate_xattrs(&self, ino: u64) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            if let Some(c) = meta.cold.as_deref_mut() {
                c.xattrs.clear();
            }
            meta.set_no_security_xattrs(false);
            meta.set_no_xattrs(false);
            meta.maybe_drop_empty_cold();
        }
    }

    /// Get cached symlink target from the dedicated bounded symlink cache if within `symlink_ttl`.
    pub fn get_symlink(&self, ino: u64) -> Option<String> {
        let ttl_us = self.cfg.symlink_ttl.as_micros().min(u64::MAX as u128) as u64;
        if ttl_us == 0 {
            return None;
        }
        let now_us = monotonic_now_us();
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let (target, ts_us) = shard.symlinks.get(&ino)?;
        if now_us.saturating_sub(*ts_us) < ttl_us {
            Some(target.to_string())
        } else {
            None
        }
    }

    /// Cache symlink target for `ino` in the dedicated bounded per-shard symlink cache
    /// (`<= MAX_SYMLINK_CACHE_PER_SHARD` entries/shard = `<= 32,768` total across 64 shards).
    pub fn put_symlink(&self, ino: u64, target: String) {
        let ttl_us = self.cfg.symlink_ttl.as_micros().min(u64::MAX as u128) as u64;
        if ttl_us == 0 {
            return;
        }
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if shard.symlinks.len() >= MAX_SYMLINK_CACHE_PER_SHARD && !shard.symlinks.contains_key(&ino)
        {
            evict_symlink_shard(&mut shard, MAX_SYMLINK_CACHE_PER_SHARD, now_us, ttl_us);
        }
        shard.symlinks.insert(ino, (target.into_boxed_str(), now_us));
    }

    /// Total cached symlink targets across all 64 shards.
    pub fn cached_symlink_count(&self) -> usize {
        self.inode_shards
            .iter()
            .map(|s| s.read().unwrap_or_else(|p| p.into_inner()).symlinks.len())
            .sum()
    }

    // -----------------------------------------------------------------------
    // 64-shard Directory / Negative / ReaddirPlus Snapshot Cache
    // -----------------------------------------------------------------------

    /// Current monotonic mutation generation for `parent_ino`.
    /// Capture this BEFORE sending an async `ListCookie` RPC and pass it as
    /// `expected_dir_gen` into [`Self::populate_complete_dir_atomic`] so any
    /// concurrent local mutation/invalidation rejects stale completeness/snapshots.
    pub fn dir_mutation_gen(&self, parent_ino: u64) -> u64 {
        let shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.dir_gen(parent_ino)
    }

    /// Look up `name` under `parent_ino`.
    pub fn lookup_child(&self, parent_ino: u64, name: &str) -> DirLookupResult {
        let now = Instant::now();
        let shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(children) = shard.children.get(&parent_ino) {
            if let Some(&(child_ino, fetched_at, ttl)) = children.get(name) {
                if !ttl.is_zero() && now.saturating_duration_since(fetched_at) < ttl {
                    return DirLookupResult::Hit(child_ino);
                }
            }
        }
        if let Some(negs) = shard.negatives.get(&parent_ino) {
            if let Some(&expires_at) = negs.get(name) {
                if now < expires_at {
                    return DirLookupResult::Negative;
                }
            }
        }
        DirLookupResult::Miss
    }

    /// Look up `name` under `parent_ino`, also honoring fresh `complete_dirs` completeness
    /// atomically under the same shard read lock. Returns `(result, used_complete_dir)`.
    ///
    /// Never returns `DirLookupResult::Negative` for an existing (even expired) child entry.
    pub fn lookup_child_complete(&self, parent_ino: u64, name: &str) -> (DirLookupResult, bool) {
        let now = Instant::now();
        let shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(children) = shard.children.get(&parent_ino) {
            if let Some(&(child_ino, fetched_at, ttl)) = children.get(name) {
                if !ttl.is_zero() && now.saturating_duration_since(fetched_at) < ttl {
                    return (DirLookupResult::Hit(child_ino), false);
                }
                // Entry exists in `children` (just expired): never fabricate ENOENT!
                return (DirLookupResult::Miss, false);
            }
        }
        if let Some(negs) = shard.negatives.get(&parent_ino) {
            if let Some(&expires_at) = negs.get(name) {
                if now < expires_at {
                    return (DirLookupResult::Negative, false);
                }
            }
        }
        if let Some(&expires_at) = shard.complete_dirs.get(&parent_ino) {
            if now < expires_at {
                return (DirLookupResult::Negative, true);
            }
        }
        (DirLookupResult::Miss, false)
    }

    /// Atomically populate a directory's complete child map, optional `DirSnapshot`, and
    /// `complete_dirs` completeness bit under ONE `dir_shards[idx].write()` lock.
    ///
    /// Correctness invariants (prevents live `#89761` false `-ENOENT` race):
    /// 1. If `dir_mutation_gen(parent_ino) != expected_dir_gen` (a concurrent local mutation,
    ///    invalidation, or recall raced while `ListCookie` was in flight), does NOT install
    ///    stale `snapshot` and does NOT mark `complete_dirs` (returns `false`).
    /// 2. If `entries.len() >= self.dir_cap_per_shard`, clears `complete_dirs` for `parent_ino`
    ///    and returns `false` (cannot fit completely in the shard).
    /// 3. Evicts **OTHER** parents FIRST (explicitly skipping `parent_ino` and clearing
    ///    `complete_dirs` for every evicted parent) so `parent_ino`'s own entries are NEVER
    ///    partially evicted mid-population.
    /// 4. Inserts ALL `entries` into `shard.children[parent_ino]` under the SAME lock and ONLY
    ///    AFTER confirming `shard.children[parent_ino].len() >= entries.len()` (or `entries.is_empty()`),
    ///    marks `complete_dirs` and installs `snapshot`.
    pub fn populate_complete_dir_atomic(
        &self,
        parent_ino: u64,
        entries: &[(String, u64)],
        snapshot: Option<Arc<Vec<CompactDirEntry>>>,
        expected_dir_gen: u64,
        ttl: Duration,
    ) -> bool {
        let now = Instant::now();
        let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());

        if ttl.is_zero() {
            shard.complete_dirs.remove(&parent_ino);
            return false;
        }

        // 1. Reject stale `ListCookie` raced by a concurrent local mutation / invalidation.
        if shard.dir_gen(parent_ino) != expected_dir_gen {
            return false;
        }

        // 2. Refuse completeness if the directory cannot fit completely within `dir_cap_per_shard`.
        if entries.len() >= self.dir_cap_per_shard {
            shard.complete_dirs.remove(&parent_ino);
            return false;
        }

        // 3. Remove any previous child/negative map for `parent_ino` before computing budget.
        if let Some(old_children) = shard.children.remove(&parent_ino) {
            shard.child_count = shard.child_count.saturating_sub(old_children.len());
        }
        if let Some(old_negs) = shard.negatives.remove(&parent_ino) {
            shard.neg_count = shard.neg_count.saturating_sub(old_negs.len());
        }

        // 4. Evict OTHER parents first (strictly skipping `parent_ino` and clearing their
        //    `complete_dirs`) so `parent_ino` can install all `entries` atomically without truncation.
        if shard.child_count.saturating_add(entries.len()) > self.dir_cap_per_shard {
            evict_other_dir_children_for_budget(
                &mut shard,
                self.dir_cap_per_shard,
                entries.len(),
                parent_ino,
                now,
            );
        }

        if !entries.is_empty() {
            let mut new_children = HashMap::with_capacity(entries.len());
            for (name, child_ino) in entries {
                new_children.insert(name.clone(), (*child_ino, now, ttl));
            }
            let inserted = new_children.len();
            shard.children.insert(parent_ino, new_children);
            shard.child_count = shard.child_count.saturating_add(inserted);
        }

        // 5. Post-condition guard: ONLY mark `complete_dirs` and install `snapshot` once
        //    every entry is verified present in `shard.children[parent_ino]`.
        let present = shard.children.get(&parent_ino).map_or(0, HashMap::len);
        if !entries.is_empty() && present < entries.len() {
            shard.complete_dirs.remove(&parent_ino);
            return false;
        }

        shard.complete_dirs.insert(parent_ino, now + ttl);

        if let Some(snap_entries) = snapshot {
            if let Some(old) = shard.snapshots.remove(&parent_ino) {
                shard.snapshot_entry_count = shard
                    .snapshot_entry_count
                    .saturating_sub(old.entries.len());
            }
            if snap_entries.len() <= self.snapshot_entries_cap_per_shard {
                if !shard.snapshots.is_empty()
                    && (shard.snapshots.len() >= self.snapshot_cap_per_shard
                        || shard
                            .snapshot_entry_count
                            .saturating_add(snap_entries.len())
                            > self.snapshot_entries_cap_per_shard)
                {
                    evict_dir_snapshots(
                        &mut shard,
                        self.snapshot_cap_per_shard,
                        self.snapshot_entries_cap_per_shard
                            .saturating_sub(snap_entries.len()),
                        now,
                    );
                }
                let next_cookie = snap_entries
                    .iter()
                    .map(|e| e.cookie)
                    .max()
                    .unwrap_or(0)
                    .saturating_add(1)
                    .max(1);
                shard.snapshot_entry_count = shard
                    .snapshot_entry_count
                    .saturating_add(snap_entries.len());
                shard.snapshots.insert(
                    parent_ino,
                    DirSnapshot {
                        entries: snap_entries,
                        fetched_at: now,
                        ttl,
                        next_cookie,
                    },
                );
            }
        }

        true
    }

    /// Seed a brand-new empty directory (e.g., immediately after `mkdir` in `SingleWriter`)
    /// with both `complete_dirs` and an empty `DirSnapshot` under ONE shard write lock so
    /// subsequent `readdir` / `readdirplus` hits cache with 0 RPCs.
    pub fn seed_empty_complete_dir(&self, dir_ino: u64, ttl: Duration) {
        if ttl.is_zero() {
            self.clear_dir_complete(dir_ino);
            return;
        }
        let now = Instant::now();
        let mut shard = self.dir_shards[Self::shard_idx(dir_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(removed) = shard.children.remove(&dir_ino) {
            shard.child_count = shard.child_count.saturating_sub(removed.len());
        }
        if let Some(removed) = shard.negatives.remove(&dir_ino) {
            shard.neg_count = shard.neg_count.saturating_sub(removed.len());
        }
        if let Some(old) = shard.snapshots.remove(&dir_ino) {
            shard.snapshot_entry_count = shard
                .snapshot_entry_count
                .saturating_sub(old.entries.len());
        }
        if !shard.snapshots.is_empty() && shard.snapshots.len() >= self.snapshot_cap_per_shard {
            evict_dir_snapshots(
                &mut shard,
                self.snapshot_cap_per_shard,
                self.snapshot_entries_cap_per_shard,
                now,
            );
        }
        shard.complete_dirs.insert(dir_ino, now + ttl);
        shard.snapshots.insert(
            dir_ino,
            DirSnapshot {
                entries: Arc::new(Vec::new()),
                fetched_at: now,
                ttl,
                next_cookie: 1,
            },
        );
    }

    /// Mark `dir_ino` as having its complete child set cached using `self.cfg.default_ttl`.
    pub fn mark_dir_complete(&self, dir_ino: u64) {
        self.mark_dir_complete_with_ttl(dir_ino, self.cfg.default_ttl);
    }

    /// Mark `dir_ino` as having its complete child set cached until `Instant::now() + ttl`.
    pub fn mark_dir_complete_with_ttl(&self, dir_ino: u64, ttl: Duration) {
        if ttl.is_zero() {
            self.clear_dir_complete(dir_ino);
            return;
        }
        let expires_at = Instant::now() + ttl;
        let mut shard = self.dir_shards[Self::shard_idx(dir_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        shard.complete_dirs.insert(dir_ino, expires_at);
    }

    /// Clear completeness tracking for `dir_ino`.
    pub fn clear_dir_complete(&self, dir_ino: u64) {
        let mut shard = self.dir_shards[Self::shard_idx(dir_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        shard.complete_dirs.remove(&dir_ino);
    }

    /// Drop `parent_ino`'s materialized `DirSnapshot` and completeness tracking while bumping
    /// `dir_mutation_gen` (e.g., fallback on `rename` when source dentry was not cached locally).
    pub fn invalidate_dir_snapshot_and_complete(&self, parent_ino: u64) {
        let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        shard.bump_dir_gen(parent_ino);
        shard.complete_dirs.remove(&parent_ino);
        if let Some(old_snap) = shard.snapshots.remove(&parent_ino) {
            shard.snapshot_entry_count = shard
                .snapshot_entry_count
                .saturating_sub(old_snap.entries.len());
        }
    }

    /// True if `dir_ino` is currently marked complete and within its completeness TTL.
    pub fn is_dir_complete(&self, dir_ino: u64) -> bool {
        let now = Instant::now();
        let shard = self.dir_shards[Self::shard_idx(dir_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard
            .complete_dirs
            .get(&dir_ino)
            .is_some_and(|&exp| now < exp)
    }

    /// Clear completeness tracking for ALL directories across all 64 shards
    /// (called on `clear_clean_meta` and `RecallToShared`).
    /// Also rolls `evict_epoch` so any in-flight `ListCookie` from before recall cannot
    /// install a stale snapshot or completeness bit after demotion.
    pub fn clear_all_complete_dirs(&self) {
        for lock in &self.dir_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            shard.complete_dirs.clear();
            shard.bump_all_dir_gens();
        }
    }

    /// Clear all cached negative dentries across all 64 shards
    /// (called on `clear_clean_meta` and `RecallToShared`).
    pub fn clear_all_negatives(&self) {
        for lock in &self.dir_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            shard.negatives.clear();
            shard.neg_count = 0;
        }
    }

    /// Look up `name` under `parent_ino` ignoring TTL expiration (for `unlink`/`rmdir`/`rename`
    /// cleanup & `parent_map` maintenance even after dentry TTL has elapsed).
    pub fn lookup_child_any(&self, parent_ino: u64, name: &str) -> Option<u64> {
        let shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard
            .children
            .get(&parent_ino)?
            .get(name)
            .map(|&(child_ino, _, _)| child_ino)
    }

    /// Insert a positive `(parent_ino, name) -> child_ino` entry and clear any negative entry.
    pub fn put_child(&self, parent_ino: u64, name: String, child_ino: u64, ttl: Duration) {
        let now = Instant::now();
        let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());

        let mut removed_neg = false;
        let mut empty_neg = false;
        if let Some(negs) = shard.negatives.get_mut(&parent_ino) {
            removed_neg = negs.remove(&name).is_some();
            empty_neg = negs.is_empty();
        }
        if removed_neg {
            shard.neg_count = shard.neg_count.saturating_sub(1);
        }
        if empty_neg {
            shard.negatives.remove(&parent_ino);
        }

        if shard.child_count >= self.dir_cap_per_shard {
            evict_dir_children(&mut shard, self.dir_cap_per_shard, now);
        }

        if ttl.is_zero() {
            shard.complete_dirs.remove(&parent_ino);
        } else if let Some(exp) = shard.complete_dirs.get_mut(&parent_ino) {
            let child_exp = now + ttl;
            if child_exp < *exp {
                *exp = child_exp;
            }
        }

        let dir = shard.children.entry(parent_ino).or_default();
        if dir.insert(name, (child_ino, now, ttl)).is_none() {
            shard.child_count += 1;
        }
    }

    /// Atomically invalidate `parent_ino`'s materialized `ReaddirPlus` snapshot, clear any
    /// negative entry for `name`, bump `dir_mutation_gen(parent_ino)`, and insert
    /// `(parent_ino, name) -> child_ino` (or remove any stale child and clear `complete_dirs`
    /// when `ttl.is_zero()`) under ONE shard write lock.
    pub fn put_child_replace_snapshot(
        &self,
        parent_ino: u64,
        name: String,
        child_ino: u64,
        ttl: Duration,
    ) {
        self.put_child_update_snapshot(parent_ino, name, child_ino, 0, ttl, false);
    }

    /// Atomically update `parent_ino`'s child entry + negative cache + `dir_mutation_gen`,
    /// and either:
    /// - when `incremental_snapshot == true && !ttl.is_zero()`: incrementally append/update
    ///   `(next_cookie, child_ino, name, dtype)` inside any fresh existing `DirSnapshot`
    ///   (copy-on-write, O(1) in-place append when unshared & under cap; drops snapshot on
    ///   expiry or cap pressure), or
    /// - otherwise: drop any existing `DirSnapshot` for `parent_ino`.
    pub fn put_child_update_snapshot(
        &self,
        parent_ino: u64,
        name: String,
        child_ino: u64,
        dtype: u8,
        ttl: Duration,
        incremental_snapshot: bool,
    ) {
        let now = Instant::now();
        let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());

        shard.bump_dir_gen(parent_ino);

        let mut removed_neg = false;
        let mut empty_neg = false;
        if let Some(negs) = shard.negatives.get_mut(&parent_ino) {
            removed_neg = negs.remove(&name).is_some();
            empty_neg = negs.is_empty();
        }
        if removed_neg {
            shard.neg_count = shard.neg_count.saturating_sub(1);
        }
        if empty_neg {
            shard.negatives.remove(&parent_ino);
        }

        if ttl.is_zero() {
            if let Some(old_snap) = shard.snapshots.remove(&parent_ino) {
                shard.snapshot_entry_count = shard
                    .snapshot_entry_count
                    .saturating_sub(old_snap.entries.len());
            }
            let mut removed_child = false;
            let mut empty_children = false;
            if let Some(children) = shard.children.get_mut(&parent_ino) {
                removed_child = children.remove(&name).is_some();
                empty_children = children.is_empty();
            }
            if removed_child {
                shard.child_count = shard.child_count.saturating_sub(1);
            }
            if empty_children {
                shard.children.remove(&parent_ino);
            }
            shard.complete_dirs.remove(&parent_ino);
            return;
        }

        if shard.child_count >= self.dir_cap_per_shard {
            evict_dir_children(&mut shard, self.dir_cap_per_shard, now);
        }

        let is_complete = if let Some(exp) = shard.complete_dirs.get_mut(&parent_ino) {
            let child_exp = now + ttl;
            if child_exp < *exp {
                *exp = child_exp;
            }
            now < *exp
        } else {
            false
        };
        let prev_child = {
            let dir = shard.children.entry(parent_ino).or_default();
            dir.insert(name.clone(), (child_ino, now, ttl))
        };
        if prev_child.is_none() {
            shard.child_count += 1;
        }

        if !incremental_snapshot {
            if let Some(old_snap) = shard.snapshots.remove(&parent_ino) {
                shard.snapshot_entry_count = shard
                    .snapshot_entry_count
                    .saturating_sub(old_snap.entries.len());
            }
            return;
        }

        // Incremental DirSnapshot maintenance in `SingleWriter`:
        // preserve warm snapshots across local `create`/`mkdir`/`symlink`/`mknod`/`link`.
        let mut drop_snap = false;
        let mut added_entry = false;
        let snapshot_entry_count = shard.snapshot_entry_count;
        if let Some(snap) = shard.snapshots.get_mut(&parent_ino) {
            if !snap.is_fresh(now) {
                drop_snap = true;
            } else {
                // O(1) skip linear scan when directory is complete and `name` is brand new.
                let existing_pos = if prev_child.is_none() && is_complete {
                    None
                } else {
                    snap.entries
                        .iter()
                        .position(|e| e.name.as_ref() == name.as_str())
                };
                if let Some(pos) = existing_pos {
                    let existing = &snap.entries[pos];
                    if existing.ino != child_ino || existing.dtype != dtype {
                        let vec = Arc::make_mut(&mut snap.entries);
                        vec[pos].ino = child_ino;
                        vec[pos].dtype = dtype;
                    }
                } else if snap.entries.len() < self.dir_cap_per_shard
                    && snapshot_entry_count < self.snapshot_entries_cap_per_shard
                {
                    let cookie = snap.next_cookie.max(1);
                    snap.next_cookie = cookie.saturating_add(1);
                    Arc::make_mut(&mut snap.entries).push(CompactDirEntry {
                        cookie,
                        ino: child_ino,
                        name: name.into_boxed_str(),
                        dtype,
                    });
                    added_entry = true;
                } else {
                    drop_snap = true;
                }
            }
        }
        if added_entry {
            shard.snapshot_entry_count = shard.snapshot_entry_count.saturating_add(1);
        }
        if drop_snap {
            if let Some(old_snap) = shard.snapshots.remove(&parent_ino) {
                shard.snapshot_entry_count = shard
                    .snapshot_entry_count
                    .saturating_sub(old_snap.entries.len());
            }
        }
    }

    /// Record a negative lookup (`ENOENT`) for `(parent_ino, name)`.
    pub fn put_negative(&self, parent_ino: u64, name: String, ttl: Duration) {
        let now = Instant::now();
        let expires_at = now + ttl;
        let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());

        let mut removed_child = false;
        let mut empty_children = false;
        if let Some(children) = shard.children.get_mut(&parent_ino) {
            removed_child = children.remove(&name).is_some();
            empty_children = children.is_empty();
        }
        if removed_child {
            shard.child_count = shard.child_count.saturating_sub(1);
        }
        if empty_children {
            shard.children.remove(&parent_ino);
        }

        if shard.neg_count >= self.neg_cap_per_shard {
            evict_dir_negatives(&mut shard, self.neg_cap_per_shard, now);
        }

        let negs = shard.negatives.entry(parent_ino).or_default();
        if negs.insert(name, expires_at).is_none() {
            shard.neg_count += 1;
        }
    }

    /// Remove `name` from `parent_ino` and invalidate its materialized `ReaddirPlus` snapshot.
    pub fn remove_child(&self, parent_ino: u64, name: &str, record_negative: bool) {
        self.remove_child_update_snapshot(parent_ino, name, record_negative, false);
    }

    /// Remove `name` from `parent_ino`, bump `dir_mutation_gen(parent_ino)`, and either
    /// incrementally remove `name` from any fresh `DirSnapshot` (`incremental_snapshot == true`,
    /// preserving sorted cookie order) or drop the snapshot (`incremental_snapshot == false`).
    pub fn remove_child_update_snapshot(
        &self,
        parent_ino: u64,
        name: &str,
        record_negative: bool,
        incremental_snapshot: bool,
    ) {
        let now = Instant::now();
        let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());

        shard.bump_dir_gen(parent_ino);

        let mut removed_child = false;
        let mut empty_children = false;
        if let Some(children) = shard.children.get_mut(&parent_ino) {
            removed_child = children.remove(name).is_some();
            empty_children = children.is_empty();
        }
        if removed_child {
            shard.child_count = shard.child_count.saturating_sub(1);
        }
        if empty_children {
            shard.children.remove(&parent_ino);
        }

        if incremental_snapshot {
            let mut drop_snap = false;
            let mut removed_snap_entry = false;
            if let Some(snap) = shard.snapshots.get_mut(&parent_ino) {
                if !snap.is_fresh(now) {
                    drop_snap = true;
                } else if let Some(pos) = snap.entries.iter().position(|e| e.name.as_ref() == name)
                {
                    // Must use `remove(pos)` (NOT `swap_remove`) to preserve ascending cookie order!
                    Arc::make_mut(&mut snap.entries).remove(pos);
                    removed_snap_entry = true;
                }
            }
            if removed_snap_entry {
                shard.snapshot_entry_count = shard.snapshot_entry_count.saturating_sub(1);
            }
            if drop_snap {
                if let Some(old_snap) = shard.snapshots.remove(&parent_ino) {
                    shard.snapshot_entry_count = shard
                        .snapshot_entry_count
                        .saturating_sub(old_snap.entries.len());
                }
            }
        } else if let Some(old_snap) = shard.snapshots.remove(&parent_ino) {
            shard.snapshot_entry_count = shard
                .snapshot_entry_count
                .saturating_sub(old_snap.entries.len());
        }

        if record_negative && !self.cfg.negative_ttl.is_zero() {
            if shard.neg_count >= self.neg_cap_per_shard {
                evict_dir_negatives(&mut shard, self.neg_cap_per_shard, now);
            }
            let negs = shard.negatives.entry(parent_ino).or_default();
            if negs
                .insert(name.to_string(), now + self.cfg.negative_ttl)
                .is_none()
            {
                shard.neg_count += 1;
            }
        } else if let Some(negs) = shard.negatives.get_mut(&parent_ino) {
            let removed = negs.remove(name).is_some();
            let empty = negs.is_empty();
            if removed {
                shard.neg_count = shard.neg_count.saturating_sub(1);
            }
            if empty {
                shard.negatives.remove(&parent_ino);
            }
        }
    }

    /// Invalidate all directory caches (children, negatives, snapshots, completeness) for `parent_ino`.
    pub fn invalidate_dir(&self, parent_ino: u64) {
        {
            let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            shard.bump_dir_gen(parent_ino);
            if let Some(removed) = shard.children.remove(&parent_ino) {
                shard.child_count = shard.child_count.saturating_sub(removed.len());
            }
            if let Some(removed) = shard.negatives.remove(&parent_ino) {
                shard.neg_count = shard.neg_count.saturating_sub(removed.len());
            }
            if let Some(old_snap) = shard.snapshots.remove(&parent_ino) {
                shard.snapshot_entry_count = shard
                    .snapshot_entry_count
                    .saturating_sub(old_snap.entries.len());
            }
            shard.complete_dirs.remove(&parent_ino);
        }
        // Clear `local_dir_mutated` outside `dir_shards` lock (strict lock-ordering invariant)
        // so explicit remote directory invalidation is never absorbed as a local mutation.
        {
            let mut shard = self.inode_shards[Self::shard_idx(parent_ino)]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(meta) = shard.inodes.get_mut(&parent_ino) {
                meta.set_local_dir_mutated(false);
            }
        }
    }

    /// Store a full `ReaddirPlus` snapshot with stable `u64` cookies for `parent_ino`,
    /// enforcing bounded per-shard snapshot count & entry caps with expired sweeps.
    pub fn put_dir_snapshot(
        &self,
        parent_ino: u64,
        entries: Vec<CompactDirEntry>,
        ttl: Duration,
    ) -> Arc<Vec<CompactDirEntry>> {
        let next_cookie = entries
            .iter()
            .map(|e| e.cookie)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
            .max(1);
        let entries = Arc::new(entries);
        let now = Instant::now();
        let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(old) = shard.snapshots.remove(&parent_ino) {
            shard.snapshot_entry_count = shard
                .snapshot_entry_count
                .saturating_sub(old.entries.len());
        }
        if !shard.snapshots.is_empty()
            && (shard.snapshots.len() >= self.snapshot_cap_per_shard
                || shard.snapshot_entry_count.saturating_add(entries.len())
                    > self.snapshot_entries_cap_per_shard)
        {
            evict_dir_snapshots(
                &mut shard,
                self.snapshot_cap_per_shard,
                self.snapshot_entries_cap_per_shard
                    .saturating_sub(entries.len()),
                now,
            );
        }
        shard.snapshot_entry_count = shard.snapshot_entry_count.saturating_add(entries.len());
        shard.snapshots.insert(
            parent_ino,
            DirSnapshot {
                entries: entries.clone(),
                fetched_at: now,
                ttl,
                next_cookie,
            },
        );
        entries
    }

    /// Retrieve a fresh `ReaddirPlus` snapshot for `parent_ino`, if still valid.
    pub fn get_dir_snapshot(&self, parent_ino: u64) -> Option<Arc<Vec<CompactDirEntry>>> {
        let now = Instant::now();
        let shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let snap = shard.snapshots.get(&parent_ino)?;
        if snap.is_fresh(now) {
            Some(snap.entries.clone())
        } else {
            None
        }
    }

    /// Total cached inode entries across all 64 shards.
    pub fn cached_inode_count(&self) -> usize {
        self.inode_shards
            .iter()
            .map(|s| s.read().unwrap_or_else(|p| p.into_inner()).inodes.len())
            .sum()
    }

    /// Total cached directory snapshots across all 64 shards.
    pub fn cached_snapshot_count(&self) -> usize {
        self.dir_shards
            .iter()
            .map(|s| s.read().unwrap_or_else(|p| p.into_inner()).snapshots.len())
            .sum()
    }

    /// Total detached per-inode barriers across all 64 shards.
    pub fn detached_barrier_count(&self) -> usize {
        self.inode_shards
            .iter()
            .map(|s| s.read().unwrap_or_else(|p| p.into_inner()).barriers.len())
            .sum()
    }

    #[cfg(test)]
    pub fn shard_unpinned_count(&self, ino: u64) -> usize {
        self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .unpinned_count
    }

    #[cfg(test)]
    pub fn dir_shard_child_count(&self, parent_ino: u64) -> usize {
        self.dir_shards[Self::shard_idx(parent_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .child_count
    }

    #[cfg(test)]
    pub fn dir_children_len(&self, parent_ino: u64) -> usize {
        self.dir_shards[Self::shard_idx(parent_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .children
            .get(&parent_ino)
            .map_or(0, HashMap::len)
    }
}

fn evict_inode_shard(shard: &mut InodeShard, cap: usize, now_us: u64) -> Vec<u64> {
    // O(1) short-circuit when every cached inode in this shard is pinned:
    // completely eliminates the O(N^2) linear scan + sort once pinned inodes exceed `cap`.
    if shard.unpinned_count == 0 {
        return Vec::new();
    }

    // Reap idle detached barriers before evicting cached inodes.
    if !shard.barriers.is_empty() {
        shard.barriers.retain(|_, b| Arc::strong_count(b) > 1);
    }

    let mut evicted = Vec::new();
    // First pass: drop expired, unpinned entries (preserving any actively-held barrier).
    let expired: Vec<u64> = shard
        .inodes
        .iter()
        .filter(|(_, meta)| !meta.is_pinned() && !meta.is_fresh_at_us(now_us))
        .map(|(&ino, _)| ino)
        .collect();
    for ino in expired {
        if let Some(meta) = shard.remove_inode(ino) {
            if let Some(barrier) = meta.cold.and_then(|c| c.barrier) {
                if Arc::strong_count(&barrier) > 1 {
                    shard.barriers.insert(ino, barrier);
                }
            }
            evicted.push(ino);
        }
    }
    if shard.inodes.len() < cap || shard.unpinned_count == 0 {
        return evicted;
    }
    // Second pass: drop oldest unpinned entries down to 75% of cap.
    let target = (cap * 3) / 4;
    let mut candidates: Vec<(u64, u64)> = shard
        .inodes
        .iter()
        .filter(|(_, m)| !m.is_pinned())
        .map(|(&ino, m)| (ino, m.fetched_at_us))
        .collect();
    candidates.sort_unstable_by_key(|&(_, ts)| ts);
    let to_drop = shard.inodes.len().saturating_sub(target);
    for (ino, _) in candidates.into_iter().take(to_drop) {
        if let Some(meta) = shard.remove_inode(ino) {
            if let Some(barrier) = meta.cold.and_then(|c| c.barrier) {
                if Arc::strong_count(&barrier) > 1 {
                    shard.barriers.insert(ino, barrier);
                }
            }
            evicted.push(ino);
        }
    }
    evicted
}

fn evict_symlink_shard(shard: &mut InodeShard, cap: usize, now_us: u64, ttl_us: u64) {
    shard
        .symlinks
        .retain(|_, (_, ts_us)| now_us.saturating_sub(*ts_us) < ttl_us);
    if shard.symlinks.len() < cap {
        return;
    }
    let target = ((cap * 3) / 4).min(cap.saturating_sub(1));
    let mut candidates: Vec<(u64, u64)> = shard
        .symlinks
        .iter()
        .map(|(&ino, &(_, ts_us))| (ino, ts_us))
        .collect();
    candidates.sort_unstable_by_key(|&(_, ts_us)| ts_us);
    let to_drop = shard.symlinks.len().saturating_sub(target);
    for (ino, _) in candidates.into_iter().take(to_drop) {
        shard.symlinks.remove(&ino);
    }
}

fn evict_dir_snapshots(
    shard: &mut DirCacheShard,
    max_snaps: usize,
    max_entries: usize,
    now: Instant,
) {
    // First pass: sweep expired snapshots.
    let mut remaining_entries = 0usize;
    shard.snapshots.retain(|_, snap| {
        if snap.is_fresh(now) {
            remaining_entries = remaining_entries.saturating_add(snap.entries.len());
            true
        } else {
            false
        }
    });
    shard.snapshot_entry_count = remaining_entries;

    if shard.snapshots.len() < max_snaps && shard.snapshot_entry_count <= max_entries {
        return;
    }

    // Second pass: drop oldest snapshots until strictly below both count & entry limits.
    let mut candidates: Vec<(u64, Instant)> = shard
        .snapshots
        .iter()
        .map(|(&ino, s)| (ino, s.fetched_at))
        .collect();
    candidates.sort_unstable_by_key(|&(_, ts)| ts);

    let target_snaps = ((max_snaps * 3) / 4).min(max_snaps.saturating_sub(1));
    for (ino, _) in candidates {
        if shard.snapshots.len() <= target_snaps && shard.snapshot_entry_count <= max_entries {
            break;
        }
        if let Some(removed) = shard.snapshots.remove(&ino) {
            shard.snapshot_entry_count = shard
                .snapshot_entry_count
                .saturating_sub(removed.entries.len());
        }
    }
}

/// Evict children from **OTHER** parents (`p != protected_parent`) until
/// `shard.child_count + needed <= cap`, clearing `complete_dirs` for every evicted parent.
fn evict_other_dir_children_for_budget(
    shard: &mut DirCacheShard,
    cap: usize,
    needed: usize,
    protected_parent: u64,
    now: Instant,
) {
    if shard.child_count.saturating_add(needed) <= cap {
        return;
    }
    // Pass 1: sweep expired entries from OTHER parents only.
    let mut remaining = 0usize;
    let mut invalidated_parents = Vec::new();
    shard.children.retain(|&p, map| {
        if p == protected_parent {
            remaining += map.len();
            return !map.is_empty();
        }
        let before = map.len();
        map.retain(|_, (_, ts, ttl)| !ttl.is_zero() && now.saturating_duration_since(*ts) < *ttl);
        if map.len() < before {
            invalidated_parents.push(p);
        }
        remaining += map.len();
        !map.is_empty()
    });
    for p in invalidated_parents {
        shard.complete_dirs.remove(&p);
    }
    shard.child_count = remaining;

    if shard.child_count.saturating_add(needed) <= cap {
        return;
    }

    // Pass 2: drop OTHER parents until budget fits, clearing `complete_dirs` for each evicted parent.
    let other_parents: Vec<u64> = shard
        .children
        .keys()
        .copied()
        .filter(|&p| p != protected_parent)
        .collect();
    for p in other_parents {
        if shard.child_count.saturating_add(needed) <= cap {
            break;
        }
        if let Some(m) = shard.children.remove(&p) {
            shard.child_count = shard.child_count.saturating_sub(m.len());
            shard.complete_dirs.remove(&p);
        }
    }
}

fn evict_dir_children(shard: &mut DirCacheShard, cap: usize, now: Instant) {
    let mut remaining = 0usize;
    let mut invalidated_parents = Vec::new();
    shard.children.retain(|&parent_ino, map| {
        let before = map.len();
        map.retain(|_, (_, ts, ttl)| !ttl.is_zero() && now.saturating_duration_since(*ts) < *ttl);
        if map.len() < before {
            invalidated_parents.push(parent_ino);
        }
        remaining += map.len();
        !map.is_empty()
    });
    for p in invalidated_parents {
        shard.complete_dirs.remove(&p);
    }
    shard.child_count = remaining;
    if shard.child_count >= cap {
        // Safety invariant: any capacity-driven dentry eviction clears `complete_dirs` in this shard.
        shard.complete_dirs.clear();
        // Amortized clear of half the parents in this shard to stay strictly bounded.
        let drop_parents: Vec<u64> = shard
            .children
            .keys()
            .take((shard.children.len() / 2).max(1))
            .copied()
            .collect();
        for p in drop_parents {
            if let Some(m) = shard.children.remove(&p) {
                shard.child_count = shard.child_count.saturating_sub(m.len());
            }
        }
    }
}

fn evict_dir_negatives(shard: &mut DirCacheShard, cap: usize, now: Instant) {
    let mut remaining = 0usize;
    shard.negatives.retain(|_, map| {
        map.retain(|_, &mut exp| now < exp);
        remaining += map.len();
        !map.is_empty()
    });
    shard.neg_count = remaining;
    if shard.neg_count >= cap {
        shard.negatives.clear();
        shard.neg_count = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_stat(ino: u64, size: u64) -> FileStat {
        FileStat {
            ino,
            kind: "file".to_string(),
            size,
            mode: libc::S_IFREG | 0o644,
            uid: 0,
            gid: 0,
            nlink: 1,
            atime_ns: 100,
            mtime_ns: 200,
            ctime_ns: 200,
            blocks: Some(size.div_ceil(512)),
            rdev: 0,
            xattr_hint: 0,
        }
    }

    #[test]
    fn meta_cache_sharding_xattr_and_dir_negatives() {
        let cache = MetaCache::new(MetaCacheConfig {
            max_inodes: 1024,
            max_dir_entries: 1024,
            max_negatives: 256,
            ..Default::default()
        });

        let stat = sample_stat(77, 1024);
        cache.upsert_inode(stat, 5, Duration::from_secs(10));
        cache.put_xattr(77, "user.sha256".into(), Some(b"deadbeef".to_vec()), 5);
        cache.put_xattr(77, "security.capability".into(), None, 5);

        assert_eq!(
            cache.get_xattr(77, "user.sha256"),
            Some(Some(b"deadbeef".to_vec()))
        );
        assert_eq!(cache.get_xattr(77, "security.capability"), Some(None));

        // Local write invalidates user.sha256 and raises effective size
        cache.note_local_write(77, 4096, 999);
        assert_eq!(cache.get_xattr(77, "user.sha256"), None);
        let eff = cache.get_fresh_inode(77).unwrap().effective_stat();
        assert_eq!(eff.size, 4096);
        assert_eq!(eff.mtime_ns, 999);

        // Unlink while open defers discard until last release
        cache.note_open(77, false);
        assert!(cache.mark_unlinked(77));
        assert_eq!(cache.note_release(77, false), (0, 0, true));

        // Directory positive / negative cache
        cache.put_child(1, "hello.txt".into(), 77, Duration::from_secs(10));
        assert_eq!(cache.lookup_child(1, "hello.txt"), DirLookupResult::Hit(77));
        cache.remove_child(1, "hello.txt", true);
        assert_eq!(
            cache.lookup_child(1, "hello.txt"),
            DirLookupResult::Negative
        );
        // Remote creation invalidation (`record_negative = false`) must clear the negative cache entry
        cache.remove_child(1, "hello.txt", false);
        assert_eq!(cache.lookup_child(1, "hello.txt"), DirLookupResult::Miss);

        // Snapshot with stable u64 cookies
        let entries = vec![CompactDirEntry {
            cookie: 10,
            ino: 100,
            name: "a".into(),
            dtype: libc::DT_REG,
        }];
        cache.put_dir_snapshot(1, entries, Duration::from_secs(5));
        let snap = cache.get_dir_snapshot(1).unwrap();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].cookie, 10);
    }

    #[tokio::test]
    async fn meta_cache_per_inode_barrier_works_without_holding_shard_lock() {
        let cache = Arc::new(MetaCache::new(MetaCacheConfig::default()));
        let b1 = cache.inode_barrier(42);
        let b2 = cache.inode_barrier(42);
        assert!(Arc::ptr_eq(&b1, &b2));
        let _guard = b1.write().await;
        // Shard lock must NOT be held while barrier mutex is held
        cache.upsert_inode(sample_stat(42, 10), 1, Duration::from_secs(5));
        assert!(cache.get_fresh_inode(42).is_some());
    }

    #[test]
    fn meta_cache_eviction_bounds_unpinned_entries() {
        let cache = MetaCache::new(MetaCacheConfig {
            max_inodes: 128, // 16 per shard floor -> max 1024 across 64 shards
            ..Default::default()
        });
        // Insert 100 inodes into shard 0 (multiples of 64)
        for i in 0..100u64 {
            cache.upsert_inode(sample_stat(i * 64, 64), 1, Duration::from_secs(60));
        }
        assert!(cache.cached_inode_count() <= 32);
    }

    #[test]
    fn dec_lookup_returns_forgotten_and_prunes_dir_caches_and_idle_barriers() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        let ino = 128u64;
        cache.upsert_inode_and_inc_lookup(sample_stat(ino, 0), 1, Duration::from_secs(30), 2);
        cache.put_child(ino, "child".into(), 999, Duration::from_secs(30));
        cache.put_negative(ino, "missing".into(), Duration::from_secs(30));
        cache.put_dir_snapshot(
            ino,
            vec![CompactDirEntry {
                cookie: 1,
                ino: 999,
                name: "child".into(),
                dtype: libc::DT_REG,
            }],
            Duration::from_secs(30),
        );

        // First forget drops lookup_count 2 -> 1: NOT forgotten yet.
        assert!(!cache.dec_lookup(ino, 1));
        assert!(cache.get_inode_any(ino).is_some());
        assert!(cache.get_dir_snapshot(ino).is_some());

        // Second forget drops lookup_count 1 -> 0: forgotten & pruned!
        assert!(cache.dec_lookup(ino, 1));
        assert!(cache.get_inode_any(ino).is_none());
        assert!(cache.get_dir_snapshot(ino).is_none());
        assert_eq!(cache.lookup_child_any(ino, "child"), None);
        assert_eq!(cache.lookup_child(ino, "missing"), DirLookupResult::Miss);
        assert_eq!(cache.detached_barrier_count(), 0);

        // Active detached barrier is preserved while held, then pruned once released.
        let b = cache.inode_barrier(256);
        assert_eq!(cache.detached_barrier_count(), 1);
        assert!(cache.dec_lookup(256, 1));
        assert_eq!(cache.detached_barrier_count(), 1, "in-use barrier must stay");
        drop(b);
        cache.prune_idle_barriers();
        assert_eq!(cache.detached_barrier_count(), 0, "idle barrier must be pruned");
    }

    #[test]
    fn dir_snapshots_are_strictly_bounded_per_shard() {
        let cache = MetaCache::new(MetaCacheConfig {
            max_dir_entries: 1024,
            ..Default::default()
        });
        // All multiples of 64 land on shard 0.
        for i in 1..=64u64 {
            let dir_ino = i * 64;
            cache.put_dir_snapshot(
                dir_ino,
                vec![CompactDirEntry {
                    cookie: 1,
                    ino: dir_ino + 1,
                    name: "f".into(),
                    dtype: libc::DT_REG,
                }],
                Duration::from_secs(60),
            );
        }
        assert!(
            cache.cached_snapshot_count() <= 4,
            "snapshot count {} exceeded shard cap",
            cache.cached_snapshot_count()
        );
    }

    #[test]
    fn lookup_child_any_atomic_upsert_and_local_mtime_only() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        // Zero-TTL child is Miss via lookup_child, but still visible via lookup_child_any!
        cache.put_child(1, "stale.txt".into(), 55, Duration::ZERO);
        assert_eq!(cache.lookup_child(1, "stale.txt"), DirLookupResult::Miss);
        assert_eq!(cache.lookup_child_any(1, "stale.txt"), Some(55));

        // Atomic upsert_inode_and_inc_lookup pins immediately even with Duration::ZERO TTL.
        let meta = cache.upsert_inode_and_inc_lookup(sample_stat(55, 100), 1, Duration::ZERO, 1);
        assert_eq!(meta.lookup_count, 1);
        assert!(meta.is_pinned());

        // clear_local_mtime_only preserves local_size.
        cache.note_local_write(55, 4096, 9999);
        cache.clear_local_mtime_only(55);
        let after = cache.get_inode_any(55).unwrap();
        assert_eq!(after.local_size(), Some(4096));
        assert_eq!(after.local_mtime_ns(), None);

        // clear_unlinked_open cancels deferred discard on release.
        cache.note_open(55, false);
        assert!(cache.mark_unlinked(55));
        cache.clear_unlinked_open(55);
        assert_eq!(cache.note_release(55, false), (0, 0, false));
    }

    #[test]
    fn passthrough_and_cached_open_accounting_enforces_mutual_exclusion() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        cache.upsert_inode(sample_stat(88, 4096), 1, Duration::from_secs(10));

        assert!(cache.can_start_new_passthrough(88));
        cache.note_open_mode(88, false, OpenIoMode::Passthrough, Some((1001, 7)));
        assert!(!cache.can_start_new_passthrough(88));
        assert!(cache.has_active_passthrough(88));

        // Second concurrent RO open reuses the exact same backing_id (7).
        assert_eq!(cache.try_reuse_passthrough(88), Some(7));

        // Releasing first handle keeps backing_id alive (returns None for close_pt_owner).
        let (r1, w1, _, close1) = cache.note_release_mode(88, false, OpenIoMode::Passthrough);
        assert_eq!((r1, w1, close1), (1, 0, None));
        assert!(cache.has_active_passthrough(88));

        // Releasing final passthrough handle returns owner_fh (1001) to close in kernel.
        let (r2, w2, _, close2) = cache.note_release_mode(88, false, OpenIoMode::Passthrough);
        assert_eq!((r2, w2, close2), (0, 0, Some(1001)));
        assert!(!cache.has_active_passthrough(88));
        assert!(cache.can_start_new_passthrough(88));

        // Once opened cached, passthrough cannot be entered until cached handle closes.
        cache.note_open_mode(88, false, OpenIoMode::Cached, None);
        assert!(!cache.can_start_new_passthrough(88));
        assert_eq!(cache.try_reuse_passthrough(88), None);
    }

    fn sample_dir_stat(ino: u64, nlink: u32, mtime_ns: u64) -> FileStat {
        FileStat {
            ino,
            kind: "dir".to_string(),
            size: 0,
            mode: libc::S_IFDIR | 0o755,
            uid: 0,
            gid: 0,
            nlink,
            atime_ns: mtime_ns,
            mtime_ns,
            ctime_ns: mtime_ns,
            blocks: Some(0),
            rdev: 0,
            xattr_hint: 0,
        }
    }

    #[test]
    fn note_local_dir_mutation_updates_inplace_without_marking_stale() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        cache.upsert_inode(sample_dir_stat(10, 2, 1000), 1, Duration::from_secs(30));

        // Create file inside dir: nlink stays 2, mtime/ctime advance, stays fresh, flag set.
        cache.note_local_dir_mutation(10, 0, 2000);
        let m = cache.get_fresh_inode(10).expect("dir must remain fresh");
        assert!(m.local_dir_mutated());
        assert_eq!(m.stat.nlink, 2);
        assert_eq!(m.stat.mtime_ns, 2000);
        assert_eq!(m.stat.ctime_ns, 2000);

        // mkdir increments nlink 2 -> 3.
        cache.note_local_dir_mutation(10, 1, 3000);
        let m = cache.get_fresh_inode(10).unwrap();
        assert_eq!(m.stat.nlink, 3);
        assert_eq!(m.stat.mtime_ns, 3000);

        // rmdir decrements nlink 3 -> 2, and never drops below 2.
        cache.note_local_dir_mutation(10, -1, 4000);
        assert_eq!(cache.get_fresh_inode(10).unwrap().stat.nlink, 2);
        cache.note_local_dir_mutation(10, -5, 5000);
        assert_eq!(cache.get_fresh_inode(10).unwrap().stat.nlink, 2);

        // Authoritative server upsert absorbs stats and clears `local_dir_mutated`.
        let absorbed = cache.upsert_inode(sample_dir_stat(10, 2, 5100), 2, Duration::from_secs(30));
        assert!(!absorbed.local_dir_mutated());
        assert_eq!(absorbed.stat.mtime_ns, 5100);

        // Explicit invalidate_dir / invalidate_inode clears `local_dir_mutated`.
        cache.note_local_dir_mutation(10, 0, 6000);
        assert!(cache.get_inode_any(10).unwrap().local_dir_mutated());
        cache.invalidate_dir(10);
        assert!(!cache.get_inode_any(10).unwrap().local_dir_mutated());

        cache.note_local_dir_mutation(10, 0, 7000);
        assert!(cache.get_inode_any(10).unwrap().local_dir_mutated());
        cache.invalidate_inode(10);
        assert!(!cache.get_inode_any(10).unwrap().local_dir_mutated());
        assert!(cache.get_fresh_inode(10).is_none());
    }

    #[test]
    fn complete_dirs_lifecycle_and_safety_invariants() {
        // Minimal max_dir_entries so shard cap is 32 entries.
        let cache = MetaCache::new(MetaCacheConfig {
            max_dir_entries: 64,
            default_ttl: Duration::from_secs(30),
            ..Default::default()
        });
        let dir = 64u64; // shard 0
        cache.upsert_inode(sample_dir_stat(dir, 2, 100), 1, Duration::from_secs(30));

        assert!(!cache.is_dir_complete(dir));
        assert_eq!(
            cache.lookup_child_complete(dir, "missing"),
            (DirLookupResult::Miss, false)
        );

        // Mark complete -> absent names resolve to negative hit without RPC.
        cache.mark_dir_complete(dir);
        assert!(cache.is_dir_complete(dir));
        assert_eq!(
            cache.lookup_child_complete(dir, "a.txt"),
            (DirLookupResult::Negative, true)
        );

        // Local insert preserves completeness and serves positive hit.
        cache.put_child(dir, "a.txt".into(), 101, Duration::from_secs(30));
        assert!(cache.is_dir_complete(dir));
        assert_eq!(
            cache.lookup_child_complete(dir, "a.txt"),
            (DirLookupResult::Hit(101), false)
        );
        assert_eq!(
            cache.lookup_child_complete(dir, "b.txt"),
            (DirLookupResult::Negative, true)
        );

        // Local remove preserves completeness and returns negative again.
        cache.remove_child(dir, "a.txt", false);
        assert!(cache.is_dir_complete(dir));
        assert_eq!(
            cache.lookup_child_complete(dir, "a.txt"),
            (DirLookupResult::Negative, true)
        );

        // invalidate_dir clears completeness.
        cache.invalidate_dir(dir);
        assert!(!cache.is_dir_complete(dir));
        assert_eq!(
            cache.lookup_child_complete(dir, "a.txt"),
            (DirLookupResult::Miss, false)
        );

        // invalidate_inode also clears completeness.
        cache.mark_dir_complete(dir);
        assert!(cache.is_dir_complete(dir));
        cache.invalidate_inode(dir);
        assert!(!cache.is_dir_complete(dir));

        // clear_all_complete_dirs clears completeness across all shards.
        cache.mark_dir_complete(dir);
        cache.mark_dir_complete(dir + 1);
        cache.clear_all_complete_dirs();
        assert!(!cache.is_dir_complete(dir));
        assert!(!cache.is_dir_complete(dir + 1));

        // Capacity eviction in shard 0 clears completeness on shard 0.
        cache.mark_dir_complete(dir);
        assert!(cache.is_dir_complete(dir));
        for i in 0..40u64 {
            cache.put_child(dir, format!("f_{i}"), 1000 + i, Duration::from_secs(30));
        }
        assert!(
            !cache.is_dir_complete(dir),
            "dentry capacity eviction must clear complete_dirs"
        );
    }

    #[test]
    fn no_security_xattrs_set_hit_and_clear_invariants() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        cache.upsert_inode(sample_stat(55, 128), 1, Duration::from_secs(30));
        assert!(!cache.has_no_security_xattrs(55));

        cache.set_no_security_xattrs(55, true);
        assert!(cache.has_no_security_xattrs(55));

        // Positive security.* xattr clears flag; mark_no_security_xattrs_if_absent respects it.
        cache.put_xattr(55, "security.capability".into(), Some(vec![1, 2, 3]), 1);
        assert!(!cache.has_no_security_xattrs(55));
        cache.mark_no_security_xattrs_if_absent(55);
        assert!(!cache.has_no_security_xattrs(55));

        // invalidate_xattrs clears both xattrs and no_security_xattrs.
        cache.invalidate_xattrs(55);
        assert!(!cache.has_no_security_xattrs(55));
        cache.mark_no_security_xattrs_if_absent(55);
        assert!(cache.has_no_security_xattrs(55));

        // invalidate_inode clears no_security_xattrs.
        cache.invalidate_inode(55);
        assert!(!cache.has_no_security_xattrs(55));

        // clear_all_no_security_xattrs clears across shards (RecallToShared / clear_clean_meta).
        cache.upsert_inode(sample_stat(56, 64), 1, Duration::from_secs(30));
        cache.set_no_security_xattrs(55, true);
        cache.set_no_security_xattrs(56, true);
        cache.clear_all_no_security_xattrs();
        assert!(!cache.has_no_security_xattrs(55));
        assert!(!cache.has_no_security_xattrs(56));
    }

    #[test]
    fn unpinned_ro_open_and_server_fh_accounting() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        cache.upsert_inode(sample_stat(70, 4096), 1, Duration::from_secs(30));
        cache.upsert_inode(sample_dir_stat(71, 2, 100), 1, Duration::from_secs(30));

        // Directories are never eligible for try_open_cached_ro_sync.
        assert!(!cache.try_open_cached_ro_sync(71));

        // Fresh regular file succeeds and tracks unpinned open.
        assert!(cache.try_open_cached_ro_sync(70));
        assert!(cache.has_open_handles(70));
        assert!(cache.has_unpinned_open_handles(70));
        assert_eq!(cache.unpinned_open_inodes(), vec![70]);

        // Opening a server-backed RW handle alongside it still reports unpinned because 2 > 1.
        cache.note_open_mode_with_fh(70, true, OpenIoMode::Cached, None, true);
        assert!(cache.has_unpinned_open_handles(70));

        // Releasing the RO unpinned handle leaves only the server-backed handle -> not unpinned.
        cache.note_release_mode_with_fh(70, false, OpenIoMode::Cached, false);
        assert!(cache.has_open_handles(70));
        assert!(!cache.has_unpinned_open_handles(70));
        assert!(cache.unpinned_open_inodes().is_empty());

        // Releasing the server-backed handle drops total opens to 0.
        cache.note_release_mode_with_fh(70, true, OpenIoMode::Cached, true);
        assert!(!cache.has_open_handles(70));
    }

    #[test]
    fn meta_cache_pinned_shard_o1_short_circuit_and_unpin_eviction() {
        // `inode_cap_per_shard` hits the floor of 16 for shard 0.
        let cache = MetaCache::new(MetaCacheConfig {
            max_inodes: 1024,
            ..Default::default()
        });

        // Insert 8,500 pinned inodes ALL into shard 0 (multiples of 64).
        let started = Instant::now();
        for i in 1..=8_500u64 {
            let ino = i * 64;
            cache.upsert_inode_and_inc_lookup(sample_stat(ino, 64), 1, Duration::from_secs(60), 1);
        }
        let elapsed = started.elapsed();
        assert_eq!(cache.shard_unpinned_count(0), 0);
        assert_eq!(cache.cached_inode_count(), 8_500);
        assert!(
            elapsed < Duration::from_secs(2),
            "8,500 pinned inserts in one shard took {elapsed:?} (O(N^2) regression?)"
        );

        // Insert 2,000 more pinned inodes — O(1) short-circuit keeps this super fast.
        let extra_started = Instant::now();
        for i in 8_501..=10_500u64 {
            let ino = i * 64;
            cache.upsert_inode_and_inc_lookup(sample_stat(ino, 64), 1, Duration::from_secs(60), 1);
        }
        assert!(
            extra_started.elapsed() < Duration::from_secs(1),
            "subsequent pinned inserts must short-circuit in O(1), took {:?}",
            extra_started.elapsed()
        );
        assert_eq!(cache.shard_unpinned_count(0), 0);
        assert_eq!(cache.cached_inode_count(), 10_500);

        // Unpin via open+forget+release -> restores `unpinned_count`, and next insert evicts it!
        let target = 64u64;
        cache.note_open(target, false);
        assert!(!cache.dec_lookup(target, 1), "still pinned by open reader");
        assert_eq!(cache.shard_unpinned_count(0), 0);
        cache.note_release(target, false);
        assert_eq!(
            cache.shard_unpinned_count(0),
            1,
            "releasing last pin must increment unpinned_count"
        );

        let (_, evicted) = cache.upsert_inode_and_inc_lookup_returning_evicted(
            sample_stat(20_000 * 64, 64),
            1,
            Duration::from_secs(60),
            1,
        );
        assert_eq!(evicted, vec![target]);
        assert_eq!(cache.shard_unpinned_count(0), 0);
        assert!(cache.get_inode_any(target).is_none());

        // Forgetting pinned inodes removes them directly and keeps `unpinned_count == 0`.
        assert!(cache.dec_lookup(128, 1));
        assert_eq!(cache.shard_unpinned_count(0), 0);
    }

    #[test]
    fn inode_meta_lazy_barrier_no_xattrs_and_put_child_replace_snapshot() {
        let cache = MetaCache::new(MetaCacheConfig::default());

        // 1. Lazy barrier: `None` on insert, allocated only on first `inode_barrier()`.
        let mut st = sample_stat(300, 128);
        st.xattr_hint = XATTR_HINT_NONE;
        let inserted = cache.upsert_inode(st, 1, Duration::from_secs(30));
        assert!(inserted.barrier().is_none(), "barrier must stay None on insert");
        assert!(!inserted.has_cold(), "clean inode must keep cold = None");
        assert!(inserted.no_xattrs());
        assert!(cache.has_no_xattrs(300));
        assert!(cache.has_no_security_xattrs(300));

        let b1 = cache.inode_barrier(300);
        let after_barrier = cache.get_inode_any(300).unwrap();
        assert!(after_barrier.barrier().is_some());
        let b2 = cache.inode_barrier(300);
        assert!(Arc::ptr_eq(&b1, &b2));

        // 2. Virtual `user.sha256` positive cache preserves `no_xattrs`, while real xattr clears it.
        cache.put_xattr(300, DIGEST_XATTR.to_owned(), Some(vec![b'a'; 64]), 1);
        assert!(cache.has_no_xattrs(300));
        cache.put_xattr(300, "user.tag".to_owned(), Some(b"v1".to_vec()), 1);
        assert!(!cache.has_no_xattrs(300));

        // 3. Server stat refresh with `XATTR_HINT_NONE` sets `no_xattrs = true`;
        //    `XATTR_HINT_PRESENT` clears `no_xattrs = false`.
        let mut none_st = sample_stat(300, 128);
        none_st.xattr_hint = XATTR_HINT_NONE;
        cache.upsert_inode(none_st, 2, Duration::from_secs(30));
        assert!(cache.has_no_xattrs(300));

        let mut present_st = sample_stat(300, 128);
        present_st.xattr_hint = XATTR_HINT_PRESENT;
        cache.upsert_inode(present_st, 3, Duration::from_secs(30));
        assert!(!cache.has_no_xattrs(300));
        assert!(!cache.has_no_security_xattrs(300));

        // 4. `put_child_replace_snapshot` invalidates snapshot + clears negative + inserts child in one lock.
        cache.put_dir_snapshot(
            1,
            vec![CompactDirEntry {
                cookie: 1,
                ino: 301,
                name: "old".into(),
                dtype: libc::DT_REG,
            }],
            Duration::from_secs(30),
        );
        cache.put_negative(1, "new.txt".into(), Duration::from_secs(30));
        cache.mark_dir_complete(1);
        assert!(cache.get_dir_snapshot(1).is_some());
        assert_eq!(cache.lookup_child(1, "new.txt"), DirLookupResult::Negative);

        cache.put_child_replace_snapshot(1, "new.txt".into(), 300, Duration::from_secs(30));
        assert!(cache.get_dir_snapshot(1).is_none(), "snapshot must be invalidated");
        assert_eq!(cache.lookup_child(1, "new.txt"), DirLookupResult::Hit(300));
        assert!(cache.is_dir_complete(1));

        // Zero TTL removes stale child and clears complete_dirs.
        cache.put_child_replace_snapshot(1, "new.txt".into(), 300, Duration::ZERO);
        assert_eq!(cache.lookup_child_any(1, "new.txt"), None);
        assert!(!cache.is_dir_complete(1));
    }

    #[test]
    fn populate_complete_dir_atomic_prevents_89761_false_enoent_and_mutation_race() {
        // Choose max_dir_entries so `dir_cap_per_shard` == 128 on shard 0.
        let cache = MetaCache::new(MetaCacheConfig {
            max_dir_entries: 128 * META_CACHE_SHARDS,
            default_ttl: Duration::from_secs(30),
            ..Default::default()
        });
        assert_eq!(cache.dir_cap_per_shard(), 128);
        let ttl = Duration::from_secs(30);

        // Pre-fill shard 0 with 118 entries (`dir_cap_per_shard - 10`) across OTHER parents
        // (all multiples of 64 land on shard 0).
        let other_a = 64u64;
        let other_b = 128u64;
        for i in 0..60u64 {
            cache.put_child(other_a, format!("a_{i}"), 10_000 + i, ttl);
        }
        for i in 0..58u64 {
            cache.put_child(other_b, format!("b_{i}"), 20_000 + i, ttl);
        }
        cache.mark_dir_complete_with_ttl(other_a, ttl);
        cache.mark_dir_complete_with_ttl(other_b, ttl);
        assert_eq!(cache.dir_shard_child_count(other_a), 118);

        // Target directory on the EXACT same shard 0 (`target_dir = 192`) populated with 50 entries
        // (would cross `dir_cap_per_shard = 128` after entry #10 under the old non-atomic loop!).
        let target_dir = 192u64;
        let gen_before = cache.dir_mutation_gen(target_dir);
        let mut pairs = Vec::with_capacity(50);
        let mut snap = Vec::with_capacity(50);
        for i in 1..=50u64 {
            let name = format!("entry_{i:02}.js");
            let child_ino = 30_000 + i;
            pairs.push((name.clone(), child_ino));
            snap.push(CompactDirEntry {
                cookie: i,
                ino: child_ino,
                name: name.into_boxed_str(),
                dtype: libc::DT_REG,
            });
        }
        let installed = cache.populate_complete_dir_atomic(
            target_dir,
            &pairs,
            Some(Arc::new(snap)),
            gen_before,
            ttl,
        );
        assert!(installed, "atomic population must succeed by evicting OTHER parents first");
        assert!(cache.is_dir_complete(target_dir));
        assert_eq!(cache.dir_children_len(target_dir), 50);
        assert!(
            cache.dir_shard_child_count(target_dir) <= cache.dir_cap_per_shard(),
            "shard child count must remain bounded"
        );

        // ALL 50 entries MUST resolve to `Hit` via `lookup_child_complete` — NEVER false Negative/ENOENT!
        for i in 1..=50u64 {
            let name = format!("entry_{i:02}.js");
            assert_eq!(
                cache.lookup_child_complete(target_dir, &name),
                (DirLookupResult::Hit(30_000 + i), false),
                "entry #{i} must NEVER suffer false ENOENT after populate_complete_dir_atomic"
            );
        }
        // Genuine missing entry still hits complete_dirs fast negative.
        assert_eq!(
            cache.lookup_child_complete(target_dir, "truly_missing.js"),
            (DirLookupResult::Negative, true)
        );
        // Evicted sibling parent(s) must have `complete_dirs` cleared so they never fabricate ENOENT!
        if cache.dir_children_len(other_a) < 60 {
            assert!(!cache.is_dir_complete(other_a));
        }
        if cache.dir_children_len(other_b) < 58 {
            assert!(!cache.is_dir_complete(other_b));
        }

        // Concurrent mutation race: capture `gen_before`, mutate `target_dir` while `ListCookie`
        // is "in flight" -> `populate_complete_dir_atomic` MUST abort (return `false`), NOT
        // install stale snapshot, and NOT mark `complete_dirs`!
        let race_dir = 256u64; // shard 0
        let stale_gen = cache.dir_mutation_gen(race_dir);
        cache.put_child_update_snapshot(
            race_dir,
            "fresh_local.txt".into(),
            99_001,
            libc::DT_REG,
            ttl,
            true,
        );
        assert_ne!(cache.dir_mutation_gen(race_dir), stale_gen);

        let stale_pairs = vec![("old_only.txt".to_owned(), 99_000)];
        let stale_snap = Arc::new(vec![CompactDirEntry {
            cookie: 1,
            ino: 99_000,
            name: "old_only.txt".into(),
            dtype: libc::DT_REG,
        }]);
        let raced_ok = cache.populate_complete_dir_atomic(
            race_dir,
            &stale_pairs,
            Some(stale_snap),
            stale_gen,
            ttl,
        );
        assert!(!raced_ok, "concurrent mutation race MUST reject stale ListCookie");
        assert!(
            !cache.is_dir_complete(race_dir),
            "raced dir must NOT be marked complete"
        );
        assert!(
            cache.get_dir_snapshot(race_dir).is_none(),
            "raced dir must NOT install stale snapshot"
        );
        assert_eq!(
            cache.lookup_child(race_dir, "fresh_local.txt"),
            DirLookupResult::Hit(99_001),
            "concurrently created local child must remain intact"
        );
    }

    #[test]
    fn inode_meta_compaction_zero_alloc_barrier_probe_and_bounded_symlink_cache() {
        let stat_sz = std::mem::size_of::<CompactStat>();
        let sz = std::mem::size_of::<InodeMeta>();
        let dirent_sz = std::mem::size_of::<CompactDirEntry>();
        assert_eq!(stat_sz, 64, "CompactStat should pack cleanly into 64 B");
        assert_eq!(sz, 104, "InodeMeta should pack cleanly into 104 B");
        assert_eq!(dirent_sz, 40, "CompactDirEntry should pack cleanly into 40 B");
        assert!(
            sz <= 144,
            "InodeMeta size {sz} B exceeded 144 B compaction budget"
        );

        let cache = MetaCache::new(MetaCacheConfig::default());

        // Clean regular file, directory, and symlink must ALL keep `cold == None`.
        let file_meta = cache.upsert_inode(sample_stat(101, 4096), 1, Duration::from_secs(30));
        let dir_meta = cache.upsert_inode(sample_dir_stat(102, 2, 500), 1, Duration::from_secs(30));
        let sym_stat = FileStat {
            ino: 103,
            kind: "symlink".to_owned(),
            size: 12,
            mode: libc::S_IFLNK | 0o777,
            uid: 0,
            gid: 0,
            nlink: 1,
            atime_ns: 100,
            mtime_ns: 100,
            ctime_ns: 100,
            blocks: Some(0),
            rdev: 0,
            xattr_hint: XATTR_HINT_NONE,
        };
        let sym_meta = cache.upsert_inode(sym_stat, 1, Duration::from_secs(30));
        assert!(!file_meta.has_cold(), "clean regular file must have cold = None");
        assert!(!dir_meta.has_cold(), "clean directory must have cold = None");
        assert!(!sym_meta.has_cold(), "clean symlink must have cold = None");

        // `try_get_inode_barrier` MUST NOT allocate `cold` or `barrier`!
        assert!(cache.try_get_inode_barrier(101).is_none());
        assert!(cache.try_get_inode_barrier(102).is_none());
        assert!(cache.try_get_inode_barrier(103).is_none());
        assert!(!cache.get_inode_any(101).unwrap().has_cold());
        assert_eq!(cache.detached_barrier_count(), 0);

        // Once `inode_barrier` is explicitly requested, `try_get_inode_barrier` returns it.
        let b = cache.inode_barrier(101);
        assert!(Arc::ptr_eq(&b, &cache.try_get_inode_barrier(101).unwrap()));

        // Opening and releasing a clean RO file drops `cold` back to `None`!
        assert!(cache.try_open_cached_ro_sync(104) == false);
        cache.upsert_inode(sample_stat(104, 128), 1, Duration::from_secs(30));
        assert!(cache.try_open_cached_ro_sync(104));
        assert!(cache.get_inode_any(104).unwrap().has_cold());
        cache.note_release(104, false);
        assert!(
            !cache.get_inode_any(104).unwrap().has_cold(),
            "releasing last clean RO handle must free Box<InodeCold>"
        );

        // Bounded symlink cache: inserting 40,000 symlinks stays strictly `<= 32,768` entries
        // and does NOT allocate `cold` on symlink `InodeMeta`!
        cache.put_symlink(103, "/target/103".to_owned());
        assert_eq!(cache.get_symlink(103).as_deref(), Some("/target/103"));
        assert!(
            !cache.get_inode_any(103).unwrap().has_cold(),
            "symlink target must live outside InodeMeta/InodeCold"
        );
        for i in 1..=40_000u64 {
            cache.put_symlink(10_000 + i, format!("/bazel/execroot/sym_{i}"));
        }
        let cached_syms = cache.cached_symlink_count();
        assert!(
            cached_syms <= MAX_SYMLINK_CACHE_ENTRIES,
            "symlink cache {cached_syms} exceeded cap {MAX_SYMLINK_CACHE_ENTRIES}"
        );
        assert!(
            cached_syms >= MAX_SYMLINK_CACHE_ENTRIES / 2,
            "symlink cache should retain warm working set, got {cached_syms}"
        );
    }
}
