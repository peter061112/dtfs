use crate::{now_ns, Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};
pub const CHUNK: usize = 1024 * 1024;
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
#[derive(Debug, Clone, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Inode {
    pub stat: Stat,
    pub acl: Acl,
    pub chunks: Arc<BTreeMap<u64, String>>,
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
        if self.stat.kind == Kind::File {
            self.xattrs.remove(DIGEST_XATTR);
        }
    }
    pub(crate) fn chunk_hashes(&self) -> impl Iterator<Item = &String> {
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
#[derive(Clone, Serialize, Deserialize)]
pub struct Tree {
    pub root: u64,
    pub next_ino: u64,
    pub generation: u64,
    pub inodes: BTreeMap<u64, Arc<Inode>>,
}
impl Tree {
    pub fn new() -> Self {
        let root = Inode::new(1, Kind::Dir, 0o755, &Identity::root());
        Self {
            root: 1,
            next_ino: 2,
            generation: 1,
            inodes: BTreeMap::from([(1, Arc::new(root))]),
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
}
