//! Mount-time prefetch planning and streaming (`prd/mount-prefetch.md`).
//!
//! One `MountPrefetch` call streams, in order:
//! 1. bounded directory snapshots (BFS from the mount root) for fast `ls` and
//!    name resolution right after mount;
//! 2. the contents of "recently hot" regular files (recent read count at or
//!    above `min_recent_reads`, default 2 = "more than once"), largest recent
//!    count first;
//! 3. one stats item.
//!
//! Budgets come from the request and are clamped by server config; the caller
//! consumes a bounded channel, so a slow or vanished client just causes the
//! send to fail and the stream to stop (cancellation). Prefetch never mutates
//! the namespace and never charges the hot counters for its own reads.

use super::{fuse_grpc::pb, lock, Account, State};
use dtfs_core::model::Kind;
use std::{
    collections::{BTreeSet, VecDeque},
    sync::atomic::Ordering,
    time::Instant,
};

/// Server hot-counter configuration (`"hot"` in the server JSON).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HotConfig {
    pub enabled: bool,
    /// Slot capacity of the bounded approximate counter (0 disables).
    pub entries: usize,
    /// Recency half-window; a file stays "recently hot" for two epochs.
    /// Reads are counted at most once per file per minute (per-node dedup).
    pub epoch_ms: u64,
}

impl Default for HotConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            entries: 1 << 20,     // ~1M files, ~24 MiB
            epoch_ms: 600_000,    // 10 minutes
        }
    }
}

impl HotConfig {
    pub fn epoch(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.epoch_ms)
    }

    pub fn validate(&self) -> dtfs_core::Result<()> {
        if !(1_000..=86_400_000).contains(&self.epoch_ms) {
            return Err(dtfs_core::Error::new(
                libc::EINVAL,
                "hot.epoch_ms must be 1000..=86400000",
            ));
        }
        if self.enabled && self.entries > 0 && self.entries < 64 {
            return Err(dtfs_core::Error::new(
                libc::EINVAL,
                "hot.entries must be 0 or >= 64",
            ));
        }
        if self.entries > (1 << 24) {
            return Err(dtfs_core::Error::new(
                libc::EINVAL,
                "hot.entries must be <= 16777216",
            ));
        }
        Ok(())
    }
}

/// Server prefetch policy (`"prefetch"` in the server JSON). The fields are
/// hard caps; request values of 0 fall back to the built-in conservative
/// defaults, never to the caps.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PrefetchConfig {
    pub enabled: bool,
    pub max_dirs: u32,
    pub max_dir_entries: u32,
    pub max_meta_bytes: u64,
    pub max_files: u32,
    pub max_blob_bytes: u64,
    pub max_file_bytes: u64,
    pub frame_bytes: u32,
    pub min_recent_reads: u32,
    /// Concurrent native (DTF1) prefetch cursors.  Bounded so a buggy or
    /// hostile client cannot leak per-session server state.
    #[serde(default = "default_cursor_sessions")]
    pub cursor_sessions: u32,
    /// Idle TTL for a native prefetch cursor; an abandoned chunked walk is
    /// swept instead of pinning its BFS state until restart.
    #[serde(default = "default_cursor_idle_ms")]
    pub cursor_idle_ms: u64,
}
fn default_cursor_sessions() -> u32 {
    64
}
fn default_cursor_idle_ms() -> u64 {
    60_000
}

impl Default for PrefetchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_dirs: 4096,
            max_dir_entries: 1 << 20,
            max_meta_bytes: 64 << 20,
            max_files: 1024,
            max_blob_bytes: 256 << 20,
            max_file_bytes: 16 << 20,
            frame_bytes: 1 << 20,
            min_recent_reads: 2,
            cursor_sessions: default_cursor_sessions(),
            cursor_idle_ms: default_cursor_idle_ms(),
        }
    }
}

impl PrefetchConfig {
    pub fn validate(&self) -> dtfs_core::Result<()> {
        if self.max_dirs == 0 || self.max_dirs > 65536 {
            return Err(dtfs_core::Error::new(
                libc::EINVAL,
                "prefetch.max_dirs must be 1..=65536",
            ));
        }
        if self.max_dir_entries == 0 {
            return Err(dtfs_core::Error::new(
                libc::EINVAL,
                "prefetch.max_dir_entries must be positive",
            ));
        }
        if self.max_meta_bytes == 0 || self.max_meta_bytes > (1 << 30) {
            return Err(dtfs_core::Error::new(
                libc::EINVAL,
                "prefetch.max_meta_bytes must be 1..=1073741824",
            ));
        }
        if self.max_files == 0 || self.max_files > 65536 {
            return Err(dtfs_core::Error::new(
                libc::EINVAL,
                "prefetch.max_files must be 1..=65536",
            ));
        }
        if self.max_blob_bytes == 0 || self.max_blob_bytes > (1 << 31) {
            return Err(dtfs_core::Error::new(
                libc::EINVAL,
                "prefetch.max_blob_bytes must be 1..=2147483648",
            ));
        }
        if self.max_file_bytes == 0
            || self.max_file_bytes > self.max_blob_bytes
            || self.max_file_bytes > (64 << 20)
        {
            return Err(dtfs_core::Error::new(
                libc::EINVAL,
                "prefetch.max_file_bytes must be 1..=min(max_blob_bytes, 67108864)",
            ));
        }
        if !(4096..=(1 << 20)).contains(&self.frame_bytes) {
            return Err(dtfs_core::Error::new(
                libc::EINVAL,
                "prefetch.frame_bytes must be 4096..=1048576",
            ));
        }
        if self.min_recent_reads == 0 {
            return Err(dtfs_core::Error::new(
                libc::EINVAL,
                "prefetch.min_recent_reads must be positive",
            ));
        }
        if !(1..=1024).contains(&self.cursor_sessions) {
            return Err(dtfs_core::Error::new(
                libc::EINVAL,
                "prefetch.cursor_sessions must be 1..=1024",
            ));
        }
        if !(1_000..=600_000).contains(&self.cursor_idle_ms) {
            return Err(dtfs_core::Error::new(
                libc::EINVAL,
                "prefetch.cursor_idle_ms must be 1000..=600000",
            ));
        }
        Ok(())
    }
}

/// Effective per-request budgets after clamping.
#[derive(Debug, Clone, Copy)]
struct Budget {
    max_dirs: usize,
    max_entries: usize,
    max_meta_bytes: u64,
    max_files: usize,
    max_blob_bytes: u64,
    max_file_bytes: u64,
    frame_bytes: usize,
    min_recent_reads: u32,
}

impl Budget {
    fn resolve(request: &pb::MountPrefetchRequest, config: &PrefetchConfig) -> Self {
        let pick = |requested: u64, default: u64, cap: u64| {
            let value = if requested == 0 { default } else { requested };
            value.min(cap)
        };
        // max_blob_bytes == 0 is an explicit "metadata only" request (a client
        // without a landing cache): it is not a default sentinel.
        let max_blob_bytes = request.max_blob_bytes.min(config.max_blob_bytes);
        Self {
            max_dirs: pick(request.max_dirs as u64, 64, config.max_dirs as u64) as usize,
            max_entries: pick(
                request.max_dir_entries as u64,
                65_536,
                config.max_dir_entries as u64,
            ) as usize,
            max_meta_bytes: pick(request.max_meta_bytes, 4 << 20, config.max_meta_bytes),
            max_files: if max_blob_bytes == 0 {
                0
            } else {
                pick(request.max_files as u64, 128, config.max_files as u64) as usize
            },
            max_blob_bytes,
            max_file_bytes: pick(request.max_file_bytes, 4 << 20, config.max_file_bytes),
            frame_bytes: pick(
                request.frame_bytes as u64,
                256 << 10,
                config.frame_bytes as u64,
            )
            .max(4096) as usize,
            min_recent_reads: pick(
                request.min_recent_reads as u64,
                config.min_recent_reads as u64,
                u32::MAX as u64,
            )
            .max(1) as u32,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Summary {
    pub dirs: u64,
    pub entries: u64,
    pub blob_files: u64,
    pub blob_bytes: u64,
    pub skipped_files: u64,
    pub truncated: bool,
    pub elapsed_us: u64,
}

/// Estimated wire size of one directory entry (name + stat + framing).
fn entry_wire_bytes(name: &[u8]) -> u64 {
    name.len() as u64 + 96
}

fn stat_pb(stat: &dtfs_core::model::Stat, generation: u64, xattr_hint: u8) -> pb::Stat {
    pb::Stat {
        ino: stat.ino,
        size: stat.size,
        mode: stat.mode,
        uid: stat.uid,
        gid: stat.gid,
        nlink: stat.nlink,
        kind: match stat.kind {
            Kind::File => 1,
            Kind::Dir => 2,
            Kind::Symlink => 3,
            Kind::Fifo => 4,
            Kind::Socket => 5,
            Kind::Char => 6,
            Kind::Block => 7,
        },
        rdev: stat.rdev as u64,
        atime_ns: stat.atime_ns,
        mtime_ns: stat.mtime_ns,
        ctime_ns: stat.ctime_ns,
        generation,
        xattr_hint: xattr_hint as u32,
    }
}

fn item_dir(dir: pb::PrefetchDir) -> pb::MountPrefetchItem {
    pb::MountPrefetchItem {
        item: Some(pb::mount_prefetch_item::Item::Dir(dir)),
    }
}

fn item_blob_meta(meta: pb::PrefetchBlobMeta) -> pb::MountPrefetchItem {
    pb::MountPrefetchItem {
        item: Some(pb::mount_prefetch_item::Item::BlobMeta(meta)),
    }
}

fn item_blob_data(data: pb::PrefetchBlobData) -> pb::MountPrefetchItem {
    pb::MountPrefetchItem {
        item: Some(pb::mount_prefetch_item::Item::BlobData(data)),
    }
}

fn item_stats(stats: pb::MountPrefetchStats) -> pb::MountPrefetchItem {
    pb::MountPrefetchItem {
        item: Some(pb::mount_prefetch_item::Item::Stats(stats)),
    }
}

/// Build and send the whole prefetch stream. Returns `Ok(None)` when prefetch
/// is disabled, `Err` when the root is unusable; the caller treats both as
/// "prefetch skipped, mount continues".
pub(crate) fn run(
    state: &State,
    account: &Account,
    request: pb::MountPrefetchRequest,
    mut send: impl FnMut(pb::MountPrefetchItem) -> bool,
) -> dtfs_core::Result<Option<Summary>> {
    if !state.prefetch.enabled {
        return Ok(None);
    }
    let started = Instant::now();
    let budget = Budget::resolve(&request, &state.prefetch);
    let id = &account.id;
    let mut summary = Summary::default();
    let mut meta_bytes: u64 = 0;
    let mut entries_total: usize = 0;
    let mut dirs_sent: usize = 0;
    let mut queue: VecDeque<u64> = VecDeque::from([request.root]);
    let mut seen: BTreeSet<u64> = BTreeSet::new();

    while let Some(dir) = queue.pop_front() {
        if dirs_sent >= budget.max_dirs
            || entries_total >= budget.max_entries
            || meta_bytes >= budget.max_meta_bytes
        {
            summary.truncated = true;
            break;
        }
        if !seen.insert(dir) {
            continue;
        }
        // Build one bounded directory item under the read guard, then release
        // it before sending so a slow client never blocks namespace writers.
        let built = {
            let fs = state.fs.read()?;
            match state.meta_cache.list(&fs, dir, id) {
                Err(_) => None,
                Ok(listing) => {
                    let generation = fs.inode(dir).map(|node| node.generation).unwrap_or(0);
                    let mut entries = Vec::new();
                    let mut truncated = false;
                    for (name, stat) in listing.iter() {
                        let wire = entry_wire_bytes(name.as_bytes());
                        if entries_total + entries.len() >= budget.max_entries
                            || meta_bytes + wire > budget.max_meta_bytes
                        {
                            truncated = true;
                            break;
                        }
                        let (child_generation, child_xattr_hint) = fs
                            .inode(stat.ino)
                            .map(|node| {
                                (
                                    node.generation,
                                    if node.xattrs.is_empty() { 1u8 } else { 2u8 },
                                )
                            })
                            .unwrap_or((0, 0));
                        if stat.kind == Kind::Dir {
                            queue.push_back(stat.ino);
                        }
                        entries.push(pb::DirEntry {
                            name: name.as_bytes().to_vec(),
                            stat: Some(stat_pb(stat, child_generation, child_xattr_hint)),
                        });
                        meta_bytes += wire;
                    }
                    Some((generation, entries, truncated))
                }
            }
        };
        let Some((generation, entries, truncated)) = built else {
            continue;
        };
        let count = entries.len();
        if !send(item_dir(pb::PrefetchDir {
            ino: dir,
            generation,
            entries,
            truncated,
        })) {
            // Client cancelled (dropped the stream): stop without stats but
            // keep the counters for what was sent.
            record_counters(state, &summary);
            return Ok(Some(summary));
        }
        if truncated {
            summary.truncated = true;
        }
        dirs_sent += 1;
        entries_total += count;
        summary.dirs += 1;
        summary.entries += count as u64;
    }

    // Hot blobs: recent count at/above the threshold, largest first, bounded
    // by file count and bytes. Over-select so size/ACL filtering still fills
    // the budget when some candidates are ineligible.
    // In `metadata_only` mode the server must NEVER read file data from BOS.
    let candidates = if state.direct.metadata_only {
        Vec::new()
    } else {
        state
            .hot
            .as_ref()
            .map(|hot| {
                hot.select(
                    budget.min_recent_reads,
                    (budget.max_files.saturating_mul(4)).clamp(1, 4096),
                )
            })
            .unwrap_or_default()
    };
    let mut blob_bytes: u64 = 0;
    let mut blob_files: usize = 0;
    for candidate in candidates {
        if blob_files >= budget.max_files || blob_bytes >= budget.max_blob_bytes {
            summary.truncated = true;
            break;
        }
        let remaining = budget.max_blob_bytes - blob_bytes;
        // Prepare the version-pinned read under the authority lock, then read
        // the payload outside it (same shape as the raw data plane).
        let prepared = {
            let mut fs = state.fs.lock()?;
            let (kind, size, generation, mtime_ns) = match fs.inode(candidate.ino) {
                Ok(node) => (
                    node.stat.kind.clone(),
                    node.stat.size,
                    node.generation,
                    node.stat.mtime_ns,
                ),
                Err(_) => {
                    summary.skipped_files += 1;
                    continue;
                }
            };
            if kind != Kind::File {
                summary.skipped_files += 1;
                continue;
            }
            if size > budget.max_file_bytes || size > remaining {
                summary.skipped_files += 1;
                continue;
            }
            let Ok(size) = usize::try_from(size) else {
                summary.skipped_files += 1;
                continue;
            };
            // Unmetered: pushing a file must not reinforce its own hot count.
            match fs.prepare_read_unmetered(candidate.ino, 0, size, id, None) {
                Ok(lease) => Some((lease, size as u64, generation, mtime_ns)),
                Err(_) => {
                    summary.skipped_files += 1;
                    continue;
                }
            }
        };
        let Some((lease, size, generation, mtime_ns)) = prepared else {
            continue;
        };
        let data = match lease.read() {
            Ok(data) => data,
            Err(_) => {
                summary.skipped_files += 1;
                continue;
            }
        };
        if data.len() as u64 > remaining || data.len() as u64 != size {
            // The file changed under us or outgrew the remaining budget.
            summary.skipped_files += 1;
            continue;
        }
        if !send(item_blob_meta(pb::PrefetchBlobMeta {
            ino: candidate.ino,
            generation,
            size,
            mtime_ns,
            kind: 1,
            recent_reads: candidate.recent,
        })) {
            record_counters(state, &summary);
            return Ok(Some(summary));
        }
        let mut offset: u64 = 0;
        let mut cancelled = false;
        if data.is_empty() {
            // Empty file: meta alone completes the blob (size 0).
        } else {
            let mut chunks = data.chunks(budget.frame_bytes).peekable();
            while let Some(frame) = chunks.next() {
                let last = chunks.peek().is_none();
                if !send(item_blob_data(pb::PrefetchBlobData {
                    ino: candidate.ino,
                    offset,
                    data: frame.to_vec(),
                    last,
                })) {
                    cancelled = true;
                    break;
                }
                offset += frame.len() as u64;
            }
        }
        if cancelled {
            record_counters(state, &summary);
            return Ok(Some(summary));
        }
        blob_files += 1;
        blob_bytes += size;
        summary.blob_files += 1;
        summary.blob_bytes += size;
    }

    summary.elapsed_us = started.elapsed().as_micros().min(u64::MAX as u128) as u64;
    let stats = pb::MountPrefetchStats {
        dirs: summary.dirs,
        entries: summary.entries,
        blob_files: summary.blob_files,
        blob_bytes: summary.blob_bytes,
        skipped_files: summary.skipped_files,
        truncated: summary.truncated,
        elapsed_us: summary.elapsed_us,
    };
    let _ = send(item_stats(stats));
    record_counters(state, &summary);
    Ok(Some(summary))
}

// ---------------------------------------------------------------------------
// PF-4 (prd/mount-prefetch.md §7 stage 2): DTF1 `DTFS_MOUNT_PREFETCH` cursor.
//
// The kernel client walks the same snapshot the gRPC stream produces, in
// bounded chunks: whole directory records first (BFS from the mount root),
// then hot-file metas; blob bytes are pulled by the client over the ordinary
// READ path.  Advisory throughout: a missing cursor, a stale session, budget
// exhaustion or a disabled server all degrade to "skip prefetch".
// ---------------------------------------------------------------------------

/// A single directory record never grows past this many serialized entry
/// bytes; excess entries mark the record truncated (clients discard those).
const NATIVE_DIR_MAX_BYTES: usize = 512 << 10;
/// Reply head: {be64 cursor_next, be64 generation, be32 flags, be32 n_dirs}.
const NATIVE_HEAD_BYTES: usize = 24;

#[derive(Debug)]
struct Cursor {
    mount: u64,
    uid: u32,
    gid: u32,
    #[allow(dead_code)]
    budget: Budget,
    want_hot: bool,
    queue: VecDeque<u64>,
    seen: BTreeSet<u64>,
    dirs_sent: usize,
    entries_total: usize,
    meta_bytes: u64,
    dirs_done: bool,
    truncated: bool,
    hot: Option<(Vec<dtfs_core::hot::HotEntry>, usize)>,
    blob_files: usize,
    blob_bytes: u64,
    summary: Summary,
    last_used: Instant,
}

/// Bounded registry of in-flight native prefetch walks: at most
/// `cursor_sessions` entries, idle ones swept after `cursor_idle_ms`.
pub(crate) struct Cursors {
    map: std::collections::HashMap<u64, Cursor>,
    next: u64,
    evictions: u64,
    max: usize,
    idle: std::time::Duration,
}

impl Cursors {
    pub(crate) fn new(max: usize, idle_ms: u64) -> Self {
        Self {
            map: std::collections::HashMap::new(),
            next: 1,
            evictions: 0,
            max: max.max(1),
            idle: std::time::Duration::from_millis(idle_ms),
        }
    }

    fn sweep(&mut self, now: Instant) {
        let idle = self.idle;
        self.map
            .retain(|_, cursor| now.duration_since(cursor.last_used) < idle);
    }

    /// Store a cursor, sweeping idle entries and evicting the oldest walk when
    /// the concurrent cap is reached.  Returns its id for the reply head.
    fn insert(&mut self, mut cursor: Cursor) -> u64 {
        let now = Instant::now();
        self.sweep(now);
        while self.map.len() >= self.max {
            let victim = self
                .map
                .iter()
                .min_by_key(|(_, cursor)| cursor.last_used)
                .map(|(id, _)| *id);
            match victim {
                Some(id) => {
                    self.map.remove(&id);
                    self.evictions += 1;
                }
                None => break,
            }
        }
        let id = self.next;
        self.next += 1;
        cursor.last_used = now;
        self.map.insert(id, cursor);
        id
    }

    fn take(&mut self, id: u64, mount: u64, caller: &dtfs_core::model::Identity) -> dtfs_core::Result<Cursor> {
        let now = Instant::now();
        self.sweep(now);
        let Some(mut cursor) = self.map.remove(&id) else {
            return Err(dtfs_core::Error::new(
                libc::EINVAL,
                "unknown or expired prefetch cursor",
            ));
        };
        if cursor.mount != mount || cursor.uid != caller.uid || cursor.gid != caller.gid {
            // Never hand one session's walk to another mount/identity.
            return Err(dtfs_core::Error::new(
                libc::ESTALE,
                "prefetch cursor session mismatch",
            ));
        }
        cursor.last_used = now;
        Ok(cursor)
    }

    pub(crate) fn active(&self) -> usize {
        self.map.len()
    }

    pub(crate) fn evictions(&self) -> u64 {
        self.evictions
    }
}

fn be32(body: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]])
}

fn be64(body: &[u8], at: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&body[at..at + 8]);
    u64::from_be_bytes(raw)
}

/// Execute one `DTFS_MOUNT_PREFETCH` chunk.  `mount` is the native mount id
/// that owns the session; cursors never cross mounts or identities.
pub(crate) fn native_execute(
    state: &State,
    r: &super::native::Request,
    body: &[u8],
    caller: &dtfs_core::model::Identity,
    mount: u64,
    deadline: Instant,
) -> dtfs_core::Result<Vec<u8>> {
    if !state.prefetch.enabled {
        // Feature disabled: same shape as a server that predates the opcode.
        return Err(dtfs_core::Error::new(
            libc::ENOSYS,
            "mount prefetch disabled",
        ));
    }
    if body.len() != 48 {
        return Err(dtfs_core::Error::new(
            libc::EINVAL,
            "prefetch request length",
        ));
    }
    let cursor_id = be64(body, 0);
    let flags = be32(body, 8);
    if flags & !1 != 0 {
        return Err(dtfs_core::Error::new(libc::EINVAL, "prefetch flags"));
    }
    let request = pb::MountPrefetchRequest {
        root: r.ino,
        max_dirs: be32(body, 12),
        max_dir_entries: be32(body, 16),
        max_meta_bytes: u64::from(be32(body, 20)),
        frame_bytes: be32(body, 24),
        max_files: be32(body, 28),
        max_file_bytes: u64::from(be32(body, 32)),
        min_recent_reads: be32(body, 36),
        max_blob_bytes: be64(body, 40),
    };
    let budget = Budget::resolve(&request, &state.prefetch);
    let want_hot = flags & 1 != 0 && budget.max_blob_bytes > 0 && budget.max_files > 0;

    let mut cursors = lock(&state.prefetch_cursors)?;
    let mut cursor = if cursor_id == 0 {
        if r.ino == 0 {
            return Err(dtfs_core::Error::new(libc::EINVAL, "prefetch root"));
        }
        state.prefetch_requests.fetch_add(1, Ordering::Relaxed);
        state.prefetch_native_requests.fetch_add(1, Ordering::Relaxed);
        Cursor {
            mount,
            uid: caller.uid,
            gid: caller.gid,
            budget,
            want_hot,
            queue: VecDeque::from([r.ino]),
            seen: BTreeSet::new(),
            dirs_sent: 0,
            entries_total: 0,
            meta_bytes: 0,
            dirs_done: false,
            truncated: false,
            hot: None,
            blob_files: 0,
            blob_bytes: 0,
            summary: Summary::default(),
            last_used: Instant::now(),
        }
    } else {
        cursors.take(cursor_id, mount, caller)?
    };
    drop(cursors);

    let frame_cap = budget.frame_bytes.max(4096);
    let mut out: Vec<u8> = Vec::with_capacity(frame_cap + NATIVE_DIR_MAX_BYTES + 4096);
    out.extend([0u8; NATIVE_HEAD_BYTES]);
    let generation = {
        let fs = super::native::fs_read_until(state, deadline)?;
        fs.tree().generation
    };
    let mut n_dirs: u32 = 0;
    // Metadata phase: whole directory records until the frame/chunk budget.
    while !cursor.dirs_done {
        if cursor.dirs_sent >= budget.max_dirs
            || cursor.entries_total >= budget.max_entries
            || cursor.meta_bytes >= budget.max_meta_bytes
        {
            cursor.truncated = true;
            cursor.dirs_done = true;
            break;
        }
        if out.len() - NATIVE_HEAD_BYTES >= frame_cap {
            break; // chunk full; the cursor resumes next call
        }
        let Some(dir) = cursor.queue.pop_front() else {
            cursor.dirs_done = true;
            break;
        };
        if !cursor.seen.insert(dir) {
            continue;
        }
        let built = {
            let fs = super::native::fs_read_until(state, deadline)?;
            match state.meta_cache.list(&fs, dir, caller) {
                Err(_) => None,
                Ok(listing) => {
                    let mut record = Vec::new();
                    let mut count: u32 = 0;
                    let mut truncated = false;
                    let mut children = Vec::new();
                    for (name, stat) in listing.iter() {
                        let wire = entry_wire_bytes(name.as_bytes()) as usize;
                        if cursor.entries_total + count as usize >= budget.max_entries
                            || cursor.meta_bytes + (record.len() + wire) as u64
                                > budget.max_meta_bytes
                            || record.len() + wire > NATIVE_DIR_MAX_BYTES
                        {
                            truncated = true;
                            break;
                        }
                        if stat.kind == Kind::Dir {
                            children.push(stat.ino);
                        }
                        record.extend(super::native::stat_bytes(stat));
                        record.extend((name.len() as u16).to_be_bytes());
                        record.extend(name.as_bytes());
                        count += 1;
                    }
                    Some((record, count, truncated, children))
                }
            }
        };
        let Some((record, count, truncated, children)) = built else {
            continue;
        };
        if truncated {
            cursor.truncated = true;
        }
        cursor.queue.extend(children);
        out.extend(dir.to_be_bytes());
        out.extend((u32::from(truncated)).to_be_bytes());
        out.extend(count.to_be_bytes());
        out.extend(&record);
        cursor.dirs_sent += 1;
        cursor.entries_total += count as usize;
        cursor.meta_bytes += record.len() as u64;
        cursor.summary.dirs += 1;
        cursor.summary.entries += count as u64;
        n_dirs += 1;
    }
    // Hot-file metas: same candidate ordering as the gRPC stream; eligibility
    // (regular file, size caps, ACL) mirrors prepare_read_unmetered, and the
    // probe is unmetered so prefetch never reinforces its own hotness.
    if cursor.dirs_done && cursor.want_hot && cursor.hot.is_none() {
        let candidates = if state.direct.metadata_only {
            Vec::new()
        } else {
            state
                .hot
                .as_ref()
                .map(|hot| {
                    hot.select(
                        budget.min_recent_reads,
                        (budget.max_files.saturating_mul(4)).clamp(1, 4096),
                    )
                })
                .unwrap_or_default()
        };
        cursor.hot = Some((candidates, 0));
    }
    let hot_count_at = out.len();
    out.extend(0u32.to_be_bytes());
    let mut n_hot: u32 = 0;
    if cursor.dirs_done && cursor.want_hot {
        let (candidates, index) = cursor.hot.as_mut().expect("hot phase initialized");
        while *index < candidates.len() {
            if cursor.blob_files >= budget.max_files
                || cursor.blob_bytes >= budget.max_blob_bytes
            {
                cursor.truncated = true;
                break;
            }
            if out.len() - NATIVE_HEAD_BYTES >= frame_cap {
                break; // chunk full; the cursor resumes next call
            }
            let candidate = candidates[*index];
            *index += 1;
            let eligible = {
                let mut fs = super::native::fs_until(state, deadline)?;
                let found = match fs.inode(candidate.ino) {
                    Ok(node) => Some((node.stat.kind.clone(), node.stat.size, node.stat.mtime_ns)),
                    Err(_) => None,
                };
                match found {
                    Some((kind, size, mtime_ns)) if kind == Kind::File => {
                        let remaining = budget.max_blob_bytes - cursor.blob_bytes;
                        if size > budget.max_file_bytes
                            || size > remaining
                            || usize::try_from(size).is_err()
                        {
                            None
                        } else {
                            // Unmetered: pushing a file must not reinforce its
                            // own hot count; the lease is dropped immediately,
                            // the client pulls bytes over ordinary READ.
                            match fs.prepare_read_unmetered(
                                candidate.ino,
                                0,
                                size as usize,
                                caller,
                                None,
                            ) {
                                Ok(lease) => {
                                    drop(lease);
                                    Some((size, mtime_ns))
                                }
                                Err(_) => None,
                            }
                        }
                    }
                    _ => None,
                }
            };
            let Some((size, mtime_ns)) = eligible else {
                cursor.summary.skipped_files += 1;
                continue;
            };
            out.extend(candidate.ino.to_be_bytes());
            out.extend(size.to_be_bytes());
            out.extend(mtime_ns.to_be_bytes());
            out.extend(candidate.recent.to_be_bytes());
            cursor.blob_files += 1;
            cursor.blob_bytes += size;
            cursor.summary.blob_files += 1;
            cursor.summary.blob_bytes += size;
            n_hot += 1;
        }
    }
    // The hot phase is only initialized once the directory phase finishes
    // (see above); a chunk that ends mid-walk must not read it -- doing so
    // panicked the native worker on every multi-chunk want_hot walk (found by
    // the golden harness against dtfs_srv.ko, 2026-11-17).
    let hot_done = !cursor.want_hot || !cursor.dirs_done || {
        let (candidates, index) = cursor.hot.as_ref().expect("hot phase initialized");
        *index >= candidates.len()
            || cursor.blob_files >= budget.max_files
            || cursor.blob_bytes >= budget.max_blob_bytes
    };
    let done = cursor.dirs_done && hot_done;
    cursor.summary.truncated = cursor.truncated;
    out[hot_count_at..hot_count_at + 4].copy_from_slice(&n_hot.to_be_bytes());
    let mut reply_flags: u32 = 0;
    if done {
        reply_flags |= 1;
    }
    if cursor.truncated {
        reply_flags |= 2;
    }
    if cursor.dirs_done {
        // Metadata phase finished (bit2): the kernel client stops waiting
        // for mount-visible listings while the hot-blob phase continues.
        reply_flags |= 4;
    }
    let cursor_next = if done {
        record_counters(state, &cursor.summary);
        0u64
    } else {
        let mut cursors = lock(&state.prefetch_cursors)?;
        cursors.insert(cursor)
    };
    out[0..8].copy_from_slice(&cursor_next.to_be_bytes());
    out[8..16].copy_from_slice(&generation.to_be_bytes());
    out[16..20].copy_from_slice(&reply_flags.to_be_bytes());
    out[20..24].copy_from_slice(&n_dirs.to_be_bytes());
    Ok(out)
}

fn record_counters(state: &State, summary: &Summary) {
    state
        .prefetch_dirs
        .fetch_add(summary.dirs, Ordering::Relaxed);
    state
        .prefetch_entries
        .fetch_add(summary.entries, Ordering::Relaxed);
    state
        .prefetch_blob_files
        .fetch_add(summary.blob_files, Ordering::Relaxed);
    state
        .prefetch_blob_bytes
        .fetch_add(summary.blob_bytes, Ordering::Relaxed);
    state
        .prefetch_skipped_files
        .fetch_add(summary.skipped_files, Ordering::Relaxed);
    if summary.truncated {
        state.prefetch_truncated.fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) fn metrics(state: &State, output: &mut String) {
    use std::fmt::Write as _;
    let _ = writeln!(
        output,
        concat!(
            "dtfs_prefetch_requests_total {}\n",
            "dtfs_prefetch_errors_total {}\n",
            "dtfs_prefetch_dirs_total {}\n",
            "dtfs_prefetch_entries_total {}\n",
            "dtfs_prefetch_blob_files_total {}\n",
            "dtfs_prefetch_blob_bytes_total {}\n",
            "dtfs_prefetch_skipped_files_total {}\n",
            "dtfs_prefetch_truncated_total {}\n",
            "dtfs_prefetch_native_requests_total {}\n",
            "dtfs_prefetch_native_cursors {}\n",
            "dtfs_prefetch_native_cursor_evictions_total {}\n",
        ),
        state.prefetch_requests.load(Ordering::Relaxed),
        state.prefetch_errors.load(Ordering::Relaxed),
        state.prefetch_dirs.load(Ordering::Relaxed),
        state.prefetch_entries.load(Ordering::Relaxed),
        state.prefetch_blob_files.load(Ordering::Relaxed),
        state.prefetch_blob_bytes.load(Ordering::Relaxed),
        state.prefetch_skipped_files.load(Ordering::Relaxed),
        state.prefetch_truncated.load(Ordering::Relaxed),
        state.prefetch_native_requests.load(Ordering::Relaxed),
        lock(&state.prefetch_cursors).map(|c| c.active()).unwrap_or(0),
        lock(&state.prefetch_cursors)
            .map(|c| c.evictions())
            .unwrap_or(0),
    );
    if let Some(hot) = &state.hot {
        let _ = writeln!(
            output,
            concat!(
                "dtfs_hot_entries {}\n",
                "dtfs_hot_entries_limit {}\n",
                "dtfs_hot_memory_bytes {}\n",
                "dtfs_hot_reads_total {}\n",
                "dtfs_hot_counted_total {}\n",
                "dtfs_hot_evictions_total {}\n",
            ),
            hot.entries(),
            hot.entries_limit(),
            hot.memory_bytes(),
            hot.reads(),
            hot.counted(),
            hot.evictions(),
        );
    }
    state.meta_cache.metrics(output);
}

pub(crate) fn stats_json(state: &State) -> serde_json::Value {
    let hot = state.hot.as_ref().map(|hot| {
        serde_json::json!({
            "entries": hot.entries(),
            "entries_limit": hot.entries_limit(),
            "memory_bytes": hot.memory_bytes(),
            "reads": hot.reads(),
            "counted": hot.counted(),
            "evictions": hot.evictions(),
        })
    });
    serde_json::json!({
        "requests": state.prefetch_requests.load(Ordering::Relaxed),
        "errors": state.prefetch_errors.load(Ordering::Relaxed),
        "dirs": state.prefetch_dirs.load(Ordering::Relaxed),
        "entries": state.prefetch_entries.load(Ordering::Relaxed),
        "blob_files": state.prefetch_blob_files.load(Ordering::Relaxed),
        "blob_bytes": state.prefetch_blob_bytes.load(Ordering::Relaxed),
        "skipped_files": state.prefetch_skipped_files.load(Ordering::Relaxed),
        "truncated": state.prefetch_truncated.load(Ordering::Relaxed),
        "native_requests": state.prefetch_native_requests.load(Ordering::Relaxed),
        "native_cursors": lock(&state.prefetch_cursors).map(|c| c.active()).unwrap_or(0),
        "native_cursor_evictions": lock(&state.prefetch_cursors)
            .map(|c| c.evictions())
            .unwrap_or(0),
        "hot": hot,
        "meta_cache": state.meta_cache.stats_json(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support;
    use dtfs_core::{
        fs::Fs,
        hot::HotCounts,
        model::{Identity, Kind, Limits},
        storage::{Chunks, FileBackend},
    };
    use std::{
        path::PathBuf,
        sync::Arc,
        time::{Duration, Instant},
    };

    struct Fixture {
        root: PathBuf,
        state: Arc<State>,
        hot: Arc<HotCounts>,
        hot_started: Instant,
        id: Identity,
        a: u64,
        b: u64,
        big: u64,
        cold: u64,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn fixture() -> Fixture {
        fixture_with_prefetch(true)
    }

    fn fixture_with_prefetch(prefetch_enabled: bool) -> Fixture {
        let root = std::env::temp_dir().join(format!("dtfs-prefetch-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(root.join("objects")).unwrap());
        let chunks =
            Chunks::new(root.join("cache"), backend, limits.hot_bytes, limits.disk_bytes).unwrap();
        let mut fs = Fs::new(Arc::new(chunks), limits.clone()).unwrap();
        // Start the counter an hour in the past so tests can inject reads at
        // past minutes and still observe them from `select(now)`.
        let hot_started = Instant::now()
            .checked_sub(Duration::from_secs(3600))
            .expect("monotonic clock has an hour of history");
        let hot = Arc::new(HotCounts::new_at(
            4096,
            Duration::from_secs(600),
            hot_started,
        ));
        fs.set_hot_counts(hot.clone());
        let id = Identity::root();
        fs.create_node("/dir", Kind::Dir, 0o755, 0, &id, None)
            .unwrap();
        fs.create_node("/dir/a.txt", Kind::File, 0o644, 0, &id, None)
            .unwrap();
        fs.create_node("/dir/b.txt", Kind::File, 0o644, 0, &id, None)
            .unwrap();
        fs.create_node("/big.bin", Kind::File, 0o644, 0, &id, None)
            .unwrap();
        fs.create_node("/cold.txt", Kind::File, 0o644, 0, &id, None)
            .unwrap();
        let a = fs.resolve("/dir/a.txt", &id).unwrap();
        let b = fs.resolve("/dir/b.txt", &id).unwrap();
        let big = fs.resolve("/big.bin", &id).unwrap();
        let cold = fs.resolve("/cold.txt", &id).unwrap();
        fs.write(a, 0, b"alpha", &id, None).unwrap();
        fs.write(b, 0, b"beta", &id, None).unwrap();
        fs.write(big, 0, &[7u8; 8192], &id, None).unwrap();
        fs.write(cold, 0, b"cold", &id, None).unwrap();
        let mut state = test_support::state(fs, &limits);
        state.hot = Some(hot.clone());
        state.prefetch.enabled = prefetch_enabled;
        Fixture {
            root,
            state: Arc::new(state),
            hot,
            hot_started,
            id,
            a,
            b,
            big,
            cold,
        }
    }

    fn account(id: &Identity) -> Account {
        Account {
            username: "prefetch-test".into(),
            password: String::new(),
            token: None,
            s3_secret: None,
            id: id.clone(),
        }
    }

    /// One counted read per listed minute since the counter start.
    fn note_minutes(fixture: &Fixture, ino: u64, minutes: &[u64]) {
        for &minute in minutes {
            fixture.hot.note_read_at(
                ino,
                fixture.hot_started + Duration::from_secs(minute * 60),
            );
        }
    }

    fn request() -> pb::MountPrefetchRequest {
        pb::MountPrefetchRequest {
            root: 1,
            max_dirs: 8,
            max_dir_entries: 64,
            max_meta_bytes: 1 << 20,
            max_files: 8,
            max_blob_bytes: 1 << 20,
            max_file_bytes: 1 << 20,
            frame_bytes: 4096,
            min_recent_reads: 2,
        }
    }

    fn run_collect(
        fixture: &Fixture,
        request: pb::MountPrefetchRequest,
    ) -> (Option<Summary>, Vec<pb::MountPrefetchItem>) {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let summary = run(&fixture.state, &account(&fixture.id), request, |item| {
            tx.send(item).is_ok()
        })
        .unwrap();
        let mut items = Vec::new();
        while let Ok(item) = rx.try_recv() {
            items.push(item);
        }
        (summary, items)
    }

    fn dirs(items: &[pb::MountPrefetchItem]) -> std::collections::BTreeMap<u64, (Vec<String>, bool)> {
        let mut out = std::collections::BTreeMap::new();
        for item in items {
            if let Some(pb::mount_prefetch_item::Item::Dir(dir)) = &item.item {
                out.insert(
                    dir.ino,
                    (
                        dir.entries
                            .iter()
                            .map(|entry| String::from_utf8(entry.name.clone()).unwrap())
                            .collect(),
                        dir.truncated,
                    ),
                );
            }
        }
        out
    }

    fn blobs(items: &[pb::MountPrefetchItem]) -> std::collections::BTreeMap<u64, (u64, Vec<u8>)> {
        let mut out: std::collections::BTreeMap<u64, (u64, Vec<u8>)> = std::collections::BTreeMap::new();
        for item in items {
            match &item.item {
                Some(pb::mount_prefetch_item::Item::BlobMeta(meta)) => {
                    out.insert(meta.ino, (meta.size, Vec::new()));
                }
                Some(pb::mount_prefetch_item::Item::BlobData(data)) => {
                    let entry = out.entry(data.ino).or_default();
                    assert_eq!(data.offset, entry.1.len() as u64, "frames must be in order");
                    entry.1.extend_from_slice(&data.data);
                }
                _ => {}
            }
        }
        out
    }

    #[test]
    fn metadata_matches_the_namespace_and_hot_blob_matches_the_read() {
        let fixture = fixture();
        // `a` is recently read in three distinct minutes (per-minute dedup);
        // `b`/`cold` once; `big` never.
        note_minutes(&fixture, fixture.a, &[55, 56, 57]);
        note_minutes(&fixture, fixture.b, &[55]);
        note_minutes(&fixture, fixture.cold, &[55]);
        let (summary, items) = run_collect(&fixture, request());
        let summary = summary.expect("prefetch enabled");
        let dirs = dirs(&items);
        let expected_root: Vec<String> = {
            let fs = fixture.state.fs.read().unwrap();
            fs.list(1, &fixture.id)
                .unwrap()
                .into_iter()
                .map(|(name, _)| name)
                .collect()
        };
        assert_eq!(dirs[&1].0, expected_root);
        let dir_ino = {
            let fs = fixture.state.fs.read().unwrap();
            fs.resolve("/dir", &fixture.id).unwrap()
        };
        assert_eq!(dirs[&dir_ino].0, vec!["a.txt", "b.txt"]);
        assert!(dirs.values().all(|(_, truncated)| !truncated));

        let blobs = blobs(&items);
        assert_eq!(blobs.len(), 1, "only recently-hot files are pushed");
        let (size, bytes) = &blobs[&fixture.a];
        assert_eq!(*size, 5);
        assert_eq!(bytes.as_slice(), b"alpha");
        // The pushed bytes equal the ordinary read path byte for byte.
        let ordinary = {
            let fs = fixture.state.fs.read().unwrap();
            fs.read(fixture.a, 0, 5, &fixture.id, false).unwrap()
        };
        assert_eq!(bytes, &ordinary);
        assert_eq!(summary.blob_files, 1);
        assert_eq!(summary.blob_bytes, 5);
        assert_eq!(summary.skipped_files, 0);
        let last = items.last().unwrap();
        let Some(pb::mount_prefetch_item::Item::Stats(stats)) = &last.item else {
            panic!("stream must end with stats");
        };
        assert_eq!(stats.dirs, summary.dirs);
        assert_eq!(stats.blob_files, 1);
    }

    #[test]
    fn thresholds_and_per_file_caps_filter_candidates() {
        let fixture = fixture();
        // 100 reads of `a` inside one minute count once: the per-file 1-minute
        // dedup keeps the raw mark pressure visible but not the hotness.
        let minute55 = fixture.hot_started + Duration::from_secs(55 * 60);
        for _ in 0..100 {
            fixture.hot.note_read_at(fixture.a, minute55);
        }
        fixture.hot.note_read_at(fixture.b, minute55);
        assert_eq!(fixture.hot.reads(), 101);
        assert_eq!(fixture.hot.counted(), 2);
        // Threshold 3: neither file qualifies.
        let mut req = request();
        req.min_recent_reads = 3;
        let (summary, items) = run_collect(&fixture, req);
        assert_eq!(summary.unwrap().blob_files, 0);
        assert!(blobs(&items).is_empty());
        // Distinct minutes make both files recently hot; the per-file cap
        // below the 8 KiB file skips `big` while `a` is pushed.
        note_minutes(&fixture, fixture.a, &[56, 57]);
        note_minutes(&fixture, fixture.big, &[55, 56]);
        let mut req = request();
        req.max_file_bytes = 4096;
        let (summary, items) = run_collect(&fixture, req);
        let summary = summary.unwrap();
        assert_eq!(summary.blob_files, 1);
        assert!(summary.skipped_files >= 1, "big.bin must be skipped");
        assert_eq!(blobs(&items).keys().copied().collect::<Vec<_>>(), vec![fixture.a]);
    }

    #[test]
    fn budgets_bound_blob_count_bytes_and_listing_entries() {
        let fixture = fixture();
        note_minutes(&fixture, fixture.a, &[55, 56, 57, 58]);
        note_minutes(&fixture, fixture.b, &[55, 56, 57]);
        let mut req = request();
        req.max_files = 1;
        let (summary, items) = run_collect(&fixture, req);
        let summary = summary.unwrap();
        assert_eq!(summary.blob_files, 1);
        assert_eq!(summary.truncated, true);
        let pushed = blobs(&items);
        assert_eq!(pushed.keys().copied().collect::<Vec<_>>(), vec![fixture.a]);
        assert_eq!(summary.blob_bytes, 5);

        // Entry budget truncates the listing instead of hiding entries.
        let mut req = request();
        req.max_blob_bytes = 0; // metadata only
        req.max_dir_entries = 1;
        let (summary, items) = run_collect(&fixture, req);
        let summary = summary.unwrap();
        assert!(summary.truncated);
        assert!(blobs(&items).is_empty(), "max_blob_bytes=0 means metadata only");
        assert!(dirs(&items).values().any(|(_, truncated)| *truncated));
        assert_eq!(summary.entries, 1);
    }

    #[test]
    fn metrics_and_status_expose_hot_and_prefetch_counters() {
        let fixture = fixture();
        fixture.hot.note_read(fixture.a);
        let mut text = String::new();
        metrics(&fixture.state, &mut text);
        assert!(text.contains("dtfs_hot_reads_total 1"), "{text}");
        assert!(text.contains("dtfs_hot_counted_total 1"), "{text}");
        assert!(text.contains("dtfs_hot_entries_limit 4096"), "{text}");
        assert!(text.contains("dtfs_prefetch_requests_total 0"), "{text}");
        assert!(text.contains("dtfs_prefetch_native_requests_total 0"), "{text}");
        assert!(text.contains("dtfs_prefetch_native_cursors 0"), "{text}");
        assert!(text.contains("dtfs_meta_cache_hits_total 0"), "{text}");
        let json = stats_json(&fixture.state);
        assert_eq!(json["hot"]["reads"], 1);
        assert_eq!(json["hot"]["counted"], 1);
        assert_eq!(json["blob_files"], 0);
        assert_eq!(json["native_requests"], 0);
        assert_eq!(json["native_cursors"], 0);
        assert_eq!(json["meta_cache"]["hits"], 0);
    }

    #[test]
    fn disabled_prefetch_is_a_no_op() {
        let fixture = fixture_with_prefetch(false);
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let summary = run(&fixture.state, &account(&fixture.id), request(), |item| {
            tx.send(item).is_ok()
        })
        .unwrap();
        assert!(summary.is_none());
    }

    // -- PF-4: DTF1 `DTFS_MOUNT_PREFETCH` session cursor (op 44) -------------

    fn wire_body(cursor: u64, want_hot: bool) -> Vec<u8> {
        let mut b = Vec::with_capacity(48);
        b.extend(cursor.to_be_bytes());
        b.extend(u32::from(want_hot).to_be_bytes());
        b.extend(8u32.to_be_bytes()); // max_dirs
        b.extend(64u32.to_be_bytes()); // max_dir_entries
        b.extend((1u32 << 20).to_be_bytes()); // max_meta_bytes
        b.extend(4096u32.to_be_bytes()); // frame_bytes
        b.extend(8u32.to_be_bytes()); // max_files
        b.extend((1u32 << 20).to_be_bytes()); // max_file_bytes
        b.extend(2u32.to_be_bytes()); // min_recent_reads
        b.extend((1u64 << 20).to_be_bytes()); // max_blob_bytes
        b
    }

    fn root_ino(fixture: &Fixture) -> u64 {
        fixture
            .state
            .fs
            .read()
            .unwrap()
            .resolve("/", &fixture.id)
            .unwrap()
    }

    fn native_request(root: u64, body: &[u8]) -> crate::native::Request {
        crate::native::Request {
            op: 44,
            request_id: 1,
            ino: root,
            fh: 0,
            offset: 0,
            size: 0,
            flags: 0,
            len: body.len() as u32,
        }
    }

    fn native_chunk(fixture: &Fixture, mount: u64, body: &[u8]) -> dtfs_core::Result<Vec<u8>> {
        native_execute(
            &fixture.state,
            &native_request(root_ino(fixture), body),
            body,
            &fixture.id,
            mount,
            Instant::now() + Duration::from_secs(5),
        )
    }

    struct NativeReply {
        cursor_next: u64,
        generation: u64,
        flags: u32,
        dirs: Vec<(u64, bool, Vec<String>)>,
        hot: Vec<(u64, u64, u64, u32)>,
    }

    fn be32_at(b: &[u8], at: usize) -> u32 {
        u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
    }

    fn be64_at(b: &[u8], at: usize) -> u64 {
        u64::from_be_bytes(b[at..at + 8].try_into().unwrap())
    }

    fn parse_native_reply(out: &[u8]) -> NativeReply {
        let cursor_next = be64_at(out, 0);
        let generation = be64_at(out, 8);
        let flags = be32_at(out, 16);
        let n_dirs = be32_at(out, 20) as usize;
        let mut at = 24;
        let mut dirs = Vec::new();
        for _ in 0..n_dirs {
            let ino = be64_at(out, at);
            at += 8;
            let dir_flags = be32_at(out, at);
            at += 4;
            let n = be32_at(out, at) as usize;
            at += 4;
            let mut names = Vec::new();
            for _ in 0..n {
                at += 64; // struct dtfs_stat
                let len = u16::from_be_bytes(out[at..at + 2].try_into().unwrap()) as usize;
                at += 2 + len;
                names.push(String::from_utf8(out[at - len..at].to_vec()).unwrap());
            }
            dirs.push((ino, dir_flags & 1 != 0, names));
        }
        let n_hot = be32_at(out, at) as usize;
        at += 4;
        let mut hot = Vec::new();
        for _ in 0..n_hot {
            hot.push((
                be64_at(out, at),
                be64_at(out, at + 8),
                be64_at(out, at + 16),
                be32_at(out, at + 24),
            ));
            at += 28;
        }
        assert_eq!(at, out.len(), "reply must be fully consumed");
        NativeReply {
            cursor_next,
            generation,
            flags,
            dirs,
            hot,
        }
    }

    #[test]
    fn native_walk_matches_the_grpc_snapshot() {
        let fixture = fixture();
        note_minutes(&fixture, fixture.a, &[55, 56, 57]);
        let root = root_ino(&fixture);
        let mut cursor = 0u64;
        let mut seen: std::collections::BTreeMap<u64, Vec<String>> =
            std::collections::BTreeMap::new();
        let mut hot = Vec::new();
        for _ in 0..16 {
            let body = wire_body(cursor, true);
            let out = native_chunk(&fixture, 7, &body).unwrap();
            let reply = parse_native_reply(&out);
            assert_eq!(reply.generation, {
                let fs = fixture.state.fs.read().unwrap();
                fs.tree().generation
            });
            for (ino, truncated, names) in reply.dirs {
                assert!(!truncated);
                seen.insert(ino, names);
            }
            hot.extend(reply.hot);
            if reply.flags & 1 != 0 {
                assert_eq!(reply.cursor_next, 0);
                break;
            }
            assert_ne!(reply.cursor_next, 0);
            cursor = reply.cursor_next;
        }
        assert!(seen.contains_key(&root));
        let dir_ino = {
            let fs = fixture.state.fs.read().unwrap();
            fs.resolve("/dir", &fixture.id).unwrap()
        };
        let names = seen.get(&dir_ino).expect("nested directory streamed");
        assert!(
            names.iter().any(|n| n == "a.txt") && names.iter().any(|n| n == "b.txt"),
            "{names:?}"
        );
        // Only `a` clears the per-minute-deduplicated threshold of 2.
        assert_eq!(hot.len(), 1, "{hot:?}");
        let (ino, size, mtime_ns, recent) = hot[0];
        assert_eq!(ino, fixture.a);
        assert_eq!(size, 5);
        assert!(mtime_ns > 0);
        assert!(recent >= 2);
        // Server counters advanced exactly once for the completed walk.
        assert_eq!(
            fixture
                .state
                .prefetch_native_requests
                .load(Ordering::Relaxed),
            1
        );
        assert!(fixture.state.prefetch_dirs.load(Ordering::Relaxed) >= 2);
        assert_eq!(
            fixture
                .state
                .prefetch_blob_files
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            fixture
                .state
                .prefetch_cursors
                .lock()
                .unwrap()
                .active(),
            0
        );
    }

    #[test]
    fn native_prefetch_disabled_is_enosys() {
        let fixture = fixture_with_prefetch(false);
        let body = wire_body(0, false);
        let err = native_chunk(&fixture, 7, &body).unwrap_err();
        assert_eq!(err.code, libc::ENOSYS);
    }

    #[test]
    fn native_request_validation() {
        let fixture = fixture();
        let body = wire_body(0, false);
        let err = native_chunk(&fixture, 7, &body[..47]).unwrap_err();
        assert_eq!(err.code, libc::EINVAL, "short body");
        let mut bad = wire_body(0, false);
        bad[8..12].copy_from_slice(&2u32.to_be_bytes()); // reserved flag bit
        let err = native_chunk(&fixture, 7, &bad).unwrap_err();
        assert_eq!(err.code, libc::EINVAL, "unknown flag");
        let unknown = wire_body(999, false);
        let err = native_chunk(&fixture, 7, &unknown).unwrap_err();
        assert_eq!(err.code, libc::EINVAL, "unknown cursor");
    }

    /// Ten letter-heavy directories: one 4 KiB chunk cannot finish the walk,
    /// so a pending cursor exists to exercise the session checks.
    fn seed_wide_tree(fixture: &Fixture) -> u64 {
        let mut fs = fixture.state.fs.lock().unwrap();
        let long = "d".repeat(200);
        for i in 0..10 {
            let dir = format!("/{long}{i}");
            fs.create_node(&dir, Kind::Dir, 0o755, 0, &fixture.id, None)
                .unwrap();
            fs.create_node(
                &format!("{dir}/{}", "f".repeat(200)),
                Kind::File,
                0o644,
                0,
                &fixture.id,
                None,
            )
            .unwrap();
        }
        fs.resolve("/", &fixture.id).unwrap()
    }

    fn native_call(
        fixture: &Fixture,
        root: u64,
        body: &[u8],
        id: &Identity,
        mount: u64,
    ) -> dtfs_core::Result<Vec<u8>> {
        native_execute(
            &fixture.state,
            &native_request(root, body),
            body,
            id,
            mount,
            Instant::now() + Duration::from_secs(5),
        )
    }

    #[test]
    fn native_cursor_is_bound_to_its_session() {
        let fixture = fixture();
        let root = seed_wide_tree(&fixture);
        let body = wire_body(0, false);
        let reply = parse_native_reply(&native_call(&fixture, root, &body, &fixture.id, 7).unwrap());
        assert_eq!(reply.flags & 1, 0, "wide tree must span chunks");
        let cursor = reply.cursor_next;
        assert_ne!(cursor, 0);

        // Another mount cannot resume the walk, and the mismatch consumes it.
        let body = wire_body(cursor, false);
        let err = native_call(&fixture, root, &body, &fixture.id, 8).unwrap_err();
        assert_eq!(err.code, libc::ESTALE);
        let body = wire_body(cursor, false);
        let err = native_call(&fixture, root, &body, &fixture.id, 7).unwrap_err();
        assert_eq!(err.code, libc::EINVAL, "a mismatched resume burns the cursor");

        // Nor can another identity resume it on the right mount.
        let body = wire_body(0, false);
        let reply = parse_native_reply(&native_call(&fixture, root, &body, &fixture.id, 7).unwrap());
        let cursor = reply.cursor_next;
        assert_ne!(cursor, 0);
        let other = Identity {
            uid: 1,
            gid: 1,
            groups: vec![],
        };
        let body = wire_body(cursor, false);
        let err = native_call(&fixture, root, &body, &other, 7).unwrap_err();
        assert_eq!(err.code, libc::ESTALE);

        // The owner can still walk a fresh session to completion (the
        // directory budget must exceed the 13-directory tree; the 4 KiB
        // frame cap still forces several chunks).
        let body = wire_body(0, false);
        let mut cursor = 0u64;
        let mut dirs = 0;
        for _ in 0..16 {
            let mut body2 = wire_body(cursor, false);
            body2[12..16].copy_from_slice(&64u32.to_be_bytes());
            let reply = parse_native_reply(
                &native_call(&fixture, root, &body2, &fixture.id, 7).unwrap(),
            );
            dirs += reply.dirs.len();
            if reply.flags & 1 != 0 {
                break;
            }
            cursor = reply.cursor_next;
        }
        assert!(dirs >= 12, "all twelve directories streamed across chunks");
        let _ = body;
    }

    fn dummy_cursor() -> Cursor {
        Cursor {
            mount: 1,
            uid: 0,
            gid: 0,
            budget: Budget {
                max_dirs: 1,
                max_entries: 1,
                max_meta_bytes: 1,
                max_files: 0,
                max_blob_bytes: 0,
                max_file_bytes: 0,
                frame_bytes: 4096,
                min_recent_reads: 1,
            },
            want_hot: false,
            queue: VecDeque::new(),
            seen: BTreeSet::new(),
            dirs_sent: 0,
            entries_total: 0,
            meta_bytes: 0,
            dirs_done: true,
            truncated: false,
            hot: None,
            blob_files: 0,
            blob_bytes: 0,
            summary: Summary::default(),
            last_used: Instant::now(),
        }
    }

    #[test]
    fn native_hot_phase_survives_multi_chunk_walks() {
        // Regression (found by the golden harness): a want_hot walk whose
        // directory phase spans several 4 KiB chunks must not touch the
        // uninitialized hot phase.
        let fixture = fixture();
        note_minutes(&fixture, fixture.a, &[55, 56, 57]);
        let _root = seed_wide_tree(&fixture);
        let mut cursor = 0u64;
        let mut hot = Vec::new();
        let mut chunks = 0;
        for _ in 0..16 {
            let mut body = wire_body(cursor, true);
            body[12..16].copy_from_slice(&64u32.to_be_bytes());
            let reply = parse_native_reply(&native_chunk(&fixture, 7, &body).unwrap());
            chunks += 1;
            hot.extend(reply.hot);
            if reply.flags & 1 != 0 {
                assert_eq!(reply.cursor_next, 0);
                break;
            }
            cursor = reply.cursor_next;
        }
        assert!(chunks >= 2, "the tree must span several chunks: {chunks}");
        assert_eq!(hot.len(), 1, "{hot:?}");
        assert_eq!(hot[0].0, fixture.a);
        assert_eq!(hot[0].1, 5);
    }

    #[test]
    fn native_cursor_registry_caps_and_expires() {
        let root = Identity::root();
        let mut cursors = Cursors::new(2, 60_000);
        let a = cursors.insert(dummy_cursor());
        std::thread::sleep(std::time::Duration::from_millis(2));
        let b = cursors.insert(dummy_cursor());
        std::thread::sleep(std::time::Duration::from_millis(2));
        let c = cursors.insert(dummy_cursor());
        assert_eq!(cursors.active(), 2);
        assert_eq!(cursors.evictions(), 1);
        let err = cursors.take(a, 1, &root).unwrap_err();
        assert_eq!(err.code, libc::EINVAL, "oldest walk evicted");
        assert!(cursors.take(b, 1, &root).is_ok());
        assert!(cursors.take(c, 1, &root).is_ok());

        let mut cursors = Cursors::new(4, 1);
        let d = cursors.insert(dummy_cursor());
        std::thread::sleep(std::time::Duration::from_millis(5));
        let err = cursors.take(d, 1, &root).unwrap_err();
        assert_eq!(err.code, libc::EINVAL, "idle cursor swept");
        assert_eq!(cursors.active(), 0);
    }

    #[test]
    fn native_budget_truncation_and_metadata_only() {
        let meta_fixture = fixture();
        // max_dirs=1: the root listing alone exhausts the directory budget.
        let mut body = wire_body(0, false);
        body[12..16].copy_from_slice(&1u32.to_be_bytes());
        let reply = parse_native_reply(&native_chunk(&meta_fixture, 7, &body).unwrap());
        assert_ne!(reply.flags & 2, 0, "truncated flag");
        assert_ne!(reply.flags & 1, 0, "a budget-truncated walk completes");
        assert_eq!(reply.dirs.len(), 1);
        assert_eq!(reply.cursor_next, 0);

        // max_blob_bytes=0 is metadata only even when hot files are requested.
        let hot_fixture = fixture();
        note_minutes(&hot_fixture, hot_fixture.a, &[55, 56, 57]);
        let mut body = wire_body(0, true);
        body[40..48].copy_from_slice(&0u64.to_be_bytes());
        let reply =
            parse_native_reply(&native_chunk(&hot_fixture, 7, &body).unwrap());
        assert!(reply.hot.is_empty());
        assert_ne!(reply.flags & 1, 0);
    }

    #[test]
    fn s_p1_3_metadata_only_skips_hot_blob_reads_in_grpc_and_native_prefetch() {
        let mut f = fixture();
        Arc::get_mut(&mut f.state).unwrap().direct.metadata_only = true;
        note_minutes(&f, f.a, &[55, 56, 57]);
        let reads_before = f.state.fs.read().unwrap().chunks.reads.load(Ordering::Relaxed);

        // gRPC MountPrefetch skips hot blob reads when metadata_only is true.
        let (summary, _items) = run_collect(&f, request());
        let summary = summary.unwrap();
        assert_eq!(summary.blob_files, 0);
        assert_eq!(summary.blob_bytes, 0);
        assert_eq!(
            f.state.fs.read().unwrap().chunks.reads.load(Ordering::Relaxed),
            reads_before
        );

        // Native OP_PREFETCH(44) also skips hot blobs when metadata_only is true.
        let body = wire_body(0, true);
        let reply = parse_native_reply(&native_chunk(&f, 9, &body).unwrap());
        assert!(reply.hot.is_empty());
        assert_eq!(
            f.state.fs.read().unwrap().chunks.reads.load(Ordering::Relaxed),
            reads_before
        );
    }
}
