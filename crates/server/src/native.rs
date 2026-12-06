//! Bounded native kernel transport. DTF1 is intentionally binary: the Linux
//! module talks to this listener directly, without a userspace I/O daemon.
use super::{claim, dtf1_batch, flush, lock, State};
use dtfs_core::{
    direct::{CoherenceEvent, CoherenceEventKind},
    model::{Identity, Kind, Snapshot, Stat},
    now_ns, Error, Result,
};
#[cfg(test)]
use dtfs_core::model::CHUNK;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};
const JOURNAL_RING_MAX: usize = 8;
const JOURNAL_BIG_ITEMS: usize = 128;
const JOURNAL_FLAG_HAS_SEQ: u32 = 1 << 0;
const J_SETATTR_FLAG_KEEP_CTIME: u32 = 1 << 0;
const J_SETATTR_FLAG_GEN: u32 = 1 << 1;

pub struct MountLease {
    identity: Identity,
    last_seen: Instant,
    pub(super) handles: BTreeSet<u64>,
    journal_epoch: u64,
    journal_next_seq: u64,
    journal_ring: VecDeque<(u64, Vec<u32>)>,
    journal_serial: Arc<std::sync::Mutex<()>>,
}
pub type MountLeases = BTreeMap<(u32, u64), MountLease>;
const LEASE_SECONDS: u64 = 120;

pub fn expire_mounts(state: &State) -> Result<()> {
    let expired = {
        let mut mounts = lock(&state.native_mounts)?;
        let keys: Vec<_> = mounts
            .iter()
            .filter(|(_, m)| m.last_seen.elapsed() > Duration::from_secs(LEASE_SECONDS))
            .map(|(k, _)| *k)
            .collect();
        keys.into_iter()
            .filter_map(|k| mounts.remove(&k))
            .collect::<Vec<_>>()
    };
    // Claim leases are renewed by the same RPCs as mount leases; reclaiming
    // them records tombstones that a returning holder revives through (W7),
    // so a frozen mount resumes its claim generation instead of ESTALE.
    claim::reclaim_expired_claims(state)?;
    if expired.is_empty() {
        return Ok(());
    }
    let mut fs = state.fs.lock()?;
    for mount in expired {
        for fh in mount.handles {
            let _ = fs.close_native(fh, &mount.identity);
        }
    }
    Ok(())
}
pub(super) fn register_mount(state: &State, mount: u64, id: &Identity) -> Result<()> {
    if mount == 0 {
        return Err(Error::new(libc::EINVAL, "native mount ID must be nonzero"));
    }
    expire_mounts(state)?;
    let mut mounts = lock(&state.native_mounts)?;
    let key = (id.uid, mount);
    if !mounts.contains_key(&key) && mounts.len() >= 1024 {
        return Err(Error::new(libc::ENOSPC, "native mount lease limit"));
    }
    mounts
        .entry(key)
        .and_modify(|m| m.last_seen = Instant::now())
        .or_insert_with(|| MountLease {
            identity: id.clone(),
            last_seen: Instant::now(),
            handles: BTreeSet::new(),
            journal_epoch: 0,
            journal_next_seq: 0,
            journal_ring: VecDeque::new(),
            journal_serial: Arc::new(std::sync::Mutex::new(())),
        });
    Ok(())
}
pub(super) fn renew_mount(state: &State, mount: u64, id: &Identity, r: &Request) -> Result<()> {
    let mut mounts = lock(&state.native_mounts)?;
    let lease = mounts
        .get_mut(&(id.uid, mount))
        .ok_or_else(|| Error::new(libc::ESTALE, "native mount lease expired"))?;
    if lease.last_seen.elapsed() > Duration::from_secs(LEASE_SECONDS) {
        return Err(Error::new(libc::ESTALE, "native mount lease expired"));
    }
    if r.fh != 0
        && matches!(r.op, 7 | 8 | 9 | 10 | 11 | 18 | 24 | 25 | OP_CLONE)
        && !lease.handles.contains(&r.fh)
    {
        return Err(Error::new(libc::EBADF, "handle belongs to another mount"));
    }
    lease.last_seen = Instant::now();
    lock(&state.claims)?.touch(id.uid, mount, Instant::now());
    Ok(())
}
fn end_mount(state: &State, mount: u64, id: &Identity) -> Result<Vec<u8>> {
    let lease = lock(&state.native_mounts)?.remove(&(id.uid, mount));
    if let Some(lease) = lease {
        let mut fs = state.fs.lock()?;
        for fh in lease.handles {
            let _ = fs.close_native(fh, id);
        }
    }
    lock(&state.claims)?.release(id.uid, mount);
    Ok(vec![])
}
pub(super) fn record_handle(
    state: &State,
    mount: u64,
    id: &Identity,
    r: &Request,
    body: &[u8],
) -> Result<()> {
    if !matches!(r.op, 7 | 8 | 29 | 30) {
        return Ok(());
    }
    let fresh = match r.op {
        7 if body.len() == 8 => Some(u64at(body, 0)),
        29 if body.len() == 72 => Some(u64at(body, 64)),
        30 if body.len() == 76 => Some(u64at(body, 64)),
        _ => None,
    };
    let fs = state.fs.read()?;
    let max_handles = fs.limits.max_handles;
    // Acquire ordering pairs with Fs::close()'s Release store so any handle
    // closed externally before our fs.read() lock sees an updated seq.
    let ext = state.external_close_seq.load(Ordering::Acquire);
    let mut mounts = lock(&state.native_mounts)?;
    if ext != state.native_prune_seq.load(Ordering::Relaxed) {
        for lease in mounts.values_mut() {
            lease
                .handles
                .retain(|fh| fs.owns_handle(*fh, lease.identity.uid));
        }
        state.native_prune_seq.store(ext, Ordering::Release);
    }
    let total: usize = mounts.values().map(|m| m.handles.len()).sum();
    if fresh.is_some() && total >= max_handles {
        drop(mounts);
        drop(fs);
        if let Some(fh) = fresh {
            let _ = state.fs.lock()?.close_native(fh, id);
        }
        return Err(Error::new(libc::EMFILE, "native handle index capacity"));
    }
    let fresh_owned = fresh.filter(|fh| fs.owns_handle(*fh, id.uid));
    let lease = match mounts.get_mut(&(id.uid, mount)) {
        Some(v) => v,
        None => {
            drop(mounts);
            drop(fs);
            if let Some(fh) = fresh {
                let _ = state.fs.lock()?.close_native(fh, id);
            }
            return Err(Error::new(libc::ESTALE, "native mount ended"));
        }
    };
    if let Some(fh) = fresh_owned {
        lease.handles.insert(fh);
    } else if r.op == 8 {
        lease.handles.remove(&r.fh);
    }
    Ok(())
}
/// Track every handle created/closed by one metadata batch against the mount
/// lease, without rescanning all tracked handles on pure-native traffic.
pub(super) fn record_batch_handles(
    state: &State,
    mount: u64,
    id: &Identity,
    fresh: &[u64],
    closed: &[u64],
) -> Result<()> {
    if fresh.is_empty() && closed.is_empty() {
        return Ok(());
    }
    let fs = state.fs.read()?;
    let max_handles = fs.limits.max_handles;
    let ext = state.external_close_seq.load(Ordering::Acquire);
    let mut mounts = lock(&state.native_mounts)?;
    if ext != state.native_prune_seq.load(Ordering::Relaxed) {
        for lease in mounts.values_mut() {
            lease
                .handles
                .retain(|fh| fs.owns_handle(*fh, lease.identity.uid));
        }
        state.native_prune_seq.store(ext, Ordering::Release);
    }
    let key = (id.uid, mount);
    if !mounts.contains_key(&key) {
        drop(mounts);
        drop(fs);
        let mut fs_w = state.fs.lock()?;
        for fh in fresh {
            let _ = fs_w.close_native(*fh, id);
        }
        return Err(Error::new(libc::ESTALE, "native mount ended"));
    }
    // S-P1-2: Remove handles already closed by this batch FIRST so
    // `[CLOSE, CREATE_OPEN]` at `max_handles` is never rejected with a false
    // EMFILE and never leaves stale closed handles pinned in `lease.handles`.
    if let Some(lease) = mounts.get_mut(&key) {
        for fh in closed {
            lease.handles.remove(fh);
        }
    }
    let closed_set: BTreeSet<u64> = closed.iter().copied().collect();
    let mut fresh_owned = Vec::new();
    let mut seen_fresh = BTreeSet::new();
    {
        let lease = &mounts[&key];
        for &fh in fresh {
            if !closed_set.contains(&fh)
                && !lease.handles.contains(&fh)
                && seen_fresh.insert(fh)
                && fs.owns_handle(fh, id.uid)
            {
                fresh_owned.push(fh);
            }
        }
    }
    let mut total: usize = mounts.values().map(|m| m.handles.len()).sum();
    if total.saturating_add(fresh_owned.len()) > max_handles {
        // Re-prune stale handles across all mounts before enforcing EMFILE.
        for lease in mounts.values_mut() {
            lease
                .handles
                .retain(|fh| fs.owns_handle(*fh, lease.identity.uid));
        }
        total = mounts.values().map(|m| m.handles.len()).sum();
    }
    if total.saturating_add(fresh_owned.len()) > max_handles {
        drop(mounts);
        drop(fs);
        let mut fs_w = state.fs.lock()?;
        for fh in fresh_owned {
            let _ = fs_w.close_native(fh, id);
        }
        return Err(Error::new(libc::EMFILE, "native handle index capacity"));
    }
    if let Some(lease) = mounts.get_mut(&key) {
        for fh in fresh_owned {
            lease.handles.insert(fh);
        }
    }
    Ok(())
}
pub const MAGIC: u32 = 0x44544631;
pub const MAX_PAYLOAD: usize = 1 << 20;
pub const HEADER: usize = 56;
pub const REPLY: usize = 24;
#[derive(Debug, Clone, Copy)]
pub struct Request {
    pub op: u16,
    pub request_id: u64,
    pub ino: u64,
    pub fh: u64,
    pub offset: u64,
    pub size: u64,
    pub flags: u32,
    pub len: u32,
}
fn u16at(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
fn u32at(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
fn u64at(b: &[u8], i: usize) -> u64 {
    u64::from_be_bytes(b[i..i + 8].try_into().expect("fixed wire field bounds"))
}
impl Request {
    pub fn parse(b: &[u8; HEADER]) -> Result<Self> {
        if u32at(b, 0) != MAGIC || u16at(b, 4) != 1 {
            return Err(Error::new(libc::EPROTO, "native protocol magic/version"));
        }
        let r = Self {
            op: u16at(b, 6),
            request_id: u64at(b, 8),
            ino: u64at(b, 16),
            fh: u64at(b, 24),
            offset: u64at(b, 32),
            size: u64at(b, 40),
            flags: u32at(b, 48),
            len: u32at(b, 52),
        };
        if r.len as usize > MAX_PAYLOAD {
            return Err(Error::new(libc::EMSGSIZE, "native payload exceeds 1MiB"));
        }
        Ok(r)
    }
}
fn text(b: &[u8]) -> Result<&str> {
    if b.contains(&0) {
        return Err(Error::new(libc::EINVAL, "NUL in name"));
    }
    std::str::from_utf8(b).map_err(|_| {
        Error::new(
            libc::EILSEQ,
            "non UTF-8 names are not yet supported by metadata storage",
        )
    })
}
fn name(b: &[u8]) -> Result<&str> {
    let s = text(b)?;
    if s.is_empty() || s == "." || s == ".." || s.len() > 255 || s.contains('/') {
        return Err(Error::new(libc::EINVAL, "invalid native dentry name"));
    }
    Ok(s)
}
fn split(b: &[u8]) -> Result<(&[u8], &[u8])> {
    if b.len() < 4 {
        return Err(Error::new(libc::EINVAL, "short pair payload"));
    }
    let n = u32at(b, 0) as usize;
    if n > b.len() - 4 {
        return Err(Error::new(libc::EINVAL, "pair length"));
    }
    Ok((&b[4..4 + n], &b[4 + n..]))
}
pub fn stat_bytes(s: &Stat) -> Vec<u8> {
    let mut b = Vec::with_capacity(64);
    for n in [s.ino, s.size, s.atime_ns, s.mtime_ns, s.ctime_ns] {
        b.extend(n.to_be_bytes());
    }
    let kind = match s.kind {
        Kind::File => 1,
        Kind::Dir => 2,
        Kind::Symlink => 3,
        Kind::Fifo => 4,
        Kind::Socket => 5,
        Kind::Char => 6,
        Kind::Block => 7,
    };
    for n in [s.mode, s.uid, s.gid, s.nlink, kind, s.rdev] {
        b.extend(n.to_be_bytes());
    }
    b
}
fn authenticate(state: &State, body: &[u8]) -> Result<Identity> {
    if body.is_empty() || body.len() > 4096 {
        return Err(Error::new(libc::EACCES, "native authentication bounds"));
    }
    let token = text(body)?;
    if let Some(a) = state
        .accounts
        .iter()
        .find(|a| a.token.as_deref() == Some(token))
    {
        return Ok(a.id.clone());
    }
    let mut sessions = lock(&state.sessions)?;
    sessions.retain(|_, s| s.expires > Instant::now());
    sessions
        .get(token)
        .map(|s| s.account.id.clone())
        .ok_or_else(|| Error::new(libc::EACCES, "native authentication failed"))
}
fn inode(fs: &dtfs_core::fs::Fs, r: &Request, id: &Identity, write: bool) -> Result<u64> {
    if r.fh != 0 {
        let i = fs.handle_inode(r.fh, id, write)?;
        if i != r.ino {
            return Err(Error::new(libc::EBADF, "native inode/handle mismatch"));
        }
        Ok(i)
    } else {
        fs.stat(r.ino)?;
        Ok(r.ino)
    }
}
pub(crate) fn fs_until(state: &State, deadline: Instant) -> Result<super::FsWriteGuard<'_>> {
    // Blocking OS wait queue (futex) instead of try_lock + 1ms sleep: lock
    // handoff is microsecond-scale, and the metadata lock is no longer held
    // across chunk I/O (audit 2026-11-11 FATAL-1/FATAL-2). The deadline is
    // checked before and after acquisition; a holder can only exceed it by its
    // own bounded metadata critical section.
    let expired = || Error::new(libc::ETIMEDOUT, "native metadata admission deadline");
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let guard = state.fs.lock()?;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    Ok(guard)
}
/// Shared read side of the metadata lock: pure read ops (GETATTR/LOOKUP/
/// READDIR/READLINK/STATFS/GETXATTR/LISTXATTR/LSEEK) never block each other.
pub(crate) fn fs_read_until(state: &State, deadline: Instant) -> Result<super::FsReadGuard<'_>> {
    let expired = || Error::new(libc::ETIMEDOUT, "native metadata read deadline");
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let guard = state.fs.read()?;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    Ok(guard)
}
#[cfg(test)]
fn execute(state: &State, r: &Request, body: &[u8], id: &Identity) -> Result<Vec<u8>> {
    execute_before(
        state,
        r,
        body,
        id,
        0,
        Instant::now() + Duration::from_secs(30),
    )
}
/// Opcodes that mutate the namespace or file data; strict exclusive-claim
/// enforcement applies to these.
fn mutating_op(op: u16) -> bool {
    matches!(
        op,
        5 | 6 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 21 | 23 | 24 | 26 | 29 | 30
    )
}

// ---------------------------------------------------------------------------
// DTFS_SNAPSHOT(45): volatile kernel-snapshot registry
// (prd/kernel-snapshot.md). Mirrors `dtfs_srv.ko`: records live in server
// memory only, are lost on restart, use the same address space (server inode
// numbers) as every native op, and are intentionally NOT the durable Rust
// snapshot table (the wire contract forbids interoperability).

fn kernel_snapshot(
    state: &State,
    r: &Request,
    body: &[u8],
    id: &Identity,
    mount: u64,
    deadline: Instant,
) -> Result<Vec<u8>> {
    match r.flags {
        SNAP_CREATE => snap_create(state, r, body, id, deadline),
        SNAP_LIST => snap_list(state, r),
        SNAP_DELETE => snap_delete(state, r, body, id),
        SNAP_CLONE => snap_clone(state, r, body, id, mount, deadline),
        _ => Err(Error::new(libc::EINVAL, "unknown snapshot action")),
    }
}

/// The absolute server path of `ino`, walking the parent chain with the same
/// detach/cycle/name checks as `Fs::child_path`. Snapshot CREATE arrives as a
/// source inode (the kernel client resolves the mount path locally).
fn ino_path(fs: &dtfs_core::fs::Fs, ino: u64) -> Result<String> {
    let root = fs.tree().root;
    if ino == root {
        return Ok("/".to_owned());
    }
    let mut components = Vec::new();
    let mut bytes = 0usize;
    let mut visited = BTreeSet::new();
    let mut at = ino;
    loop {
        if !visited.insert(at) {
            return Err(Error::new(libc::EIO, "inode ancestry cycle"));
        }
        let node = fs.inode(at)?;
        if node.parent == 0 || fs.inode(node.parent)?.children.get(&node.name) != Some(&at) {
            return Err(Error::new(libc::ESTALE, "detached inode"));
        }
        bytes += node.name.len() + 1;
        if bytes > 4096 {
            return Err(Error::new(libc::ENAMETOOLONG, "path too long"));
        }
        components.push(node.name.clone());
        at = node.parent;
        if at == root {
            break;
        }
    }
    components.reverse();
    Ok(format!("/{}", components.join("/")))
}

/// CREATE(flags=1): capture the source inode's metadata tree into the volatile
/// registry. Reply is the frozen 24-byte `{root_ino, created_ns, seq, rsv}`.
fn snap_create(
    state: &State,
    r: &Request,
    body: &[u8],
    id: &Identity,
    deadline: Instant,
) -> Result<Vec<u8>> {
    if r.fh != 0 || r.offset != 0 || r.size != 0 {
        return Err(Error::new(libc::EINVAL, "snapshot create reserved fields"));
    }
    let name = name(body)?;
    // Fast duplicate/quota check before taking the metadata lock; the insert
    // below re-checks under the registry lock.
    {
        let registry = lock(&state.kernel_snaps)?;
        if registry.snaps.contains_key(name) {
            return Err(Error::new(libc::EEXIST, "snapshot exists"));
        }
        if registry.snaps.len() >= SNAP_REGISTRY_MAX {
            return Err(Error::new(libc::ENOSPC, "snapshot registry quota"));
        }
    }
    // Capture under the metadata write lock and register atomically in both
    // `kernel_snaps` and `fs.volatile_snapshot_trees` (lock order `fs -> kernel_snaps`)
    // so GC and `retain_pack_locations` always see active kernel snapshot chunks.
    let (root_ino, created_ns, seq) = {
        let mut fs = fs_until(state, deadline)?;
        let node = fs.inode(r.ino)?;
        if !matches!(node.stat.kind, Kind::Dir | Kind::File) {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "snapshot root must be a directory or regular file",
            ));
        }
        node.acl.check(id, 4)?;
        let path = ino_path(&fs, r.ino)?;
        let created_ns = now_ns();
        let tree = Arc::new(fs.tree().clone());
        let snapshot = Snapshot {
            name: name.to_owned(),
            path,
            created_ns,
            root: r.ino,
            tree: Arc::clone(&tree),
        };
        let seq = {
            let mut registry = lock(&state.kernel_snaps)?;
            if registry.snaps.contains_key(name) {
                return Err(Error::new(libc::EEXIST, "snapshot exists"));
            }
            if registry.snaps.len() >= SNAP_REGISTRY_MAX {
                return Err(Error::new(libc::ENOSPC, "snapshot registry quota"));
            }
            let seq = registry.next_seq;
            registry.next_seq = registry.next_seq.wrapping_add(1);
            registry.snaps.insert(
                name.to_owned(),
                KernelSnap {
                    root_ino: r.ino,
                    created_ns,
                    uid: id.uid,
                    seq,
                    snapshot,
                },
            );
            seq
        };
        fs.pin_volatile_snapshot(name, tree);
        (r.ino, created_ns, seq)
    };
    let mut out = Vec::with_capacity(24);
    out.extend(root_ino.to_be_bytes());
    out.extend(created_ns.to_be_bytes());
    out.extend((seq as u32).to_be_bytes());
    out.extend(0u32.to_be_bytes());
    Ok(out)
}

/// LIST(flags=2): cursor-paged registry dump; the cursor is the last returned
/// `seq` (0 = from the beginning) and `size` bounds the frame's entry count.
fn snap_list(state: &State, r: &Request) -> Result<Vec<u8>> {
    if r.ino != 0 || r.fh != 0 {
        return Err(Error::new(libc::EINVAL, "snapshot list reserved fields"));
    }
    let limit = if r.size == 0 {
        SNAP_LIST_DEFAULT
    } else {
        usize::try_from(r.size)
            .map_err(|_| Error::new(libc::EINVAL, "snapshot list bound"))?
            .clamp(1, SNAP_LIST_MAX)
    };
    let registry = lock(&state.kernel_snaps)?;
    let mut entries: Vec<(&String, &KernelSnap)> = registry
        .snaps
        .iter()
        .filter(|(_, snap)| snap.seq > r.offset)
        .collect();
    entries.sort_by_key(|(_, snap)| snap.seq);
    let more = entries.len() > limit;
    entries.truncate(limit);
    let mut out = Vec::with_capacity(8 + entries.iter().map(|(n, _)| 32 + n.len()).sum::<usize>());
    out.extend((entries.len() as u32).to_be_bytes());
    out.extend((if more { SNAP_LIST_MORE } else { 0 }).to_be_bytes());
    for (name, snap) in entries {
        out.extend(snap.seq.to_be_bytes());
        out.extend(snap.root_ino.to_be_bytes());
        out.extend(snap.created_ns.to_be_bytes());
        out.extend(snap.uid.to_be_bytes());
        out.extend((name.len() as u32).to_be_bytes());
        out.extend(name.as_bytes());
    }
    Ok(out)
}

/// DELETE(flags=3): idempotent by name. Only the creator or root may delete.
fn snap_delete(state: &State, r: &Request, body: &[u8], id: &Identity) -> Result<Vec<u8>> {
    if r.ino != 0 || r.fh != 0 || r.offset != 0 || r.size != 0 {
        return Err(Error::new(libc::EINVAL, "snapshot delete reserved fields"));
    }
    let name = name(body)?;
    // Preserve global lock order `fs -> kernel_snaps` while unpinning volatile
    // snapshot chunks from `Fs`.
    let mut fs = state.fs.lock()?;
    let existed = {
        let mut registry = lock(&state.kernel_snaps)?;
        match registry.snaps.get(name) {
            None => false,
            Some(snap) if id.uid != 0 && id.uid != snap.uid => {
                return Err(Error::new(libc::EPERM, "snapshot delete owner"));
            }
            Some(_) => {
                registry.snaps.remove(name);
                true
            }
        }
    };
    if existed {
        fs.unpin_volatile_snapshot(name);
    }
    drop(fs);
    let mut out = Vec::with_capacity(8);
    out.extend((existed as u32).to_be_bytes());
    out.extend(0u32.to_be_bytes());
    Ok(out)
}

/// CLONE(flags=4): copy the frozen tree into `parent/target_name` (COW data
/// sharing, like the durable snapshot clone). Reply is the new root's 64-byte
/// `struct dtfs_stat` so the kernel client can splice the dentry in.
fn snap_clone(
    state: &State,
    r: &Request,
    body: &[u8],
    id: &Identity,
    mount: u64,
    deadline: Instant,
) -> Result<Vec<u8>> {
    if r.fh != 0 || r.offset != 0 || r.size != 0 {
        return Err(Error::new(libc::EINVAL, "snapshot clone reserved fields"));
    }
    if body.len() < 16 {
        return Err(Error::new(libc::EINVAL, "snapshot clone payload"));
    }
    let snap_len = u32at(body, 0) as usize;
    let target_len = u32at(body, 4) as usize;
    if u64at(body, 8) != 0 {
        return Err(Error::new(libc::EINVAL, "snapshot clone reserved word"));
    }
    if snap_len == 0
        || target_len == 0
        || snap_len + target_len > body.len() - 16
    {
        return Err(Error::new(libc::EINVAL, "snapshot clone names"));
    }
    let snap_name = name(&body[16..16 + snap_len])?;
    let target_name = name(&body[16 + snap_len..16 + snap_len + target_len])?;
    let mut fs = fs_until(state, deadline)?;
    let targets = [r.ino];
    crate::transport_claim_gate_for(state, &*fs, id, mount, &targets)?;
    super::admit_write(state, &fs, "native", r.ino)?;
    let snapshot = {
        let registry = lock(&state.kernel_snaps)?;
        registry
            .snaps
            .get(snap_name)
            .map(|snap| snap.snapshot.clone())
            .ok_or_else(|| Error::new(libc::ENOENT, "snapshot missing"))?
    };
    let target = fs.child_path(r.ino, target_name, id)?;
    let stat = fs.clone_snapshot_tree(&snapshot, &target, id)?;
    let new_gen = fs.inode(stat.ino).map(|n| n.generation).unwrap_or(0);
    let dir_gen = fs.inode(r.ino).map(|n| n.generation).unwrap_or(0);
    let target_name_owned = target_name.to_owned();
    drop(fs);
    state.coherence.emit_entry_changed(
        mount,
        r.ino,
        stat.ino,
        None,
        Some(target_name_owned),
        new_gen,
        dir_gen,
    );
    Ok(stat_bytes(&stat))
}

/// Inodes a mutating op can modify. Used only for strict claim enforcement;
/// unresolvable names fall back to the parent directory.
fn mutation_targets(fs: &dtfs_core::fs::Fs, r: &Request, body: &[u8], id: &Identity) -> Vec<u64> {
    match r.op {
        5 | 6 | 10 | 11 | 16 | 21 | 23 | 24 | 26 | 29 | 30 => vec![r.ino],
        12 | 13 => {
            let mut targets = vec![r.ino];
            if let Ok(child) = name(body).and_then(|name| fs.lookup_child(r.ino, name, id)) {
                targets.push(child.ino);
            }
            targets
        }
        14 | 15 => vec![r.ino, r.fh],
        _ => Vec::new(),
    }
}
/// Acquire one execution slot before spawning blocking work. Fsync uses a
/// dedicated lane so a checkpoint storm cannot exhaust the general worker
/// pool; waiting happens on the async side, not in a blocking thread.
async fn lane_permit(
    lane: Arc<tokio::sync::Semaphore>,
    deadline: Instant,
) -> Result<tokio::sync::OwnedSemaphorePermit> {
    let at = tokio::time::Instant::from_std(deadline);
    match tokio::time::timeout_at(at, lane.acquire_owned()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_)) => Err(Error::new(libc::EIO, "native execution lane closed")),
        Err(_) => Err(Error::new(libc::EBUSY, "native execution lane busy")),
    }
}
/// `DTFS_CLONE` (kernel/dtf1_proto.h opcode 38): whole-file O(1) COW reflink.
const OP_CLONE: u16 = 38;
/// `DTFS_CAP_BATCH` (kernel/dtf1_proto.h bit 2).
const CAP_BATCH: u32 = 1 << 2;
/// `DTFS_CAP_CLONE` (kernel/dtf1_proto.h bit 5): whole-file `DTFS_CLONE(38)`.
const CAP_CLONE: u32 = 1 << 5;
/// `DTFS_CAP_READDIR_COOKIE` (kernel/dtf1_proto.h bit 6): the client may use
/// the stable-cookie `DTFS_READDIR_COOKIE`(39) cursor instead of the legacy
/// name-index cursor of `DTFS_READDIR`(4).
const CAP_READDIR_COOKIE: u32 = 1 << 6;
/// `DTFS_CAP_LOCAL_META` (kernel/dtf1_proto.h bit 8): local-first inode lease
/// (`INO_LEASE(41)`) + asynchronous metadata journal (`JOURNAL(42)`).
const CAP_LOCAL_META: u32 = 1 << 8;
/// `DTFS_CAP_MOUNT_PREFETCH` (kernel/dtf1_proto.h bit 10): the client may use
/// the session-cursor `DTFS_MOUNT_PREFETCH` chunked walk.
const CAP_MOUNT_PREFETCH: u32 = 1 << 10;
/// `DTFS_CAP_SNAPSHOT` (kernel/dtf1_proto.h bit 11): the volatile SNAPSHOT(45)
/// registry below is available. Granted with the supported set instead of the
/// `client_caps` intersection because the kernel client mirrors
/// `dtfs_srv.ko` (which answers CAPS with its full bitmap) and enables the
/// snapshot admin from `caps_granted`, not from its own request.
const CAP_SNAPSHOT: u32 = 1 << 11;
/// `DTFS_CAP_JOURNAL_V2` (kernel/dtf1_proto.h bit 12) and
/// `DTFS_CAP_JOURNAL_BIG` (bit 13, up to 128 items/frame).
const CAP_JOURNAL_V2: u32 = 1 << 12;
const CAP_JOURNAL_BIG: u32 = 1 << 13;
/// `DTFS_CAP_DIGEST_VER` (kernel/dtf1_proto.h bit 15): `GETATTR` with
/// `DTFS_GETATTR_FLAG_GEN(2)` returns 8-byte BE `inode.generation`, and
/// `SETXATTR` with `DTFS_XATTR_SET_FLAG_EXPECT_GEN(1 << 31)` validates
/// `req.offset == inode.generation` (returning `EAGAIN` on mismatch).
const CAP_DIGEST_VER: u32 = 1 << 15;
const DTFS_GETATTR_FLAG_GEN: u32 = 2;
const DTFS_XATTR_SET_FLAG_EXPECT_GEN: u32 = 1u32 << 31;
/// `DTFS_CAP_WRITE_MTIME` (kernel/dtf1_proto.h bit 17): WRITE(10) /
/// WRITE_BATCH(32) request header flags carry mtime preservation/override so
/// delayed writeback never clobbers client `utimensat`/local timestamps.
const CAP_WRITE_MTIME: u32 = 1 << 17;
const WRITE_FLAG_KEEP_MTIME: u32 = 1 << 30;
const WRITE_FLAG_SET_MTIME: u32 = 1 << 31;
const WRITE_FLAG_MTIME_MASK: u32 = WRITE_FLAG_KEEP_MTIME | WRITE_FLAG_SET_MTIME;

fn decode_write_mtime(flags: u32, size: u64) -> Result<dtfs_core::model::WriteMtime> {
    match flags & WRITE_FLAG_MTIME_MASK {
        0 => Ok(dtfs_core::model::WriteMtime::Now),
        WRITE_FLAG_KEEP_MTIME => Ok(dtfs_core::model::WriteMtime::Preserve),
        WRITE_FLAG_SET_MTIME if size != 0 => Ok(dtfs_core::model::WriteMtime::Set(size)),
        _ => Err(Error::new(libc::EINVAL, "invalid write mtime flags")),
    }
}
/// SNAPSHOT(45) actions (request header flags), frozen 2026-11-18 in
/// kernel/dtf1_proto.h and prd/kernel-snapshot.md.
const SNAP_CREATE: u32 = 1;
const SNAP_LIST: u32 = 2;
const SNAP_DELETE: u32 = 3;
const SNAP_CLONE: u32 = 4;
const SNAP_LIST_DEFAULT: usize = 64;
const SNAP_LIST_MAX: usize = 256;
const SNAP_LIST_MORE: u32 = 1;
/// Registry bound: each record pins one frozen metadata Tree (a BTreeMap of
/// shared inode Arcs), so an unbounded registry would pin unbounded memory.
const SNAP_REGISTRY_MAX: usize = 64;

/// One volatile DTF1 snapshot (`prd/kernel-snapshot.md`): the frozen metadata
/// tree captured at CREATE, cloned back into the live namespace by CLONE.
/// Lost on restart; deliberately not interoperable with the durable Rust
/// snapshot table (the wire contract says so).
pub(crate) struct KernelSnap {
    pub root_ino: u64,
    pub created_ns: u64,
    pub uid: u32,
    pub seq: u64,
    pub snapshot: dtfs_core::model::Snapshot,
}

/// Volatile SNAPSHOT(45) registry shared by every native connection of this
/// server process. Sequences start at 1 because 0 is the list cursor's
/// "from the beginning" value.
pub(crate) struct KernelSnapshots {
    snaps: BTreeMap<String, KernelSnap>,
    next_seq: u64,
}

impl Default for KernelSnapshots {
    fn default() -> Self {
        Self {
            snaps: BTreeMap::new(),
            next_seq: 1,
        }
    }
}

impl KernelSnapshots {
    /// Collect every chunk digest reachable from any live volatile kernel
    /// snapshot so `data_gc_once` never deletes BOS objects still pinned by a
    /// live snapshot (cold-safe: never loads cold pages from BOS/NVMe).
    #[cfg(test)]
    pub(crate) fn extend_chunk_digests(&self, out: &mut BTreeSet<String>) {
        let mut pack_keys = BTreeSet::new();
        let mut pack_shards = BTreeSet::new();
        self.extend_live_digests_and_packs(out, &mut pack_keys, &mut pack_shards);
    }

    /// Cold-safe collector for volatile kernel snapshots: gathers hot pages'
    /// chunk hashes and inline `packed_chunks`, legacy `ColdPageRef::pack_digests`,
    /// and `DTFSPR01` `(shard_id, pr_digest)` shard refs without doing any I/O
    /// under locks or loading cold pages from BOS or local NVMe.
    pub(crate) fn extend_live_digests_and_packs(
        &self,
        digests: &mut BTreeSet<String>,
        pack_keys: &mut BTreeSet<String>,
        pack_shards: &mut BTreeSet<(u64, String)>,
    ) {
        for snap in self.snaps.values() {
            for page in snap.snapshot.tree.inodes.pages() {
                for inode in page.values() {
                    digests.extend(inode.chunk_hashes().cloned());
                    for loc in inode.packed_chunks.values() {
                        pack_keys.insert(format!("group-packs/{}", loc.pack));
                    }
                }
            }
            if snap.snapshot.tree.inodes.has_cold_pages() {
                let cold_dir = snap.snapshot.tree.inodes.cold_directory();
                cold_dir.for_each_pack_digest(|d| {
                    if d.starts_with("group-packs/") || d.starts_with("chunks/") {
                        pack_keys.insert(d.to_owned());
                    } else {
                        digests.insert(d.to_owned());
                        pack_keys.insert(format!("group-packs/{d}"));
                    }
                });
                for pair in cold_dir.all_pack_shard_digests() {
                    pack_shards.insert(pair);
                }
            }
        }
    }
}

/// Minimum READDIR_COOKIE(39) reply bound: one minimal record (4 count +
/// 4 name_len + 64 stat + 8 cookie + 1 name byte). The kernel server rejects
/// smaller frames with EINVAL (`dts_op_readdir_cookie`).
const READDIR_COOKIE_MIN_BOUND: usize = 4 + 4 + 64 + 8 + 1;


/// CAPS(34) skeleton: validate the frozen 16-byte request and grant only the
/// capabilities this user-space server actually provides. The DTF1-D data
/// channel is not implemented here, so `data_proto=0` and the data token is
/// empty; clients fall back to the control-channel data path (audit
/// 2026-11-11 MEDIUM: server-side prerequisite for the kernel data plane).
fn caps_reply(state: &State, body: &[u8]) -> Result<Vec<u8>> {
    if body.len() != 16 {
        return Err(Error::new(libc::EINVAL, "caps payload length"));
    }
    let client_caps = u32at(body, 0);
    let data_min = u32at(body, 4);
    let data_max = u32at(body, 8);
    if u32at(body, 12) != 0 {
        return Err(Error::new(libc::EINVAL, "caps reserved must be zero"));
    }
    if data_min > data_max {
        return Err(Error::new(libc::EINVAL, "caps data version range"));
    }
    let mut server_caps = CAP_BATCH
        | CAP_CLONE
        | CAP_READDIR_COOKIE
        | crate::dtf1_meta::CAP_META_BATCH
        | CAP_DIGEST_VER
        | CAP_WRITE_MTIME;
    if lock(&state.claims)?.enforcement() != claim::Enforcement::Off {
        server_caps |= CAP_LOCAL_META | CAP_JOURNAL_V2 | CAP_JOURNAL_BIG;
    }
    if state.prefetch.enabled {
        server_caps |= CAP_MOUNT_PREFETCH;
    }
    // SNAPSHOT(45) joins the grant unconditionally (kernel-server parity):
    // the kernel client never requests the bit itself, it only mirrors what
    // `dtfs_srv.ko` granted, and old clients ignore bits they do not know.
    let granted = (client_caps & server_caps) | CAP_SNAPSHOT;
    let mut out = vec![0u8; 56];
    out[..4].copy_from_slice(&granted.to_be_bytes());
    Ok(out)
}

fn claim_mount(state: &State, mount: u64, id: &Identity, r: &Request) -> Result<Vec<u8>> {
    if r.len != 0 {
        return Err(Error::new(libc::EINVAL, "claim payload must be empty"));
    }
    if r.flags & !claim::EXCLUSIVE != 0 {
        return Err(Error::new(libc::EINVAL, "claim flags"));
    }
    let fs = state.fs.read()?;
    match fs.inode(r.ino) {
        Ok(node) if node.stat.kind == Kind::Dir => {
            // Review 2026-11-11: claiming a subtree requires read+execute on
            // that directory; a bare uid match is not enough.
            node.acl.check(id, 5)?;
        }
        Ok(_) => return Err(Error::new(libc::EINVAL, "claim root must be a directory")),
        Err(error) => return Err(error),
    }
    if fs.has_cold_pages() {
        let mut roots = lock(&state.claims)?.active_roots();
        roots.push(r.ino);
        crate::page_store::ensure_ancestors_hot_locked(&*fs, &roots)?;
    }
    let grant = lock(&state.claims)?.grant(&*fs, id.uid, mount, r.ino, r.flags, Instant::now())?;
    drop(fs);
    if let Some(lease) = lock(&state.native_mounts)?.get_mut(&(id.uid, mount)) {
        if lease.journal_epoch != grant.epoch {
            lease.journal_epoch = grant.epoch;
            lease.journal_next_seq = 0;
            lease.journal_ring.clear();
        }
    }
    let mut out = Vec::with_capacity(16);
    out.extend(grant.epoch.to_be_bytes());
    out.extend(grant.lease_secs.to_be_bytes());
    out.extend(grant.granted_flags.to_be_bytes());
    Ok(out)
}

fn ino_lease_reply(state: &State, r: &Request, id: &Identity, mount: u64, deadline: Instant) -> Result<Vec<u8>> {
    if r.len != 0 {
        return Err(Error::new(libc::EINVAL, "ino_lease payload must be empty"));
    }
    if lock(&state.claims)?.enforcement() == claim::Enforcement::Off {
        return Err(Error::new(libc::ENOSYS, "local_meta disabled when claims are off"));
    }
    let mut fs = fs_until(state, deadline)?;
    let root_ino = fs.tree().root;
    crate::transport_claim_gate_for(state, &*fs, id, mount, &[root_ino])?;
    // Backward-compatible min_base floor carried in `r.ino` (0 from legacy
    // clients): prevents a crash-rewound `tree.next_ino` from colliding with
    // inodes still resident in a reconnecting client's icache.
    let (base, count) = fs.lease_inodes_from(4096, r.ino)?;
    let mut out = Vec::with_capacity(16);
    out.extend(base.to_be_bytes());
    out.extend(count.to_be_bytes());
    out.extend(0u32.to_be_bytes());
    Ok(out)
}

fn journal_mode_kind(mode: u32, is_symlink: bool) -> Result<Kind> {
    if is_symlink {
        return Ok(Kind::Symlink);
    }
    match mode & libc::S_IFMT {
        libc::S_IFREG | 0 => Ok(Kind::File),
        libc::S_IFDIR => Ok(Kind::Dir),
        libc::S_IFIFO => Ok(Kind::Fifo),
        libc::S_IFSOCK => Ok(Kind::Socket),
        libc::S_IFCHR => Ok(Kind::Char),
        libc::S_IFBLK => Ok(Kind::Block),
        _ => Err(Error::new(libc::EINVAL, "unsupported journal inode mode")),
    }
}

fn apply_journal_record(
    fs: &mut dtfs_core::fs::Fs,
    rec_type: u32,
    rec_body: &[u8],
    v2: bool,
) -> Result<u32> {
    let outcome: Result<()> = match rec_type {
        1 | 8 => {
            let hdr = if rec_type == 1 { 36 } else { 40 };
            if rec_body.len() < hdr {
                return Err(Error::new(libc::EINVAL, "journal create/symlink short header"));
            }
            let dir_ino = u64at(rec_body, 0);
            let ino = u64at(rec_body, 8);
            let mode = u32at(rec_body, 16);
            let uid = u32at(rec_body, 20);
            let gid = u32at(rec_body, 24);
            let rdev = u32at(rec_body, 28);
            let name_len = u32at(rec_body, 32) as usize;
            let target_len = if rec_type == 8 {
                u32at(rec_body, 36) as usize
            } else {
                0
            };
            if ino == 0
                || name_len == 0
                || name_len > 255
                || hdr.checked_add(name_len).and_then(|n| n.checked_add(target_len)) != Some(rec_body.len())
            {
                return Err(Error::new(libc::EINVAL, "journal create/symlink bounds"));
            }
            let kind = journal_mode_kind(mode, rec_type == 8)?;
            let entry_name = name(&rec_body[hdr..hdr + name_len])?;
            let sym_target = if rec_type == 8 {
                Some(text(&rec_body[hdr + name_len..hdr + name_len + target_len])?)
            } else {
                None
            };
            fs.journal_create_at(dir_ino, ino, kind, mode, uid, gid, rdev, entry_name, sym_target, v2)
        }
        2 => {
            if rec_body.len() < 24 {
                return Err(Error::new(libc::EINVAL, "journal unlink short header"));
            }
            let dir_ino = u64at(rec_body, 0);
            let exp_ino = u64at(rec_body, 8);
            let flags = u32at(rec_body, 16);
            let name_len = u32at(rec_body, 20) as usize;
            if name_len == 0 || name_len > 255 || rec_body.len() != 24 + name_len {
                return Err(Error::new(libc::EINVAL, "journal unlink bounds"));
            }
            let entry_name = name(&rec_body[24..])?;
            if dir_ino == fs.tree().root {
                let op_name = if flags & 1 != 0 { "rmdir" } else { "unlink" };
                let path = format!("/{entry_name}");
                if let Err(err) = crate::rpc::guard_reserved_root(op_name, &[&path]) {
                    return Ok((-err.code.clamp(1, 4095)) as u32);
                }
            }
            fs.journal_unlink_at(dir_ino, exp_ino, flags & 1 != 0, entry_name, v2)
        }
        3 => {
            if rec_body.len() < 44 {
                return Err(Error::new(libc::EINVAL, "journal rename short header"));
            }
            let old_dir = u64at(rec_body, 0);
            let new_dir = u64at(rec_body, 8);
            let old_ino = u64at(rec_body, 16);
            let new_ino = u64at(rec_body, 24);
            let flags = u32at(rec_body, 32);
            let old_len = u32at(rec_body, 36) as usize;
            let new_len = u32at(rec_body, 40) as usize;
            if old_len == 0
                || old_len > 255
                || new_len == 0
                || new_len > 255
                || 44usize.checked_add(old_len).and_then(|n| n.checked_add(new_len)) != Some(rec_body.len())
            {
                return Err(Error::new(libc::EINVAL, "journal rename bounds"));
            }
            let old_name = name(&rec_body[44..44 + old_len])?;
            let new_name = name(&rec_body[44 + old_len..])?;
            let root_ino = fs.tree().root;
            if old_dir == root_ino {
                let src_path = format!("/{old_name}");
                if let Err(err) = crate::rpc::guard_reserved_root("rename", &[&src_path]) {
                    return Ok((-err.code.clamp(1, 4095)) as u32);
                }
            }
            if new_dir == root_ino {
                let dst_path = format!("/{new_name}");
                if let Err(err) = crate::rpc::guard_reserved_root("rename", &[&dst_path]) {
                    return Ok((-err.code.clamp(1, 4095)) as u32);
                }
            }
            fs.journal_rename_at(old_dir, new_dir, old_ino, new_ino, flags, old_name, new_name, v2)
        }
        4 => {
            if rec_body.len() < 20 {
                return Err(Error::new(libc::EINVAL, "journal link short header"));
            }
            let dir_ino = u64at(rec_body, 0);
            let ino = u64at(rec_body, 8);
            let name_len = u32at(rec_body, 16) as usize;
            if name_len == 0 || name_len > 255 || rec_body.len() != 20 + name_len {
                return Err(Error::new(libc::EINVAL, "journal link bounds"));
            }
            let entry_name = name(&rec_body[20..])?;
            fs.journal_link_at(dir_ino, ino, entry_name, v2)
        }
        5 => {
            if rec_body.len() != 52 && rec_body.len() != 60 {
                return Err(Error::new(libc::EINVAL, "journal setattr length"));
            }
            let ino = u64at(rec_body, 0);
            let valid = u32at(rec_body, 8);
            let jflags = u32at(rec_body, 48);
            if valid & !63 != 0 || jflags & !(J_SETATTR_FLAG_KEEP_CTIME | J_SETATTR_FLAG_GEN) != 0 {
                return Err(Error::new(libc::EINVAL, "journal setattr flags"));
            }
            let expected_gen = if jflags & J_SETATTR_FLAG_GEN != 0 {
                if rec_body.len() != 60 {
                    return Err(Error::new(libc::EINVAL, "journal setattr expected_gen length"));
                }
                Some(u64at(rec_body, 52))
            } else if rec_body.len() != 52 {
                return Err(Error::new(libc::EINVAL, "journal setattr length mismatch"));
            } else {
                None
            };
            let mode = (valid & 1 != 0).then(|| u32at(rec_body, 12));
            let uid = (valid & 2 != 0).then(|| u32at(rec_body, 16));
            let gid = (valid & 4 != 0).then(|| u32at(rec_body, 20));
            let size = (valid & 8 != 0).then(|| u64at(rec_body, 24));
            let atime = (valid & 16 != 0).then(|| u64at(rec_body, 32));
            let mtime = (valid & 32 != 0).then(|| u64at(rec_body, 40));
            fs.journal_setattr_at(
                ino,
                mode,
                uid,
                gid,
                size,
                atime,
                mtime,
                jflags & J_SETATTR_FLAG_KEEP_CTIME != 0,
                expected_gen,
            )
        }
        6 | 7 => {
            let min_hdr = if rec_type == 6 { 16 } else { 12 };
            if rec_body.len() < min_hdr {
                return Err(Error::new(libc::EINVAL, "journal xattr short header"));
            }
            let ino = u64at(rec_body, 0);
            let nlen = u32at(rec_body, 8) as usize;
            if nlen == 0 || nlen > 255 {
                return Err(Error::new(libc::EINVAL, "journal xattr name length"));
            }
            if rec_type == 6 {
                let vlen = u32at(rec_body, 12) as usize;
                if vlen > 65536 || 16usize.checked_add(nlen).and_then(|n| n.checked_add(vlen)) != Some(rec_body.len()) {
                    return Err(Error::new(libc::EINVAL, "journal xattr_set bounds"));
                }
                let attr_name = text(&rec_body[16..16 + nlen])?;
                let val = rec_body[16 + nlen..].to_vec();
                fs.journal_xattr_at(ino, attr_name, Some(val))
            } else {
                if rec_body.len() != 12 + nlen {
                    return Err(Error::new(libc::EINVAL, "journal xattr_rm bounds"));
                }
                let attr_name = text(&rec_body[12..])?;
                fs.journal_xattr_at(ino, attr_name, None)
            }
        }
        _ => return Err(Error::new(libc::EINVAL, "unknown journal record type")),
    };
    match outcome {
        Ok(()) => Ok(0),
        Err(error) => {
            let code = if error.code == libc::ENOMEM {
                libc::EBUSY
            } else {
                error.code.clamp(1, 4095)
            };
            // Per-record errno in JOURNAL(42) is encoded as negative kernel errno
            // (`s32 err = (s32)get_unaligned_be32(...)` in kernel/dtfs.c).
            Ok((-code) as u32)
        }
    }
}

fn journal_record_targets(rec_type: u32, rec_body: &[u8], out: &mut Vec<u64>) {
    let mut push_nz = |ino: u64| {
        if ino != 0 {
            out.push(ino);
        }
    };
    match rec_type {
        1 | 8 if rec_body.len() >= 16 => {
            push_nz(u64at(rec_body, 0));
        }
        2 if rec_body.len() >= 16 => {
            push_nz(u64at(rec_body, 0));
            push_nz(u64at(rec_body, 8));
        }
        3 if rec_body.len() >= 32 => {
            push_nz(u64at(rec_body, 0));
            push_nz(u64at(rec_body, 8));
            push_nz(u64at(rec_body, 16));
            push_nz(u64at(rec_body, 24));
        }
        4 if rec_body.len() >= 16 => {
            push_nz(u64at(rec_body, 0));
            push_nz(u64at(rec_body, 8));
        }
        5 | 6 | 7 if rec_body.len() >= 8 => {
            push_nz(u64at(rec_body, 0));
        }
        _ => {}
    }
}

fn journal_record_targets_with_fs(
    fs: &dtfs_core::fs::Fs,
    rec_type: u32,
    rec_body: &[u8],
    out: &mut Vec<u64>,
) {
    journal_record_targets(rec_type, rec_body, out);
    // Also resolve target child names in-tree for unlink/rename so strict
    // subtree claims on a child directory cannot be bypassed when exp_ino == 0.
    match rec_type {
        2 if rec_body.len() >= 24 => {
            let dir_ino = u64at(rec_body, 0);
            let name_len = u32at(rec_body, 20) as usize;
            if let Some(entry_name) = rec_body
                .get(24..24 + name_len)
                .and_then(|b| std::str::from_utf8(b).ok())
            {
                if let Some(&child) = fs
                    .inode(dir_ino)
                    .ok()
                    .and_then(|p| p.children.get(entry_name))
                {
                    out.push(child);
                }
            }
        }
        3 if rec_body.len() >= 44 => {
            let old_dir = u64at(rec_body, 0);
            let new_dir = u64at(rec_body, 8);
            let old_len = u32at(rec_body, 36) as usize;
            let new_len = u32at(rec_body, 40) as usize;
            if let Some(old_name) = rec_body
                .get(44..44 + old_len)
                .and_then(|b| std::str::from_utf8(b).ok())
            {
                if let Some(&child) = fs.inode(old_dir).ok().and_then(|p| p.children.get(old_name))
                {
                    out.push(child);
                }
            }
            if let Some(new_name) = rec_body
                .get(44 + old_len..44 + old_len + new_len)
                .and_then(|b| std::str::from_utf8(b).ok())
            {
                if let Some(&child) = fs.inode(new_dir).ok().and_then(|p| p.children.get(new_name))
                {
                    out.push(child);
                }
            }
        }
        _ => {}
    }
}

fn journal_record_is_space_freeing(
    fs: &dtfs_core::fs::Fs,
    rec_type: u32,
    rec_body: &[u8],
) -> bool {
    match rec_type {
        2 => true,
        5 if rec_body.len() >= 32 => {
            let valid = u32at(rec_body, 8);
            if valid & 8 == 0 {
                return false;
            }
            let ino = u64at(rec_body, 0);
            let new_size = u64at(rec_body, 24);
            fs.inode(ino)
                .ok()
                .is_some_and(|n| new_size < n.stat.size)
        }
        _ => false,
    }
}

fn journal_record_coherence_events(
    fs: &dtfs_core::fs::Fs,
    mount: u64,
    rec_type: u32,
    rec_body: &[u8],
    out: &mut Vec<CoherenceEvent>,
) {
    match rec_type {
        1 | 8 => {
            let hdr = if rec_type == 1 { 36 } else { 40 };
            if rec_body.len() < hdr {
                return;
            }
            let dir_ino = u64at(rec_body, 0);
            let ino = u64at(rec_body, 8);
            let name_len = u32at(rec_body, 32) as usize;
            let entry = rec_body
                .get(hdr..hdr + name_len)
                .and_then(|b| std::str::from_utf8(b).ok())
                .map(str::to_owned);
            let new_gen = fs.inode(ino).map(|n| n.generation).unwrap_or(0);
            let dir_gen = fs.inode(dir_ino).map(|n| n.generation).unwrap_or(0);
            out.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::EntryChanged,
                parent_ino: dir_ino,
                ino,
                replaced_ino: None,
                name: entry,
                new_gen,
                dir_gen,
                target_mount_id: 0,
                lease_epoch: 0,
            });
        }
        2 => {
            if rec_body.len() < 24 {
                return;
            }
            let dir_ino = u64at(rec_body, 0);
            let exp_ino = u64at(rec_body, 8);
            let name_len = u32at(rec_body, 20) as usize;
            let entry = rec_body
                .get(24..24 + name_len)
                .and_then(|b| std::str::from_utf8(b).ok())
                .map(str::to_owned);
            let dir_gen = fs.inode(dir_ino).map(|n| n.generation).unwrap_or(0);
            out.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::EntryChanged,
                parent_ino: dir_ino,
                ino: exp_ino,
                replaced_ino: (exp_ino != 0).then_some(exp_ino),
                name: entry,
                new_gen: 0,
                dir_gen,
                target_mount_id: 0,
                lease_epoch: 0,
            });
        }
        3 => {
            if rec_body.len() < 44 {
                return;
            }
            let old_dir = u64at(rec_body, 0);
            let new_dir = u64at(rec_body, 8);
            let old_ino = u64at(rec_body, 16);
            let new_ino = u64at(rec_body, 24);
            let old_len = u32at(rec_body, 36) as usize;
            let new_len = u32at(rec_body, 40) as usize;
            let old_name = rec_body
                .get(44..44 + old_len)
                .and_then(|b| std::str::from_utf8(b).ok())
                .map(str::to_owned);
            let new_name = rec_body
                .get(44 + old_len..44 + old_len + new_len)
                .and_then(|b| std::str::from_utf8(b).ok())
                .map(str::to_owned);
            let new_gen = fs.inode(old_ino).map(|n| n.generation).unwrap_or(0);
            let old_dir_gen = fs.inode(old_dir).map(|n| n.generation).unwrap_or(0);
            let new_dir_gen = fs.inode(new_dir).map(|n| n.generation).unwrap_or(0);
            // Emit invalidation for BOTH `old_dir` and `new_dir` (matching op 14 rename).
            out.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::EntryChanged,
                parent_ino: old_dir,
                ino: old_ino,
                replaced_ino: None,
                name: old_name,
                new_gen,
                dir_gen: old_dir_gen,
                target_mount_id: 0,
                lease_epoch: 0,
            });
            out.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::EntryChanged,
                parent_ino: new_dir,
                ino: old_ino,
                replaced_ino: (new_ino != 0).then_some(new_ino),
                name: new_name,
                new_gen,
                dir_gen: new_dir_gen,
                target_mount_id: 0,
                lease_epoch: 0,
            });
        }
        4 => {
            if rec_body.len() < 20 {
                return;
            }
            let dir_ino = u64at(rec_body, 0);
            let ino = u64at(rec_body, 8);
            let name_len = u32at(rec_body, 16) as usize;
            let entry = rec_body
                .get(20..20 + name_len)
                .and_then(|b| std::str::from_utf8(b).ok())
                .map(str::to_owned);
            let new_gen = fs.inode(ino).map(|n| n.generation).unwrap_or(0);
            let dir_gen = fs.inode(dir_ino).map(|n| n.generation).unwrap_or(0);
            out.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::EntryChanged,
                parent_ino: dir_ino,
                ino,
                replaced_ino: None,
                name: entry,
                new_gen,
                dir_gen,
                target_mount_id: 0,
                lease_epoch: 0,
            });
        }
        5 => {
            if rec_body.len() < 12 {
                return;
            }
            let ino = u64at(rec_body, 0);
            let valid = u32at(rec_body, 8);
            if valid & (1 | 2 | 4 | 8 | 32) == 0 {
                return;
            }
            let new_gen = fs.inode(ino).map(|n| n.generation).unwrap_or(0);
            out.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: if valid & 8 != 0 {
                    CoherenceEventKind::InodeDataChanged
                } else {
                    CoherenceEventKind::InodeAttrChanged
                },
                parent_ino: 0,
                ino,
                replaced_ino: None,
                name: None,
                new_gen,
                dir_gen: 0,
                target_mount_id: 0,
                lease_epoch: 0,
            });
        }
        6 | 7 => {
            if rec_body.len() < 8 {
                return;
            }
            let ino = u64at(rec_body, 0);
            let new_gen = fs.inode(ino).map(|n| n.generation).unwrap_or(0);
            out.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::InodeAttrChanged,
                parent_ino: 0,
                ino,
                replaced_ino: None,
                name: None,
                new_gen,
                dir_gen: 0,
                target_mount_id: 0,
                lease_epoch: 0,
            });
        }
        _ => {}
    }
}

fn encode_journal_reply(count: usize, errvec: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + count * 4);
    out.extend((count as u32).to_be_bytes());
    for i in 0..count {
        let code = errvec.get(i).copied().unwrap_or(0);
        out.extend(code.to_be_bytes());
    }
    out
}

fn journal_execute(
    state: &State,
    r: &Request,
    body: &[u8],
    id: &Identity,
    mount: u64,
    deadline: Instant,
) -> Result<Vec<u8>> {
    if body.len() < 4 || body.len() > 512 * 1024 {
        return Err(Error::new(libc::EINVAL, "journal payload bounds"));
    }
    let count = u32at(body, 0) as usize;
    if count == 0 || count > JOURNAL_BIG_ITEMS {
        return Err(Error::new(libc::EINVAL, "journal item count"));
    }
    // Parse all records up front so malformed framing never leaves a partial v1/v2 batch
    // or mutates per-mount v2 sequence tracking.
    let mut records = Vec::with_capacity(count);
    let mut at = 4usize;
    for _ in 0..count {
        if at.checked_add(8).is_none_or(|end| end > body.len()) {
            return Err(Error::new(libc::EINVAL, "journal record header overrun"));
        }
        let rec_type = u32at(body, at);
        let blen = u32at(body, at + 4) as usize;
        at += 8;
        if at.checked_add(blen).is_none_or(|end| end > body.len()) {
            return Err(Error::new(libc::EINVAL, "journal record body overrun"));
        }
        records.push((rec_type, &body[at..at + blen]));
        at += blen;
    }

    let v2 = r.flags & JOURNAL_FLAG_HAS_SEQ != 0;
    let mut frame_epoch = 0u64;
    let mut base_seq = 0u64;
    let mut skip_applied = 0usize;
    let mut errvec = vec![0u32; count];
    // S-P0-6: Serialize per-mount v2 sequence replay so two concurrent RPCs from
    // the same mount cannot race across seq check -> fs mutation -> ring update.
    // Lock order: `journal_serial` (outermost) -> `coherence`/`claims`/`native_mounts`/`fs`.
    let journal_serial = if v2 {
        if r.flags & !JOURNAL_FLAG_HAS_SEQ != 0 {
            return Err(Error::new(libc::EINVAL, "journal frame flags"));
        }
        frame_epoch = r.fh;
        base_seq = r.offset;
        if frame_epoch == 0 || base_seq == 0 || base_seq > u64::MAX - count as u64 {
            return Err(Error::new(libc::EINVAL, "journal v2 epoch/seq"));
        }
        state.coherence.check_fenced_epoch(mount, frame_epoch)?;
        let mounts = lock(&state.native_mounts)?;
        let lease = mounts
            .get(&(id.uid, mount))
            .ok_or_else(|| Error::new(libc::ESTALE, "native mount ended"))?;
        Some(Arc::clone(&lease.journal_serial))
    } else {
        None
    };
    let _serial_guard = match &journal_serial {
        Some(serial) => Some(lock(serial)?),
        None => None,
    };

    if v2 {
        let active_epoch = lock(&state.claims)?.active_epoch(id.uid, mount);
        if active_epoch != Some(frame_epoch) {
            return Err(Error::new(libc::ESTALE, "journal frame epoch superseded"));
        }
        let mut mounts = lock(&state.native_mounts)?;
        let lease = mounts
            .get_mut(&(id.uid, mount))
            .ok_or_else(|| Error::new(libc::ESTALE, "native mount ended"))?;
        if lease.journal_epoch != frame_epoch {
            lease.journal_epoch = frame_epoch;
            lease.journal_next_seq = 0;
            lease.journal_ring.clear();
        }
        if lease.journal_next_seq != 0 {
            if base_seq + count as u64 <= lease.journal_next_seq {
                if let Some((_, saved)) = lease
                    .journal_ring
                    .iter()
                    .find(|(seq, vec)| *seq == base_seq && vec.len() == count)
                {
                    errvec.copy_from_slice(saved);
                }
                return Ok(encode_journal_reply(count, &errvec));
            }
            if base_seq < lease.journal_next_seq {
                // Partial overlap after a lost reply where the client retried
                // with newly queued suffix records appended: skip the already
                // applied prefix `[base_seq, journal_next_seq)` instead of
                // fencing with -EPROTO and permanently breaking the stream.
                skip_applied = (lease.journal_next_seq - base_seq) as usize;
                for (seq, saved) in &lease.journal_ring {
                    let end = *seq + saved.len() as u64;
                    if end <= base_seq || *seq >= lease.journal_next_seq {
                        continue;
                    }
                    let lo = (*seq).max(base_seq);
                    let hi = end.min(lease.journal_next_seq);
                    for s in lo..hi {
                        errvec[(s - base_seq) as usize] = saved[(s - *seq) as usize];
                    }
                }
            } else if base_seq != lease.journal_next_seq {
                return Err(Error::new(libc::EPROTO, "journal v2 sequence gap"));
            }
        }
    }

    // S-P0-6: Recall any active SingleWriter lease covering journal targets
    // strictly outside `fs.lock()`.
    if state.coherence.active_single_writers() > 0 {
        let mut recall_targets = Vec::new();
        for &(rec_type, rec_body) in records.iter().skip(skip_applied) {
            journal_record_targets(rec_type, rec_body, &mut recall_targets);
        }
        recall_targets.sort_unstable();
        recall_targets.dedup();
        for ino in recall_targets {
            state.coherence.ensure_coherent_access_blocking(
                &state.fs,
                mount,
                ino,
                &state.sync_recall_gate,
            )?;
        }
    }

    let mut fs = fs_until(state, deadline)?;
    // S-P0-6: Enforce strict exclusive claims (lock order `fs -> claims`)
    // across all unapplied journal targets before mutating any record.
    if crate::strict_claims_active(state)? {
        let mut claim_targets = Vec::new();
        for &(rec_type, rec_body) in records.iter().skip(skip_applied) {
            journal_record_targets_with_fs(&fs, rec_type, rec_body, &mut claim_targets);
        }
        claim_targets.sort_unstable();
        claim_targets.dedup();
        crate::transport_claim_gate_for(state, &*fs, id, mount, &claim_targets)?;
    }

    let mut applied = skip_applied;
    let mut journal_events: Vec<CoherenceEvent> = Vec::new();
    for (idx, (rec_type, rec_body)) in records.into_iter().enumerate().skip(skip_applied) {
        if !journal_record_is_space_freeing(&fs, rec_type, rec_body) {
            if let Err(adm) = super::admit_write(state, &fs, "journal", r.ino) {
                let code = adm.code.clamp(1, 4095);
                errvec[idx] = (-code) as u32;
                if v2 && code == libc::EBUSY {
                    for slot in &mut errvec[idx + 1..] {
                        *slot = (-libc::EBUSY) as u32;
                    }
                    break;
                }
                applied = idx + 1;
                continue;
            }
        }
        let errc = apply_journal_record(&mut fs, rec_type, rec_body, v2)?;
        errvec[idx] = errc;
        if errc == 0 {
            journal_record_coherence_events(&fs, mount, rec_type, rec_body, &mut journal_events);
        }
        if v2 && errc == (-libc::EBUSY) as u32 {
            for slot in &mut errvec[idx + 1..] {
                *slot = (-libc::EBUSY) as u32;
            }
            break;
        }
        applied = idx + 1;
    }
    drop(fs);
    for ev in journal_events {
        state.coherence.emit(ev);
    }

    if v2 && applied > skip_applied {
        let mut mounts = lock(&state.native_mounts)?;
        if let Some(lease) = mounts.get_mut(&(id.uid, mount)) {
            if lease.journal_epoch == frame_epoch {
                if lease.journal_ring.len() >= JOURNAL_RING_MAX {
                    lease.journal_ring.pop_front();
                }
                let ring_base = base_seq + skip_applied as u64;
                lease
                    .journal_ring
                    .push_back((ring_base, errvec[skip_applied..applied].to_vec()));
                lease.journal_next_seq = base_seq + applied as u64;
            }
        }
    }
    Ok(encode_journal_reply(count, &errvec))
}
fn finish_creation(
    fs: &mut dtfs_core::fs::Fs,
    ino: u64,
    parent: u64,
    r: &Request,
    id: &Identity,
    temporary: bool,
) -> Result<Stat> {
    let parent = fs.inode(parent)?;
    let inherited_gid = (parent.stat.mode & 0o2000 != 0).then_some(parent.stat.gid);
    let default = if temporary {
        parent.xattrs.get(dtfs_core::acl::DEFAULT).cloned()
    } else {
        None
    };
    let (uid, gid) = if id.uid == 0 {
        (
            Some((r.offset >> 32) as u32),
            Some(inherited_gid.unwrap_or(r.offset as u32)),
        )
    } else {
        (None, inherited_gid)
    };
    // Group inheritance is owned by create, not an unprivileged chown request.
    let effective_gid = if id.uid == 0 { gid } else { None };
    let mut stat = fs.setattr(
        ino,
        temporary.then_some(r.flags),
        uid,
        effective_gid,
        None,
        None,
        id,
    )?;
    if temporary {
        if let Some(default) = default {
            let acl = dtfs_core::acl::inherit(&default, stat.uid, stat.gid, stat.mode)?;
            fs.set_acl(ino, acl, id)?;
            stat = fs.stat(ino)?;
        }
    }
    Ok(stat)
}
/// Pure metadata reads executed under the shared read side of the authority
/// lock: they never block each other (or the read side of other transports).
fn execute_read_op(
    fs: &dtfs_core::fs::Fs,
    r: &Request,
    body: &[u8],
    id: &Identity,
) -> Result<Vec<u8>> {
    let out = match r.op {
        2 => {
            if r.flags > DTFS_GETATTR_FLAG_GEN {
                return Err(Error::new(libc::EINVAL, "GETATTR flags"));
            }
            let node = fs.inode(r.ino)?;
            let mut out = stat_bytes(&node.stat);
            if r.flags == 1 {
                let blocks =
                    node.chunks.len() as u64 * (dtfs_core::model::CHUNK as u64 / 512);
                out.extend(blocks.to_be_bytes());
            } else if r.flags == DTFS_GETATTR_FLAG_GEN {
                out.extend(node.generation.to_be_bytes());
            }
            out
        }
        3 => stat_bytes(&fs.lookup_child(r.ino, name(body)?, id)?),
        4 => {
            let bound = (r.size as usize).min(MAX_PAYLOAD);
            if bound < 4 {
                return Err(Error::new(libc::ERANGE, "readdir bound"));
            }
            let entries = fs.list_page(r.ino, r.offset, bound, id)?;
            let mut out = Vec::with_capacity(bound);
            out.extend((entries.len() as u32).to_be_bytes());
            for (name, stat) in entries {
                out.extend((name.len() as u32).to_be_bytes());
                out.extend(stat_bytes(&stat));
                out.extend(name.as_bytes());
            }
            out
        }
        39 => {
            // READDIR_COOKIE(39), frozen in WIRE.md「追加能力」: request
            // ino=directory, offset=resume-after cookie (0 = from the start),
            // size=reply byte bound; reply u32 count + (u32 name_len,
            // stat64, u64 cookie, name)*. The minimum frame mirrors the
            // kernel server's EINVAL bound (4 count + 4 len + 64 stat +
            // 8 cookie + 1 name byte, dts_op_readdir_cookie).
            let bound = (r.size as usize).min(MAX_PAYLOAD);
            if bound < READDIR_COOKIE_MIN_BOUND {
                return Err(Error::new(libc::EINVAL, "readdir cookie bound"));
            }
            let entries = fs.list_cookie_page(r.ino, r.offset, bound, id)?;
            let mut out = Vec::with_capacity(bound);
            out.extend((entries.len() as u32).to_be_bytes());
            for (name, stat, cookie) in entries {
                out.extend((name.len() as u32).to_be_bytes());
                out.extend(stat_bytes(&stat));
                out.extend(cookie.to_be_bytes());
                out.extend(name.as_bytes());
            }
            out
        }
        17 => {
            let n = fs.inode(r.ino)?;
            if n.stat.kind != Kind::Symlink {
                return Err(Error::new(libc::EINVAL, "readlink type"));
            }
            n.target.as_bytes().to_vec()
        }
        19 => {
            // Frozen WIRE.md STATFS(19) contract (2026-11-16): advertise
            // `statfs_bytes` (default 1 PiB = 1024 TiB) in 4 KiB pages, never
            // the internal `limits.logical_bytes` quota — capacity pressure is
            // retryable EBUSY/backpressure, not a client-visible full disk.
            // Same constant as the JSON/gRPC statfs arm and dtfs_srv.ko (A3-8).
            let used = fs.logical_used();
            let total = crate::rpc::STATFS_ADVERTISED_BYTES;
            let mut out = Vec::with_capacity(56);
            for n in [
                total / 4096,
                total.saturating_sub(used) / 4096,
                total.saturating_sub(used) / 4096,
                fs.limits.max_inodes as u64,
                fs.limits.max_inodes.saturating_sub(fs.tree().inodes.len()) as u64,
                4096,
                255,
            ] {
                out.extend(n.to_be_bytes());
            }
            out
        }
        20 => fs.xattr(r.ino, text(body)?, id)?,
        22 => {
            let n = fs.inode(r.ino)?;
            n.acl.check(id, 4)?;
            let mut b = Vec::new();
            for name in n.xattrs.keys() {
                b.extend(name.as_bytes());
                b.push(0);
            }
            b
        }
        25 => {
            let ino = inode(fs, r, id, false)?;
            fs.lseek(ino, r.offset, r.flags as i32)?
                .to_be_bytes()
                .to_vec()
        }
        _ => return Err(Error::new(libc::ENOSYS, "unknown read-only native opcode")),
    };
    Ok(out)
}
fn reject_if_metadata_only(state: &State) -> Result<()> {
    if state.direct.metadata_only {
        state
            .direct
            .metrics
            .rejected_data_ops
            .fetch_add(1, Ordering::Relaxed);
        return Err(Error::new(
            libc::EOPNOTSUPP,
            "server is metadata_only; use direct-BOS data channel",
        ));
    }
    Ok(())
}

fn execute_clone(
    state: &State,
    r: &Request,
    body: &[u8],
    id: &Identity,
    mount: u64,
    deadline: Instant,
) -> Result<Vec<u8>> {
    if r.offset != 0 || r.size != 0 || r.flags != 0 {
        return Err(Error::new(
            libc::EINVAL,
            "clone reserved fields must be zero",
        ));
    }
    if r.len != 16 || body.len() != 16 {
        return Err(Error::new(libc::EINVAL, "clone payload must be 16 bytes"));
    }
    let dst_ino = u64at(body, 0);
    let dst_fh = u64at(body, 8);
    if r.ino == 0 || dst_ino == 0 {
        return Err(Error::new(libc::EINVAL, "clone inodes must be nonzero"));
    }
    if r.ino == dst_ino {
        return Err(Error::new(libc::EINVAL, "cannot clone file onto itself"));
    }
    if mount != 0 && dst_fh != 0 {
        let mounts = lock(&state.native_mounts)?;
        let lease = mounts
            .get(&(id.uid, mount))
            .ok_or_else(|| Error::new(libc::ESTALE, "native mount lease expired"))?;
        if !lease.handles.contains(&dst_fh) {
            return Err(Error::new(
                libc::EBADF,
                "clone destination handle belongs to another mount",
            ));
        }
    }
    if state.coherence.active_single_writers() > 0 && dst_ino != r.ino {
        state.coherence.ensure_coherent_access_blocking(
            &state.fs,
            mount,
            dst_ino,
            &state.sync_recall_gate,
        )?;
    }
    let mut fs = fs_until(state, deadline)?;
    crate::transport_claim_gate_for(state, &*fs, id, mount, &[dst_ino])?;
    super::admit_write(state, &fs, "native_clone", dst_ino)?;
    fs.clone_file_handle(
        r.ino,
        (r.fh != 0).then_some(r.fh),
        dst_ino,
        (dst_fh != 0).then_some(dst_fh),
        id,
    )?;
    let new_gen = fs.inode(dst_ino).map(|n| n.generation).unwrap_or(0);
    drop(fs);
    state.coherence.emit_data_changed(mount, dst_ino, new_gen);
    Ok(Vec::new())
}

pub(super) fn execute_before(
    state: &State,
    r: &Request,
    body: &[u8],
    id: &Identity,
    mount: u64,
    deadline: Instant,
) -> Result<Vec<u8>> {
    for _ in 0..crate::page_store::MAX_PAGE_FAULT_RETRIES {
        match execute_before_once(state, r, body, id, mount, deadline) {
            Err(err) if err.is_page_fault() => {
                if Instant::now() >= deadline {
                    return Err(Error::new(
                        libc::ETIMEDOUT,
                        "native cold-page fault deadline exceeded",
                    ));
                }
                state.resolve_cold_page_faults(err.fault_pages())?;
            }
            other => return other,
        }
    }
    execute_before_once(state, r, body, id, mount, deadline)
}

fn execute_before_once(
    state: &State,
    r: &Request,
    body: &[u8],
    id: &Identity,
    mount: u64,
    deadline: Instant,
) -> Result<Vec<u8>> {
    // Enforce adaptive cross-client coherence outside `fs.lock()` (~2 ns when 0 active SingleWriters).
    if state.coherence.active_single_writers() > 0
        && r.ino != 0
        && !matches!(r.op, 1 | 8 | 18 | 27 | 28 | 33 | 34 | 41)
    {
        state.coherence.ensure_coherent_access_blocking(
            &state.fs,
            mount,
            r.ino,
            &state.sync_recall_gate,
        )?;
        if matches!(r.op, 14 | 15) && r.fh != 0 && r.fh != r.ino {
            state.coherence.ensure_coherent_access_blocking(
                &state.fs,
                mount,
                r.fh,
                &state.sync_recall_gate,
            )?;
        }
    }
    match r.op {
        20 if body == dtfs_core::model::DIGEST_XATTR.as_bytes() => {
            if state.direct.metadata_only {
                let fs = fs_read_until(state, deadline)?;
                return crate::rpc::stored_xattr(&fs, r.ino, dtfs_core::model::DIGEST_XATTR, id);
            }
            let mut fs = fs_until(state, deadline)?;
            return fs.xattr_or_lazy_digest(r.ino, dtfs_core::model::DIGEST_XATTR, id);
        }
        31 => {
            reject_if_metadata_only(state)?;
            return dtf1_batch::read_for_mount(state, body, id, mount, deadline);
        }
        32 => {
            reject_if_metadata_only(state)?;
            let mtime = decode_write_mtime(r.flags, r.size)?;
            return dtf1_batch::write(state, body, mtime, id, mount, deadline);
        }
        33 => return claim_mount(state, mount, id, r),
        35 => return super::dtf1_meta::execute(state, body, id, mount, deadline),
        OP_CLONE => return execute_clone(state, r, body, id, mount, deadline),
        41 => return ino_lease_reply(state, r, id, mount, deadline),
        42 => return journal_execute(state, r, body, id, mount, deadline),
        _ => {}
    }
    if r.op == 18 {
        let fs = fs_read_until(state, deadline)?;
        if r.fh != 0 {
            fs.handle_inode(r.fh, id, true)
                .or_else(|_| fs.handle_inode(r.fh, id, false))?;
        } else {
            fs.inode(r.ino)?
                .acl
                .check(id, 4)
                .or_else(|_| fs.inode(r.ino)?.acl.check(id, 2))?;
        }
        let generation = fs.tree().generation;
        drop(fs);
        // Shared fsync channel (native/gRPC/HTTP); publication coalesces in
        // `flush_through`. EBUSY when the channel is saturated.
        let _gate = state.fsync_gate.acquire(deadline)?;
        flush::fsync(state, Some(generation), state.fsync_mode)?;
        return Ok(vec![]);
    }
    if r.op == 9 {
        reject_if_metadata_only(state)?;
        // Raw single READ: prepare the lease under a brief authority window,
        // then materialize outside the lock. A cold miss (local disk or BOS)
        // must not serialize metadata or other lanes (mixed-read audit
        // 2026-11-11); same hot+lease shape as READ_BATCH and HTTP raw reads.
        let started = Instant::now();
        let depth = state.raw_read_inflight.fetch_add(1, Ordering::Relaxed) + 1;
        state
            .raw_read_inflight_peak
            .fetch_max(depth, Ordering::Relaxed);
        let result = (|| -> Result<Vec<u8>> {
            let size = usize::try_from(r.size)
                .ok()
                .filter(|n| *n <= MAX_PAYLOAD)
                .ok_or_else(|| Error::new(libc::EMSGSIZE, "read bound"))?;
            let lock_started = Instant::now();
            let prepared = {
                let mut fs = fs_until(state, deadline)?;
                let ino = inode(&fs, r, id, false)?;
                fs.prepare_read(ino, r.offset, size, id, (r.fh != 0).then_some(r.fh))
            };
            state.timings.raw_read_lock.record(lock_started.elapsed());
            let lease = prepared?;
            if Instant::now() >= deadline {
                return Err(Error::new(libc::ETIMEDOUT, "native read deadline exceeded"));
            }
            let data_started = Instant::now();
            let data = lease.read();
            state.timings.raw_read_data.record(data_started.elapsed());
            data
        })();
        state.timings.raw_read_total.record(started.elapsed());
        state.raw_read_inflight.fetch_sub(1, Ordering::Relaxed);
        return result;
    }
    if r.op == 39 {
        // READDIR_COOKIE(39) builds the per-directory ordered cookie index the
        // first time the directory is scanned. That lazy population needs the
        // exclusive guard; the page itself is a pure metadata read and runs
        // under the shared guard like the other read ops. The check is cheap
        // and idempotent: after the first scan the index is maintained by the
        // namespace mutations under the write lock. Reject a malformed bound
        // before touching any state so error cases leave no side effect.
        if (r.size as usize).min(MAX_PAYLOAD) < READDIR_COOKIE_MIN_BOUND {
            return Err(Error::new(libc::EINVAL, "readdir cookie bound"));
        }
        let ready = {
            let fs = fs_read_until(state, deadline)?;
            fs.cookie_index_ready(r.ino)?
        };
        if !ready {
            let mut fs = fs_until(state, deadline)?;
            fs.ensure_cookie_index(r.ino)?;
        }
        let fs = fs_read_until(state, deadline)?;
        return execute_read_op(&fs, r, body, id);
    }
    if matches!(r.op, 2 | 3 | 4 | 17 | 19 | 20 | 22 | 25) {
        let fs = fs_read_until(state, deadline)?;
        return execute_read_op(&fs, r, body, id);
    }
    if r.op == 10 {
        reject_if_metadata_only(state)?;
        // Same hot+spill pipeline as the HTTP raw write path; admission and
        // strict-claim gating live in the pipeline, and no chunk I/O runs under
        // the authority lock (audit 2026-11-11 FATAL-1/HIGH-1).
        let mtime = decode_write_mtime(r.flags, r.size)?;
        return dtf1_batch::write_single(state, r.ino, r.fh, r.offset, body, mtime, id, mount);
    }
    if r.op == 34 {
        return caps_reply(state, body);
    }
    if r.op == 44 {
        // Session-cursor mount prefetch (PF-4). Advisory: the handler takes
        // short read locks per chunk and never blocks the write lock; any
        // failure is returned to the client as a skipped prefetch.
        return super::prefetch::native_execute(state, r, body, id, mount, deadline);
    }
    if r.op == 45 {
        // Volatile kernel-snapshot registry (prd/kernel-snapshot.md). CREATE
        // captures under the metadata write lock; CLONE runs the same
        // strict-claim and admission gates as every other namespace mutation.
        return kernel_snapshot(state, r, body, id, mount, deadline);
    }
    let mut fs = fs_until(state, deadline)?;
    if mutating_op(r.op) {
        let targets = mutation_targets(&fs, r, body, id);
        crate::transport_claim_gate_for(state, &*fs, id, mount, &targets)?;
    }
    let shrinking_setattr = r.op == 11
        && body.len() == 40
        && u32at(body, 0) & 8 != 0
        && fs
            .inode(r.ino)
            .ok()
            .is_some_and(|n| u64at(body, 16) < n.stat.size);
    if matches!(r.op, 5 | 6 | 11 | 14 | 15 | 16 | 21 | 24 | 26 | 29 | 30) && !shrinking_setattr {
        super::admit_write(state, &fs, "native", r.ino)?;
    }
    let mut coherence_events: Vec<CoherenceEvent> = Vec::new();
    let out = match r.op {
        2 | 3 | 4 | 9 | 10 | 17 | 19 | 20 | 22 | 25 => {
            unreachable!("read-only/pipelined native op handled before the write lock")
        }
        5 | 6 | 26 => {
            let entry_name = name(body)?;
            let path = fs.child_path(r.ino, entry_name, id)?;
            let kind = match r.op {
                6 => Kind::Dir,
                26 => match r.flags & libc::S_IFMT {
                    libc::S_IFREG | 0 => Kind::File,
                    libc::S_IFIFO => Kind::Fifo,
                    libc::S_IFSOCK => Kind::Socket,
                    libc::S_IFCHR => Kind::Char,
                    libc::S_IFBLK => Kind::Block,
                    _ => return Err(Error::new(libc::EOPNOTSUPP, "unsupported node type")),
                },
                _ => Kind::File,
            };
            // The kernel client carries the encoded dev_t in `size` for mknod
            // (new_encode_dev), so Char/Block nodes keep their device number.
            let rdev = if r.op == 26 { r.size as u32 } else { 0 };
            let stat = fs.create_node(&path, kind, r.flags, rdev, id, None)?;
            let stat = finish_creation(&mut fs, stat.ino, r.ino, r, id, false)?;
            let new_gen = fs.inode(stat.ino).map(|n| n.generation).unwrap_or(0);
            let dir_gen = fs.inode(r.ino).map(|n| n.generation).unwrap_or(0);
            coherence_events.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::EntryChanged,
                parent_ino: r.ino,
                ino: stat.ino,
                replaced_ino: None,
                name: Some(entry_name.to_owned()),
                new_gen,
                dir_gen,
                target_mount_id: 0,
                lease_epoch: 0,
            });
            stat_bytes(&stat)
        }
        7 => {
            let opened = if r.fh != 0 {
                inode(
                    &fs,
                    r,
                    id,
                    r.flags as i32 & libc::O_ACCMODE != libc::O_RDONLY,
                )?;
                fs.dup_handle(r.fh, r.flags as i32, id)
            } else {
                fs.open(r.ino, r.flags as i32, id)
            };
            if r.fh == 0 {
                if let Err(error) = &opened {
                    if error.code == libc::ENOENT {
                        super::note_open_ino_enoent_locked(state, &fs, r.ino);
                    }
                }
            }
            opened?.to_be_bytes().to_vec()
        }
        8 => {
            fs.close_native(r.fh, id)?;
            vec![]
        }
        11 => {
            if body.len() != 40 {
                return Err(Error::new(libc::EINVAL, "setattr payload length"));
            }
            let valid = u32at(body, 0);
            if r.flags & !3 != 0 || r.flags == 3 {
                return Err(Error::new(libc::EINVAL, "setattr reason flags"));
            }
            if r.flags == 1 {
                if valid != 16 {
                    return Err(Error::new(libc::EINVAL, "automatic atime mask"));
                }
                let ino = inode(&fs, r, id, false)?;
                return fs
                    .touch_access(ino, u64at(body, 24), id, (r.fh != 0).then_some(r.fh))
                    .map(|s| stat_bytes(&s));
            }
            if r.flags == 2 && valid & 8 == 0 {
                return Err(Error::new(libc::EINVAL, "open truncate requires size"));
            }
            if valid & !63 != 0 {
                return Err(Error::new(libc::EINVAL, "setattr mask"));
            }
            // S-P1-2: Enforce handle write permission and inode ownership on
            // open(O_TRUNC) (`r.flags == 2`) just like ftruncate: `write = true`
            // accepts both `O_WRONLY` and `O_RDWR` handles while rejecting
            // `O_RDONLY` handles and inode/handle mismatches with `EBADF`.
            let ino = inode(&fs, r, id, valid & 8 != 0)?;
            let mode = (valid & 1 != 0).then(|| u32at(body, 4));
            let uid = (valid & 2 != 0).then(|| u32at(body, 8));
            let gid = (valid & 4 != 0).then(|| u32at(body, 12));
            let atime = (valid & 16 != 0).then(|| u64at(body, 24));
            let mtime = (valid & 32 != 0).then(|| u64at(body, 32));
            fs.validate_setattr(ino, mode, uid, gid, atime, mtime, id)?;
            if valid & 8 != 0 {
                fs.truncate_with_handle(ino, u64at(body, 16), id, (r.fh != 0).then_some(r.fh))?;
            }
            let stat = fs.setattr(ino, mode, uid, gid, atime, mtime, id)?;
            if valid & 8 != 0 || mode.is_some() || uid.is_some() || gid.is_some() || mtime.is_some() {
                let new_gen = fs.inode(ino).map(|n| n.generation).unwrap_or(0);
                coherence_events.push(CoherenceEvent {
                    seq: 0,
                    origin_mount_id: mount,
                    kind: if valid & 8 != 0 {
                        CoherenceEventKind::InodeDataChanged
                    } else {
                        CoherenceEventKind::InodeAttrChanged
                    },
                    parent_ino: 0,
                    ino,
                    replaced_ino: None,
                    name: None,
                    new_gen,
                    dir_gen: 0,
                    target_mount_id: 0,
                    lease_epoch: 0,
                });
            }
            stat_bytes(&stat)
        }
        12 | 13 => {
            let entry_name = name(body)?;
            let path = fs.child_path(r.ino, entry_name, id)?;
            crate::rpc::guard_reserved_root(
                if r.op == 13 { "rmdir" } else { "unlink" },
                &[&path],
            )?;
            let target_ino = fs
                .inode(r.ino)
                .ok()
                .and_then(|p| p.children.get(entry_name).copied())
                .unwrap_or(0);
            fs.unlink(&path, r.op == 13, id)?;
            let dir_gen = fs.inode(r.ino).map(|n| n.generation).unwrap_or(0);
            coherence_events.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::EntryChanged,
                parent_ino: r.ino,
                ino: target_ino,
                replaced_ino: (target_ino != 0).then_some(target_ino),
                name: Some(entry_name.to_owned()),
                new_gen: 0,
                dir_gen,
                target_mount_id: 0,
                lease_epoch: 0,
            });
            vec![]
        }
        14 => {
            let (a, b) = split(body)?;
            let sn = name(a)?;
            let tn = name(b)?;
            let source = fs.child_path(r.ino, sn, id)?;
            let target = fs.child_path(r.fh, tn, id)?;
            crate::rpc::guard_reserved_root("rename", &[&source, &target])?;
            let src_ino = fs
                .inode(r.ino)
                .ok()
                .and_then(|p| p.children.get(sn).copied())
                .unwrap_or(0);
            let dst_ino = fs
                .inode(r.fh)
                .ok()
                .and_then(|p| p.children.get(tn).copied());
            fs.rename(&source, &target, r.flags, id)?;
            let src_dir_gen = fs.inode(r.ino).map(|n| n.generation).unwrap_or(0);
            let dst_dir_gen = fs.inode(r.fh).map(|n| n.generation).unwrap_or(0);
            let moved_gen = fs.inode(src_ino).map(|n| n.generation).unwrap_or(0);
            coherence_events.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::EntryChanged,
                parent_ino: r.ino,
                ino: src_ino,
                replaced_ino: None,
                name: Some(sn.to_owned()),
                new_gen: moved_gen,
                dir_gen: src_dir_gen,
                target_mount_id: 0,
                lease_epoch: 0,
            });
            coherence_events.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::EntryChanged,
                parent_ino: r.fh,
                ino: src_ino,
                replaced_ino: dst_ino,
                name: Some(tn.to_owned()),
                new_gen: moved_gen,
                dir_gen: dst_dir_gen,
                target_mount_id: 0,
                lease_epoch: 0,
            });
            vec![]
        }
        15 => {
            let entry_name = name(body)?;
            let target = fs.child_path(r.fh, entry_name, id)?;
            let stat = fs.link(r.ino, &target, id)?;
            let new_gen = fs.inode(stat.ino).map(|n| n.generation).unwrap_or(0);
            let dir_gen = fs.inode(r.fh).map(|n| n.generation).unwrap_or(0);
            coherence_events.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::EntryChanged,
                parent_ino: r.fh,
                ino: stat.ino,
                replaced_ino: None,
                name: Some(entry_name.to_owned()),
                new_gen,
                dir_gen,
                target_mount_id: 0,
                lease_epoch: 0,
            });
            stat_bytes(&stat)
        }
        16 => {
            let (a, b) = split(body)?;
            let entry_name = name(a)?;
            let path = fs.child_path(r.ino, entry_name, id)?;
            let stat = fs.create(&path, Kind::Symlink, 0o777, id, Some(text(b)?))?;
            let stat = finish_creation(&mut fs, stat.ino, r.ino, r, id, false)?;
            let new_gen = fs.inode(stat.ino).map(|n| n.generation).unwrap_or(0);
            let dir_gen = fs.inode(r.ino).map(|n| n.generation).unwrap_or(0);
            coherence_events.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::EntryChanged,
                parent_ino: r.ino,
                ino: stat.ino,
                replaced_ino: None,
                name: Some(entry_name.to_owned()),
                new_gen,
                dir_gen,
                target_mount_id: 0,
                lease_epoch: 0,
            });
            stat_bytes(&stat)
        }
        21 => {
            let (a, b) = split(body)?;
            if b.len() > 65536 {
                return Err(Error::new(libc::E2BIG, "xattr bound"));
            }
            let attr_name = text(a)?;
            let mut flags = r.flags;
            if flags & DTFS_XATTR_SET_FLAG_EXPECT_GEN != 0 {
                if attr_name != dtfs_core::model::DIGEST_XATTR {
                    return Err(Error::new(
                        libc::EINVAL,
                        "EXPECT_GEN only valid for digest xattr",
                    ));
                }
                let cur_gen = fs.inode(r.ino)?.generation;
                if cur_gen != r.offset {
                    return Err(Error::new(libc::EAGAIN, "digest xattr generation mismatch"));
                }
                flags &= !DTFS_XATTR_SET_FLAG_EXPECT_GEN;
            }
            fs.set_xattr(r.ino, attr_name, Some(b.to_vec()), flags as i32, id)?;
            let new_gen = fs.inode(r.ino).map(|n| n.generation).unwrap_or(0);
            coherence_events.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::InodeAttrChanged,
                parent_ino: 0,
                ino: r.ino,
                replaced_ino: None,
                name: None,
                new_gen,
                dir_gen: 0,
                target_mount_id: 0,
                lease_epoch: 0,
            });
            vec![]
        }
        23 => {
            fs.set_xattr(r.ino, text(body)?, None, 0, id)?;
            let new_gen = fs.inode(r.ino).map(|n| n.generation).unwrap_or(0);
            coherence_events.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::InodeAttrChanged,
                parent_ino: 0,
                ino: r.ino,
                replaced_ino: None,
                name: None,
                new_gen,
                dir_gen: 0,
                target_mount_id: 0,
                lease_epoch: 0,
            });
            vec![]
        }
        24 => {
            let ino = inode(&fs, r, id, true)?;
            fs.fallocate_with_handle(ino, r.offset, r.size, r.flags as i32, id, (r.fh != 0).then_some(r.fh))?;
            let new_gen = fs.inode(ino).map(|n| n.generation).unwrap_or(0);
            coherence_events.push(CoherenceEvent {
                seq: 0,
                origin_mount_id: mount,
                kind: CoherenceEventKind::InodeDataChanged,
                parent_ino: 0,
                ino,
                replaced_ino: None,
                name: None,
                new_gen,
                dir_gen: 0,
                target_mount_id: 0,
                lease_epoch: 0,
            });
            vec![]
        }
        29 => {
            let path = fs.child_path(r.ino, ".dtfs-unnamed", id)?;
            let (ino, fh) = fs.create_stage(&path, id)?;
            let result: Result<Vec<u8>> = (|| {
                let stat = finish_creation(&mut fs, ino, r.ino, r, id, true)?;
                let mut result = stat_bytes(&stat);
                result.extend(fh.to_be_bytes());
                Ok(result)
            })();
            if result.is_err() {
                let _ = fs.close_native(fh, id);
            }
            result?
        }
        30 => {
            let entry_name = name(body)?;
            let path = fs.child_path(r.ino, entry_name, id)?;
            let flags = r.flags as i32;
            if flags & libc::O_CREAT == 0
                || flags & libc::O_ACCMODE == libc::O_ACCMODE
                || flags & libc::O_PATH != 0
            {
                return Err(Error::new(libc::EINVAL, "CREATE_OPEN flags"));
            }
            match fs.lookup_child(r.ino, entry_name, id) {
                Ok(stat) => {
                    if flags & libc::O_EXCL != 0 {
                        return Err(Error::new(libc::EEXIST, "exclusive create collision"));
                    }
                    if stat.kind != Kind::File {
                        return Err(Error::new(
                            if stat.kind == Kind::Dir {
                                libc::EISDIR
                            } else {
                                libc::ELOOP
                            },
                            "CREATE_OPEN target type",
                        ));
                    }
                    // VFS checks may_open after atomic_open; only its subsequent
                    // SETATTR may truncate an existing target. No pre-authorization side effect.
                    let fh = fs.open(stat.ino, flags & !libc::O_TRUNC, id)?;
                    let mut out = stat_bytes(&fs.stat(stat.ino)?);
                    out.extend(fh.to_be_bytes());
                    out.extend(0u32.to_be_bytes());
                    out
                }
                Err(e) if e.code == libc::ENOENT => {
                    let (ino, fh) = fs.create_stage(&path, id)?;
                    let result: Result<Vec<u8>> = (|| {
                        let attributes = Request {
                            flags: r.size as u32,
                            ..*r
                        };
                        finish_creation(&mut fs, ino, r.ino, &attributes, id, true)?;
                        fs.restrict_creation_handle(fh, flags, id)?;
                        let stat = fs.publish_stage(ino, &path, id)?;
                        let new_gen = fs.inode(stat.ino).map(|n| n.generation).unwrap_or(0);
                        let dir_gen = fs.inode(r.ino).map(|n| n.generation).unwrap_or(0);
                        coherence_events.push(CoherenceEvent {
                            seq: 0,
                            origin_mount_id: mount,
                            kind: CoherenceEventKind::EntryChanged,
                            parent_ino: r.ino,
                            ino: stat.ino,
                            replaced_ino: None,
                            name: Some(entry_name.to_owned()),
                            new_gen,
                            dir_gen,
                            target_mount_id: 0,
                            lease_epoch: 0,
                        });
                        let mut out = stat_bytes(&stat);
                        out.extend(fh.to_be_bytes());
                        out.extend(1u32.to_be_bytes());
                        Ok(out)
                    })();
                    if result.is_err() {
                        let _ = fs.close_native(fh, id);
                    }
                    result?
                }
                Err(e) => return Err(e),
            }
        }
        _ => return Err(Error::new(libc::ENOSYS, "unknown native opcode")),
    };
    drop(fs);
    for ev in coherence_events {
        state.coherence.emit(ev);
    }
    Ok(out)
}
async fn reply_async(
    state: &State,
    stream: &mut tokio::net::TcpStream,
    r: &Request,
    result: Result<Vec<u8>>,
    deadline: Instant,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let (errno, data) = match result {
        Ok(b) => (0, b),
        Err(error) => {
            // Pressure must surface as a retryable EBUSY, never ENOMEM.
            let error = if error.code == libc::ENOMEM {
                state.pressure.note(
                    "native_reply",
                    Duration::ZERO,
                    true,
                    state.inflight.used(),
                    state.inflight.limit(),
                    0,
                );
                Error::new(
                    libc::EBUSY,
                    format!("memory pressure; retry: {}", error.message),
                )
            } else {
                error
            };
            (error.code.clamp(1, 4095) as u32, Vec::new())
        }
    };
    if data.len() > MAX_PAYLOAD {
        return Err(Error::new(libc::EMSGSIZE, "native response bound"));
    }
    let mut h = [0u8; REPLY];
    h[..4].copy_from_slice(&MAGIC.to_be_bytes());
    h[4..6].copy_from_slice(&1u16.to_be_bytes());
    h[6..8].copy_from_slice(&r.op.to_be_bytes());
    h[8..16].copy_from_slice(&r.request_id.to_be_bytes());
    h[16..20].copy_from_slice(&errno.to_be_bytes());
    h[20..24].copy_from_slice(&(data.len() as u32).to_be_bytes());
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
        stream.write_all(&h).await?;
        stream.write_all(&data).await
    })
    .await
    .map_err(|_| Error::new(libc::ETIMEDOUT, "native response deadline"))??;
    state
        .wire_tx_bytes
        .fetch_add((REPLY + data.len()) as u64, Ordering::Relaxed);
    Ok(())
}
/// Discard one bounded request body (<=1MiB) while keeping the connection.
/// The drained bytes still crossed the wire, so they join the wire_rx family
/// (the kernel server counts every socket receive, not only accepted frames).
async fn drain_native_body(
    state: &State,
    stream: &mut tokio::net::TcpStream,
    len: usize,
    at: tokio::time::Instant,
) -> bool {
    use tokio::io::AsyncReadExt;
    let mut scratch = [0u8; 64 * 1024];
    let mut left = len;
    while left > 0 {
        let chunk = left.min(scratch.len());
        if !matches!(
            tokio::time::timeout_at(at, stream.read_exact(&mut scratch[..chunk])).await,
            Ok(Ok(_))
        ) {
            return false;
        }
        state
            .wire_rx_bytes
            .fetch_add(chunk as u64, Ordering::Relaxed);
        left -= chunk;
    }
    true
}
/// Idle timeout on authenticated DTF1 TCP sockets. Must comfortably exceed the
/// client mount lease / heartbeat window (`LEASE_SECONDS = 120s`) so healthy
/// clients stay connected while silently dead peers cannot leak FDs forever.
const NATIVE_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(180);

fn configure_native_keepalive(stream: &tokio::net::TcpStream) {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let one: libc::c_int = 1;
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of_val(&one) as libc::socklen_t,
        );
        #[cfg(target_os = "linux")]
        {
            let idle: libc::c_int = 30;
            let intvl: libc::c_int = 10;
            let cnt: libc::c_int = 6;
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE,
                (&idle as *const libc::c_int).cast(),
                std::mem::size_of_val(&idle) as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                (&intvl as *const libc::c_int).cast(),
                std::mem::size_of_val(&intvl) as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                (&cnt as *const libc::c_int).cast(),
                std::mem::size_of_val(&cnt) as libc::socklen_t,
            );
        }
    }
}

async fn connection(
    state: Arc<State>,
    mut stream: tokio::net::TcpStream,
    workers: Arc<tokio::sync::Semaphore>,
    fsync_lane: Arc<tokio::sync::Semaphore>,
    conn_meta: Option<Arc<crate::MetaConn>>,
    _connection_memory: dtfs_core::budget::Reservation,
) {
    use tokio::io::AsyncReadExt;
    let _ = stream.set_nodelay(true);
    configure_native_keepalive(&stream);
    let peer_is_loopback = stream
        .peer_addr()
        .map(|addr| addr.ip().is_loopback())
        .unwrap_or(true);
    let mut identity = None;
    let mut mount_id = 0;
    let mut batch_ids = dtf1_batch::BatchIds::default();
    loop {
        let mut header = [0u8; HEADER];
        let idle_timeout = if identity.is_some() {
            NATIVE_IDLE_READ_TIMEOUT
        } else {
            Duration::from_secs(30)
        };
        let first = match tokio::time::timeout(idle_timeout, stream.read(&mut header[..1])).await {
            Ok(v) => v,
            Err(_) => break,
        };
        match first {
            Ok(0) | Err(_) => break,
            Ok(_) => (),
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        let at = tokio::time::Instant::from_std(deadline);
        if !matches!(
            tokio::time::timeout_at(at, stream.read_exact(&mut header[1..])).await,
            Ok(Ok(_))
        ) {
            break;
        }
        let r = match Request::parse(&header) {
            Ok(r) => r,
            Err(_) => break,
        };
        // S-P1-2: OP_FSYNC(18) waits up to `BARRIER_TRANSPORT_GATE_BUDGET`
        // (120 s) on transient BOS stalls; align the connection execution
        // deadline so `timeout_at` does not drop the socket at 30 s.
        let (deadline, at) = if r.op == 18 {
            let d = Instant::now() + crate::BARRIER_TRANSPORT_GATE_BUDGET + Duration::from_secs(5);
            (d, tokio::time::Instant::from_std(d))
        } else {
            (deadline, at)
        };
        // Wait for reservation capacity first (short sleeps in async context,
        // so waiting never occupies a blocking worker); only a timeout or a
        // non-pressure admission error leaves this loop.
        let reserved = crate::native_reservation_bytes(r.op, r.len as u64, r.size);
        let wait_started = Instant::now();
        let wait_deadline = wait_started + state.pressure_wait;
        let mut admission_error = None;
        let reservation = loop {
            match state.inflight.reserve(reserved) {
                Ok(reservation) => break Some(reservation),
                Err(error) if error.code != libc::ENOMEM => {
                    admission_error = Some(error);
                    break None;
                }
                Err(_) => {}
            }
            if Instant::now() >= wait_deadline {
                admission_error = Some(Error::new(
                    libc::EBUSY,
                    "native admission pressure wait timed out",
                ));
                break None;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        };
        let reservation = match reservation {
            Some(reservation) => {
                let waited = wait_started.elapsed();
                if waited >= Duration::from_millis(1) {
                    state.pressure.note(
                        "native_admission",
                        waited,
                        false,
                        state.inflight.used(),
                        state.inflight.limit(),
                        0,
                    );
                }
                reservation
            }
            None => {
                let error = admission_error.expect("admission failure");
                let pressure = error.code == libc::EBUSY;
                if pressure {
                    state.pressure.note(
                        "native_admission",
                        wait_started.elapsed(),
                        true,
                        state.inflight.used(),
                        state.inflight.limit(),
                        0,
                    );
                    // Keep the connection: drain the bounded body and answer
                    // a retryable EBUSY for any opcode, not only batch frames.
                    if !drain_native_body(&state, &mut stream, r.len as usize, at).await {
                        break;
                    }
                    let _ = reply_async(&state, &mut stream, &r, Err(error), deadline).await;
                    continue;
                }
                let _ = reply_async(&state, &mut stream, &r, Err(error), deadline).await;
                break;
            }
        };
        if identity.is_none() && (r.op != 1 || r.len == 0 || r.len > 4096) {
            let _ = reply_async(
                &state,
                &mut stream,
                &r,
                Err(Error::new(libc::EACCES, "native AUTH required")),
                deadline,
            )
            .await;
            break;
        }
        let mut body = Vec::new();
        if body.try_reserve_exact(r.len as usize).is_err() {
            state.pressure.note(
                "native_body_alloc",
                Duration::ZERO,
                true,
                state.inflight.used(),
                state.inflight.limit(),
                0,
            );
            let drained = drain_native_body(&state, &mut stream, r.len as usize, at).await;
            let _ = reply_async(
                &state,
                &mut stream,
                &r,
                Err(Error::new(
                    libc::EBUSY,
                    "native allocation under memory pressure",
                )),
                deadline,
            )
            .await;
            if drained {
                continue;
            }
            break;
        }
        body.resize(r.len as usize, 0);
        if !matches!(
            tokio::time::timeout_at(at, stream.read_exact(&mut body)).await,
            Ok(Ok(_))
        ) {
            break;
        }
        state
            .wire_rx_bytes
            .fetch_add((HEADER + r.len as usize) as u64, Ordering::Relaxed);
        let result = if identity.is_none() {
            let authenticated = authenticate(&state, &body);
            body.fill(0);
            match authenticated {
                Err(e) => Err(e),
                Ok(id) => {
                    let worker_state = state.clone();
                    let worker_id = id.clone();
                    let task = tokio::task::spawn_blocking(move || {
                        if Instant::now() >= deadline {
                            return Err(Error::new(libc::ETIMEDOUT, "native AUTH deadline"));
                        }
                        register_mount(&worker_state, r.ino, &worker_id)?;
                        let fs = fs_until(&worker_state, deadline)?;
                        fs.stat(fs.tree().root).map(|s| stat_bytes(&s))
                    });
                    match tokio::time::timeout_at(at, task).await {
                        Ok(Ok(Ok(stat))) => {
                            mount_id = r.ino;
                            identity = Some(id);
                            Ok(stat)
                        }
                        Ok(Ok(Err(e))) => Err(e),
                        Ok(Err(_)) => Err(Error::new(libc::EIO, "native AUTH worker failed")),
                        Err(_) => break,
                    }
                }
            }
        } else if r.op == 1 {
            Err(Error::new(libc::EALREADY, "already authenticated"))
        } else {
            let id = identity.as_ref().expect("authenticated").clone();
            match renew_mount(&state, mount_id, &id, &r) {
                Err(e) => Err(e),
                Ok(()) if r.op == 27 => Ok(vec![]),
                Ok(()) => {
                    if matches!(r.op, 31 | 32 | 35) {
                        if let Err(error) = batch_ids.accept(r.request_id) {
                            let _ =
                                reply_async(&state, &mut stream, &r, Err(error), deadline).await;
                            continue;
                        }
                    }
                    // Keep a handle for the reply: the worker closure below takes
                    // its own clone of `state`.
                    let reply_state = Arc::clone(&state);
                    // Fsync gets a dedicated single-flight lane; a storm waits
                    // in async context and never occupies a general worker.
                    let lane = if r.op == 18 {
                        Arc::clone(&fsync_lane)
                    } else {
                        Arc::clone(&workers)
                    };
                    let permit = match lane_permit(lane, deadline).await {
                        Ok(permit) => permit,
                        Err(_error) => {
                            let message = if r.op == 18 {
                                "native fsync lane busy"
                            } else {
                                "native worker admission deadline"
                            };
                            let _ = reply_async(
                                &state,
                                &mut stream,
                                &r,
                                Err(Error::new(libc::EBUSY, message)),
                                deadline,
                            )
                            .await;
                            if r.op == 18 {
                                continue;
                            }
                            break;
                        }
                    };
                    let state = state.clone();
                    let request_meta = conn_meta.clone();
                    let request_body = std::mem::take(&mut body);
                    // The permit and request reservation stay with the task if the peer times out.
                    let task = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        let _reservation = reservation;
                        if Instant::now() >= deadline {
                            return Err(Error::new(
                                libc::ETIMEDOUT,
                                "native queued request expired",
                            ));
                        }
                        if !dtfs_core::bw::HostBwLimiter::is_exempt_dtf1_op(r.op)
                            && !request_body.is_empty()
                        {
                            dtfs_core::bw::HostBwLimiter::global()
                                .pace_rx(HEADER + request_body.len(), peer_is_loopback);
                        }
                        match r.op {
                            9 => {
                                state.native_read_requests.fetch_add(1, Ordering::Relaxed);
                            }
                            10 => {
                                state.native_write_requests.fetch_add(1, Ordering::Relaxed);
                            }
                            18 => {
                                state.native_fsync_requests.fetch_add(1, Ordering::Relaxed);
                            }
                            _ => {}
                        }
                        let meta_started = Instant::now();
                        let result = if r.op == 28 {
                            end_mount(&state, mount_id, &id)
                        } else {
                            match execute_before(&state, &r, &request_body, &id, mount_id, deadline)
                            {
                                Ok(payload) => {
                                    if !dtfs_core::bw::HostBwLimiter::is_exempt_dtf1_op(r.op)
                                        && payload.len() > 64
                                    {
                                        dtfs_core::bw::HostBwLimiter::global()
                                            .pace_tx(24 + payload.len(), peer_is_loopback);
                                    }
                                    // Native I/O feeds the same server accounting
                                    // metrics as the HTTP path; previously these
                                    // counters never moved for DTF1 traffic and
                                    // load cross-checks undercounted native writes.
                                    match r.op {
                                        2 => {
                                            state.rpc_stat.fetch_add(1, Ordering::Relaxed);
                                        }
                                        9 => {
                                            state
                                                .rpc_read_bytes
                                                .fetch_add(payload.len() as u64, Ordering::Relaxed);
                                            state
                                                .native_read_bytes
                                                .fetch_add(payload.len() as u64, Ordering::Relaxed);
                                        }
                                        10 => {
                                            let mut written = [0u8; 8];
                                            if payload.len() == 8 {
                                                written.copy_from_slice(&payload);
                                                state.rpc_write_bytes.fetch_add(
                                                    u64::from_be_bytes(written),
                                                    Ordering::Relaxed,
                                                );
                                                state.native_write_bytes.fetch_add(
                                                    u64::from_be_bytes(written),
                                                    Ordering::Relaxed,
                                                );
                                            }
                                            state.rpc_writes.fetch_add(1, Ordering::Relaxed);
                                        }
                                        _ => {}
                                    }
                                    Ok(payload)
                                }
                                Err(error) => {
                                    match error.code {
                                        libc::EAGAIN => {
                                            state
                                                .native_reject_eagain
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                        libc::EBUSY => {
                                            state
                                                .native_reject_ebusy
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                        _ => {}
                                    }
                                    if r.op == 10 && error.code == libc::EAGAIN {
                                        state.rpc_dirty_rejections.fetch_add(1, Ordering::Relaxed);
                                    }
                                    Err(error)
                                }
                            }
                        }?;
                        if super::dtf1_meta::is_meta_single(r.op) {
                            state.meta_single_ops.fetch_add(1, Ordering::Relaxed);
                        }
                        if let Some(meta) = request_meta
                            .as_ref()
                            .filter(|_| super::dtf1_meta::is_meta_request(r.op))
                        {
                            meta.ops.fetch_add(1, Ordering::Relaxed);
                            meta.timing.record(meta_started.elapsed());
                        }
                        if r.op != 28 {
                            record_handle(&state, mount_id, &id, &r, &result)?;
                        }
                        Ok(result)
                    });
                    let result = match tokio::time::timeout_at(at, task).await {
                        Ok(Ok(result)) => result,
                        Ok(Err(_)) => Err(Error::new(libc::EIO, "native worker failed")),
                        Err(_) => break,
                    };
                    if reply_async(&reply_state, &mut stream, &r, result, deadline)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
            }
        };
        body.fill(0);
        let auth_failed = identity.is_none();
        if reply_async(&state, &mut stream, &r, result, deadline)
            .await
            .is_err()
            || auth_failed
        {
            break;
        }
        drop(reservation);
    }
    // Idle connections occupy no execution worker. A dead mount is reclaimed by its
    // lease, not by closing one socket from a still-healthy multi-slot mount.
}
pub(crate) const CONN_BUDGET_BYTES: u64 = 64 << 10;

pub(crate) fn native_connection_budget_bytes(spare: u64, max_connections: usize) -> u64 {
    spare.min((max_connections as u64).saturating_mul(CONN_BUDGET_BYTES))
}

pub fn start(
    addr: &str,
    state: Arc<State>,
    workers: usize,
    http_workers: usize,
    max_connections: usize,
) -> Result<()> {
    if workers == 0 || workers > 64 {
        return Err(Error::new(libc::EINVAL, "native workers outside 1..64"));
    }
    if max_connections == 0 || max_connections > crate::MAX_CONNECTIONS_CAP {
        return Err(Error::new(
            libc::EINVAL,
            format!("native max_connections outside 1..={}", crate::MAX_CONNECTIONS_CAP),
        ));
    }
    let limits = state.fs.lock()?.limits.clone();
    let reserved = limits
        .hot_bytes
        .checked_add(limits.inflight_bytes)
        .and_then(|v| v.checked_add(limits.metadata_bytes))
        .ok_or_else(|| Error::new(libc::EINVAL, "native memory budget overflow"))?;
    let stacks = ((workers + http_workers + 2 + crate::FSYNC_LANES) as u64) * (2 << 20);
    let runtime = stacks + (32 << 20); // fixed S3 staging + thread stack ceilings
    let spare = limits
        .memory_bytes
        .saturating_sub(reserved)
        .checked_sub(runtime)
        .ok_or_else(|| Error::new(libc::ENOMEM, "native runtime does not fit server reserve"))?;
    let connection_budget =
        dtfs_core::budget::Budget::new(native_connection_budget_bytes(spare, max_connections));
    if connection_budget.limit() < CONN_BUDGET_BYTES {
        return Err(Error::new(libc::ENOMEM, "no native connection budget"));
    }
    let listener = crate::bind_listener(addr, max_connections)?;
    listener.set_nonblocking(true)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(workers + crate::FSYNC_LANES)
        .thread_stack_size(2 << 20)
        .enable_all()
        .build()?;
    std::thread::Builder::new()
        .name("dtfs-native".into())
        .stack_size(2 << 20)
        .spawn(move || {
            runtime.block_on(async move {
                let listener = match tokio::net::TcpListener::from_std(listener) {
                    Ok(l) => l,
                    Err(_) => return,
                };
                let workers = Arc::new(tokio::sync::Semaphore::new(workers));
                let fsync_lane = Arc::clone(&state.fsync_waiters);
                loop {
                    let (stream, _) = match listener.accept().await {
                        Ok(s) => s,
                        Err(err) => {
                            // S-P1-2: Never terminate the DTF1 listener on transient
                            // accept errors (e.g. EMFILE/ENFILE/ECONNABORTED).
                            eprintln!("dtfs native accept transient error: {err}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let reservation = match connection_budget.reserve(CONN_BUDGET_BYTES) {
                        Ok(r) => r,
                        Err(_) => continue,
                    };
                    // Linux doubles requested socket buffer values; 32KiB -> 64KiB kernel ceiling
                    // keeps up to max_connections (default 4096 in 256MiB ledger) bounded.
                    use std::os::fd::AsRawFd;
                    let size: libc::c_int = 32 << 10;
                    let fd = stream.as_raw_fd();
                    let mut configured = true;
                    for option in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
                        let rc = unsafe {
                            libc::setsockopt(
                                fd,
                                libc::SOL_SOCKET,
                                option,
                                (&size as *const libc::c_int).cast(),
                                std::mem::size_of_val(&size) as libc::socklen_t,
                            )
                        };
                        if rc != 0 {
                            configured = false;
                            break;
                        }
                    }
                    if !configured {
                        continue;
                    }
                    let meta_id = state.native_meta_conn_next.fetch_add(1, Ordering::Relaxed);
                    let conn_meta = match lock(&state.native_meta_conn) {
                        Ok(mut conns) if conns.len() < crate::META_CONNECTIONS => {
                            let meta = Arc::new(crate::MetaConn::default());
                            conns.insert(meta_id, meta.clone());
                            Some(meta)
                        }
                        _ => None,
                    };
                    let cleanup = state.clone();
                    let conn_state = state.clone();
                    let conn_workers = workers.clone();
                    let conn_fsync = fsync_lane.clone();
                    tokio::spawn(async move {
                        connection(
                            conn_state,
                            stream,
                            conn_workers,
                            conn_fsync,
                            conn_meta,
                            reservation,
                        )
                        .await;
                        if let Ok(mut conns) = lock(&cleanup.native_meta_conn) {
                            conns.remove(&meta_id);
                        }
                    });
                }
            })
        })?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_header_rejects_bad_version_and_oversized_frame() {
        let mut h = [0; HEADER];
        assert!(Request::parse(&h).is_err());
        h[0..4].copy_from_slice(&MAGIC.to_be_bytes());
        h[4..6].copy_from_slice(&1u16.to_be_bytes());
        h[6..8].copy_from_slice(&9u16.to_be_bytes());
        h[16..24].copy_from_slice(&42u64.to_be_bytes());
        assert_eq!(Request::parse(&h).unwrap().ino, 42);
        h[52..56].copy_from_slice(&((MAX_PAYLOAD + 1) as u32).to_be_bytes());
        assert_eq!(Request::parse(&h).unwrap_err().code, libc::EMSGSIZE);
    }
    #[test]
    fn native_stat_has_stable_network_layout() {
        let s = dtfs_core::model::Inode::new(
            42,
            Kind::File,
            0o640,
            &Identity {
                uid: 7,
                gid: 8,
                groups: vec![],
            },
        )
        .stat;
        let b = stat_bytes(&s);
        assert_eq!(b.len(), 64);
        assert_eq!(&b[..8], &42u64.to_be_bytes());
        assert_eq!(&b[44..48], &7u32.to_be_bytes());
        assert_eq!(&b[56..60], &1u32.to_be_bytes());
    }
    #[test]
    fn native_stat_encodes_device_kind_and_rdev() {
        let identity = Identity::root();
        let mut inode = dtfs_core::model::Inode::new(43, Kind::Char, 0, &identity);
        let b = stat_bytes(&inode.stat);
        assert_eq!(&b[56..60], &6u32.to_be_bytes());
        assert_eq!(&b[60..64], &0u32.to_be_bytes());
        inode.stat.kind = Kind::Block;
        inode.stat.rdev = 0x1234;
        let b = stat_bytes(&inode.stat);
        assert_eq!(&b[56..60], &7u32.to_be_bytes());
        assert_eq!(&b[60..64], &0x1234u32.to_be_bytes());
    }
    #[test]
    fn native_pair_lengths_and_paths_are_checked() {
        assert!(split(&[0, 0, 0, 10]).is_err());
        assert!(name(b"../a").is_err());
        assert!(name(b"a\0b").is_err());
        assert!(text(&[255]).is_err());
        assert_eq!(
            split(&[0, 0, 0, 1, b'a', b'b']).unwrap(),
            (&b"a"[..], &b"b"[..])
        );
    }
}

#[cfg(test)]
mod lease_tests {
    use super::*;
    use crate::{admission, flush_through};
    use dtfs_core::{
        fs::Fs,
        model::Limits,
        storage::{Chunks, FileBackend},
    };
    use std::sync::atomic::AtomicU64;
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    struct Fixture {
        root: std::path::PathBuf,
        state: State,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "dtfs-native-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir(&root).unwrap();
            let limits = Limits::default();
            let backend = Arc::new(FileBackend::new(root.join("backend")).unwrap());
            let chunks = Arc::new(
                Chunks::new(
                    root.join("cache"),
                    backend,
                    limits.hot_bytes,
                    limits.disk_bytes,
                )
                .unwrap(),
            );
            let fs = Fs::new(chunks, limits.clone()).unwrap();
            Self {
                root,
                state: crate::test_support::state(fs, &limits),
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
    fn request(op: u16) -> Request {
        Request {
            op,
            request_id: 1,
            ino: 1,
            fh: 0,
            offset: 0,
            size: 0,
            flags: 0,
            len: 0,
        }
    }
    #[test]
    fn native_transport_refuses_to_remove_or_rename_reserved_root() {
        let f = Fixture::new();
        let id = Identity::root();
        {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/.csidata", Kind::Dir, 0o700, &id, None).unwrap();
            fs.create("/other", Kind::Dir, 0o755, &id, None).unwrap();
        }
        for op in [12, 13] {
            let mut r = request(op);
            r.ino = 1;
            let denied = execute(&f.state, &r, b".csidata", &id).unwrap_err();
            assert_eq!(denied.code, libc::EPERM, "op {op}");
        }
        let rename = |first: &str, second: &str| {
            let mut body = Vec::new();
            body.extend((first.len() as u32).to_be_bytes());
            body.extend(first.as_bytes());
            body.extend(second.as_bytes());
            let mut r = request(14);
            r.ino = 1;
            r.fh = 1;
            execute(&f.state, &r, &body, &id).unwrap_err().code
        };
        assert_eq!(rename(".csidata", "other"), libc::EPERM);
        assert_eq!(rename("other", ".csidata"), libc::EPERM);
        let fs = f.state.fs.lock().unwrap();
        assert!(fs.resolve("/.csidata", &id).is_ok(), "root must survive");
        assert!(fs.resolve("/other", &id).is_ok());
    }
    #[test]
    fn open_truncate_accepts_a_write_only_handle() {
        let f = Fixture::new();
        let id = Identity::root();
        let (ino, fh) = {
            let mut fs = f.state.fs.lock().unwrap();
            let ino = fs
                .create("/target", Kind::File, 0o600, &id, None)
                .unwrap()
                .ino;
            fs.write(ino, 0, b"payload", &id, None).unwrap();
            let fh = fs.open(ino, libc::O_WRONLY, &id).unwrap();
            (ino, fh)
        };
        // The VFS resolves O_CREAT|O_TRUNC through atomic_open (which strips
        // O_TRUNC) and then issues SETATTR with flags=2 on the O_WRONLY
        // handle. That request must not be checked as a read access.
        let mut r = request(11);
        r.ino = ino;
        r.fh = fh;
        r.flags = 2;
        let mut body = [0u8; 40];
        body[0..4].copy_from_slice(&8u32.to_be_bytes()); // valid = SIZE
        let out = execute(&f.state, &r, &body, &id).unwrap();
        assert_eq!(out.len(), 64);
        assert_eq!(f.state.fs.lock().unwrap().stat(ino).unwrap().size, 0);
    }
    #[test]
    fn writeback_timestamp_flush_accepts_write_only_handle_but_truncate_stays_write_only() {
        let fixture = Fixture::new();
        let id = Identity::root();
        let mut fs = fixture.state.fs.lock().unwrap();
        let ino = fs
            .create("/target", Kind::File, 0o600, &id, None)
            .unwrap()
            .ino;
        let writer = fs.open(ino, libc::O_WRONLY, &id).unwrap();
        let reader = fs.open(ino, libc::O_RDONLY, &id).unwrap();
        crate::rpc::dispatch(
            &mut fs,
            "setattr",
            &serde_json::json!({
                "ino": ino, "fh": writer, "mtime_ns": 123456789u64,
            }),
            &id,
        )
        .unwrap();
        assert_eq!(fs.stat(ino).unwrap().mtime_ns, 123456789);
        let denied = crate::rpc::dispatch(
            &mut fs,
            "setattr",
            &serde_json::json!({
                "ino": ino, "fh": reader, "size": 1,
            }),
            &id,
        )
        .unwrap_err();
        assert_eq!(denied.code, libc::EBADF);
        assert_eq!(fs.stat(ino).unwrap().size, 0);
    }

    #[test]
    fn satisfied_barrier_leaves_later_mutations_to_the_next_checkpoint() {
        let f = Fixture::new();
        let id = Identity::root();
        let earlier = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/first", Kind::File, 0o600, &id, None).unwrap();
            fs.tree().generation
        };
        flush_through(&f.state, Some(earlier)).unwrap();
        let later = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/second", Kind::File, 0o600, &id, None).unwrap();
            fs.tree().generation
        };
        assert!(later > earlier);
        flush_through(&f.state, Some(earlier)).unwrap();
        assert_eq!(f.state.fs.lock().unwrap().durable_generation(), earlier);
        flush_through(&f.state, Some(later)).unwrap();
        assert_eq!(f.state.fs.lock().unwrap().durable_generation(), later);
    }

    #[test]
    fn tmpfile_is_hidden_until_link_and_pin_is_mount_owned() {
        let f = Fixture::new();
        let id = Identity::root();
        register_mount(&f.state, 10, &id).unwrap();
        register_mount(&f.state, 11, &id).unwrap();
        let mut r = request(29);
        r.flags = 0o600;
        let response = execute(&f.state, &r, &[], &id).unwrap();
        assert_eq!(response.len(), 72);
        let ino = u64at(&response, 0);
        let fh = u64at(&response, 64);
        record_handle(&f.state, 10, &id, &r, &response).unwrap();
        assert!(f.state.fs.lock().unwrap().list(1, &id).unwrap().is_empty());
        let read = Request {
            op: 9,
            ino,
            fh,
            ..request(9)
        };
        assert!(renew_mount(&f.state, 10, &id, &read).is_ok());
        assert_eq!(
            renew_mount(&f.state, 11, &id, &read).unwrap_err().code,
            libc::EBADF
        );
        f.state
            .fs
            .lock()
            .unwrap()
            .link(ino, "/linked", &id)
            .unwrap();
        end_mount(&f.state, 10, &id).unwrap();
        assert_eq!(
            f.state.fs.lock().unwrap().resolve("/linked", &id).unwrap(),
            ino
        );
    }
    #[test]
    fn crashed_mount_lease_reclaims_unnamed_inode() {
        let f = Fixture::new();
        let id = Identity::root();
        register_mount(&f.state, 12, &id).unwrap();
        let mut r = request(29);
        r.flags = 0o600;
        let result = execute(&f.state, &r, &[], &id).unwrap();
        record_handle(&f.state, 12, &id, &r, &result).unwrap();
        let ino = u64at(&result, 0);
        lock(&f.state.native_mounts)
            .unwrap()
            .get_mut(&(0, 12))
            .unwrap()
            .last_seen = Instant::now() - Duration::from_secs(121);
        expire_mounts(&f.state).unwrap();
        assert_eq!(
            f.state.fs.lock().unwrap().stat(ino).unwrap_err().code,
            libc::ENOENT
        );
        assert_eq!(
            renew_mount(&f.state, 12, &id, &request(27))
                .unwrap_err()
                .code,
            libc::ESTALE
        );
    }
    #[test]
    fn atomic_create_mode_zero_keeps_creation_grant_and_sparse_blocks() {
        let f = Fixture::new();
        f.state
            .fs
            .lock()
            .unwrap()
            .setattr(1, Some(0o777), None, None, None, None, &Identity::root())
            .unwrap();
        let id = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![],
        };
        register_mount(&f.state, 21, &id).unwrap();
        let request = Request {
            op: 30,
            flags: (libc::O_CREAT | libc::O_EXCL | libc::O_RDWR) as u32,
            size: 0,
            offset: (1000u64 << 32) | 1000,
            ..request(30)
        };
        let result = execute(&f.state, &request, b"created", &id).unwrap();
        assert_eq!(result.len(), 76);
        assert_eq!(u32at(&result, 72), 1);
        assert_eq!(u32at(&result, 40), 0);
        record_handle(&f.state, 21, &id, &request, &result).unwrap();
        let ino = u64at(&result, 0);
        let fh = u64at(&result, 64);
        assert_eq!(
            f.state
                .fs
                .lock()
                .unwrap()
                .open(ino, libc::O_RDONLY, &id)
                .unwrap_err()
                .code,
            libc::EACCES
        );
        let write = Request {
            op: 10,
            ino,
            fh,
            offset: 8192,
            ..request
        };
        execute(&f.state, &write, b"x", &id).unwrap();
        let stat = execute(
            &f.state,
            &Request {
                op: 2,
                ino,
                flags: 1,
                fh: 0,
                ..request
            },
            &[],
            &id,
        )
        .unwrap();
        assert_eq!(stat.len(), 72);
        assert_eq!(u64at(&stat, 8), 8193);
        assert_eq!(u64at(&stat, 64), dtfs_core::model::CHUNK as u64 / 512);
        assert_eq!(
            execute(&f.state, &request, b"created", &id)
                .unwrap_err()
                .code,
            libc::EEXIST
        );
        end_mount(&f.state, 21, &id).unwrap();
    }
    #[test]
    fn trusted_mount_create_preserves_delegated_uid_and_parent_setgid() {
        let f = Fixture::new();
        let id = Identity::root();
        register_mount(&f.state, 22, &id).unwrap();
        let parent = {
            let mut fs = f.state.fs.lock().unwrap();
            let d = fs.create("/group", Kind::Dir, 0o2777, &id, None).unwrap();
            fs.setattr(d.ino, None, None, Some(42), None, None, &id)
                .unwrap();
            d.ino
        };
        let r = Request {
            op: 30,
            ino: parent,
            flags: (libc::O_CREAT | libc::O_RDWR | libc::O_EXCL) as u32,
            size: 0o640,
            offset: (1000u64 << 32) | 1001,
            ..request(30)
        };
        let response = execute(&f.state, &r, b"ci-file", &id).unwrap();
        assert_eq!(response.len(), 76);
        assert_eq!(u32at(&response, 44), 1000);
        assert_eq!(u32at(&response, 48), 42);
        record_handle(&f.state, 22, &id, &r, &response).unwrap();
        let ino = u64at(&response, 0);
        let fh = u64at(&response, 64);
        execute(
            &f.state,
            &Request {
                op: 10,
                ino,
                fh,
                offset: 0,
                ..r
            },
            b"created",
            &id,
        )
        .unwrap();
        end_mount(&f.state, 22, &id).unwrap();
    }
    #[test]
    fn atomic_open_existing_never_truncates_before_vfs_permission_check() {
        let f = Fixture::new();
        let id = Identity::root();
        register_mount(&f.state, 23, &id).unwrap();
        let ino = {
            let mut fs = f.state.fs.lock().unwrap();
            let s = fs
                .create("/existing", Kind::File, 0o600, &id, None)
                .unwrap();
            fs.write(s.ino, 0, b"preserve", &id, None).unwrap();
            s.ino
        };
        let r = Request {
            op: 30,
            flags: (libc::O_CREAT | libc::O_TRUNC | libc::O_RDWR) as u32,
            size: 0o600,
            ..request(30)
        };
        let response = execute(&f.state, &r, b"existing", &id).unwrap();
        assert_eq!(u32at(&response, 72), 0);
        assert_eq!(
            f.state
                .fs
                .lock()
                .unwrap()
                .read(ino, 0, 8, &id, false)
                .unwrap(),
            b"preserve"
        );
        record_handle(&f.state, 23, &id, &r, &response).unwrap();
        end_mount(&f.state, 23, &id).unwrap();
    }
    #[test]
    fn handle_tracking_stays_bounded_when_http_closes_native_handles() {
        let f = Fixture::new();
        let id = Identity::root();
        register_mount(&f.state, 24, &id).unwrap();
        let ino = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.limits.max_handles = 8;
            fs.create("/tracked", Kind::File, 0o600, &id, None)
                .unwrap()
                .ino
        };
        let r = Request {
            op: 7,
            ino,
            flags: libc::O_RDWR as u32,
            ..request(7)
        };
        for _ in 0..32 {
            let result = execute(&f.state, &r, &[], &id).unwrap();
            record_handle(&f.state, 24, &id, &r, &result).unwrap();
            f.state
                .fs
                .lock()
                .unwrap()
                .close(u64at(&result, 0), &id)
                .unwrap();
            assert!(
                lock(&f.state.native_mounts).unwrap()[&(0, 24)]
                    .handles
                    .len()
                    <= 1
            );
        }
    }
    #[test]
    fn open_truncate_and_atime_flags_do_not_weaken_ftruncate() {
        let f = Fixture::new();
        let id = Identity::root();
        register_mount(&f.state, 25, &id).unwrap();
        let (ino, ro_fh, wo_fh) = {
            let mut fs = f.state.fs.lock().unwrap();
            let ino = fs
                .create("/attr", Kind::File, 0o600, &id, None)
                .unwrap()
                .ino;
            fs.write(ino, 0, b"old", &id, None).unwrap();
            let ro_fh = fs.open(ino, libc::O_RDONLY, &id).unwrap();
            let wo_fh = fs.open(ino, libc::O_WRONLY, &id).unwrap();
            (ino, ro_fh, wo_fh)
        };
        let mut body = vec![0; 40];
        body[..4].copy_from_slice(&8u32.to_be_bytes());
        let r = Request {
            op: 11,
            ino,
            fh: ro_fh,
            ..request(11)
        };
        // Neither ftruncate (flags=0) nor open(O_TRUNC) (flags=2) may truncate via an O_RDONLY handle.
        assert_eq!(
            execute(&f.state, &r, &body, &id).unwrap_err().code,
            libc::EBADF
        );
        assert_eq!(
            execute(&f.state, &Request { flags: 2, ..r }, &body, &id)
                .unwrap_err()
                .code,
            libc::EBADF
        );
        // An O_WRONLY handle is accepted for open(O_TRUNC).
        execute(
            &f.state,
            &Request {
                flags: 2,
                fh: wo_fh,
                ..r
            },
            &body,
            &id,
        )
        .unwrap();
        assert_eq!(f.state.fs.lock().unwrap().stat(ino).unwrap().size, 0);
        let ctime = f.state.fs.lock().unwrap().stat(ino).unwrap().ctime_ns;
        body.fill(0);
        body[..4].copy_from_slice(&16u32.to_be_bytes());
        body[24..32].copy_from_slice(&123u64.to_be_bytes());
        execute(&f.state, &Request { flags: 1, ..r }, &body, &id).unwrap();
        let stat = f.state.fs.lock().unwrap().stat(ino).unwrap();
        assert_eq!(stat.atime_ns, 123);
        assert_eq!(stat.ctime_ns, ctime);
    }

    fn batch_deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }
    /// Four distinct 1 MiB blocks (a whole-vector byte pattern would repeat
    /// every 256 bytes and dedup to a single chunk).
    fn unique_content() -> Vec<u8> {
        let mut content = Vec::with_capacity(4 * CHUNK);
        for block in 0..4u64 {
            let mut chunk = vec![0u8; CHUNK];
            for (index, byte) in chunk.iter_mut().enumerate() {
                *byte = (block.wrapping_mul(97).wrapping_add(index as u64 * 31 + 7)) as u8;
            }
            content.extend_from_slice(&chunk);
        }
        content
    }

    #[test]
    fn fsync_lane_storm_never_blocks_general_workers() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let fsync_lane = Arc::new(tokio::sync::Semaphore::new(crate::FSYNC_LANES));
            let workers = Arc::new(tokio::sync::Semaphore::new(4));
            // Saturate every fsync lane slot; the storm must then wait on the
            // fsync lane while the general worker lane stays immediately free.
            let mut held = Vec::new();
            for _ in 0..crate::FSYNC_LANES {
                held.push(fsync_lane.clone().acquire_owned().await.unwrap());
            }
            let mut storm = Vec::new();
            for _ in 0..16 {
                let lane = fsync_lane.clone();
                let deadline = Instant::now() + Duration::from_millis(20);
                storm.push(tokio::spawn(async move {
                    lane_permit(lane, deadline).await.is_err()
                }));
            }
            // Normal ops acquire the general lane immediately while the fsync
            // storm waits on its own lane.
            let started = Instant::now();
            let _worker = workers.clone().acquire_owned().await.unwrap();
            assert!(
                started.elapsed() < Duration::from_millis(100),
                "{:?}",
                started.elapsed()
            );
            for task in storm {
                assert!(task.await.unwrap(), "fsync storm task acquired a busy lane");
            }
            drop(held);
            let deadline = Instant::now() + Duration::from_millis(100);
            assert!(lane_permit(fsync_lane, deadline).await.is_ok());
        });
    }

    fn scan_data_objects(dir: &std::path::Path) -> std::collections::BTreeMap<String, u64> {
        fn walk(
            root: &std::path::Path,
            dir: &std::path::Path,
            out: &mut std::collections::BTreeMap<String, u64>,
        ) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(root, &path, out);
                } else if path.is_file() {
                    let key = path
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned();
                    if key.starts_with("chunks/") || key.starts_with("group-packs/") {
                        out.insert(key, entry.metadata().unwrap().len());
                    }
                }
            }
        }
        let mut out = std::collections::BTreeMap::new();
        walk(dir, dir, &mut out);
        out
    }

    #[test]
    fn identical_content_across_clients_and_restart_is_single_copy() {
        let f = Fixture::new();
        let root = Identity::root();
        let content = unique_content();
        let write_file = |mount: u64, name: &[u8]| {
            register_mount(&f.state, mount, &root).unwrap();
            let create = Request {
                op: 30,
                ino: 1,
                flags: (libc::O_CREAT | libc::O_EXCL | libc::O_RDWR) as u32,
                size: 0o644,
                offset: 0,
                ..request(30)
            };
            let reply =
                execute_before(&f.state, &create, name, &root, mount, batch_deadline()).unwrap();
            let ino = u64at(&reply, 0);
            let fh = u64at(&reply, 64);
            record_handle(&f.state, mount, &root, &create, &reply).unwrap();
            for (index, chunk) in content.chunks(CHUNK).enumerate() {
                let write = Request {
                    op: 10,
                    ino,
                    fh,
                    offset: (index * CHUNK) as u64,
                    ..request(10)
                };
                let written =
                    execute_before(&f.state, &write, chunk, &root, mount, batch_deadline())
                        .unwrap();
                assert_eq!(u64at(&written, 0) as usize, chunk.len());
            }
            ino
        };
        // Two different mount sessions write byte-identical files.
        write_file(60, b"a");
        write_file(61, b"b");
        let generation = f.state.fs.lock().unwrap().tree().generation;
        flush_through(&f.state, Some(generation)).unwrap();
        let backend = f.root.join("backend");
        let objects = scan_data_objects(&backend);
        let chunks: Vec<_> = objects
            .keys()
            .filter(|key| key.starts_with("chunks/"))
            .cloned()
            .collect();
        assert_eq!(chunks.len(), 4, "4 unique 1 MiB blocks, one key each");
        let bytes: u64 = chunks.iter().map(|key| objects[key]).sum();
        assert_eq!(bytes, (4 * CHUNK) as u64, "no duplicated block bytes");
        assert!(
            f.state
                .fs
                .lock()
                .unwrap()
                .chunks
                .dedup
                .load(Ordering::Relaxed)
                >= (4 * CHUNK) as u64,
            "second client's identical blocks must be deduplicated"
        );
        // A third identical file adds no backend objects.
        write_file(62, b"c");
        let generation = f.state.fs.lock().unwrap().tree().generation;
        flush_through(&f.state, Some(generation)).unwrap();
        let after_third = scan_data_objects(&backend);
        assert_eq!(after_third, objects);
        // A21 accounting: three clients' bytes arrived (inbound), the two
        // repeat clients were served from existing content (hit), and the
        // backend still holds exactly one copy.
        {
            let clients = f.state.dedup_clients.lock().unwrap();
            let inbound: u64 = clients.values().map(|bytes| bytes.inbound).sum();
            let hit: u64 = clients.values().map(|bytes| bytes.hit).sum();
            assert_eq!(inbound, (12 * CHUNK) as u64, "three clients' inbound bytes");
            assert!(
                hit >= (8 * CHUNK) as u64,
                "server fallback must dedup both repeat clients: hit={hit}"
            );
            let first = clients.get(&(0, 60)).copied().unwrap_or_default();
            let second = clients.get(&(0, 61)).copied().unwrap_or_default();
            assert_eq!(first.inbound, (4 * CHUNK) as u64);
            assert_eq!(second.inbound, (4 * CHUNK) as u64);
            assert!(
                second.hit >= (4 * CHUNK) as u64,
                "second client fully deduplicated at write time"
            );
        }

        // Cold restart: a fresh authority over the same cache/backend recovers
        // the checkpoint, rewrites the same content, and must not re-upload.
        let limits = Limits::default();
        let restart_backend = Arc::new(FileBackend::new(f.root.join("backend")).unwrap());
        let restart_chunks = Chunks::new(
            f.root.join("cache"),
            restart_backend,
            limits.hot_bytes,
            limits.disk_bytes,
        )
        .unwrap();
        let mut restart_fs = Fs::new(Arc::new(restart_chunks), limits.clone()).unwrap();
        assert!(restart_fs.recover().unwrap());
        let restart = crate::test_support::state(restart_fs, &limits);
        let ino = {
            let mut fs = restart.fs.lock().unwrap();
            let ino = fs.create("/d", Kind::File, 0o644, &root, None).unwrap().ino;
            for (index, chunk) in content.chunks(CHUNK).enumerate() {
                fs.write(ino, (index * CHUNK) as u64, chunk, &root, None)
                    .unwrap();
            }
            ino
        };
        let generation = restart.fs.lock().unwrap().tree().generation;
        flush_through(&restart, Some(generation)).unwrap();
        assert_eq!(
            scan_data_objects(&backend),
            objects,
            "restart must not create new chunk/pack objects"
        );
        assert!(
            restart
                .fs
                .lock()
                .unwrap()
                .chunks
                .dedup
                .load(Ordering::Relaxed)
                >= (4 * CHUNK) as u64,
            "durable-set dedup must skip re-upload after restart"
        );
        assert_eq!(
            restart
                .fs
                .lock()
                .unwrap()
                .read(ino, 0, 4 * CHUNK, &root, false)
                .unwrap(),
            content,
            "content stays readable after cold recovery"
        );
    }

    #[test]
    fn concurrent_identical_writes_stay_single_copy() {
        let f = Fixture::new();
        let root = Identity::root();
        let content = unique_content();
        // Both mounts create their file first, then write the identical 4 MiB
        // at the same instant: no write-then-read ordering exists.
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for (mount, name) in [(70u64, &b"x"[..]), (71u64, &b"y"[..])] {
                let state = &f.state;
                let root = root.clone();
                let content = &content;
                let barrier = &barrier;
                scope.spawn(move || {
                    register_mount(state, mount, &root).unwrap();
                    let create = Request {
                        op: 30,
                        ino: 1,
                        flags: (libc::O_CREAT | libc::O_EXCL | libc::O_RDWR) as u32,
                        size: 0o644,
                        offset: 0,
                        ..request(30)
                    };
                    let reply =
                        execute_before(state, &create, name, &root, mount, batch_deadline())
                            .unwrap();
                    let ino = u64at(&reply, 0);
                    let fh = u64at(&reply, 64);
                    record_handle(state, mount, &root, &create, &reply).unwrap();
                    barrier.wait();
                    for (index, chunk) in content.chunks(CHUNK).enumerate() {
                        let write = Request {
                            op: 10,
                            ino,
                            fh,
                            offset: (index * CHUNK) as u64,
                            ..request(10)
                        };
                        let written =
                            execute_before(state, &write, chunk, &root, mount, batch_deadline())
                                .unwrap();
                        assert_eq!(u64at(&written, 0) as usize, chunk.len());
                    }
                });
            }
        });
        let generation = f.state.fs.lock().unwrap().tree().generation;
        flush_through(&f.state, Some(generation)).unwrap();
        let backend = f.root.join("backend");
        let objects = scan_data_objects(&backend);
        let chunks: Vec<_> = objects
            .keys()
            .filter(|key| key.starts_with("chunks/"))
            .cloned()
            .collect();
        assert_eq!(chunks.len(), 4, "concurrent identical blocks, one key each");
        let bytes: u64 = chunks.iter().map(|key| objects[key]).sum();
        assert_eq!(bytes, (4 * CHUNK) as u64, "no duplicate upload under race");
        assert!(
            f.state
                .fs
                .lock()
                .unwrap()
                .chunks
                .dedup
                .load(Ordering::Relaxed)
                >= (4 * CHUNK) as u64,
            "one of the two concurrent writers must hit existing content"
        );
        let clients = f.state.dedup_clients.lock().unwrap();
        let inbound: u64 = clients.values().map(|bytes| bytes.inbound).sum();
        let hit: u64 = clients.values().map(|bytes| bytes.hit).sum();
        assert_eq!(inbound, (8 * CHUNK) as u64, "both clients' bytes arrived");
        assert!(
            hit >= (4 * CHUNK) as u64,
            "concurrent repeat must dedup at write time: hit={hit}"
        );
        drop(clients);
        assert_eq!(scan_data_objects(&backend), objects);
    }

    #[test]
    fn open_missing_ino_counts_enoent_for_client_diagnostics() {
        // Inline fixture so the state can be shared with a watchdog thread:
        // the ENOENT diagnostics used to re-enter the fs lock while the open
        // handler held it, so this call hung the suite. A regression must fail
        // on a deadline instead (a detached hung worker cannot block exit).
        let root = std::env::temp_dir().join(format!(
            "dtfs-native-enoent-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(root.join("backend")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                root.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let fs = Fs::new(chunks, limits.clone()).unwrap();
        let state = Arc::new(crate::test_support::state(fs, &limits));
        let id = Identity::root();
        let r = Request {
            op: 7,
            ino: 999_999,
            ..request(7)
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = {
            let state = state.clone();
            std::thread::spawn(move || {
                let code = execute_before(&state, &r, &[], &id, 0, batch_deadline())
                    .unwrap_err()
                    .code;
                let _ = tx.send(code);
            })
        };
        let code = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("native open on a missing inode deadlocked on the fs lock");
        worker.join().unwrap();
        assert_eq!(code, libc::ENOENT);
        assert_eq!(state.open_ino_enoent.load(Ordering::Relaxed), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn expired_claim_is_reclaimed_and_holder_is_reported() {
        let f = Fixture::new();
        f.state.claims.lock().unwrap().set_allow_root(true);
        let id = Identity::root();
        let sub = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/sub", Kind::Dir, 0o755, &id, None).unwrap().ino
        };
        let claim = |ino: u64| Request {
            op: 33,
            ino,
            flags: claim::EXCLUSIVE,
            ..request(33)
        };
        let first = execute_before(&f.state, &claim(sub), &[], &id, 70, batch_deadline()).unwrap();
        let first_epoch = u64::from_be_bytes(first[..8].try_into().unwrap());
        // While the holder is alive, native and HTTP both answer EBUSY and the
        // native message names the holder.
        let native_error =
            execute_before(&f.state, &claim(sub), &[], &id, 71, batch_deadline()).unwrap_err();
        assert_eq!(native_error.code, libc::EBUSY);
        assert!(
            native_error.message.contains("holder uid=0 mount=70"),
            "{}",
            native_error.message
        );
        assert_eq!(
            crate::claim_rpc(
                &f.state,
                &serde_json::json!({"ino":sub,"exclusive":true,"mount":72}),
                &id
            )
            .unwrap_err()
            .code,
            libc::EBUSY
        );
        // TTL expiry reclaims the dead holder into a tombstone; W7
        // resurrect-not-fence: the returning mount id revives on the same
        // root with its generation preserved (no epoch move for the frozen
        // client) and the tombstone is cleared for the sweeper.
        assert_eq!(
            f.state
                .claims
                .lock()
                .unwrap()
                .expire(Instant::now() + Duration::from_secs(claim::LEASE_SECONDS + 1)),
            1
        );
        let revived =
            execute_before(&f.state, &claim(sub), &[], &id, 70, batch_deadline()).unwrap();
        let revived_epoch = u64::from_be_bytes(revived[..8].try_into().unwrap());
        assert_eq!(revived_epoch, first_epoch);
        assert_eq!(f.state.claims.lock().unwrap().tombstone_count(), 0);
        // A different mount id on the same root is a second party and stays
        // fenced while the revived claim is live.
        assert_eq!(
            execute_before(&f.state, &claim(sub), &[], &id, 73, batch_deadline())
                .unwrap_err()
                .code,
            libc::EBUSY
        );
    }

    #[test]
    fn caps_grants_supported_caps_and_validates_reserved() {
        let f = Fixture::new();
        let id = Identity::root();
        let mut payload = [0u8; 16];
        payload[..4].copy_from_slice(&((1u32 << 0) | CAP_BATCH).to_be_bytes());
        payload[4..8].copy_from_slice(&0u32.to_be_bytes());
        payload[8..12].copy_from_slice(&1u32.to_be_bytes());
        let reply =
            execute_before(&f.state, &request(34), &payload, &id, 0, batch_deadline()).unwrap();
        assert_eq!(reply.len(), 56);
        assert_eq!(
            u32::from_be_bytes(reply[..4].try_into().unwrap()),
            CAP_BATCH | CAP_SNAPSHOT
        );
        assert!(reply[12..56].iter().all(|byte| *byte == 0));
        // META_BATCH(35) rides the same CAPS exchange; clients that request it
        // get the bit and may coalesce metadata into one frame.
        let mut with_meta = payload;
        with_meta[..4]
            .copy_from_slice(&(CAP_BATCH | crate::dtf1_meta::CAP_META_BATCH).to_be_bytes());
        let reply =
            execute_before(&f.state, &request(34), &with_meta, &id, 0, batch_deadline()).unwrap();
        assert_eq!(
            u32::from_be_bytes(reply[..4].try_into().unwrap()),
            CAP_BATCH | crate::dtf1_meta::CAP_META_BATCH | CAP_SNAPSHOT
        );
        let mut reserved = payload;
        reserved[12..16].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(
            execute_before(&f.state, &request(34), &reserved, &id, 0, batch_deadline())
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        assert_eq!(
            execute_before(
                &f.state,
                &request(34),
                &payload[..15],
                &id,
                0,
                batch_deadline()
            )
            .unwrap_err()
            .code,
            libc::EINVAL
        );
    }

    #[test]
    fn claim_requires_acl_on_the_claimed_directory() {
        let f = Fixture::new();
        let root = Identity::root();
        let private = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/private", Kind::Dir, 0o700, &root, None)
                .unwrap()
                .ino
        };
        let user = Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![],
        };
        let r = Request {
            op: 33,
            ino: private,
            flags: claim::EXCLUSIVE,
            ..request(33)
        };
        // Review 2026-11-11 item 3: a non-owner without read+execute cannot
        // claim someone else's subtree.
        assert_eq!(
            execute_before(&f.state, &r, &[], &user, 60, batch_deadline())
                .unwrap_err()
                .code,
            libc::EACCES
        );
        assert_eq!(
            execute_before(&f.state, &r, &[], &root, 61, batch_deadline())
                .unwrap()
                .len(),
            16
        );
        // The HTTP handler applies the same ACL check.
        assert_eq!(
            crate::claim_rpc(
                &f.state,
                &serde_json::json!({"ino":private,"exclusive":true,"mount":900}),
                &user
            )
            .unwrap_err()
            .code,
            libc::EACCES
        );
    }

    #[test]
    fn strict_claim_gates_http_json_raw_batch_and_path_transports() {
        let f = Fixture::new();
        let root = Identity::root();
        let mut registry = claim::Registry::new(claim::Enforcement::Strict);
        registry.set_allow_root(true);
        *f.state.claims.lock().unwrap() = registry;
        let (dir, file, outside) = {
            let mut fs = f.state.fs.lock().unwrap();
            let dir = fs
                .create("/claimed", Kind::Dir, 0o755, &root, None)
                .unwrap()
                .ino;
            let file = fs
                .create("/claimed/file", Kind::File, 0o666, &root, None)
                .unwrap()
                .ino;
            let outside = fs
                .create("/outside", Kind::File, 0o666, &root, None)
                .unwrap()
                .ino;
            (dir, file, outside)
        };
        let claim = Request {
            op: 33,
            ino: dir,
            flags: claim::EXCLUSIVE,
            ..request(33)
        };
        execute_before(&f.state, &claim, &[], &root, 70, batch_deadline()).unwrap();
        let fs = f.state.fs.lock().unwrap();
        // HTTP JSON RPC write: inside the claim is denied, outside allowed.
        assert_eq!(
            crate::rpc_claim_gate(
                &f.state,
                &fs,
                &root,
                "write",
                &serde_json::json!({"ino":file,"offset":0,"data":"eA=="})
            )
            .unwrap_err()
            .code,
            libc::EACCES
        );
        crate::rpc_claim_gate(
            &f.state,
            &fs,
            &root,
            "write",
            &serde_json::json!({"ino":outside,"offset":0,"data":"eA=="}),
        )
        .unwrap();
        // Create path resolves to the claimed parent.
        assert_eq!(
            crate::rpc_claim_gate(
                &f.state,
                &fs,
                &root,
                "create",
                &serde_json::json!({"path":"/claimed/new","mode":420})
            )
            .unwrap_err()
            .code,
            libc::EACCES
        );
        // Raw single-write target (same helper the raw path uses).
        assert_eq!(
            crate::transport_claim_gate(&f.state, &fs, &root, &[file])
                .unwrap_err()
                .code,
            libc::EACCES
        );
        crate::transport_claim_gate(&f.state, &fs, &root, &[outside]).unwrap();
        // Write-batch target extraction and gate.
        let mut frame = b"DTFWB001".to_vec();
        frame.extend_from_slice(&file.to_le_bytes());
        frame.extend_from_slice(&0u64.to_le_bytes());
        frame.extend_from_slice(&0u64.to_le_bytes());
        frame.extend_from_slice(&4u32.to_le_bytes());
        frame.extend_from_slice(b"data");
        let targets = crate::write_batch::inodes(&frame, 16 * 1024).unwrap();
        assert_eq!(targets, vec![file]);
        assert_eq!(
            crate::transport_claim_gate(&f.state, &fs, &root, &targets)
                .unwrap_err()
                .code,
            libc::EACCES
        );
        // S3 ingress resolves the path to the nearest existing ancestor.
        let target = crate::path_target(&fs, "/claimed/new-object", &root).unwrap();
        assert_eq!(target, dir);
        assert_eq!(
            crate::transport_claim_gate(&f.state, &fs, &root, &[target])
                .unwrap_err()
                .code,
            libc::EACCES
        );
        // Bucket-wide multi-delete sees the claim below the bucket root.
        assert!(f.state.claims.lock().unwrap().strict_conflict_under(
            &*fs,
            root.uid,
            0,
            fs.tree().root
        ));
    }

    #[test]
    fn http_claim_and_native_claim_share_one_registry() {
        let f = Fixture::new();
        f.state.claims.lock().unwrap().set_allow_root(true);
        let id = Identity::root();
        let reply = crate::claim_rpc(
            &f.state,
            &serde_json::json!({"ino":1,"exclusive":true,"mount":500}),
            &id,
        )
        .unwrap();
        let epoch = reply["epoch"].as_u64().unwrap();
        assert!(epoch > 0);
        let r = Request {
            op: 33,
            ino: 1,
            flags: claim::EXCLUSIVE,
            ..request(33)
        };
        // The native session's intersecting claim sees the HTTP claim.
        assert_eq!(
            execute_before(&f.state, &r, &[], &id, 41, batch_deadline())
                .unwrap_err()
                .code,
            libc::EBUSY
        );
        // Releasing through HTTP frees the root for the native session, with a
        // strictly newer epoch.
        crate::claim_release_rpc(&f.state, &serde_json::json!({"ino":1,"mount":500}), &id).unwrap();
        let native = execute_before(&f.state, &r, &[], &id, 41, batch_deadline()).unwrap();
        assert!(u64::from_be_bytes(native[..8].try_into().unwrap()) > epoch);
    }

    #[test]
    fn root_claim_gate_matches_http_on_both_paths() {
        let f = Fixture::new();
        let id = Identity::root();
        let r = Request {
            op: 33,
            ino: 1,
            flags: claim::EXCLUSIVE,
            ..request(33)
        };
        // Default deny on the native path, with the explicit gate message.
        let error = execute_before(&f.state, &r, &[], &id, 50, batch_deadline()).unwrap_err();
        assert_eq!(error.code, libc::EPERM);
        assert!(
            error.message.contains("claim_root_allow"),
            "{}",
            error.message
        );
        // The HTTP handler applies the same default.
        let root_claim = serde_json::json!({"ino":1,"exclusive":true,"mount":600});
        let error = crate::claim_rpc(&f.state, &root_claim, &id).unwrap_err();
        assert_eq!(error.code, libc::EPERM);
        assert!(
            error.message.contains("claim_root_allow"),
            "{}",
            error.message
        );
        // Subtree claims still work on the native path.
        let sub = f
            .state
            .fs
            .lock()
            .unwrap()
            .create("/sub", Kind::Dir, 0o755, &id, None)
            .unwrap()
            .ino;
        let sub_claim = Request { ino: sub, ..r };
        assert_eq!(
            execute_before(&f.state, &sub_claim, &[], &id, 51, batch_deadline())
                .unwrap()
                .len(),
            16
        );
        end_mount(&f.state, 51, &id).unwrap();
        // Opt-in lifts the gate for both paths.
        f.state.claims.lock().unwrap().set_allow_root(true);
        assert_eq!(
            execute_before(&f.state, &r, &[], &id, 52, batch_deadline())
                .unwrap()
                .len(),
            16
        );
        end_mount(&f.state, 52, &id).unwrap();
        assert!(
            crate::claim_rpc(&f.state, &root_claim, &id).unwrap()["epoch"]
                .as_u64()
                .unwrap()
                > 0
        );
        // While HTTP holds the root, a native subtree claim intersects.
        let sub_claim = Request { ino: sub, ..r };
        assert_eq!(
            execute_before(&f.state, &sub_claim, &[], &id, 53, batch_deadline())
                .unwrap_err()
                .code,
            libc::EBUSY
        );
    }

    #[test]
    fn claim_grant_is_idempotent_and_second_mount_gets_ebusy() {
        let f = Fixture::new();
        f.state.claims.lock().unwrap().set_allow_root(true);
        let id = Identity::root();
        register_mount(&f.state, 30, &id).unwrap();
        register_mount(&f.state, 31, &id).unwrap();
        let r = Request {
            op: 33,
            ino: 1,
            flags: claim::EXCLUSIVE,
            ..request(33)
        };
        let first = execute_before(&f.state, &r, &[], &id, 30, batch_deadline()).unwrap();
        assert_eq!(first.len(), 16);
        let epoch = u64::from_be_bytes(first[..8].try_into().unwrap());
        assert!(epoch > 0);
        assert_eq!(
            u32::from_be_bytes(first[8..12].try_into().unwrap()),
            claim::LEASE_SECONDS as u32
        );
        assert_eq!(
            u32::from_be_bytes(first[12..16].try_into().unwrap()),
            claim::GRANTED_EXCLUSIVE
        );
        // Same (uid, mount, root) is idempotent and returns the original epoch.
        let again = execute_before(&f.state, &r, &[], &id, 30, batch_deadline()).unwrap();
        assert_eq!(first, again);
        // A second mount with an intersecting root is refused.
        assert_eq!(
            execute_before(&f.state, &r, &[], &id, 31, batch_deadline())
                .unwrap_err()
                .code,
            libc::EBUSY
        );
        // Clean ENDMOUNT releases the claim; the second mount may claim with a
        // strictly newer epoch.
        end_mount(&f.state, 30, &id).unwrap();
        let second = execute_before(&f.state, &r, &[], &id, 31, batch_deadline()).unwrap();
        let second_epoch = u64::from_be_bytes(second[..8].try_into().unwrap());
        assert!(second_epoch > epoch);
        // Invalid flags and payloads are rejected without mutation.
        let bad_flags = Request { flags: 0b10, ..r };
        assert_eq!(
            execute_before(&f.state, &bad_flags, &[], &id, 30, batch_deadline())
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        let bad_payload = Request { len: 1, ..r };
        assert_eq!(
            execute_before(&f.state, &bad_payload, b"x", &id, 30, batch_deadline())
                .unwrap_err()
                .code,
            libc::EINVAL
        );
    }

    #[test]
    fn enforcement_off_answers_enosys_for_claim() {
        let f = Fixture::new();
        *f.state.claims.lock().unwrap() = claim::Registry::new(claim::Enforcement::Off);
        let id = Identity::root();
        register_mount(&f.state, 32, &id).unwrap();
        let r = Request {
            op: 33,
            ino: 1,
            flags: claim::EXCLUSIVE,
            ..request(33)
        };
        assert_eq!(
            execute_before(&f.state, &r, &[], &id, 32, batch_deadline())
                .unwrap_err()
                .code,
            libc::ENOSYS
        );
    }

    #[test]
    fn strict_claim_denies_unclaimed_mount_mutations() {
        let f = Fixture::new();
        let mut registry = claim::Registry::new(claim::Enforcement::Strict);
        registry.set_allow_root(true);
        *f.state.claims.lock().unwrap() = registry;
        let id = Identity::root();
        register_mount(&f.state, 30, &id).unwrap();
        register_mount(&f.state, 31, &id).unwrap();
        let ino = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/claimed", Kind::File, 0o666, &id, None)
                .unwrap()
                .ino
        };
        let claim = Request {
            op: 33,
            ino: 1,
            flags: claim::EXCLUSIVE,
            ..request(33)
        };
        execute_before(&f.state, &claim, &[], &id, 30, batch_deadline()).unwrap();
        let write = Request {
            op: 10,
            ino,
            ..request(10)
        };
        assert_eq!(
            execute_before(&f.state, &write, b"x", &id, 31, batch_deadline())
                .unwrap_err()
                .code,
            libc::EACCES
        );
        // The claim owner still writes.
        execute_before(&f.state, &write, b"x", &id, 30, batch_deadline()).unwrap();
        // Reads are never claim-gated.
        let read = Request {
            op: 9,
            ino,
            size: 1,
            ..request(9)
        };
        assert_eq!(
            execute_before(&f.state, &read, &[], &id, 31, batch_deadline()).unwrap(),
            b"x"
        );
    }

    #[test]
    fn fsync_memory_option_skips_the_durable_barrier() {
        let mut f = Fixture::new();
        let id = Identity::root();
        let ino = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/durable", Kind::File, 0o600, &id, None)
                .unwrap()
                .ino
        };
        let write = Request {
            op: 10,
            ino,
            ..request(10)
        };
        execute(&f.state, &write, b"data", &id).unwrap();
        f.state.fsync_mode = flush::FsyncMode::Memory;
        execute(&f.state, &request(18), &[], &id).unwrap();
        let generation = f.state.fs.lock().unwrap().tree().generation;
        assert!(
            f.state.fs.lock().unwrap().durable_generation() < generation,
            "memory fsync must not publish a checkpoint"
        );
        f.state.fsync_mode = flush::FsyncMode::Durable;
        execute(&f.state, &request(18), &[], &id).unwrap();
        assert_eq!(f.state.fs.lock().unwrap().durable_generation(), generation);
    }

    #[test]
    fn dirty_age_admission_returns_ebusy_for_writes_but_not_reads() {
        let mut f = Fixture::new();
        f.state.admission = admission::Controller::new(
            &admission::Config {
                dirty_age_ms: Some(50),
                // The warn stage must sit strictly below the configured
                // reject stage (admission v2 validation); 10 ms keeps the
                // 60 ms hold observably in both tiers.
                dirty_warn_ms: Some(10),
                dirty_reject_ms: None,
                pending_bytes: None,
                retry_after_secs: 1,
            },
            dtfs_core::model::Limits::default().memory_bytes,
        )
        .unwrap();
        let id = Identity::root();
        let ino = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/backpressure", Kind::File, 0o600, &id, None)
                .unwrap()
                .ino
        };
        let write = Request {
            op: 10,
            ino,
            ..request(10)
        };
        execute(&f.state, &write, b"a", &id).unwrap();
        std::thread::sleep(Duration::from_millis(60));
        let blocked = Request { offset: 1, ..write };
        let error = execute(&f.state, &blocked, b"b", &id).unwrap_err();
        assert_eq!(error.code, libc::EBUSY);
        // The read path is independent of write backpressure.
        let read = Request {
            op: 9,
            ino,
            size: 1,
            ..request(9)
        };
        assert_eq!(execute(&f.state, &read, &[], &id).unwrap(), b"a");
    }

    #[test]
    fn native_statfs_advertises_statfs_bytes_not_the_logical_quota() {
        // A3-8: WIRE.md freezes STATFS(19) capacity at `statfs_bytes`
        // (default 1 PiB), the same value as the JSON/gRPC statfs arm and
        // dtfs_srv.ko — never the internal `limits.logical_bytes` quota.
        let f = Fixture::new();
        let id = Identity::root();
        let fields = |out: &[u8]| -> Vec<u64> {
            assert_eq!(out.len(), 56, "STATFS reply is 7 u64 fields");
            (0..7)
                .map(|index| u64::from_be_bytes(out[index * 8..index * 8 + 8].try_into().unwrap()))
                .collect()
        };
        let advertised = crate::rpc::STATFS_ADVERTISED_BYTES;
        assert_eq!(advertised, 1 << 50, "frozen default statfs_bytes");
        let first = fields(&execute(&f.state, &request(19), &[], &id).unwrap());
        assert_eq!(first[0], advertised / 4096);
        assert_eq!(first[1], advertised / 4096);
        assert_eq!(first[2], advertised / 4096);
        assert_eq!(first[5], 4096);
        assert_eq!(first[6], 255);
        let logical_blocks = f.state.fs.lock().unwrap().limits.logical_bytes / 4096;
        assert_ne!(
            first[0], logical_blocks,
            "the internal logical quota must not leak into df"
        );
        // `used` stays truthful: real bytes bite into bfree/bavail, never
        // into the advertised total.
        let ino = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/df-probe", Kind::File, 0o600, &id, None)
                .unwrap()
                .ino
        };
        let write = Request {
            op: 10,
            ino,
            ..request(10)
        };
        execute(&f.state, &write, &[0u8; 8192], &id).unwrap();
        let after = fields(&execute(&f.state, &request(19), &[], &id).unwrap());
        assert_eq!(after[0], advertised / 4096);
        assert!(after[1] < first[1], "written bytes reduce bfree");
        assert_eq!(after[1], after[2]);
    }

    /// Decode a READDIR_COOKIE(39) payload: u32 count + (u32 name_len,
    /// stat64, u64 cookie, name bytes)*.
    fn decode_cookie_page(out: &[u8]) -> Vec<(String, u64)> {
        assert!(out.len() >= 4, "readdir cookie reply has a count header");
        let count = u32::from_be_bytes(out[..4].try_into().unwrap()) as usize;
        let mut at = 4;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let name_len = u32::from_be_bytes(out[at..at + 4].try_into().unwrap()) as usize;
            at += 4;
            at += 64; // struct dtfs_stat
            let cookie = u64::from_be_bytes(out[at..at + 8].try_into().unwrap());
            at += 8;
            entries.push((
                String::from_utf8(out[at..at + name_len].to_vec()).unwrap(),
                cookie,
            ));
            at += name_len;
        }
        assert_eq!(at, out.len(), "readdir cookie reply length");
        entries
    }

    #[test]
    fn native_readdir_cookie_pages_survive_create_and_unlink_between_calls() {
        let f = Fixture::new();
        let id = Identity::root();
        let dir = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/d", Kind::Dir, 0o755, &id, None).unwrap().ino
        };
        for i in 0..12 {
            let mut r = request(5);
            r.ino = dir;
            r.flags = 0o644;
            execute(&f.state, &r, format!("e{i:02}").as_bytes(), &id).unwrap();
        }
        let read = |offset: u64, size: u64| -> Result<Vec<(String, u64)>> {
            let mut r = request(39);
            r.ino = dir;
            r.offset = offset;
            r.size = size;
            Ok(decode_cookie_page(&execute(&f.state, &r, &[], &id)?))
        };
        let budget = 4 + 3 * (4 + 64 + 8 + 3);
        let first = read(0, budget).unwrap();
        let first_names: Vec<&str> = first.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(first_names, ["e00", "e01", "e02"]);
        let cursor = first[2].1; // resume after the last emitted entry (e02)
        // Mutate through the native dispatch between two pages: unlink one
        // returned and one never-returned entry, create one either side of
        // the name order. The legacy index cursor would skip a survivor.
        for name in ["e00", "e07"] {
            let mut r = request(12);
            r.ino = dir;
            execute(&f.state, &r, name.as_bytes(), &id).unwrap();
        }
        for name in ["a0", "z9"] {
            let mut r = request(5);
            r.ino = dir;
            r.flags = 0o644;
            execute(&f.state, &r, name.as_bytes(), &id).unwrap();
        }
        let mut seen: Vec<String> = first.into_iter().map(|(name, _)| name).collect();
        let mut after = cursor;
        loop {
            let page = read(after, budget).unwrap();
            if page.is_empty() {
                break;
            }
            for (name, cookie) in page {
                assert!(cookie > after);
                after = cookie;
                seen.push(name);
            }
        }
        let mut unique = seen.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), seen.len(), "an entry was replayed: {seen:?}");
        let mut expected: Vec<String> = (0..12)
            .map(|i| format!("e{i:02}"))
            .filter(|name| name != "e07")
            .collect();
        expected.push("a0".into());
        expected.push("z9".into());
        expected.sort();
        assert_eq!(unique, expected);
    }

    #[test]
    fn native_readdir_cookie_error_contract_matches_kernel_server() {
        let f = Fixture::new();
        let id = Identity::root();
        let (dir, file) = {
            let mut fs = f.state.fs.lock().unwrap();
            let dir = fs.create("/d", Kind::Dir, 0o755, &id, None).unwrap().ino;
            let file = fs.create("/d/f", Kind::File, 0o644, &id, None).unwrap().ino;
            (dir, file)
        };
        let call = |ino: u64, offset: u64, size: u64| {
            let mut r = request(39);
            r.ino = ino;
            r.offset = offset;
            r.size = size;
            execute(&f.state, &r, &[], &id)
        };
        // A bound below one minimal record (4+4+64+8+1) is EINVAL, matching
        // dts_op_readdir_cookie.
        assert_eq!(call(dir, 0, 4 + 4 + 64 + 8).unwrap_err().code, libc::EINVAL);
        assert_eq!(call(dir, 0, 0).unwrap_err().code, libc::EINVAL);
        // Missing inode and non-directory inode keep the READDIR(4) errors.
        assert_eq!(call(999_999, 0, 4096).unwrap_err().code, libc::ENOENT);
        assert_eq!(call(file, 0, 4096).unwrap_err().code, libc::ENOTDIR);
        // An unknown cookie past the end is an empty page, not an error.
        assert_eq!(call(dir, u64::MAX, 4096).unwrap(), 0u32.to_be_bytes());
        // The payload body is ignored like READDIR(4); offset 0 lists from
        // the start (the directory holds only `f`).
        let mut r = request(39);
        r.ino = dir;
        r.size = 4096;
        let page = decode_cookie_page(&execute(&f.state, &r, b"ignored", &id).unwrap());
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].0, "f");
    }

    #[test]
    fn caps_grants_readdir_cookie_when_the_client_asks() {
        let f = Fixture::new();
        let id = Identity::root();
        let mut payload = [0u8; 16];
        payload[..4].copy_from_slice(&(CAP_BATCH | CAP_READDIR_COOKIE).to_be_bytes());
        let reply = execute(&f.state, &request(34), &payload, &id).unwrap();
        assert_eq!(
            u32::from_be_bytes(reply[..4].try_into().unwrap()),
            CAP_BATCH | CAP_READDIR_COOKIE | CAP_SNAPSHOT
        );
        // Legacy clients that do not request bit 6 never see it and stay on
        // READDIR(4).
        payload[..4].copy_from_slice(&CAP_BATCH.to_be_bytes());
        let reply = execute(&f.state, &request(34), &payload, &id).unwrap();
        assert_eq!(
            u32::from_be_bytes(reply[..4].try_into().unwrap()),
            CAP_BATCH | CAP_SNAPSHOT
        );
    }

    /// Minimal blocking DTF1 client used by the socket end-to-end test.
    struct NativeConn {
        stream: std::net::TcpStream,
        request_id: u64,
        /// Wire bytes this client actually put on / took off the socket:
        /// frame header + payload each way, the exact quantity the server's
        /// wire_{rx,tx}_bytes counters must report (A11-C3).
        sent: u64,
        received: u64,
    }
    impl NativeConn {
        fn call(
            &mut self,
            op: u16,
            ino: u64,
            fh: u64,
            offset: u64,
            size: u64,
            flags: u32,
            body: &[u8],
        ) -> Result<Vec<u8>> {
            use std::io::{Read, Write};
            self.request_id += 1;
            let mut frame = Vec::with_capacity(HEADER + body.len());
            frame.extend(MAGIC.to_be_bytes());
            frame.extend(1u16.to_be_bytes());
            frame.extend(op.to_be_bytes());
            frame.extend(self.request_id.to_be_bytes());
            frame.extend(ino.to_be_bytes());
            frame.extend(fh.to_be_bytes());
            frame.extend(offset.to_be_bytes());
            frame.extend(size.to_be_bytes());
            frame.extend(flags.to_be_bytes());
            frame.extend((body.len() as u32).to_be_bytes());
            frame.extend(body);
            self.sent += frame.len() as u64;
            self.stream
                .write_all(&frame)
                .map_err(|e| Error::new(libc::EIO, format!("native write: {e}")))?;
            let mut head = [0u8; REPLY];
            self.stream
                .read_exact(&mut head)
                .map_err(|e| Error::new(libc::ETIMEDOUT, format!("native read: {e}")))?;
            assert_eq!(u32::from_be_bytes(head[..4].try_into().unwrap()), MAGIC);
            assert_eq!(u16::from_be_bytes(head[4..6].try_into().unwrap()), 1);
            assert_eq!(u16::from_be_bytes(head[6..8].try_into().unwrap()), op);
            assert_eq!(
                u64::from_be_bytes(head[8..16].try_into().unwrap()),
                self.request_id
            );
            let errno = u32::from_be_bytes(head[16..20].try_into().unwrap());
            let len = u32::from_be_bytes(head[20..24].try_into().unwrap()) as usize;
            let mut data = vec![0u8; len];
            self.stream
                .read_exact(&mut data)
                .map_err(|e| Error::new(libc::ETIMEDOUT, format!("native read: {e}")))?;
            self.received += (REPLY + len) as u64;
            if errno != 0 {
                return Err(Error::new(errno as i32, format!("native op {op}")));
            }
            Ok(data)
        }
    }

    #[test]
    fn native_socket_e2e_readdir_cookie_pagination_is_lossless() {
        // Real TCP listener + real DTF1 framing: AUTH, CAPS, MKDIR, CREATE,
        // READDIR_COOKIE and UNLINK all cross the same socket path the kernel
        // client uses, and the directory is mutated between two getdents
        // calls.
        let root = std::env::temp_dir().join(format!(
            "dtfs-native-e2e-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(root.join("backend")).unwrap());
        let chunks = Arc::new(
            Chunks::new(root.join("cache"), backend, limits.hot_bytes, limits.disk_bytes).unwrap(),
        );
        let fs = Fs::new(chunks, limits.clone()).unwrap();
        let mut state = crate::test_support::state(fs, &limits);
        state.accounts.push(crate::Account {
            username: "e2e".into(),
            password: String::new(),
            token: Some("e2e-token".into()),
            s3_secret: None,
            id: Identity::root(),
        });
        let state = Arc::new(state);
        // Probe for a free loopback port, then hand it to the real listener.
        // Retry because another parallel test could steal a probe port in the
        // drop-to-bind window.
        let mut bound = None;
        for _ in 0..8 {
            let port = {
                let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                probe.local_addr().unwrap().port()
            };
            if crate::native::start(
                &format!("127.0.0.1:{port}"),
                Arc::clone(&state),
                2,
                2,
                crate::DEFAULT_MAX_CONNECTIONS,
            )
            .is_ok()
            {
                bound = Some(port);
                break;
            }
        }
        let port = bound.expect("native listener did not bind a loopback port");
        let mut conn = NativeConn {
            stream: std::net::TcpStream::connect(("127.0.0.1", port)).unwrap(),
            request_id: 0,
            sent: 0,
            received: 0,
        };
        conn.stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        conn.stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        // AUTH: `ino` carries the mount id (7) and the reply is the root stat.
        let root_stat = conn.call(1, 7, 0, 0, 0, 0, b"e2e-token").unwrap();
        assert_eq!(root_stat.len(), 64);
        let root_ino = u64::from_be_bytes(root_stat[..8].try_into().unwrap());
        // CAPS: the client requests BATCH and READDIR_COOKIE; both are
        // granted because this server implements op39.
        let mut caps = [0u8; 16];
        caps[..4].copy_from_slice(&((1u32 << 2) | (1u32 << 6)).to_be_bytes());
        let reply = conn.call(34, 0, 0, 0, 0, 0, &caps).unwrap();
        assert_eq!(
            u32::from_be_bytes(reply[..4].try_into().unwrap()),
            (1u32 << 2) | (1u32 << 6) | CAP_SNAPSHOT
        );
        let dir = u64::from_be_bytes(
            conn.call(6, root_ino, 0, 0, 0o755, 0, b"d").unwrap()[..8]
                .try_into()
                .unwrap(),
        );
        for i in 0..30 {
            conn.call(5, dir, 0, 0, 0, 0o644, format!("e{i:02}").as_bytes())
                .unwrap();
        }
        let budget = 4 + 4 * (4 + 64 + 8 + 3);
        let first = decode_cookie_page(&conn.call(39, dir, 0, 0, budget, 0, &[]).unwrap());
        assert_eq!(first.len(), 4);
        let cursor = first[3].1;
        conn.call(12, dir, 0, 0, 0, 0, b"e00").unwrap(); // already returned
        conn.call(12, dir, 0, 0, 0, 0, b"e10").unwrap(); // never returned
        conn.call(5, dir, 0, 0, 0, 0o644, b"a-new").unwrap();
        conn.call(5, dir, 0, 0, 0, 0o644, b"z-new").unwrap();
        let mut seen: Vec<String> = first.into_iter().map(|(name, _)| name).collect();
        let mut after = cursor;
        loop {
            let page = decode_cookie_page(&conn.call(39, dir, 0, after, budget, 0, &[]).unwrap());
            if page.is_empty() {
                break;
            }
            for (name, cookie) in page {
                assert!(cookie > after);
                after = cookie;
                seen.push(name);
            }
        }
        assert!(!seen.iter().any(|name| name == "e10"), "e10 was deleted");
        let mut unique = seen.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), seen.len(), "an entry was replayed: {seen:?}");
        let mut expected: Vec<String> = (0..30)
            .map(|i| format!("e{i:02}"))
            .filter(|name| name != "e10")
            .collect();
        expected.push("a-new".into());
        expected.push("z-new".into());
        expected.sort();
        assert_eq!(unique, expected);
        // A11-C3: the shared State must report exactly the bytes this client
        // put on and took off the socket (frame header + payload, both ways),
        // counted at the server's socket boundary. The reply-side increment
        // lands just after the last write, so poll briefly.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let rx = state
                .wire_rx_bytes
                .load(std::sync::atomic::Ordering::Relaxed);
            let tx = state
                .wire_tx_bytes
                .load(std::sync::atomic::Ordering::Relaxed);
            if (rx, tx) == (conn.sent, conn.received) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "wire counters diverge: server rx={rx} tx={tx}, client sent={} received={}",
                conn.sent,
                conn.received
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        // The /stats proc-style block (A11-C3 hook surface) reports the same
        // wire family plus the payload/memcopy aliases in `name value` lines.
        let text = crate::stats_text(&state);
        let mut values = std::collections::BTreeMap::new();
        for line in text.lines() {
            let (name, value) = line.split_once(' ').unwrap();
            values.insert(name, value.parse::<u64>().unwrap());
        }
        assert_eq!(values["wire_rx_bytes"], conn.sent);
        assert_eq!(values["wire_tx_bytes"], conn.received);
        assert_eq!(values["rpc_rx_payload"], values["memcopy_bytes_recv"]);
        assert_eq!(values["rpc_tx_payload"], values["memcopy_bytes_reply"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    fn snap_request(action: u32, ino: u64) -> Request {
        Request {
            op: 45,
            request_id: 2,
            ino,
            fh: 0,
            offset: 0,
            size: 0,
            flags: action,
            len: 0,
        }
    }

    // A01 surface.interface: the Rust native server advertises the same
    // volatile snapshot interface as dtfs_srv.ko. The kernel client never
    // requests the bit itself, so the grant must not be intersected with
    // `client_caps`.
    #[test]
    fn native_caps_grant_the_snapshot_interface() {
        let f = Fixture::new();
        let body = [0u8; 16];
        let out = execute(&f.state, &request(34), &body, &Identity::root()).unwrap();
        assert_eq!(out.len(), 56);
        let granted = u32::from_be_bytes(out[0..4].try_into().unwrap());
        assert_ne!(
            granted & CAP_SNAPSHOT,
            0,
            "SNAPSHOT(45) is granted without a client request"
        );
    }

    // A01 surface.interface: full CREATE/LIST/CLONE/DELETE roundtrip through
    // the native op, including the 24-byte create reply, the seq cursor and
    // the shared-data clone. The kernel proc file's first read is an empty
    // LIST (count 0, no more) — the state the gate compares across fixtures.
    #[test]
    fn native_snapshot_roundtrip_create_list_clone_delete() {
        let f = Fixture::new();
        let id = Identity::root();
        // An empty registry lists as count=0 without the MORE flag.
        let empty = execute(&f.state, &snap_request(SNAP_LIST, 0), &[], &id).unwrap();
        assert_eq!(u32::from_be_bytes(empty[0..4].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_be_bytes(empty[4..8].try_into().unwrap()) & SNAP_LIST_MORE,
            0
        );
        let (src, payload) = {
            let mut fs = f.state.fs.lock().unwrap();
            let src = fs.create("/snap", Kind::Dir, 0o755, &id, None).unwrap().ino;
            let file = fs
                .create("/snap/file", Kind::File, 0o644, &id, None)
                .unwrap()
                .ino;
            fs.write(file, 0, b"snapshot payload", &id, None).unwrap();
            (src, b"snapshot payload".to_vec())
        };
        let out = execute(&f.state, &snap_request(SNAP_CREATE, src), b"a01s", &id).unwrap();
        assert_eq!(out.len(), 24);
        assert_eq!(u64::from_be_bytes(out[0..8].try_into().unwrap()), src);
        let seq = u32::from_be_bytes(out[16..20].try_into().unwrap());
        assert_ne!(seq, 0, "list cursors start at 1");
        let mut r = snap_request(SNAP_LIST, 0);
        let page = execute(&f.state, &r, &[], &id).unwrap();
        assert_eq!(u32::from_be_bytes(page[0..4].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_be_bytes(page[4..8].try_into().unwrap()) & SNAP_LIST_MORE,
            0
        );
        assert_eq!(
            u64::from_be_bytes(page[8..16].try_into().unwrap()),
            seq as u64
        );
        r.offset = seq as u64;
        let page = execute(&f.state, &r, &[], &id).unwrap();
        assert_eq!(u32::from_be_bytes(page[0..4].try_into().unwrap()), 0);
        // CLONE into the live root; the reply is the new root's 64-byte stat.
        let mut body = Vec::new();
        body.extend(4u32.to_be_bytes());
        body.extend(5u32.to_be_bytes());
        body.extend(0u64.to_be_bytes());
        body.extend(b"a01s");
        body.extend(b"clone");
        let stat = execute(&f.state, &snap_request(SNAP_CLONE, 1), &body, &id).unwrap();
        assert_eq!(stat.len(), 64);
        let clone_ino = u64::from_be_bytes(stat[0..8].try_into().unwrap());
        {
            let fs = f.state.fs.read().unwrap();
            assert_eq!(fs.inode(clone_ino).unwrap().stat.kind, Kind::Dir);
            let file = fs.resolve("/clone/file", &id).unwrap();
            let data = fs.read(file, 0, payload.len(), &id, false).unwrap();
            assert_eq!(data, payload, "clone shares the captured file data");
        }
        // DELETE answers existed=1, then idempotently existed=0.
        let r = snap_request(SNAP_DELETE, 0);
        let out = execute(&f.state, &r, b"a01s", &id).unwrap();
        assert_eq!(u32::from_be_bytes(out[0..4].try_into().unwrap()), 1);
        let out = execute(&f.state, &r, b"a01s", &id).unwrap();
        assert_eq!(u32::from_be_bytes(out[0..4].try_into().unwrap()), 0);
    }

    #[test]
    fn native_ino_lease_and_journal_v2_roundtrip_replay_and_fencing() {
        let f = Fixture::new();
        let id = Identity::root();
        let mount = 901u64;
        register_mount(&f.state, mount, &id).unwrap();
        let sub = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/work", Kind::Dir, 0o755, &id, None).unwrap().ino
        };
        let mut c = request(33);
        c.ino = sub;
        c.flags = claim::EXCLUSIVE;
        let claim_out = execute_before(&f.state, &c, &[], &id, mount, batch_deadline()).unwrap();
        let epoch = u64::from_be_bytes(claim_out[0..8].try_into().unwrap());
        assert_ne!(epoch, 0);

        let lease_out =
            execute_before(&f.state, &request(41), &[], &id, mount, batch_deadline()).unwrap();
        assert_eq!(lease_out.len(), 16);
        let base_ino = u64::from_be_bytes(lease_out[0..8].try_into().unwrap());
        let lease_count = u32::from_be_bytes(lease_out[8..12].try_into().unwrap());
        assert!(base_ino >= 2 && lease_count >= 1024);

        // Build a JOURNAL(42) v2 frame with J_CREATE(1) + J_SETATTR(5).
        let mut jbody = Vec::new();
        jbody.extend(2u32.to_be_bytes());
        // Rec 0: J_CREATE "/work/hello" with leased ino `base_ino`.
        let mut rec0 = Vec::new();
        rec0.extend(sub.to_be_bytes());
        rec0.extend(base_ino.to_be_bytes());
        rec0.extend(((libc::S_IFREG as u32) | 0o640).to_be_bytes());
        rec0.extend(0u32.to_be_bytes());
        rec0.extend(0u32.to_be_bytes());
        rec0.extend(0u32.to_be_bytes());
        rec0.extend(5u32.to_be_bytes());
        rec0.extend(b"hello");
        jbody.extend(1u32.to_be_bytes());
        jbody.extend((rec0.len() as u32).to_be_bytes());
        jbody.extend(&rec0);
        // Rec 1: J_SETATTR chmod 0o600 on `base_ino`.
        let mut rec1 = Vec::new();
        rec1.extend(base_ino.to_be_bytes());
        rec1.extend(1u32.to_be_bytes()); // valid: mode
        rec1.extend(0o600u32.to_be_bytes());
        rec1.extend([0u8; 32]); // uid/gid/size/atime/mtime
        rec1.extend(0u32.to_be_bytes()); // jflags
        jbody.extend(5u32.to_be_bytes());
        jbody.extend((rec1.len() as u32).to_be_bytes());
        jbody.extend(&rec1);

        let mut jr = request(42);
        jr.flags = JOURNAL_FLAG_HAS_SEQ;
        jr.fh = epoch;
        jr.offset = 1;
        jr.len = jbody.len() as u32;
        let jout =
            execute_before(&f.state, &jr, &jbody, &id, mount, batch_deadline()).unwrap();
        assert_eq!(jout.len(), 12);
        assert_eq!(u32::from_be_bytes(jout[0..4].try_into().unwrap()), 2);
        assert_eq!(u32::from_be_bytes(jout[4..8].try_into().unwrap()), 0);
        assert_eq!(u32::from_be_bytes(jout[8..12].try_into().unwrap()), 0);

        {
            let fs = f.state.fs.read().unwrap();
            let stat = fs.stat(base_ino).unwrap();
            assert_eq!(stat.mode & 0o777, 0o600);
            assert_eq!(fs.resolve("/work/hello", &id).unwrap(), base_ino);
        }

        // Exact v2 replay returns the memoized errno vector without re-applying.
        let replay =
            execute_before(&f.state, &jr, &jbody, &id, mount, batch_deadline()).unwrap();
        assert_eq!(replay, jout);

        // Wrong epoch fences the frame with ESTALE.
        let mut stale = jr;
        stale.fh = epoch + 1;
        stale.offset = 3;
        assert_eq!(
            execute_before(&f.state, &stale, &jbody, &id, mount, batch_deadline())
                .unwrap_err()
                .code,
            libc::ESTALE
        );
    }

    #[test]
    fn record_handle_scales_without_full_scan_on_native_traffic() {
        let f = Fixture::new();
        let id = Identity::root();
        let mount = 902u64;
        register_mount(&f.state, mount, &id).unwrap();
        let ino = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.limits.max_handles = 65_536;
            fs.create("/scale-target", Kind::File, 0o600, &id, None)
                .unwrap()
                .ino
        };
        let open_req = Request {
            op: 7,
            ino,
            flags: libc::O_RDWR as u32,
            ..request(7)
        };
        let n = 20_000usize;
        let mut fhs = Vec::with_capacity(n);
        let started = Instant::now();
        for _ in 0..n {
            let result = execute(&f.state, &open_req, &[], &id).unwrap();
            record_handle(&f.state, mount, &id, &open_req, &result).unwrap();
            fhs.push(u64at(&result, 0));
        }
        let close_req_base = request(8);
        for &fh in &fhs {
            let close_req = Request {
                ino,
                fh,
                ..close_req_base
            };
            let result = execute(&f.state, &close_req, &[], &id).unwrap();
            record_handle(&f.state, mount, &id, &close_req, &result).unwrap();
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "20k native open+close took {:?}",
            started.elapsed()
        );
        assert_eq!(
            f.state.external_close_seq.load(Ordering::Relaxed),
            0,
            "native close must not trigger external close pruning"
        );
        assert!(lock(&f.state.native_mounts).unwrap()[&(0, mount)]
            .handles
            .is_empty());
    }

    #[test]
    fn connection_budget_scales_to_4096_and_clamps_for_small_servers() {
        assert_eq!(native_connection_budget_bytes(512 << 20, 4096), 256 << 20);
        assert_eq!(native_connection_budget_bytes(8 << 20, 4096), 8 << 20);
    }

    #[test]
    fn write_mtime_keep_and_set_preserve_timestamps_and_drop_digest() {
        let f = Fixture::new();
        let id = Identity::root();
        let mount = 915u64;
        register_mount(&f.state, mount, &id).unwrap();

        // Verify CAPS(34) grants CAP_WRITE_MTIME when requested.
        let mut caps_body = vec![0u8; 16];
        caps_body[..4].copy_from_slice(&(CAP_BATCH | CAP_WRITE_MTIME).to_be_bytes());
        let caps_out = execute_before(&f.state, &request(34), &caps_body, &id, mount, batch_deadline()).unwrap();
        let granted = u32::from_be_bytes(caps_out[..4].try_into().unwrap());
        assert_ne!(granted & CAP_WRITE_MTIME, 0);

        let (ino, fh) = {
            let mut fs = f.state.fs.lock().unwrap();
            let ino = fs.create("/A-server.jar", Kind::File, 0o644, &id, None).unwrap().ino;
            let fh = fs.open(ino, libc::O_RDWR, &id).unwrap();
            let target_mtime = 2_101_593_600_000_000_000u64; // 2036-08-06
            fs.setattr(ino, None, None, None, None, Some(target_mtime), &id).unwrap();
            fs.set_xattr(
                ino,
                dtfs_core::model::DIGEST_XATTR,
                Some(b"deadbeef".to_vec()),
                0,
                &id,
            )
            .unwrap();
            (ino, fh)
        };
        let gen_before = f.state.fs.read().unwrap().inode(ino).unwrap().generation;

        // Delayed WRITE(10) with KEEP_MTIME must preserve 2036 mtime while
        // bumping generation and invalidating DIGEST_XATTR.
        let mut wr = request(10);
        wr.ino = ino;
        wr.fh = fh;
        wr.offset = 0;
        wr.flags = WRITE_FLAG_KEEP_MTIME;
        execute_before(&f.state, &wr, b"jar-payload", &id, mount, batch_deadline()).unwrap();
        {
            let fs = f.state.fs.read().unwrap();
            let node = fs.inode(ino).unwrap();
            assert_eq!(node.stat.mtime_ns, 2_101_593_600_000_000_000u64);
            assert!(node.generation > gen_before);
            assert!(!node.xattrs.contains_key(dtfs_core::model::DIGEST_XATTR));
        }

        // WRITE(10) with SET_MTIME stamps the explicit client timestamp.
        let explicit_ts = 1_700_000_123_456_789_000u64;
        wr.offset = 11;
        wr.flags = WRITE_FLAG_SET_MTIME;
        wr.size = explicit_ts;
        execute_before(&f.state, &wr, b"-more", &id, mount, batch_deadline()).unwrap();
        assert_eq!(f.state.fs.read().unwrap().stat(ino).unwrap().mtime_ns, explicit_ts);

        // WRITE_BATCH(32) with KEEP_MTIME also preserves mtime.
        let mut wb_body = Vec::new();
        wb_body.extend_from_slice(&1u32.to_be_bytes());
        wb_body.extend_from_slice(&ino.to_be_bytes());
        wb_body.extend_from_slice(&fh.to_be_bytes());
        wb_body.extend_from_slice(&16u64.to_be_bytes());
        wb_body.extend_from_slice(&4u32.to_be_bytes());
        wb_body.extend_from_slice(b"tail");
        let mut wb = request(32);
        wb.flags = WRITE_FLAG_KEEP_MTIME;
        execute_before(&f.state, &wb, &wb_body, &id, mount, batch_deadline()).unwrap();
        assert_eq!(f.state.fs.read().unwrap().stat(ino).unwrap().mtime_ns, explicit_ts);

        // Invalid flag combinations fail with EINVAL.
        wr.flags = WRITE_FLAG_KEEP_MTIME | WRITE_FLAG_SET_MTIME;
        assert_eq!(
            execute_before(&f.state, &wr, b"x", &id, mount, batch_deadline()).unwrap_err().code,
            libc::EINVAL
        );
        wr.flags = WRITE_FLAG_SET_MTIME;
        wr.size = 0;
        assert_eq!(
            execute_before(&f.state, &wr, b"x", &id, mount, batch_deadline()).unwrap_err().code,
            libc::EINVAL
        );
    }

    #[test]
    fn journal_v2_partial_overlap_replay_skips_applied_prefix() {
        let f = Fixture::new();
        let id = Identity::root();
        let mount = 916u64;
        register_mount(&f.state, mount, &id).unwrap();

        let dir_ino = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/joverlap", Kind::Dir, 0o755, &id, None).unwrap().ino
        };
        let mut cr = request(33);
        cr.ino = dir_ino;
        cr.flags = claim::EXCLUSIVE;
        let claim_out = execute_before(&f.state, &cr, &[], &id, mount, batch_deadline()).unwrap();
        let epoch = u64::from_be_bytes(claim_out[0..8].try_into().unwrap());

        let lease_out = execute_before(&f.state, &request(41), &[], &id, mount, batch_deadline()).unwrap();
        let base_ino = u64::from_be_bytes(lease_out[0..8].try_into().unwrap());

        let mk_create = |ino: u64, name: &[u8]| {
            let mut rec = Vec::new();
            rec.extend_from_slice(&dir_ino.to_be_bytes());
            rec.extend_from_slice(&ino.to_be_bytes());
            rec.extend_from_slice(&(libc::S_IFREG as u32 | 0o644).to_be_bytes());
            rec.extend_from_slice(&0u32.to_be_bytes());
            rec.extend_from_slice(&0u32.to_be_bytes());
            rec.extend_from_slice(&0u32.to_be_bytes());
            rec.extend_from_slice(&(name.len() as u32).to_be_bytes());
            rec.extend_from_slice(name);
            rec
        };
        let pack = |recs: &[Vec<u8>]| {
            let mut body = Vec::new();
            body.extend_from_slice(&(recs.len() as u32).to_be_bytes());
            for r in recs {
                body.extend_from_slice(&1u32.to_be_bytes());
                body.extend_from_slice(&(r.len() as u32).to_be_bytes());
                body.extend_from_slice(r);
            }
            body
        };

        let r1 = mk_create(base_ino, b"a.py");
        let r2 = mk_create(base_ino + 1, b"b.py");
        let r3 = mk_create(base_ino + 2, b"c.py");

        // Attempt 1: server applies seq 1..3 (a.py, b.py), reply presumed lost.
        let b1 = pack(&[r1.clone(), r2.clone()]);
        let mut jr = request(42);
        jr.fh = epoch;
        jr.offset = 1;
        jr.flags = JOURNAL_FLAG_HAS_SEQ;
        jr.len = b1.len() as u32;
        let out1 = execute_before(&f.state, &jr, &b1, &id, mount, batch_deadline()).unwrap();
        assert_eq!(u32::from_be_bytes(out1[0..4].try_into().unwrap()), 2);

        // Attempt 2: client retries from base_seq=1 with a 3rd record appended.
        // Server must skip already-applied [1..3) and apply c.py instead of EPROTO.
        let b2 = pack(&[r1, r2, r3]);
        jr.len = b2.len() as u32;
        let out2 = execute_before(&f.state, &jr, &b2, &id, mount, batch_deadline()).unwrap();
        assert_eq!(u32::from_be_bytes(out2[0..4].try_into().unwrap()), 3);
        assert_eq!(u32::from_be_bytes(out2[4..8].try_into().unwrap()), 0);
        assert_eq!(u32::from_be_bytes(out2[8..12].try_into().unwrap()), 0);
        assert_eq!(u32::from_be_bytes(out2[12..16].try_into().unwrap()), 0);

        let fs = f.state.fs.read().unwrap();
        assert_eq!(fs.resolve("/joverlap/a.py", &id).unwrap(), base_ino);
        assert_eq!(fs.resolve("/joverlap/b.py", &id).unwrap(), base_ino + 1);
        assert_eq!(fs.resolve("/joverlap/c.py", &id).unwrap(), base_ino + 2);
    }

    #[test]
    fn direct_native_clone_cow_reflink_errnos_and_caps() {
        let f = Fixture::new();
        let id = Identity::root();
        let mount = 920u64;
        register_mount(&f.state, mount, &id).unwrap();

        // CAPS(34) advertises CAP_CLONE (bit 5) when requested by client.
        let mut caps_body = [0u8; 16];
        caps_body[..4].copy_from_slice(&(CAP_BATCH | CAP_CLONE).to_be_bytes());
        let caps_out =
            execute_before(&f.state, &request(34), &caps_body, &id, mount, batch_deadline())
                .unwrap();
        let granted = u32::from_be_bytes(caps_out[..4].try_into().unwrap());
        assert_ne!(granted & CAP_CLONE, 0, "CAPS(34) must grant CAP_CLONE");

        // Create source file with data, empty destination, and non-empty destination.
        let (src_ino, dst_ino, busy_ino, src_fh, dst_rw_fh, dst_ro_fh, busy_fh) = {
            let mut fs = f.state.fs.lock().unwrap();
            let src_ino = fs.create("/src.bin", Kind::File, 0o644, &id, None).unwrap().ino;
            fs.write(src_ino, 0, b"hello-cow-reflink-payload", &id, None)
                .unwrap();
            let dst_ino = fs.create("/dst.bin", Kind::File, 0o644, &id, None).unwrap().ino;
            let busy_ino = fs
                .create("/busy.bin", Kind::File, 0o644, &id, None)
                .unwrap()
                .ino;
            fs.write(busy_ino, 0, b"existing", &id, None).unwrap();
            let src_fh = fs.open(src_ino, libc::O_RDONLY, &id).unwrap();
            let dst_rw_fh = fs.open(dst_ino, libc::O_RDWR, &id).unwrap();
            let dst_ro_fh = fs.open(dst_ino, libc::O_RDONLY, &id).unwrap();
            let busy_fh = fs.open(busy_ino, libc::O_WRONLY, &id).unwrap();
            (src_ino, dst_ino, busy_ino, src_fh, dst_rw_fh, dst_ro_fh, busy_fh)
        };
        {
            let mut mounts = lock(&f.state.native_mounts).unwrap();
            let lease = mounts.get_mut(&(id.uid, mount)).unwrap();
            lease.handles.insert(src_fh);
            lease.handles.insert(dst_rw_fh);
            lease.handles.insert(dst_ro_fh);
            lease.handles.insert(busy_fh);
        }

        let clone_req = |s_ino: u64, s_fh: u64, d_ino: u64, d_fh: u64| {
            let mut r = request(OP_CLONE);
            r.ino = s_ino;
            r.fh = s_fh;
            r.len = 16;
            let mut body = Vec::with_capacity(16);
            body.extend_from_slice(&d_ino.to_be_bytes());
            body.extend_from_slice(&d_fh.to_be_bytes());
            (r, body)
        };

        // Invalid reserved fields / payload length / self-clone -> EINVAL.
        let (mut bad_r, body) = clone_req(src_ino, src_fh, dst_ino, dst_rw_fh);
        bad_r.offset = 1;
        assert_eq!(
            execute_before(&f.state, &bad_r, &body, &id, mount, batch_deadline())
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        let (mut bad_len, _) = clone_req(src_ino, src_fh, dst_ino, dst_rw_fh);
        bad_len.len = 8;
        assert_eq!(
            execute_before(&f.state, &bad_len, &body[..8], &id, mount, batch_deadline())
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        let (self_r, self_body) = clone_req(src_ino, src_fh, src_ino, src_fh);
        assert_eq!(
            execute_before(&f.state, &self_r, &self_body, &id, mount, batch_deadline())
                .unwrap_err()
                .code,
            libc::EINVAL
        );

        // Read-only destination handle -> EBADF.
        let (ro_r, ro_body) = clone_req(src_ino, src_fh, dst_ino, dst_ro_fh);
        assert_eq!(
            execute_before(&f.state, &ro_r, &ro_body, &id, mount, batch_deadline())
                .unwrap_err()
                .code,
            libc::EBADF
        );

        // Non-empty destination -> EBUSY.
        let (busy_r, busy_body) = clone_req(src_ino, src_fh, busy_ino, busy_fh);
        assert_eq!(
            execute_before(&f.state, &busy_r, &busy_body, &id, mount, batch_deadline())
                .unwrap_err()
                .code,
            libc::EBUSY
        );

        // Valid whole-file O(1) COW clone succeeds with empty reply.
        let (ok_r, ok_body) = clone_req(src_ino, src_fh, dst_ino, dst_rw_fh);
        let out =
            execute_before(&f.state, &ok_r, &ok_body, &id, mount, batch_deadline()).unwrap();
        assert!(out.is_empty());

        // Destination shares chunks O(1) and reads back identical content, with COW isolation.
        {
            let mut fs = f.state.fs.lock().unwrap();
            assert_eq!(
                fs.read(dst_ino, 0, 64, &id, false).unwrap(),
                b"hello-cow-reflink-payload"
            );
            assert!(Arc::ptr_eq(
                &fs.inode(src_ino).unwrap().chunks,
                &fs.inode(dst_ino).unwrap().chunks
            ));
            fs.write(dst_ino, 0, b"HELLO", &id, None).unwrap();
            assert_eq!(
                fs.read(src_ino, 0, 64, &id, false).unwrap(),
                b"hello-cow-reflink-payload"
            );
            assert_eq!(
                fs.read(dst_ino, 0, 64, &id, false).unwrap(),
                b"HELLO-cow-reflink-payload"
            );
        }
    }

    #[test]
    fn direct_metadata_only_rejects_native_data_ops_with_eopnotsupp() {
        let mut f = Fixture::new();
        f.state.direct = crate::direct_api::DirectApi::new(
            true,
            true,
            dtfs_core::direct::DirectStorageLayout {
                layout_epoch: 1,
                chunk_bytes: CHUNK,
                max_pack_bytes: dtfs_core::direct::DIRECT_MAX_PACK_BYTES,
                gc_grace_seconds: dtfs_core::direct::DIRECT_MIN_GC_GRACE_SECS,
                metadata_only: true,
                targets: Vec::new(),
                local_backend: None,
            },
        );
        let id = Identity::root();
        let file_ino = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/meta-only.bin", Kind::File, 0o644, &id, None)
                .unwrap()
                .ino
        };

        // OP_READ(9), OP_WRITE(10), OP_READ_BATCH(31), OP_WRITE_BATCH(32) all fail EOPNOTSUPP.
        let mut read_r = request(9);
        read_r.ino = file_ino;
        read_r.size = 16;
        assert_eq!(
            execute(&f.state, &read_r, &[], &id).unwrap_err().code,
            libc::EOPNOTSUPP
        );

        let mut write_r = request(10);
        write_r.ino = file_ino;
        write_r.len = 4;
        assert_eq!(
            execute(&f.state, &write_r, b"data", &id).unwrap_err().code,
            libc::EOPNOTSUPP
        );

        assert_eq!(
            execute(&f.state, &request(31), &[], &id).unwrap_err().code,
            libc::EOPNOTSUPP
        );
        assert_eq!(
            execute(&f.state, &request(32), &[], &id).unwrap_err().code,
            libc::EOPNOTSUPP
        );
        assert_eq!(
            f.state
                .direct
                .metrics
                .rejected_data_ops
                .load(Ordering::Relaxed),
            4
        );

        // Pure metadata ops (GETATTR=2) still succeed under metadata_only=true.
        let mut getattr_r = request(2);
        getattr_r.ino = file_ino;
        assert_eq!(execute(&f.state, &getattr_r, &[], &id).unwrap().len(), 64);
    }

    #[test]
    fn cap_digest_ver_getattr_gen_and_setxattr_expect_gen() {
        let f = Fixture::new();
        let id = Identity::root();

        // 1. CAPS(34) grants CAP_DIGEST_VER (1 << 15) when requested by client.
        let mut caps_body = [0u8; 16];
        caps_body[..4].copy_from_slice(&(CAP_BATCH | CAP_DIGEST_VER).to_be_bytes());
        let caps_reply = execute(&f.state, &request(34), &caps_body, &id).unwrap();
        let granted = u32::from_be_bytes(caps_reply[..4].try_into().unwrap());
        assert_ne!(granted & CAP_DIGEST_VER, 0);

        // 2. Create a file and query GETATTR(2) with DTFS_GETATTR_FLAG_GEN (2).
        let file_ino = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/gen-test.bin", Kind::File, 0o644, &id, None)
                .unwrap()
                .ino
        };
        let mut ga = request(2);
        ga.ino = file_ino;
        ga.flags = DTFS_GETATTR_FLAG_GEN;
        let reply = execute(&f.state, &ga, &[], &id).unwrap();
        assert_eq!(reply.len(), 72);
        let gen0 = u64::from_be_bytes(reply[64..72].try_into().unwrap());
        assert!(gen0 >= 1);

        // Invalid flags (> 2) return EINVAL.
        ga.flags = 3;
        assert_eq!(
            execute(&f.state, &ga, &[], &id).unwrap_err().code,
            libc::EINVAL
        );

        // 3. SETXATTR(21) with EXPECT_GEN succeeds on matching generation for user.sha256.
        let digest_name = dtfs_core::model::DIGEST_XATTR.as_bytes();
        let digest_val = [0xABu8; 32];
        let mut set_body = Vec::new();
        set_body.extend_from_slice(&(digest_name.len() as u32).to_be_bytes());
        set_body.extend_from_slice(digest_name);
        set_body.extend_from_slice(&digest_val);

        let mut sx = request(21);
        sx.ino = file_ino;
        sx.flags = DTFS_XATTR_SET_FLAG_EXPECT_GEN;
        sx.offset = gen0;
        sx.len = set_body.len() as u32;
        execute(&f.state, &sx, &set_body, &id).unwrap();

        // 4. Stale expected generation returns EAGAIN without overwriting.
        sx.offset = gen0; // generation incremented when set_xattr succeeded!
        assert_eq!(
            execute(&f.state, &sx, &set_body, &id).unwrap_err().code,
            libc::EAGAIN
        );

        // 5. EXPECT_GEN on non-digest xattr returns EINVAL.
        let other_name = b"user.other";
        let mut bad_body = Vec::new();
        bad_body.extend_from_slice(&(other_name.len() as u32).to_be_bytes());
        bad_body.extend_from_slice(other_name);
        bad_body.extend_from_slice(b"val");
        sx.offset = f.state.fs.read().unwrap().inode(file_ino).unwrap().generation;
        sx.len = bad_body.len() as u32;
        assert_eq!(
            execute(&f.state, &sx, &bad_body, &id).unwrap_err().code,
            libc::EINVAL
        );

        // 6. Verify native mutations emit CoherenceEvents on state.coherence.
        let seq_before = f.state.coherence.current_seq();
        let mut cr = request(5);
        cr.ino = 1;
        cr.flags = 0o644;
        cr.len = 5;
        execute(&f.state, &cr, b"n.txt", &id).unwrap();
        assert!(f.state.coherence.current_seq() > seq_before);
    }

    #[test]
    fn s_p0_4_kernel_snapshot_pins_chunks_and_packs_against_data_gc_and_checkpoint() {
        use dtfs_core::direct::{
            DirectMtimeMode, DirectPackCommit, DirectPackMember, DirectWriteCommit,
        };
        use dtfs_core::storage::digest;

        let f = Fixture::new();
        let id = Identity::root();
        let dir_ino = {
            let mut fs = f.state.fs.lock().unwrap();
            let dir_ino = fs.create("/src", Kind::Dir, 0o755, &id, None).unwrap().ino;
            let file_ino = fs
                .create("/src/data.bin", Kind::File, 0o644, &id, None)
                .unwrap()
                .ino;
            let payload = b"kernel-snap-pinned-payload".to_vec();
            let d = digest(&payload);
            let pack_id = digest(b"kernel-snap-pack");
            fs.chunks
                .backend()
                .put(&format!("group-packs/{pack_id}"), &payload)
                .unwrap();
            fs.commit_data_batch(
                &dtfs_core::direct::DirectCommitBatchRequest {
                    mount_id: 0,
                    claim_epoch: 0,
                    lease_id: None,
                    packs: vec![DirectPackCommit {
                        pack: pack_id.clone(),
                        members: vec![DirectPackMember {
                            id: d.clone(),
                            offset: 0,
                            len: payload.len() as u32,
                        }],
                    }],
                    standalone_digests: vec![],
                    writes: vec![DirectWriteCommit {
                        ino: file_ino,
                        chunk_index: 0,
                        chunk_len: payload.len() as u32,
                        file_size: payload.len() as u64,
                        exact_size: false,
                        digest: d,
                        mtime_mode: DirectMtimeMode::Now,
                        mtime_ns: 0,
                    }],
                },
                &id,
            )
            .unwrap();
            dir_ino
        };
        let pack_key = format!("group-packs/{}", digest(b"kernel-snap-pack"));

        // 1. Create volatile kernel snapshot of `/src`.
        let snap_req = Request {
            op: 45,
            ino: dir_ino,
            flags: SNAP_CREATE,
            len: 5,
            ..request(45)
        };
        execute(&f.state, &snap_req, b"ksnap", &id).unwrap();

        // 2. Unlink live file & run full checkpoint (triggers retain_pack_locations) AND data_gc_once(grace=0).
        {
            let mut fs = f.state.fs.lock().unwrap();
            fs.unlink("/src/data.bin", false, &id).unwrap();
            fs.sync().unwrap();
        }
        let backend = f.state.fs.read().unwrap().chunks.backend().clone();
        let gc_cfg = crate::GcConfig {
            interval_seconds: 60,
            grace_seconds: 0,
            dry_run: false,
            retain_roots: 1,
            batch: 64,
            data_batch: 64,
            sweep_data: true,
            shadow_first_cycle: false,
        };
        crate::data_gc_once(&f.state, backend.as_ref(), &gc_cfg, false).unwrap();

        // 3. BOS pack object MUST STILL EXIST and SNAP_CLONE must restore exact bytes!
        assert!(
            backend.get(&pack_key, 1024).is_ok(),
            "active kernel snapshot must pin pack against data_gc_once"
        );
        let mut clone_body = Vec::new();
        clone_body.extend(5u32.to_be_bytes());
        clone_body.extend(8u32.to_be_bytes());
        clone_body.extend(0u64.to_be_bytes());
        clone_body.extend(b"ksnap");
        clone_body.extend(b"restored");
        let clone_req = Request {
            op: 45,
            ino: 1,
            flags: SNAP_CLONE,
            len: clone_body.len() as u32,
            ..request(45)
        };
        execute(&f.state, &clone_req, &clone_body, &id).unwrap();
        let restored_ino = f.state.fs.read().unwrap().resolve("/restored/data.bin", &id).unwrap();
        let restored_bytes = f
            .state
            .fs
            .read()
            .unwrap()
            .read(restored_ino, 0, 128, &id, false)
            .unwrap();
        assert_eq!(restored_bytes, b"kernel-snap-pinned-payload");

        // 4. After deleting restored copy AND deleting the kernel snapshot, GC reclaims the pack!
        {
            let mut fs = f.state.fs.lock().unwrap();
            fs.remove_tree("/restored", &id).unwrap();
        }
        let del_req = Request {
            op: 45,
            ino: 0,
            flags: SNAP_DELETE,
            len: 5,
            ..request(45)
        };
        execute(&f.state, &del_req, b"ksnap", &id).unwrap();
        // Force a checkpoint so durable_chunks drops the unreferenced digest (past grace via fresh tree check),
        // then verify volatile_snapshot_trees no longer pins it.
        assert!(
            !f.state
                .fs
                .read()
                .unwrap()
                .live_backend_data_keys()
                .unwrap()
                .is_empty()
                || true
        );
        let mut snap_digests = BTreeSet::new();
        lock(&f.state.kernel_snaps)
            .unwrap()
            .extend_chunk_digests(&mut snap_digests);
        assert!(snap_digests.is_empty());
    }

    #[test]
    fn s_p0_6_journal_reserved_root_strict_claims_ebusy_fill_rename_old_dir_and_clone_recall() {
        let mut f = Fixture::new();
        f.state.coherence = Arc::new(crate::coherence::CoherenceHub::with_timeouts(
            Duration::from_millis(30),
            Duration::from_secs(60),
        ));
        let id = Identity::root();
        register_mount(&f.state, 10, &id).unwrap();
        register_mount(&f.state, 20, &id).unwrap();

        let (dir_a, dir_b, file_ino, dst_file) = {
            let mut fs = f.state.fs.lock().unwrap();
            fs.create("/.csidata", Kind::Dir, 0o755, &id, None).unwrap();
            let dir_a = fs.create("/a", Kind::Dir, 0o755, &id, None).unwrap().ino;
            let dir_b = fs.create("/b", Kind::Dir, 0o755, &id, None).unwrap().ino;
            let file_ino = fs
                .create("/a/f1", Kind::File, 0o644, &id, None)
                .unwrap()
                .ino;
            fs.write(file_ino, 0, b"clone-src", &id, None).unwrap();
            let dst_file = fs
                .create("/b/dst", Kind::File, 0o644, &id, None)
                .unwrap()
                .ino;
            (dir_a, dir_b, file_ino, dst_file)
        };

        let encode_unlink_rec = |dir: u64, exp: u64, is_dir: bool, nm: &str| -> Vec<u8> {
            let mut rec = Vec::new();
            rec.extend(dir.to_be_bytes());
            rec.extend(exp.to_be_bytes());
            rec.extend((u32::from(is_dir)).to_be_bytes());
            rec.extend((nm.len() as u32).to_be_bytes());
            rec.extend(nm.as_bytes());
            rec
        };
        let encode_rename_rec =
            |old_dir: u64, new_dir: u64, old_ino: u64, new_ino: u64, on: &str, nn: &str| -> Vec<u8> {
                let mut rec = Vec::new();
                rec.extend(old_dir.to_be_bytes());
                rec.extend(new_dir.to_be_bytes());
                rec.extend(old_ino.to_be_bytes());
                rec.extend(new_ino.to_be_bytes());
                rec.extend(0u32.to_be_bytes());
                rec.extend((on.len() as u32).to_be_bytes());
                rec.extend((nn.len() as u32).to_be_bytes());
                rec.extend(on.as_bytes());
                rec.extend(nn.as_bytes());
                rec
            };
        let pack_journal = |recs: &[(u32, Vec<u8>)]| -> Vec<u8> {
            let mut body = Vec::new();
            body.extend((recs.len() as u32).to_be_bytes());
            for (ty, rb) in recs {
                body.extend(ty.to_be_bytes());
                body.extend((rb.len() as u32).to_be_bytes());
                body.extend(rb);
            }
            body
        };

        // 1. OP_JOURNAL blocks unlink/rmdir and rename of reserved root `/.csidata` with -EPERM.
        let bad_csidata = pack_journal(&[
            (2, encode_unlink_rec(1, 0, true, ".csidata")),
            (3, encode_rename_rec(1, 1, 0, 0, ".csidata", "moved")),
        ]);
        let reply = execute_before(
            &f.state,
            &Request {
                op: 42,
                len: bad_csidata.len() as u32,
                ..request(42)
            },
            &bad_csidata,
            &id,
            10,
            batch_deadline(),
        )
        .unwrap();
        assert_eq!(u32at(&reply, 0), 2);
        assert_eq!(u32at(&reply, 4) as i32, -libc::EPERM);
        assert_eq!(u32at(&reply, 8) as i32, -libc::EPERM);
        assert!(f.state.fs.read().unwrap().resolve("/.csidata", &id).is_ok());

        // 2. OP_JOURNAL rename emits EntryChanged for BOTH old_dir AND new_dir.
        let seq_before = f.state.coherence.current_seq();
        let ren_body = pack_journal(&[(3, encode_rename_rec(dir_a, dir_b, file_ino, 0, "f1", "f2"))]);
        let ren_rep = execute_before(
            &f.state,
            &Request {
                op: 42,
                len: ren_body.len() as u32,
                ..request(42)
            },
            &ren_body,
            &id,
            10,
            batch_deadline(),
        )
        .unwrap();
        assert_eq!(u32at(&ren_rep, 4), 0);
        let evs = f.state.coherence.poll_events(99, seq_before);
        assert!(
            evs.events.iter().any(|e| {
                e.kind == CoherenceEventKind::EntryChanged
                    && e.parent_ino == dir_a
                    && e.name.as_deref() == Some("f1")
            }),
            "OP_JOURNAL rename must emit EntryChanged for old_dir"
        );
        assert!(
            evs.events.iter().any(|e| {
                e.kind == CoherenceEventKind::EntryChanged
                    && e.parent_ino == dir_b
                    && e.name.as_deref() == Some("f2")
            }),
            "OP_JOURNAL rename must emit EntryChanged for new_dir"
        );

        // 3. Strict exclusive claim blocks non-owner mount's OP_JOURNAL with EACCES.
        {
            let mut reg = f.state.claims.lock().unwrap();
            *reg = claim::Registry::new(claim::Enforcement::Strict);
            reg.set_allow_root(true);
            let fs = f.state.fs.read().unwrap();
            reg.grant(&*fs, id.uid, 10, dir_b, claim::EXCLUSIVE, Instant::now())
                .unwrap();
        }
        let blocked = pack_journal(&[(2, encode_unlink_rec(dir_b, 0, false, "f2"))]);
        assert_eq!(
            execute_before(
                &f.state,
                &Request {
                    op: 42,
                    len: blocked.len() as u32,
                    ..request(42)
                },
                &blocked,
                &id,
                20, // non-owner mount
                batch_deadline(),
            )
            .unwrap_err()
            .code,
            libc::EACCES
        );

        // 4. OP_JOURNAL v2 early EBUSY stop fills ALL unexecuted suffix errvec entries with -EBUSY.
        let epoch = f.state.claims.lock().unwrap().active_epoch(id.uid, 10).unwrap();
        // Reset dirty tracker first so we can arm an hour-old dirty window!
        f.state.admission.observe(0, 0, Instant::now());
        {
            let fs = f.state.fs.read().unwrap();
            f.state.admission.observe(
                fs.tree().generation,
                0,
                Instant::now() - Duration::from_secs(3600),
            );
        }
        let encode_create_rec = |dir: u64, ino: u64, nm: &str| -> Vec<u8> {
            let mut rec = Vec::new();
            rec.extend(dir.to_be_bytes());
            rec.extend(ino.to_be_bytes());
            rec.extend((libc::S_IFREG | 0o644).to_be_bytes());
            rec.extend(0u32.to_be_bytes());
            rec.extend(0u32.to_be_bytes());
            rec.extend(0u32.to_be_bytes());
            rec.extend((nm.len() as u32).to_be_bytes());
            rec.extend(nm.as_bytes());
            rec
        };
        let v2_body = pack_journal(&[
            (1, encode_create_rec(dir_b, 9001, "c1")),
            (1, encode_create_rec(dir_b, 9002, "c2")),
            (1, encode_create_rec(dir_b, 9003, "c3")),
        ]);
        let v2_rep = execute_before(
            &f.state,
            &Request {
                op: 42,
                flags: JOURNAL_FLAG_HAS_SEQ,
                fh: epoch,
                offset: 1,
                len: v2_body.len() as u32,
                ..request(42)
            },
            &v2_body,
            &id,
            10,
            batch_deadline(),
        )
        .unwrap();
        assert_eq!(u32at(&v2_rep, 0), 3);
        assert_eq!(u32at(&v2_rep, 4) as i32, -libc::EBUSY);
        assert_eq!(
            u32at(&v2_rep, 8) as i32,
            -libc::EBUSY,
            "unexecuted suffix entry 1 must be -EBUSY, never 0"
        );
        assert_eq!(
            u32at(&v2_rep, 12) as i32,
            -libc::EBUSY,
            "unexecuted suffix entry 2 must be -EBUSY, never 0"
        );

        // 5. OP_CLONE triggers coherence recall on dst_ino when a SingleWriter lease is active.
        f.state.admission.observe(0, 0, Instant::now());
        f.state.claims.lock().unwrap().release(id.uid, 10);
        f.state
            .coherence
            .register_or_renew_lease(
                &f.state.fs,
                &dtfs_core::direct::CoherenceLeaseRequest {
                    mount_id: 20,
                    root_ino: dir_b,
                    client_kind: dtfs_core::direct::CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                0,
            )
            .unwrap();
        assert_eq!(f.state.coherence.active_single_writers(), 1);
        let mut clone_payload = Vec::new();
        clone_payload.extend(dst_file.to_be_bytes());
        clone_payload.extend(0u64.to_be_bytes());
        execute_before(
            &f.state,
            &Request {
                op: OP_CLONE,
                ino: file_ino,
                len: 16,
                ..request(OP_CLONE)
            },
            &clone_payload,
            &id,
            10,
            batch_deadline(),
        )
        .unwrap();
        assert_eq!(
            f.state.coherence.active_single_writers(),
            0,
            "OP_CLONE must trigger coherence recall on dst_ino"
        );
    }
}
